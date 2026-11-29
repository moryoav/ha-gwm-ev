"""GWM native integration."""

from __future__ import annotations

import asyncio
import logging
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, Platform
from homeassistant.core import Event, HomeAssistant, ServiceCall
from homeassistant.exceptions import (
    ConfigEntryAuthFailed,
    ConfigEntryNotReady,
    ServiceValidationError,
)
from homeassistant.helpers import config_validation as cv
from homeassistant.util import dt as dt_util

from .cloud_auth import CloudAuthState, GwmCloudAuthenticator
from .cloud_commands import GwmCommandApi
from .cloud_runtime import (
    GwmCloudBootstrap,
    GwmCloudClient,
    cloud_bootstrap_staged,
    consume_cloud_bootstrap,
    stage_cloud_bootstrap,
)
from .cloud_storage import (
    GwmCloudStateStore,
    async_finish_apac_state_save,
    async_finish_cloud_state_save,
    async_remove_cloud_state,
    cloud_state_store,
    credentials_for_auth_state,
)
from .const import (
    ATTR_END_TIME,
    ATTR_START_TIME,
    ATTR_VIN,
    CONF_BEAN_TECH_LOCK_CREDENTIAL,
    CONF_CONNECTION_TYPE,
    CONF_ENABLE_APAC_CHARGING,
    CONF_ENABLE_APAC_REMOTE,
    CONF_ENABLE_CHARGING_CONTROL,
    CONF_ENABLE_REMOTE_COMMANDS,
    CONF_POLL_INTERVAL_SECONDS,
    CONF_REGION,
    CONF_SECURITY_PIN,
    CONNECTION_TYPE_CLOUD,
    DEFAULT_POLL_INTERVAL_SECONDS,
    DOMAIN,
    MIN_CHARGE_WINDOW_MINUTES,
    PLATFORMS,
    REGION_APAC,
    REGION_BR,
    REGION_CHINA,
    SERVICE_CLEAR_CHARGING_PLAN,
    SERVICE_SET_CHARGING_PLAN,
    platforms_for_region,
)
from .coordinator import GwmDataUpdateCoordinator
from .entity import async_call_gwm_api
from .errors import cloud_authentication_message
from .gwm_client import (
    AnzAuthenticated,
    ChinaAuthenticated,
    ChinaAuthState,
    ChinaInitializationRequired,
    EuAuthenticated,
    GwmAuthenticationError,
    GwmClientError,
    GwmConfigurationError,
    GwmHttpError,
    RussiaAuthenticated,
    RussiaAuthState,
)
from .gwm_client.apac_flow import ApacAuthenticated
from .gwm_client.apac_material import load_installed_apac_material
from .gwm_client.apac_restore import ApacRestored
from .gwm_client.br_flow import BrAuthenticated
from .gwm_client.br_installed import (
    GwmBrMaterialInvalidError,
    GwmBrMaterialMissingError,
    load_installed_br_context,
)
from .gwm_client.br_state import BrAuthState

_LOGGER = logging.getLogger(__name__)


@dataclass(slots=True)
class GwmRuntimeData:
    """Runtime data for a GWM config entry."""

    api: GwmCommandApi
    coordinator: GwmDataUpdateCoordinator
    cloud: GwmCloudClient
    state_store: GwmCloudStateStore
    # Exact platforms forwarded at setup; unload must release these, not whatever the
    # (possibly already changed) config entry would forward now.
    platforms: list[Platform] = field(default_factory=lambda: list(PLATFORMS))


GwmConfigEntry = ConfigEntry[GwmRuntimeData]


_SET_CHARGING_PLAN_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_VIN): cv.string,
        vol.Required(ATTR_START_TIME): cv.datetime,
        vol.Required(ATTR_END_TIME): cv.datetime,
    }
)
_CLEAR_CHARGING_PLAN_SCHEMA = vol.Schema({vol.Required(ATTR_VIN): cv.string})


def _charging_window_epoch_ms(start, end) -> tuple[int, int]:
    """Validate a charging window and return UTC Unix milliseconds."""
    start_utc = dt_util.as_utc(start)
    end_utc = dt_util.as_utc(end)
    if end_utc - start_utc < timedelta(minutes=MIN_CHARGE_WINDOW_MINUTES):
        raise ServiceValidationError(
            f"Charging plan window must be at least {MIN_CHARGE_WINDOW_MINUTES} minutes"
        )

    return (
        int(dt_util.as_timestamp(start_utc) * 1000),
        int(dt_util.as_timestamp(end_utc) * 1000),
    )


def _async_register_services(hass: HomeAssistant) -> None:
    """Register the charging-plan services (once)."""
    if hass.services.has_service(DOMAIN, SERVICE_SET_CHARGING_PLAN):
        return

    def _resolve_for_vin(
        vin: str,
    ) -> tuple[GwmCommandApi, GwmDataUpdateCoordinator, str]:
        """Resolve a user-supplied VIN to its (api, internal VIN).

        Accepts either the display VIN (device serial) or the encoded VIN.
        """
        identifier = vin.strip()
        fallback = None
        for entry in hass.config_entries.async_loaded_entries(DOMAIN):
            vehicle = entry.runtime_data.coordinator.resolve_vehicle(identifier)
            if vehicle is not None:
                resolved = (
                    entry.runtime_data.api,
                    entry.runtime_data.coordinator,
                    vehicle["vin"],
                )
                capabilities = vehicle.get("capabilities") or {}
                charging_available = capabilities.get("charging_control") is True
                if charging_available:
                    return resolved
                if fallback is None:
                    fallback = resolved
        if fallback is not None:
            return fallback
        raise ServiceValidationError(f"No GWM vehicle found with VIN {identifier}")

    async def _set_charging_plan(call: ServiceCall) -> None:
        api, coordinator, resolved_vin = _resolve_for_vin(call.data[ATTR_VIN])
        start_ms, end_ms = _charging_window_epoch_ms(
            call.data[ATTR_START_TIME], call.data[ATTR_END_TIME]
        )
        await async_call_gwm_api(
            api.async_set_charging_plan(
                resolved_vin,
                enable=True,
                start_time=start_ms,
                end_time=end_ms,
                plan_type=0,
            ),
            forbidden_translation_key="charging_control_unavailable",
        )
        coordinator.set_charging_plan_active(resolved_vin, True)

    async def _clear_charging_plan(call: ServiceCall) -> None:
        api, coordinator, resolved_vin = _resolve_for_vin(call.data[ATTR_VIN])
        await async_call_gwm_api(
            api.async_set_charging_plan(resolved_vin, enable=False),
            forbidden_translation_key="charging_control_unavailable",
        )
        coordinator.set_charging_plan_active(resolved_vin, False)

    hass.services.async_register(
        DOMAIN, SERVICE_SET_CHARGING_PLAN, _set_charging_plan, schema=_SET_CHARGING_PLAN_SCHEMA
    )
    hass.services.async_register(
        DOMAIN, SERVICE_CLEAR_CHARGING_PLAN, _clear_charging_plan, schema=_CLEAR_CHARGING_PLAN_SCHEMA
    )


def _entry_platforms(entry: GwmConfigEntry) -> list[Platform]:
    """Platforms for this entry's region and charging opt-in."""
    return platforms_for_region(
        entry.data.get(CONF_REGION),
        charging_control=entry.options.get(CONF_ENABLE_CHARGING_CONTROL) is True,
    )


async def async_setup_entry(hass: HomeAssistant, entry: GwmConfigEntry) -> bool:
    """Set up GWM from a config entry."""
    if entry.data.get(CONF_CONNECTION_TYPE) != CONNECTION_TYPE_CLOUD:
        raise ConfigEntryAuthFailed(
            "The retired add-on entry cannot be converted; remove it and add GWM again"
        )
    return await _async_setup_cloud_entry(hass, entry)


async def async_unload_entry(hass: HomeAssistant, entry: GwmConfigEntry) -> bool:
    """Unload a config entry."""
    unloaded = await hass.config_entries.async_unload_platforms(
        entry, entry.runtime_data.platforms
    )
    if not unloaded:
        return False
    cloud = entry.runtime_data.cloud

    async def finish_unload() -> None:
        """Drain entry-owned work before disposing of the cloud transport."""
        if cloud.region == REGION_APAC:
            await entry.runtime_data.api.async_shutdown_apac_commands()
        if cloud.region == REGION_CHINA:
            await entry.runtime_data.coordinator.async_shutdown()
        await entry.runtime_data.coordinator.async_cancel_command_tasks()
        brazil = REGION_BR in (cloud.region, entry.data.get(CONF_REGION))
        if cloud.region == REGION_BR:
            # Drain an in-flight read first: its silent refresh may rotate and save tokens.
            await cloud.aclose()
        if (
            (bootstrap := cloud.reusable_bootstrap) is not None
            and entry.unique_id is not None
            # A sign-in can stage a replacement before the outgoing entry finishes renewal.
            and not (
                (brazil or cloud.region == REGION_CHINA)
                and (
                    cloud_bootstrap_staged(hass, entry.unique_id)
                    or cloud.region != entry.data.get(CONF_REGION)
                )
            )
        ):
            stage_cloud_bootstrap(hass, entry.unique_id, bootstrap)
        if cloud.region != REGION_BR:
            await cloud.aclose()

    if cloud.region == REGION_APAC:
        await async_finish_apac_state_save(finish_unload())
    elif cloud.region in {REGION_BR, REGION_CHINA}:
        await async_finish_cloud_state_save(finish_unload())
    else:
        await finish_unload()
    return True


async def _async_setup_cloud_entry(
    hass: HomeAssistant,
    entry: GwmConfigEntry,
) -> bool:
    """Set up one restart-safe GWM cloud runtime."""

    if entry.unique_id is None:
        raise ConfigEntryAuthFailed("GWM cloud account identity is missing")
    try:
        state_store = cloud_state_store(hass, entry.unique_id)
    except (TypeError, ValueError) as err:
        raise ConfigEntryAuthFailed(
            "GWM cloud account identity is invalid"
        ) from err
    bootstrap = await _async_load_cloud_bootstrap(hass, entry, state_store)

    try:
        read_only = entry.data.get(CONF_REGION) == REGION_BR
        command_enabled = (
            False
            if read_only
            else entry.options.get(CONF_ENABLE_APAC_REMOTE) is True
            if entry.data.get(CONF_REGION) == REGION_APAC
            else entry.options.get(CONF_ENABLE_REMOTE_COMMANDS) is True
        )
        # Brazil honours only the charging opt-in; every other control stays off.
        charging_enabled = entry.options.get(CONF_ENABLE_CHARGING_CONTROL) is True
        # Brazil is read-only: stale options can never enable a command surface or carry a PIN.
        security_pin = None if read_only else entry.options.get(CONF_SECURITY_PIN)
        bean_tech_lock_credential = None if read_only else entry.options.get(CONF_BEAN_TECH_LOCK_CREDENTIAL)
        apac_pin = isinstance(security_pin, str) and bool(security_pin.strip())
        apac_remote = entry.data.get(CONF_REGION) == REGION_APAC and apac_pin and entry.options.get(CONF_ENABLE_APAC_REMOTE) is True
        apac_charging = entry.data.get(CONF_REGION) == REGION_APAC and apac_pin and entry.options.get(CONF_ENABLE_APAC_CHARGING) is True
        commands_available = command_enabled and (
            entry.data.get(CONF_REGION) == REGION_CHINA
            or isinstance(security_pin, str)
            and bool(security_pin.strip())
        )
        cloud = GwmCloudClient.from_entry_data(
            dict(entry.data),
            entry.unique_id,
            bootstrap,
            state_store=state_store,
            climate_commands_enabled=commands_available,
            apac_climate_enabled=commands_available if entry.data.get(CONF_REGION) == REGION_APAC else False,
            apac_remote_enabled=apac_remote,
            apac_charging_enabled=apac_charging,
            lock_window_commands_enabled=commands_available,
            charging_control_enabled=charging_enabled,
        )
    except (GwmConfigurationError, TypeError, ValueError) as err:
        raise ConfigEntryAuthFailed(
            "GWM cloud authentication handoff is invalid"
        ) from err

    try:
        credentials = credentials_for_auth_state(dict(entry.data), bootstrap.state)
        api = GwmCommandApi(
            cloud,
            state_store,
            credentials,
            enabled=command_enabled,
            apac_climate_enabled=command_enabled if entry.data.get(CONF_REGION) == REGION_APAC else False,
            apac_remote_enabled=apac_remote,
            apac_charging_enabled=apac_charging,
            charging_enabled=charging_enabled,
            security_pin=security_pin if isinstance(security_pin, str) else None,
            bean_tech_lock_credential=bean_tech_lock_credential if isinstance(bean_tech_lock_credential, str) else None,
        )
    except (TypeError, ValueError) as err:
        await cloud.aclose()
        raise ConfigEntryAuthFailed("GWM command context is invalid") from err
    coordinator = GwmDataUpdateCoordinator(
        hass,
        api,
        config_entry=entry,
        cloud_client=cloud,
        update_interval_seconds=int(
            entry.options.get(
                CONF_POLL_INTERVAL_SECONDS,
                DEFAULT_POLL_INTERVAL_SECONDS,
            )
        ),
    )
    try:
        await coordinator.async_config_entry_first_refresh()
        if entry.data.get(CONF_REGION) == REGION_BR:
            for vin, active in (await state_store.async_get_br_charging_states()).items():
                coordinator.set_charging_plan_active(vin, active)
        for command in await api.async_restore(dict(entry.data)):
            coordinator.async_track_command(command)
        platforms = _entry_platforms(entry)
        entry.runtime_data = GwmRuntimeData(
            api=api,
            coordinator=coordinator,
            cloud=cloud,
            state_store=state_store,
            platforms=list(platforms),
        )
        _async_register_services(hass)
        await hass.config_entries.async_forward_entry_setups(
            entry, platforms
        )
    except BaseException:
        if entry.data.get(CONF_REGION) == REGION_APAC:
            await api.async_shutdown_apac_commands()
        await coordinator.async_cancel_command_tasks()
        if (
            (reusable := cloud.reusable_bootstrap) is not None
            and entry.unique_id is not None
        ):
            stage_cloud_bootstrap(hass, entry.unique_id, reusable)
        if entry.data.get(CONF_REGION) == REGION_APAC:
            # Keep the coordinator's retryable failure if the pending save fails again.
            # APAC cleanup still closes its transport and the store retains the revision.
            with suppress(Exception):
                await cloud.aclose()
        else:
            await cloud.aclose()
        raise
    if cloud.region == REGION_BR:
        async def shutdown_brazil(_event: Event) -> None:
            """Drain renewal and flush pending tokens before storage shuts down."""
            await coordinator.async_cancel_command_tasks()
            await cloud.aclose()

        entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, shutdown_brazil))
    return True


async def _async_load_cloud_bootstrap(
    hass: HomeAssistant,
    entry: GwmConfigEntry,
    state_store: GwmCloudStateStore,
) -> GwmCloudBootstrap:
    """Resume a session and keep APAC publication failures retryable at startup."""
    try:
        return await _async_load_cloud_bootstrap_once(hass, entry, state_store)
    except OSError as error:
        if entry.data.get(CONF_REGION) == REGION_APAC:
            raise ConfigEntryNotReady("GWM APAC private state is temporarily unavailable") from error
        if entry.data.get(CONF_REGION) == REGION_BR:
            raise ConfigEntryNotReady("GWM Brazil private state is temporarily unavailable") from error
        raise


async def _async_load_cloud_bootstrap_once(
    hass: HomeAssistant,
    entry: GwmConfigEntry,
    state_store: GwmCloudStateStore,
) -> GwmCloudBootstrap:
    """Load or resume one account-bound session without a fresh login."""

    bootstrap = consume_cloud_bootstrap(hass, entry.unique_id)
    if bootstrap is not None:
        try:
            credentials = credentials_for_auth_state(dict(entry.data), bootstrap.state)
            await state_store.async_save_auth_state(credentials, bootstrap.state)
        except (OSError, asyncio.CancelledError) as err:
            if bootstrap.region != REGION_BR:
                raise
            # The handoff may hold the only copy of rotated Brazil tokens: keep it for the retry.
            if entry.unique_id is not None and not cloud_bootstrap_staged(hass, entry.unique_id):
                stage_cloud_bootstrap(hass, entry.unique_id, bootstrap)
            if isinstance(err, asyncio.CancelledError):
                raise
            raise ConfigEntryNotReady("GWM Brazil private state is temporarily unavailable") from err
        except (TypeError, ValueError) as err:
            raise ConfigEntryAuthFailed(
                "GWM cloud authentication handoff is invalid"
            ) from err
        return bootstrap

    try:
        auth_state = await state_store.async_load_auth_state(dict(entry.data))
        if auth_state is None:
            raise ConfigEntryAuthFailed(
                "GWM cloud authentication must be renewed"
            )
        credentials = credentials_for_auth_state(dict(entry.data), auth_state)
    except ConfigEntryAuthFailed:
        raise
    except (TypeError, ValueError) as err:
        raise ConfigEntryAuthFailed(
            "GWM cloud authentication state is invalid"
        ) from err
    except Exception as err:
        raise ConfigEntryNotReady(
            "GWM cloud private state is temporarily unavailable"
        ) from err

    if (
        isinstance(auth_state, BrAuthState)
        and auth_state.tokens is None
        and auth_state.verification_requested_at is not None
    ):
        # An explicit flow must finish this challenge with the same device and cooldown.
        # Startup cannot resume it, and must not retire it as a rejected session.
        raise ConfigEntryAuthFailed("GWM Brazil email verification must be completed")
    if type(auth_state) is ChinaAuthState and not auth_state.has_g_app and auth_state.verification_requested_at is not None:
        raise ConfigEntryAuthFailed("GWM China SMS verification must be completed")

    china_partial = (
        auth_state if type(auth_state) is ChinaAuthState and auth_state.has_g_app and not auth_state.complete else None
    )

    async def save_setup_auth_state(state: CloudAuthState) -> None:
        if china_partial is not None and type(state) is ChinaAuthState:
            if not await state_store.async_save_china_auth_state_if_current(credentials, state, china_partial):
                raise ConfigEntryNotReady("GWM China authentication changed during setup")
        else:
            await state_store.async_save_auth_state(credentials, state)

    async def retire_setup_auth_state() -> None:
        if china_partial is not None:
            if not await state_store.async_clear_china_auth_state_if_current(dict(entry.data), china_partial):
                raise ConfigEntryNotReady("GWM China authentication changed during setup")
        else:
            await state_store.async_clear_auth_state(dict(entry.data))

    async def save_apac_session(result: ApacRestored) -> None:
        """Persist a token rotation before any later restoration read can fail."""
        await async_finish_apac_state_save(state_store.async_save_auth_state(credentials, result.state))

    async def save_russia_state(state: RussiaAuthState) -> None:
        """Keep successful token rotation before fallible certificate enrollment."""
        await async_finish_cloud_state_save(state_store.async_save_auth_state(credentials, state))

    try:
        if credentials.region == REGION_APAC:
            authenticator = GwmCloudAuthenticator(
                apac_material_loader=lambda: load_installed_apac_material(
                    Path(hass.config.path(".storage", "gwm_apac_material"))
                )
            )
        elif credentials.region == REGION_BR:
            authenticator = GwmCloudAuthenticator(br_context_loader=load_installed_br_context)
        else:
            authenticator = GwmCloudAuthenticator()
        result = await authenticator.async_authenticate(
            credentials,
            state=auth_state,
            allow_session_reclaim=False,
            allow_password_login=False,
            **({"apac_session_updated": save_apac_session} if credentials.region == REGION_APAC else {}),
            **({"russia_state_updated": save_russia_state} if credentials.russia_certificate_enrollment else {}),
        )
        if isinstance(result, ChinaInitializationRequired):
            await save_setup_auth_state(result.state)
            raise ConfigEntryNotReady(
                "GWM China downstream services require another initialization attempt"
            )
        if not isinstance(
            result,
            (
                EuAuthenticated,
                AnzAuthenticated,
                RussiaAuthenticated,
                ChinaAuthenticated,
                ApacAuthenticated,
                BrAuthenticated,
            ),
        ):
            await retire_setup_auth_state()
            raise ConfigEntryAuthFailed(
                "GWM cloud authentication requires user confirmation"
            )
        bootstrap = GwmCloudBootstrap.from_authentication(credentials, result)
        await save_setup_auth_state(result.state)
        return bootstrap
    except ConfigEntryAuthFailed:
        raise
    except GwmAuthenticationError as err:
        await retire_setup_auth_state()
        raise ConfigEntryAuthFailed(
            cloud_authentication_message(credentials.region, err)
        ) from err
    except (GwmBrMaterialMissingError, GwmBrMaterialInvalidError) as err:
        # Not an authentication failure: a damaged installation recovers once the integration is reinstalled.
        missing = isinstance(err, GwmBrMaterialMissingError)
        _LOGGER.error(
            "GWM Brazil authentication files bundled with the integration are %s; reinstall the integration",
            "missing" if missing else "invalid",
        )
        raise ConfigEntryNotReady(
            f"GWM Brazil authentication files are {'missing' if missing else 'invalid'}; reinstall the integration"
        ) from err
    except GwmClientError as err:
        status = f" (HTTP {err.status})" if isinstance(err, GwmHttpError) and err.status is not None else ""
        raise ConfigEntryNotReady(
            f"GWM cloud {err.category} during {err.operation}{status}"
        ) from err
    except (TypeError, ValueError) as err:
        await retire_setup_auth_state()
        raise ConfigEntryAuthFailed(
            "GWM cloud authentication state is invalid"
        ) from err


async def async_remove_entry(
    hass: HomeAssistant,
    entry: GwmConfigEntry,
) -> None:
    """Remove private durable state with a deleted GWM config entry."""

    if entry.data.get(CONF_CONNECTION_TYPE) == CONNECTION_TYPE_CLOUD:
        await async_remove_cloud_state(hass, entry.unique_id)
