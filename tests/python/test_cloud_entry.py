"""Cloud-entry lifecycle and diagnostics tests for the staged HA path."""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import replace
from datetime import timedelta
from types import MappingProxyType, SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest
from support.br import fake_jwt
from support.china import BEAN_FIXTURE, BEAN_VIN, CLOCK, FIXTURE, _FakeTransport, _response, _Wait
from support.gtsp import VIN as GTSP_VIN
from support.gtsp import payload as gtsp_payload

pytest.importorskip("homeassistant")

from homeassistant.components.diagnostics import REDACTED
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.update_coordinator import UpdateFailed

from custom_components import gwm_ora
from custom_components.gwm_ora import (
    async_remove_entry,
    async_setup_entry,
    async_unload_entry,
)
from custom_components.gwm_ora.cloud_auth import (
    GwmCloudCredentials,
    cloud_unique_id,
)
from custom_components.gwm_ora.cloud_runtime import (
    GwmCloudBootstrap,
    consume_cloud_bootstrap,
    stage_cloud_bootstrap,
)
from custom_components.gwm_ora.cloud_storage import cloud_state_store
from custom_components.gwm_ora.const import (
    CONF_ACCOUNT,
    CONF_BEAN_TECH_LOCK_CREDENTIAL,
    CONF_CONNECTION_TYPE,
    CONF_COUNTRY,
    CONF_ENABLE_CHARGING_CONTROL,
    CONF_ENABLE_REMOTE_COMMANDS,
    CONF_PASSWORD,
    CONF_POLL_INTERVAL_SECONDS,
    CONF_REGION,
    CONF_SECURITY_PIN,
    CONNECTION_TYPE_CLOUD,
    DOMAIN,
)
from custom_components.gwm_ora.diagnostics import async_get_config_entry_diagnostics
from custom_components.gwm_ora.gwm_client import (
    ChinaAuthenticated,
    ChinaAuthState,
    ChinaInitializationRequired,
    EuAuthenticated,
    EuAuthState,
    EuCredentials,
    GwmApiError,
    GwmAuthenticationError,
    GwmHttpError,
    GwmNetworkError,
    GwmSession,
    VehicleIdentifier,
)

_DEVICE_ID = "0123456789abcdef0123456789abcdef"


def _cloud_entry(
    *,
    data_updates: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> ConfigEntry:
    data = {
        CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
        CONF_REGION: "eu",
        CONF_COUNTRY: "DE",
        CONF_ACCOUNT: "private-account",
        CONF_PASSWORD: "private-password",
        **(data_updates or {}),
    }
    credentials = GwmCloudCredentials(
        "eu",
        "DE",
        str(data[CONF_ACCOUNT]),
        str(data[CONF_PASSWORD]),
        _DEVICE_ID,
    )
    return ConfigEntry(
        data=data,
        discovery_keys=MappingProxyType({}),
        domain=DOMAIN,
        entry_id="synthetic-cloud-entry",
        minor_version=1,
        options=options or {},
        source="user",
        subentries_data=None,
        title="GWM Europe",
        unique_id=cloud_unique_id(credentials),
        version=1,
    )


def _bootstrap(entry: ConfigEntry, token: str = "synthetic-access-token") -> GwmCloudBootstrap:
    credentials = GwmCloudCredentials(
        "eu",
        "DE",
        str(entry.data[CONF_ACCOUNT]),
        str(entry.data[CONF_PASSWORD]),
        _DEVICE_ID,
    )
    regional = credentials.client_credentials()
    assert isinstance(regional, EuCredentials)
    state = EuAuthState(
        account_binding=regional.account_binding,
        country="DE",
        device_id=_DEVICE_ID,
        access_token=token,
    )
    return GwmCloudBootstrap(
        region="eu",
        account_binding=credentials.account_binding,
        state=state,
        session=GwmSession(
            "DE",
            _DEVICE_ID,
            token,
            ssl.create_default_context(),
        ),
    )


def _china_entry_and_bootstrap() -> tuple[
    ConfigEntry,
    GwmCloudCredentials,
    GwmCloudBootstrap,
]:
    data = {
        CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
        CONF_REGION: "cn",
        CONF_COUNTRY: "CN",
        CONF_ACCOUNT: "13800138000",
    }
    credentials = GwmCloudCredentials(
        "cn",
        "CN",
        str(data[CONF_ACCOUNT]),
        None,
        _DEVICE_ID,
    )
    state = replace(
        ChinaAuthState.for_credentials(credentials.client_credentials()),
        g_token="synthetic-g-token",
        g_refresh_token="synthetic-g-refresh-token",
        user_id="synthetic-g-user",
        bean_id="synthetic-g-bean",
        bean_tech_access_token="synthetic-bean-access-token",
        auto_ai_token_id="synthetic-auto-token",
        auto_ai_user_id="synthetic-auto-user",
    )
    entry = ConfigEntry(
        data=data,
        discovery_keys=MappingProxyType({}),
        domain=DOMAIN,
        entry_id="synthetic-china-entry",
        minor_version=1,
        options={
            CONF_ENABLE_REMOTE_COMMANDS: True,
            CONF_ENABLE_CHARGING_CONTROL: True,
        },
        source="user",
        subentries_data=None,
        title="GWM China",
        unique_id=cloud_unique_id(credentials),
        version=1,
    )
    bootstrap = GwmCloudBootstrap.from_authentication(
        credentials,
        ChinaAuthenticated(state),
    )
    return entry, credentials, bootstrap


@pytest.mark.asyncio
async def test_cloud_entry_without_memory_handoff_requests_reauthentication(
    tmp_path: Any,
) -> None:
    entry = _cloud_entry()
    hass = HomeAssistant(str(tmp_path))

    with pytest.raises(ConfigEntryAuthFailed):
        await async_setup_entry(hass, entry)


@pytest.mark.asyncio
async def test_legacy_addon_entry_requires_fresh_setup(tmp_path: Any) -> None:
    entry = _cloud_entry(data_updates={CONF_CONNECTION_TYPE: "addon"})
    hass = HomeAssistant(str(tmp_path))

    with pytest.raises(ConfigEntryAuthFailed, match="retired add-on entry"):
        await async_setup_entry(hass, entry)


@pytest.mark.asyncio
async def test_cloud_entry_setup_and_unload_own_runtime_lifecycle(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    entry = _cloud_entry(
        options={
            CONF_POLL_INTERVAL_SECONDS: 180,
            CONF_ENABLE_CHARGING_CONTROL: True,
        }
    )
    hass = HomeAssistant(str(tmp_path))
    bootstrap = _bootstrap(entry)
    stage_cloud_bootstrap(hass, entry.unique_id or "", bootstrap)
    shutdown_order: list[str] = []
    forwarded: list[tuple[str, ...]] = []
    unloaded: list[tuple[str, ...]] = []

    class Cloud:
        region = "eu"
        reusable_bootstrap = bootstrap

        def __init__(self) -> None:
            self.closed = False

        async def aclose(self) -> None:
            shutdown_order.append("transport")
            self.closed = True

    cloud = Cloud()

    class Coordinator:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            assert kwargs["update_interval_seconds"] == 180
            assert kwargs["config_entry"] is entry
            assert kwargs["cloud_client"] is cloud
            self.data = {"region": "eu", "vehicles": []}
            self.cancelled = False

        async def async_config_entry_first_refresh(self) -> None:
            return None

        async def async_cancel_command_tasks(self) -> None:
            shutdown_order.append("commands")
            self.cancelled = True

    def cloud_runtime(*args: Any, **kwargs: Any) -> Cloud:
        assert kwargs["charging_control_enabled"] is True
        return cloud

    monkeypatch.setattr(
        gwm_ora.GwmCloudClient,
        "from_entry_data",
        classmethod(lambda cls, *args, **kwargs: cloud_runtime(*args, **kwargs)),
    )
    monkeypatch.setattr(gwm_ora, "GwmDataUpdateCoordinator", Coordinator)
    monkeypatch.setattr(gwm_ora, "_async_register_services", lambda hass: None)

    class ConfigEntries:
        async def async_forward_entry_setups(
            self,
            target: ConfigEntry,
            platforms: list[Any],
        ) -> None:
            assert target is entry
            forwarded.append(tuple(str(platform) for platform in platforms))

        async def async_unload_platforms(
            self,
            target: ConfigEntry,
            platforms: list[Any],
        ) -> bool:
            assert target is entry
            unloaded.append(tuple(str(platform) for platform in platforms))
            return True

    hass.config_entries = ConfigEntries()  # type: ignore[assignment]

    assert await async_setup_entry(hass, entry) is True
    assert entry.runtime_data.cloud is cloud
    assert forwarded
    assert await async_unload_entry(hass, entry) is True
    assert unloaded
    assert cloud.closed
    assert entry.runtime_data.coordinator.cancelled
    assert shutdown_order == ["commands", "transport"]
    assert consume_cloud_bootstrap(hass, entry.unique_id) is bootstrap


@pytest.mark.asyncio
async def test_transient_first_refresh_failure_restages_handoff_for_retry(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    entry = _cloud_entry()
    hass = HomeAssistant(str(tmp_path))
    bootstrap = _bootstrap(entry)
    stage_cloud_bootstrap(hass, entry.unique_id or "", bootstrap)
    shutdown_order: list[str] = []

    class Cloud:
        region = "eu"
        reusable_bootstrap = bootstrap

        def __init__(self) -> None:
            self.closed = False

        async def aclose(self) -> None:
            shutdown_order.append("transport")
            self.closed = True

    cloud = Cloud()

    class Coordinator:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            return None

        async def async_config_entry_first_refresh(self) -> None:
            raise ConfigEntryNotReady("synthetic transient failure")

        async def async_cancel_command_tasks(self) -> None:
            shutdown_order.append("commands")

    monkeypatch.setattr(
        gwm_ora.GwmCloudClient,
        "from_entry_data",
        classmethod(lambda cls, *args, **kwargs: cloud),
    )
    monkeypatch.setattr(gwm_ora, "GwmDataUpdateCoordinator", Coordinator)

    with pytest.raises(ConfigEntryNotReady):
        await async_setup_entry(hass, entry)

    assert cloud.closed
    assert shutdown_order == ["commands", "transport"]
    assert consume_cloud_bootstrap(hass, entry.unique_id) is bootstrap


@pytest.mark.asyncio
async def test_process_restart_resumes_and_rotates_durable_session_without_login(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    entry = _cloud_entry()
    initial = _bootstrap(entry, "initial-access-token")
    first_hass = HomeAssistant(str(tmp_path))
    credentials = GwmCloudCredentials(
        "eu",
        "DE",
        str(entry.data[CONF_ACCOUNT]),
        str(entry.data[CONF_PASSWORD]),
        _DEVICE_ID,
    )
    await cloud_state_store(
        first_hass,
        entry.unique_id or "",
    ).async_save_auth_state(credentials, initial.state)

    rotated = _bootstrap(entry, "rotated-access-token")

    class Authenticator:
        async def async_authenticate(
            self,
            supplied: GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert supplied.device_id == _DEVICE_ID
            assert kwargs["state"] == initial.state
            assert kwargs["allow_password_login"] is False
            assert kwargs["allow_session_reclaim"] is False
            return EuAuthenticated(rotated.state, rotated.session)

    class Cloud:
        region = "eu"
        reusable_bootstrap = rotated

        async def aclose(self) -> None:
            return None

    cloud = Cloud()

    class Coordinator:
        data = {"region": "eu", "vehicles": []}

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            assert kwargs["cloud_client"] is cloud

        async def async_config_entry_first_refresh(self) -> None:
            return None

    class ConfigEntries:
        async def async_forward_entry_setups(self, *args: Any) -> None:
            return None

    restarted_hass = HomeAssistant(str(tmp_path))
    restarted_hass.config_entries = ConfigEntries()  # type: ignore[assignment]
    monkeypatch.setattr(gwm_ora, "GwmCloudAuthenticator", Authenticator)
    monkeypatch.setattr(
        gwm_ora.GwmCloudClient,
        "from_entry_data",
        classmethod(lambda cls, *args, **kwargs: cloud),
    )
    monkeypatch.setattr(gwm_ora, "GwmDataUpdateCoordinator", Coordinator)
    monkeypatch.setattr(gwm_ora, "_async_register_services", lambda hass: None)

    assert await async_setup_entry(restarted_hass, entry)

    third_hass = HomeAssistant(str(tmp_path))
    restored = await cloud_state_store(
        third_hass,
        entry.unique_id or "",
    ).async_load_auth_state(dict(entry.data))
    assert isinstance(restored, EuAuthState)
    assert restored.access_token == "rotated-access-token"


@pytest.mark.asyncio
@pytest.mark.parametrize("saved_partial", [False, True])
async def test_china_restart_resumes_saved_state_and_enables_no_pin_commands(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    saved_partial: bool,
) -> None:
    entry, credentials, bootstrap = _china_entry_and_bootstrap()
    bootstrap = GwmCloudBootstrap.from_authentication(
        credentials, ChinaAuthenticated(replace(bootstrap.state, sso_token="synthetic-sso-token")),
    )
    saved_state = replace(
        bootstrap.state,
        bean_tech_access_token=None, bean_tech_refresh_token=None,
        bean_tech_sso_token=None, bean_tech_bean_id=None,
        auto_ai_token_id=None, auto_ai_user_id=None, auto_ai_gw_id=None,
    ) if saved_partial else bootstrap.state
    first_hass = HomeAssistant(str(tmp_path))
    await cloud_state_store(
        first_hass,
        entry.unique_id or "",
    ).async_save_auth_state(credentials, saved_state)

    class Cloud:
        region = "cn"
        reusable_bootstrap = bootstrap

        async def aclose(self) -> None:
            return None

    cloud = Cloud()

    def runtime(*args: Any, **kwargs: Any) -> Cloud:
        assert args[2].region == "cn"
        assert args[2].session is None
        assert kwargs["climate_commands_enabled"] is True
        assert kwargs["lock_window_commands_enabled"] is True
        assert kwargs["charging_control_enabled"] is True
        return cloud

    class Coordinator:
        data = {"region": "cn", "vehicles": []}

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            assert kwargs["cloud_client"] is cloud

        async def async_config_entry_first_refresh(self) -> None:
            return None

        def async_track_command(self, command: object) -> None:
            raise AssertionError(command)

    class ConfigEntries:
        async def async_forward_entry_setups(self, *args: Any) -> None:
            return None

    class Authenticator:
        async def async_authenticate(
            self,
            supplied: GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert supplied == credentials
            assert kwargs["state"] == saved_state
            assert kwargs["allow_password_login"] is False
            assert kwargs["allow_session_reclaim"] is False
            return ChinaAuthenticated(bootstrap.state)

    restarted_hass = HomeAssistant(str(tmp_path))
    restarted_hass.config_entries = ConfigEntries()  # type: ignore[assignment]
    monkeypatch.setattr(gwm_ora, "GwmCloudAuthenticator", Authenticator)
    monkeypatch.setattr(
        gwm_ora.GwmCloudClient,
        "from_entry_data",
        classmethod(lambda cls, *args, **kwargs: runtime(*args, **kwargs)),
    )
    monkeypatch.setattr(gwm_ora, "GwmDataUpdateCoordinator", Coordinator)
    monkeypatch.setattr(gwm_ora, "_async_register_services", lambda hass: None)

    assert await async_setup_entry(restarted_hass, entry)
    assert entry.runtime_data.cloud is cloud
    restored = cloud_state_store(HomeAssistant(str(tmp_path)), entry.unique_id or "")
    assert await restored.async_load_auth_state(dict(entry.data)) == bootstrap.state


@pytest.mark.asyncio
async def test_china_restart_retires_rejected_partial_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any,
) -> None:
    entry, credentials, bootstrap = _china_entry_and_bootstrap()
    partial = replace(
        bootstrap.state, sso_token="synthetic-sso-token",
        bean_tech_access_token=None, auto_ai_token_id=None, auto_ai_user_id=None,
    )
    await cloud_state_store(HomeAssistant(str(tmp_path)), entry.unique_id or "").async_save_auth_state(credentials, partial)

    class Authenticator:
        async def async_authenticate(self, supplied: GwmCloudCredentials, **kwargs: Any) -> object:
            assert supplied == credentials
            assert kwargs["state"] == partial
            assert kwargs["allow_password_login"] is False
            raise GwmAuthenticationError(operation="initialize_auto_ai", api_code="550004")

    monkeypatch.setattr(gwm_ora, "GwmCloudAuthenticator", Authenticator)
    with pytest.raises(ConfigEntryAuthFailed):
        await async_setup_entry(HomeAssistant(str(tmp_path)), entry)

    restarted = cloud_state_store(HomeAssistant(str(tmp_path)), entry.unique_id or "")
    assert await restarted.async_load_auth_state(dict(entry.data)) is None


@pytest.mark.asyncio
async def test_china_restart_preserves_rotated_partial_initialization_state(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    entry, credentials, bootstrap = _china_entry_and_bootstrap()
    first_hass = HomeAssistant(str(tmp_path))
    await cloud_state_store(
        first_hass,
        entry.unique_id or "",
    ).async_save_auth_state(credentials, bootstrap.state)
    partial = replace(
        bootstrap.state,
        bean_tech_access_token=None,
        bean_tech_refresh_token=None,
        bean_tech_sso_token=None,
        bean_tech_bean_id=None,
        auto_ai_token_id=None,
        auto_ai_user_id=None,
        auto_ai_gw_id=None,
    )

    class Authenticator:
        async def async_authenticate(self, *args: Any, **kwargs: Any) -> object:
            return ChinaInitializationRequired(
                partial,
                ("bean_tech:network_error",),
            )

    restarted_hass = HomeAssistant(str(tmp_path))
    monkeypatch.setattr(gwm_ora, "GwmCloudAuthenticator", Authenticator)

    with pytest.raises(ConfigEntryNotReady, match="initialization attempt"):
        await async_setup_entry(restarted_hass, entry)

    restored_hass = HomeAssistant(str(tmp_path))
    restored = await cloud_state_store(
        restored_hass,
        entry.unique_id or "",
    ).async_load_auth_state(dict(entry.data))
    assert restored == partial


async def _async_setup_gtsp_test_entry(
    monkeypatch: pytest.MonkeyPatch, hass: HomeAssistant, entry: ConfigEntry, transport: _FakeTransport,
    bootstrap: GwmCloudBootstrap | None = None,
) -> None:
    monkeypatch.setattr(
        "custom_components.gwm_ora.gwm_client.china_client.ChinaAiohttpTransport.create_owned", lambda **_: transport,
    )
    hass.config_entries = SimpleNamespace(
        async_forward_entry_setups=AsyncMock(), async_unload_platforms=AsyncMock(return_value=True),
    )
    if bootstrap is not None:
        stage_cloud_bootstrap(hass, entry.unique_id or "", bootstrap)
    object.__setattr__(entry, "state", ConfigEntryState.SETUP_IN_PROGRESS)
    assert await async_setup_entry(hass, entry)
    object.__setattr__(entry, "state", ConfigEntryState.LOADED)
    monkeypatch.setattr(entry.runtime_data.cloud, "_clock", lambda: CLOCK)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("account_hours", "vehicle_hours", "due"), [(48, 120, True), (120, 48, True), (49, 50, False), (0, 48, False)],
)
async def test_only_successful_scheduled_gtsp_poll_claims_renewal_and_keeps_rejected_session(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, account_hours: int, vehicle_hours: int, due: bool,
) -> None:
    entry, _, bootstrap = _china_entry_and_bootstrap()
    state = replace(
        bootstrap.state,
        pt_token="synthetic-pt-token",
        g_token=fake_jwt(int((CLOCK + timedelta(hours=account_hours)).timestamp())),
        bean_tech_access_token=fake_jwt(int((CLOCK + timedelta(hours=vehicle_hours)).timestamp())),
    )
    discovery = {"code": "000000", "data": {"acquireVehiclesList": [
        {"vin": GTSP_VIN, "belongPlatform": "gtsp"}, {"vin": BEAN_VIN, "belongPlatform": "beantech"},
    ]}}
    statuses = [gtsp_payload(), {"code": "000000", "data": BEAN_FIXTURE["response"]}]
    transport = _FakeTransport(
        acquire_vehicles=[discovery] * 6,
        get_last_status=statuses * 2 + [_response({}, status=503)] + statuses * 3,
        refresh_token=[{"code": "2000003"}],
    )
    hass = HomeAssistant(str(tmp_path))
    await _async_setup_gtsp_test_entry(monkeypatch, hass, entry, transport, replace(bootstrap, state=state))
    coordinator = entry.runtime_data.coordinator

    await coordinator.async_refresh()
    assert all(request.operation != "refresh_token" for request in transport.calls)
    await coordinator._handle_refresh_interval()
    await hass.async_block_till_done(wait_background_tasks=True)
    assert not coordinator.last_update_success
    assert all(request.operation != "refresh_token" for request in transport.calls)
    await coordinator._handle_refresh_interval()
    await hass.async_block_till_done(wait_background_tasks=True)
    assert coordinator.last_update_success
    assert {data["platform"] for data in coordinator.vehicles} == {"beantech", "gtsp"}
    if due:
        assert [request.operation for request in transport.calls][-4:] == [
            "acquire_vehicles", "get_last_status", "get_last_status", "refresh_token",
        ]

    await asyncio.gather(coordinator._handle_refresh_interval(), coordinator._handle_refresh_interval())
    await hass.async_block_till_done(wait_background_tasks=True)
    assert coordinator.last_update_success
    assert sum(request.operation == "refresh_token" for request in transport.calls) == int(due)
    stored = await cloud_state_store(hass, entry.unique_id or "").async_load_auth_state(dict(entry.data))
    assert isinstance(stored, ChinaAuthState)
    assert stored.g_token == state.g_token and stored.gtsp_renewal_attempted is due
    assert await async_unload_entry(hass, entry)
    assert transport.close_calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("replacement", [False, True], ids=["already-claimed", "new-sms-challenge"])
async def test_refused_gtsp_claim_preserves_current_sign_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, replacement: bool,
) -> None:
    entry, credentials, bootstrap = _china_entry_and_bootstrap()
    access = fake_jwt(int((CLOCK + timedelta(hours=24)).timestamp()))
    state = replace(bootstrap.state, pt_token="synthetic-pt-token", g_token=access, bean_tech_access_token=access)
    discovery = {"code": "000000", "data": {"acquireVehiclesList": [{"vin": GTSP_VIN, "belongPlatform": "gtsp"}]}}
    transport = _FakeTransport(acquire_vehicles=[discovery] * 3, get_last_status=[gtsp_payload()] * 3)
    hass = HomeAssistant(str(tmp_path))
    await _async_setup_gtsp_test_entry(monkeypatch, hass, entry, transport, replace(bootstrap, state=state))
    saved = (
        replace(ChinaAuthState.for_credentials(credentials.client_credentials()), verification_requested_at=CLOCK)
        if replacement else replace(state, gtsp_renewal_attempted=True)
    )
    await cloud_state_store(hass, entry.unique_id or "").async_save_auth_state(credentials, saved)

    coordinator = entry.runtime_data.coordinator
    await coordinator._handle_refresh_interval()
    await hass.async_block_till_done(wait_background_tasks=True)
    assert coordinator.last_update_success
    await coordinator.async_refresh()
    assert coordinator.last_update_success is (not replacement)
    assert await async_unload_entry(hass, entry)
    staged = consume_cloud_bootstrap(hass, entry.unique_id)
    if replacement:
        assert staged is None
    else:
        assert staged is not None and staged.state.gtsp_renewal_attempted
    restarted_store = cloud_state_store(HomeAssistant(str(tmp_path)), entry.unique_id or "")
    restored = await restarted_store.async_load_auth_state(dict(entry.data))
    assert restored == saved
    assert isinstance(restored, ChinaAuthState)
    assert restored.gtsp_renewal_attempted is saved.gtsp_renewal_attempted
    assert all(request.operation != "refresh_token" for request in transport.calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", [
    "auto-ai-404", "unload-cancellation", "poll-retry-401", "startup-retry-401",
    "poll-persistent-401", "startup-persistent-401", "poll-stale-401", "startup-stale-401",
    "startup-stale-retry-401",
])
async def test_scheduled_gtsp_rotation_is_saved_before_initialization_and_resumed_after_restart(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, outcome: str,
) -> None:
    entry, credentials, bootstrap = _china_entry_and_bootstrap()
    token = fake_jwt(int((CLOCK + timedelta(hours=24)).timestamp()))
    state = replace(bootstrap.state, sso_token="synthetic-sso", pt_token="synthetic-pt-token",
                    g_token=token, bean_tech_access_token=token)
    discovery = {"code": "000000", "data": {"acquireVehiclesList": [{"vin": GTSP_VIN, "belongPlatform": "gtsp"}]}}
    responses = FIXTURE["responses"]
    initializing = asyncio.Event()
    delivering_rejection = asyncio.Event()
    release_rejection = asyncio.Event()
    pause_auto_ai = False
    cancel_on_unload = outcome == "unload-cancellation"
    status = 401 if outcome.endswith("-401") else 404

    class TrackingTransport(_FakeTransport):
        async def execute(self, request, **kwargs):
            if request.operation == "initialize_auto_ai":
                initializing.set()
                if pause_auto_ai:
                    response = await super().execute(request, **kwargs)
                    delivering_rejection.set()
                    await release_rejection.wait()
                    return response
            return await super().execute(request, **kwargs)

    challenge = replace(
        ChinaAuthState.for_credentials(credentials.client_credentials()), verification_requested_at=CLOCK,
    )

    async def save_new_sms_challenge(owner: HomeAssistant) -> None:
        async with asyncio.timeout(10):
            await delivering_rejection.wait()
            await cloud_state_store(owner, entry.unique_id or "").async_save_auth_state(credentials, challenge)
            release_rejection.set()

    transport = TrackingTransport(
        acquire_vehicles=[discovery] * 2,
        get_last_status=[gtsp_payload()] * 2,
        refresh_token=[{"code": "000000", "data": {"token": "rotated-access", "refreshToken": "rotated-refresh"}}],
        initialize_bean_tech=[responses["bean_tech"]],
        initialize_auto_ai=[_Wait() if cancel_on_unload else _response({}, status=status)],
    )
    hass = HomeAssistant(str(tmp_path))
    await _async_setup_gtsp_test_entry(monkeypatch, hass, entry, transport, replace(bootstrap, state=state))
    coordinator = entry.runtime_data.coordinator
    await coordinator._handle_refresh_interval()
    async with asyncio.timeout(10):
        await initializing.wait()
    assert coordinator.last_update_success
    assert coordinator.vehicles[0]["platform"] == "gtsp"
    restarted_entry, _, _ = _china_entry_and_bootstrap()
    independent_store = cloud_state_store(HomeAssistant(str(tmp_path)), restarted_entry.unique_id or "")
    saved = await independent_store.async_load_auth_state(dict(entry.data))
    assert isinstance(saved, ChinaAuthState)
    assert (saved.g_token, saved.g_refresh_token) == ("rotated-access", "rotated-refresh")
    assert saved.has_g_app and not saved.complete
    if not cancel_on_unload:
        await hass.async_block_till_done(wait_background_tasks=True)
    if outcome.startswith("poll-"):
        errors = (GwmApiError, GwmAuthenticationError) if outcome == "poll-persistent-401" else (GwmApiError,)
        for error in errors:
            transport.plans["initialize_bean_tech"].append(responses["bean_tech"])
            transport.plans["initialize_auto_ai"].append(_response({}, status=401))
            with pytest.raises(error) as rejected:
                await entry.runtime_data.cloud.async_get_vehicle_data()
            assert type(rejected.value) is error
            assert rejected.value.operation == "initialize_auto_ai"
    if outcome == "poll-stale-401":
        pause_auto_ai = True
        transport.plans["initialize_bean_tech"].append(responses["bean_tech"])
        transport.plans["initialize_auto_ai"].append(_response({}, status=401))
        reauth = Mock()
        for method in ("async_start_reauth", "async_start_reauth_if_available"):
            if hasattr(ConfigEntry, method):
                monkeypatch.setattr(ConfigEntry, method, reauth)
        cloud = entry.runtime_data.cloud
        async with cloud._client._request_lock:
            result_read = asyncio.create_task(
                cloud.async_get_remote_command_results(VehicleIdentifier(BEAN_VIN), "saved-command-id"),
            )
            poll = asyncio.create_task(coordinator._handle_refresh_interval())
            await asyncio.sleep(0)
        await save_new_sms_challenge(hass)
        with pytest.raises(GwmNetworkError):
            await result_read
        await poll
        assert isinstance(coordinator.last_exception, UpdateFailed)
        reauth.assert_not_called()
    assert await async_unload_entry(hass, entry)
    assert transport.close_calls == 1

    restarted_hass = HomeAssistant(str(tmp_path))
    if outcome.startswith("startup-") and outcome != "startup-stale-retry-401":
        errors = (
            (ConfigEntryNotReady, ConfigEntryAuthFailed) if outcome == "startup-persistent-401" else (ConfigEntryNotReady,)
        )
        for error in errors:
            rejected_transport = _FakeTransport(
                initialize_bean_tech=[responses["bean_tech"]], initialize_auto_ai=[_response({}, status=401)],
            )
            with pytest.raises(error):
                await _async_setup_gtsp_test_entry(monkeypatch, restarted_hass, restarted_entry, rejected_transport)
            restarted_hass = HomeAssistant(str(tmp_path))
    if outcome.startswith("startup-stale-"):
        pause_auto_ai = True
        rejected_transport = TrackingTransport(
            initialize_bean_tech=[responses["bean_tech"]], initialize_auto_ai=[_response({}, status=401)],
        )
        setup = asyncio.create_task(
            _async_setup_gtsp_test_entry(monkeypatch, restarted_hass, restarted_entry, rejected_transport),
        )
        await save_new_sms_challenge(restarted_hass)
        with pytest.raises(ConfigEntryNotReady):
            await setup
        with pytest.raises(ConfigEntryAuthFailed, match="SMS verification must be completed"):
            await _async_setup_gtsp_test_entry(
                monkeypatch, HomeAssistant(str(tmp_path)), restarted_entry, _FakeTransport(),
            )
    latest_store = cloud_state_store(HomeAssistant(str(tmp_path)), restarted_entry.unique_id or "")
    if "-stale-" in outcome:
        assert await latest_store.async_load_auth_state(dict(entry.data)) == challenge
        return
    if outcome.endswith("persistent-401"):
        assert await latest_store.async_load_auth_state(dict(entry.data)) is None
        return
    expected = replace(saved, gtsp_platform_retry_available=False) if outcome.endswith("retry-401") else saved
    assert await latest_store.async_load_auth_state(dict(entry.data)) == expected

    restarted_transport = _FakeTransport(
        initialize_bean_tech=[responses["bean_tech"]], initialize_auto_ai=[responses["auto_ai"]],
        acquire_vehicles=[discovery] * 2, get_last_status=[gtsp_payload()],
    )
    await _async_setup_gtsp_test_entry(monkeypatch, restarted_hass, restarted_entry, restarted_transport)
    assert restarted_entry.runtime_data.coordinator.vehicles[0]["platform"] == "gtsp"
    assert not {"refresh_token", "login"} & {request.operation for request in restarted_transport.calls}
    assert await async_unload_entry(restarted_hass, restarted_entry)


@pytest.mark.asyncio
async def test_gtsp_unload_saves_account_rotation_with_response_in_flight(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any,
) -> None:
    entry, _, bootstrap = _china_entry_and_bootstrap()
    access = fake_jwt(int((CLOCK + timedelta(hours=24)).timestamp()))
    state = replace(bootstrap.state, sso_token="synthetic-sso", pt_token="synthetic-pt-token",
                    g_token=access, bean_tech_access_token=access)
    discovery = {"code": "000000", "data": {"acquireVehiclesList": [{"vin": GTSP_VIN, "belongPlatform": "gtsp"}]}}
    accepted = asyncio.Event()
    deliver = asyncio.Event()

    class HoldingTransport(_FakeTransport):
        async def execute(self, request, **kwargs):
            response = await super().execute(request, **kwargs)
            if request.operation == "refresh_token":
                accepted.set()
                await deliver.wait()
            return response

    transport = HoldingTransport(
        acquire_vehicles=[discovery] * 2, get_last_status=[gtsp_payload()] * 2,
        refresh_token=[{"code": "000000", "data": {"token": "next-access", "refreshToken": "next-refresh"}}],
    )
    hass = HomeAssistant(str(tmp_path))
    await _async_setup_gtsp_test_entry(monkeypatch, hass, entry, transport, replace(bootstrap, state=state))
    coordinator = entry.runtime_data.coordinator
    await coordinator._handle_refresh_interval()
    async with asyncio.timeout(10):
        await accepted.wait()
        unload = asyncio.create_task(async_unload_entry(hass, entry))
        while not coordinator._shutdown_requested:
            await asyncio.sleep(0)
        deliver.set()
        assert await unload

    restarted_store = cloud_state_store(HomeAssistant(str(tmp_path)), entry.unique_id or "")
    saved = await restarted_store.async_load_auth_state(dict(entry.data))
    assert isinstance(saved, ChinaAuthState)
    assert (saved.g_token, saved.g_refresh_token) == ("next-access", "next-refresh")
    assert saved.has_g_app and not saved.complete
    assert transport.calls[-1].operation == "refresh_token"
    assert transport.close_calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (GwmAuthenticationError(operation="login"), ConfigEntryAuthFailed),
        (GwmNetworkError(operation="refresh_token"), ConfigEntryNotReady),
        (GwmHttpError(operation="refresh_token", status=405), ConfigEntryNotReady),
    ],
)
async def test_restart_retires_rejected_state_but_preserves_transient_state(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    error: Exception,
    expected: type[Exception],
) -> None:
    entry = _cloud_entry()
    initial = _bootstrap(entry, "initial-access-token")
    credentials = GwmCloudCredentials(
        "eu",
        "DE",
        str(entry.data[CONF_ACCOUNT]),
        str(entry.data[CONF_PASSWORD]),
        _DEVICE_ID,
    )
    first_hass = HomeAssistant(str(tmp_path))
    await cloud_state_store(
        first_hass,
        entry.unique_id or "",
    ).async_save_auth_state(credentials, initial.state)

    class Authenticator:
        async def async_authenticate(self, *args: Any, **kwargs: Any) -> object:
            assert kwargs["allow_password_login"] is False
            raise error

    restarted_hass = HomeAssistant(str(tmp_path))
    monkeypatch.setattr(gwm_ora, "GwmCloudAuthenticator", Authenticator)

    with pytest.raises(expected) as raised:
        await async_setup_entry(restarted_hass, entry)
    if isinstance(error, GwmHttpError):
        assert "HTTP 405" in str(raised.value)

    third_hass = HomeAssistant(str(tmp_path))
    restored = await cloud_state_store(
        third_hass,
        entry.unique_id or "",
    ).async_load_auth_state(dict(entry.data))
    if isinstance(error, GwmAuthenticationError):
        assert restored is None
    else:
        assert restored == initial.state


@pytest.mark.asyncio
async def test_removing_cloud_entry_removes_its_private_state(tmp_path: Any) -> None:
    entry = _cloud_entry()
    bootstrap = _bootstrap(entry)
    credentials = GwmCloudCredentials(
        "eu",
        "DE",
        str(entry.data[CONF_ACCOUNT]),
        str(entry.data[CONF_PASSWORD]),
        _DEVICE_ID,
    )
    hass = HomeAssistant(str(tmp_path))
    await cloud_state_store(
        hass,
        entry.unique_id or "",
    ).async_save_auth_state(credentials, bootstrap.state)
    state_files = list((tmp_path / ".storage").glob("gwm_ora.direct_cloud.*"))
    assert len(state_files) == 1

    await async_remove_entry(hass, entry)

    assert not state_files[0].exists()


@pytest.mark.asyncio
async def test_cloud_diagnostics_redact_current_and_future_account_state() -> None:
    """Exclude account, command credential, and vehicle secrets from diagnostics."""
    secrets = {
        CONF_SECURITY_PIN: "private-pin",
        CONF_BEAN_TECH_LOCK_CREDENTIAL: "private-lock-credential",
        "access_token": "private-access-token",
        "g_refresh_token": "private-refresh-token",
        "auto_ai_user_id": "private-user-id",
        "device_id": "private-device-id",
        "certificate": "private-certificate",
        "private_key": "private-key",
        "serial_number": "private-serial",
        "vehicle_id": "private-vehicle-id",
        "vin": "private-vin",
        "location": "private-location",
    }
    entry = _cloud_entry(
        data_updates=secrets,
        options={
            CONF_SECURITY_PIN: secrets[CONF_SECURITY_PIN],
            CONF_BEAN_TECH_LOCK_CREDENTIAL: secrets[CONF_BEAN_TECH_LOCK_CREDENTIAL],
        },
    )
    entry.runtime_data = SimpleNamespace(
        coordinator=SimpleNamespace(data={"vehicles": [secrets]}),
        state_store={
            "auth_state": "private-durable-state",
            "command_journal": "private-command-journal",
        },
    )

    result = await async_get_config_entry_diagnostics(object(), entry)  # type: ignore[arg-type]

    assert result["vehicles"]["vehicles"][0]["vin"] == REDACTED
    assert result["entry"]["data"][CONF_ACCOUNT] == REDACTED
    assert result["entry"]["data"][CONF_PASSWORD] == REDACTED
    assert result["entry"]["options"][CONF_SECURITY_PIN] == REDACTED
    assert result["entry"]["options"][CONF_BEAN_TECH_LOCK_CREDENTIAL] == REDACTED
    assert result["entry"]["unique_id"] == REDACTED
    rendered = repr(result)
    assert "private-account" not in rendered
    assert "private-password" not in rendered
    assert all(value not in rendered for value in secrets.values())
    assert "private-durable-state" not in rendered
    assert "private-command-journal" not in rendered
