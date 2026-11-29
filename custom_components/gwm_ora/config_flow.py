"""Config, verification, reauthentication, reconfigure, and options flows."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntry, ConfigFlowResult
from homeassistant.helpers import selector

from .bean_tech_lock import BeanTechLockPreparationError, async_prepare_bean_tech_lock_credential
from .cloud_auth import (
    CloudAuthenticationResult,
    CloudAuthState,
    GwmCloudAuthenticator,
    GwmCloudCredentials,
    cloud_entry_data,
    cloud_entry_title,
    cloud_unique_id,
    generate_device_id,
)
from .cloud_runtime import (
    GwmCloudBootstrap,
    stage_cloud_bootstrap,
)
from .cloud_storage import (
    async_finish_apac_state_save,
    async_finish_cloud_state_save,
    async_remove_cloud_state,
    cloud_state_store,
    credentials_for_auth_state,
)
from .const import (
    ANZ_AUTHENTICATION_METHOD_CURRENT,
    ANZ_AUTHENTICATION_METHOD_LEGACY,
    BR_AUTHENTICATION_METHOD_EMAIL_CODE,
    BR_AUTHENTICATION_METHOD_PASSWORD,
    CONF_ACCOUNT,
    CONF_ALLOW_SESSION_RECLAIM,
    CONF_AUTHENTICATION_METHOD,
    CONF_BEAN_TECH_LOCK_CREDENTIAL,
    CONF_CONNECTION_TYPE,
    CONF_COUNTRY,
    CONF_ENABLE_APAC_CHARGING,
    CONF_ENABLE_APAC_CLIMATE,
    CONF_ENABLE_APAC_REMOTE,
    CONF_ENABLE_CHARGING_CONTROL,
    CONF_ENABLE_REMOTE_COMMANDS,
    CONF_LOG_LEVEL,
    CONF_PASSWORD,
    CONF_POLL_INTERVAL_SECONDS,
    CONF_REGION,
    CONF_RUSSIA_CERTIFICATE_ENROLLMENT,
    CONF_SECURITY_PIN,
    CONF_VERIFICATION_CODE,
    CONFIGURABLE_CLOUD_REGIONS,
    CONNECTION_TYPE_CLOUD,
    DEFAULT_LOG_LEVEL,
    DEFAULT_POLL_INTERVAL_SECONDS,
    DOMAIN,
    LOG_LEVELS,
    MAX_POLL_INTERVAL_SECONDS,
    MIN_POLL_INTERVAL_SECONDS,
    REGION_ANZ,
    REGION_APAC,
    REGION_BR,
    REGION_CHINA,
    REGION_EU,
    REGION_RUSSIA,
    SUPPORTED_CLOUD_REGIONS,
)
from .gwm_client import (
    AnzAuthenticated,
    AnzSessionReclaimRequired,
    AnzVerificationRequired,
    ChinaAuthenticated,
    ChinaInitializationRequired,
    ChinaRiskControlRequired,
    ChinaVerificationRequired,
    EuAuthenticated,
    EuIdentityError,
    EuVerificationRequired,
    GwmApiError,
    GwmAuthenticationError,
    GwmClientError,
    GwmConfigurationError,
    GwmRateLimitError,
    GwmTlsError,
    GwmTransportError,
    RussiaAuthenticated,
    RussiaAuthState,
    RussiaIdentityError,
    RussiaVerificationRequired,
)
from .gwm_client.apac_flow import ApacAuthenticated, ApacVerificationRequired
from .gwm_client.apac_material import load_installed_apac_material
from .gwm_client.apac_restore import ApacRestored
from .gwm_client.br_flow import BrAuthenticated, BrVerificationRequired
from .gwm_client.br_installed import (
    GwmBrMaterialInvalidError,
    GwmBrMaterialMissingError,
    load_installed_br_context,
)
from .gwm_client.br_request import GwmBrGatewayCompatibilityError
from .gwm_client.china_crypto import valid_bean_tech_lock_credential
from .gwm_client.errors import is_russia_session_rejected

_LOGGER = logging.getLogger(__name__)

_REGION_OPTIONS = [
    {"value": REGION_EU, "label": "Europe"},
    {"value": REGION_ANZ, "label": "Australia / New Zealand"},
    {"value": REGION_RUSSIA, "label": "Russia"},
    {"value": REGION_CHINA, "label": "Mainland China"},
    {"value": REGION_APAC, "label": "Asia-Pacific"},
    {"value": REGION_BR, "label": "Brazil"},
]
_ANZ_AUTHENTICATION_OPTIONS = [
    {
        "value": ANZ_AUTHENTICATION_METHOD_CURRENT,
        "label": "Current GWM ANZ app login (beta, recommended)",
    },
    {
        "value": ANZ_AUTHENTICATION_METHOD_LEGACY,
        "label": "Legacy add-on-compatible login",
    },
]
_BR_AUTHENTICATION_OPTIONS = [
    {"value": BR_AUTHENTICATION_METHOD_PASSWORD, "label": "Password with device verification"},
    {"value": BR_AUTHENTICATION_METHOD_EMAIL_CODE, "label": "Email verification code (test)"},
]
_DEFAULT_COUNTRIES = {
    REGION_EU: "DE",
    REGION_ANZ: "AU",
    REGION_RUSSIA: "RU",
    REGION_CHINA: "CN",
    REGION_APAC: "PK",
    REGION_BR: "BR",
}
_AUTHENTICATED_TYPES = (
    EuAuthenticated,
    AnzAuthenticated,
    RussiaAuthenticated,
    ChinaAuthenticated,
    ApacAuthenticated,
    BrAuthenticated,
)
_VERIFICATION_TYPES = (
    EuVerificationRequired,
    AnzVerificationRequired,
    RussiaVerificationRequired,
    ChinaVerificationRequired,
    ApacVerificationRequired,
    BrVerificationRequired,
)


def _password_selector(*, autocomplete: str = "current-password") -> selector.TextSelector:
    return selector.TextSelector(
        selector.TextSelectorConfig(
            type=selector.TextSelectorType.PASSWORD,
            autocomplete=autocomplete,
        )
    )


def _region_schema(default: str = REGION_EU) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(CONF_REGION, default=default): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=_REGION_OPTIONS,
                    mode=selector.SelectSelectorMode.DROPDOWN,
                )
            )
        }
    )


def _apac_options_after_authentication(
    options: Mapping[str, Any], *, preserve_consent: bool,
) -> dict[str, Any]:
    """Retain explicit APAC consent only when reconnecting the same account."""
    blocked = {CONF_ENABLE_REMOTE_COMMANDS, CONF_ENABLE_CHARGING_CONTROL, CONF_ENABLE_APAC_CLIMATE}
    pin = options.get(CONF_SECURITY_PIN)
    if (
        not preserve_consent or not isinstance(pin, str) or not pin.strip()
        or not any(options.get(key) is True for key in (CONF_ENABLE_APAC_REMOTE, CONF_ENABLE_APAC_CHARGING))
    ):
        blocked.update({CONF_ENABLE_APAC_REMOTE, CONF_ENABLE_APAC_CHARGING, CONF_SECURITY_PIN})
    return {key: value for key, value in options.items() if key not in blocked}


def _br_options_after_authentication(
    options: Mapping[str, Any], *, preserve_charging: bool = False
) -> dict[str, Any]:
    """Brazil allows only the charging opt-in: drop command consent, PIN or credential from other regions."""
    blocked = {
        CONF_ENABLE_REMOTE_COMMANDS,
        CONF_ENABLE_APAC_CLIMATE,
        CONF_ENABLE_APAC_REMOTE,
        CONF_ENABLE_APAC_CHARGING,
        CONF_SECURITY_PIN,
        CONF_BEAN_TECH_LOCK_CREDENTIAL,
    }
    if not preserve_charging:
        blocked.add(CONF_ENABLE_CHARGING_CONTROL)
    return {key: value for key, value in options.items() if key not in blocked}


def _br_authentication_fields(defaults: dict[str, Any]) -> dict[vol.Marker, object]:
    """Offer code-first Brazil sign-in in setup and reauthentication."""
    return {
        vol.Required(
            CONF_AUTHENTICATION_METHOD,
            default=defaults.get(CONF_AUTHENTICATION_METHOD, BR_AUTHENTICATION_METHOD_PASSWORD),
        ): selector.SelectSelector(selector.SelectSelectorConfig(
            options=_BR_AUTHENTICATION_OPTIONS, mode=selector.SelectSelectorMode.DROPDOWN,
        )),
        vol.Optional(CONF_PASSWORD): _password_selector(),
    }


def _account_schema(
    region: str,
    defaults: dict[str, Any] | None = None,
) -> vol.Schema:
    """Build account fields appropriate to the selected regional authentication flow."""
    defaults = defaults or {}
    fields: dict[vol.Marker, object] = {}
    if region == REGION_BR:
        fields[vol.Required(CONF_COUNTRY, default=defaults.get(CONF_COUNTRY, "BR"))] = (
            selector.CountrySelector(selector.CountrySelectorConfig(countries=["BR"]))
        )
    elif region == REGION_APAC:
        fields[vol.Required(CONF_COUNTRY, default=defaults.get(CONF_COUNTRY, "PK"))] = (
            selector.CountrySelector(selector.CountrySelectorConfig(countries=["PK", "TH", "MY", "ID"]))
        )
    elif region == REGION_EU:
        fields[vol.Required(CONF_COUNTRY, default=defaults.get(CONF_COUNTRY, "DE"))] = (
            selector.CountrySelector()
        )
    elif region == REGION_ANZ:
        fields[vol.Required(CONF_COUNTRY, default=defaults.get(CONF_COUNTRY, "AU"))] = (
            selector.CountrySelector(selector.CountrySelectorConfig(countries=["AU", "NZ"]))
        )
        fields[
            vol.Required(
                CONF_AUTHENTICATION_METHOD,
                default=defaults.get(
                    CONF_AUTHENTICATION_METHOD,
                    ANZ_AUTHENTICATION_METHOD_CURRENT,
                ),
            )
        ] = selector.SelectSelector(
            selector.SelectSelectorConfig(
                options=_ANZ_AUTHENTICATION_OPTIONS,
                mode=selector.SelectSelectorMode.DROPDOWN,
            )
        )

    fields[vol.Required(CONF_ACCOUNT, default=defaults.get(CONF_ACCOUNT, ""))] = str
    if region == REGION_BR:
        fields.update(_br_authentication_fields(defaults))
    elif region != REGION_CHINA:
        fields[vol.Required(CONF_PASSWORD)] = _password_selector()
    if region == REGION_RUSSIA:
        fields[vol.Optional(
            CONF_RUSSIA_CERTIFICATE_ENROLLMENT,
            default=defaults.get(CONF_RUSSIA_CERTIFICATE_ENROLLMENT, False),
        )] = bool
    return vol.Schema(fields)


def _verification_schema(allow_resend: bool = False) -> vol.Schema:
    code_field = vol.Optional(CONF_VERIFICATION_CODE) if allow_resend else vol.Required(CONF_VERIFICATION_CODE)
    fields: dict[vol.Marker, Any] = {
        code_field: _password_selector(autocomplete="one-time-code")
    }
    if allow_resend:
        fields[vol.Optional("request_new_email_code", default=False)] = bool
    return vol.Schema(fields)


def _cloud_options_schema(entry: ConfigEntry, defaults: dict[str, Any] | None = None) -> vol.Schema:
    """Expose only the polling and control options supported by the entry's region."""
    current = {**entry.options, **(defaults or {})}
    region = str(entry.data.get(CONF_REGION, ""))
    fields: dict[vol.Marker, object] = {
        vol.Required(
            CONF_POLL_INTERVAL_SECONDS,
            default=current.get(CONF_POLL_INTERVAL_SECONDS, DEFAULT_POLL_INTERVAL_SECONDS),
        ): vol.All(
            vol.Coerce(int),
            vol.Range(min=MIN_POLL_INTERVAL_SECONDS, max=MAX_POLL_INTERVAL_SECONDS),
        ),
        vol.Required(
            CONF_ENABLE_REMOTE_COMMANDS,
            default=current.get(CONF_ENABLE_REMOTE_COMMANDS, False),
        ): bool,
        vol.Required(
            CONF_ENABLE_CHARGING_CONTROL,
            default=current.get(CONF_ENABLE_CHARGING_CONTROL, False),
        ): bool,
        vol.Required(
            CONF_LOG_LEVEL,
            default=current.get(CONF_LOG_LEVEL, DEFAULT_LOG_LEVEL),
        ): vol.In(LOG_LEVELS),
    }
    if region == REGION_BR:
        fields = {
            marker: value
            for marker, value in fields.items()
            if marker.schema != CONF_ENABLE_REMOTE_COMMANDS
        }
        return vol.Schema(fields)
    if region == REGION_APAC:
        fields = {
            marker: value
            for marker, value in fields.items()
            if marker.schema not in {CONF_ENABLE_REMOTE_COMMANDS, CONF_ENABLE_CHARGING_CONTROL}
        }
        fields[vol.Required(CONF_ENABLE_APAC_REMOTE, default=current.get(CONF_ENABLE_APAC_REMOTE, False))] = bool
        fields[vol.Required(CONF_ENABLE_APAC_CHARGING, default=current.get(CONF_ENABLE_APAC_CHARGING, False))] = bool
    fields[
        vol.Optional(
            CONF_SECURITY_PIN,
            # China saves only the encoded credential and keeps the PIN field empty.
            default="" if region == REGION_CHINA else current.get(CONF_SECURITY_PIN, ""),
        )
    ] = _password_selector(autocomplete="off")
    return vol.Schema(fields)


def _is_cloud(data: dict[str, Any] | ConfigEntry | Any) -> bool:
    entry_data = data.data if isinstance(data, ConfigEntry) else data
    return entry_data.get(CONF_CONNECTION_TYPE) == CONNECTION_TYPE_CLOUD


def _log_cloud_auth_failure(
    error: GwmClientError,
    credentials: GwmCloudCredentials,
) -> None:
    """Log only metadata that the client exception boundary has sanitized."""

    _LOGGER.warning(
        "GWM cloud authentication failed: region=%s authentication_method=%s "
        "type=%s category=%s operation=%s "
        "api_code=%s http_status=%s retry_after_seconds=%s",
        credentials.region,
        credentials.authentication_method,
        type(error).__name__,
        error.category,
        error.operation,
        getattr(error, "api_code", None),
        getattr(error, "status", None),
        getattr(error, "retry_after_seconds", None),
    )


class GwmConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle native GWM cloud account flows."""

    VERSION = 1

    def __init__(self) -> None:
        self._cloud_authenticator: GwmCloudAuthenticator | None = None
        self._cloud_mode = "user"
        self._cloud_region: str | None = None
        self._cloud_credentials: GwmCloudCredentials | None = None
        self._auth_state: CloudAuthState | None = None
        self._anz_session_reclaim_confirmed = False
        self._initialization_failures: tuple[str, ...] = ()

    @staticmethod
    def async_get_options_flow(config_entry: ConfigEntry) -> GwmOptionsFlow:
        """Return the GWM options flow."""

        return GwmOptionsFlow()

    async def async_step_user(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Select the GWM cloud region used by the account."""

        if user_input is None:
            self._cloud_mode = "user"
            return self.async_show_form(step_id="user", data_schema=_region_schema())

        region = str(user_input.get(CONF_REGION, "")).strip().lower()
        if region not in CONFIGURABLE_CLOUD_REGIONS:
            return self.async_show_form(
                step_id="user",
                data_schema=_region_schema(),
                errors={CONF_REGION: "unsupported_region"},
            )
        self._cloud_region = region
        self._auth_state = None
        self._anz_session_reclaim_confirmed = False
        return await self.async_step_account()

    async def async_step_account(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Collect and validate the selected regional account."""

        if self._cloud_region not in SUPPORTED_CLOUD_REGIONS:
            return self.async_abort(reason="invalid_flow_state")
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                self._cloud_credentials = self._credentials_from_input(
                    self._cloud_region,
                    user_input,
                )
                self._auth_state = None
                self._anz_session_reclaim_confirmed = False
                early_result = await self._async_restore_cloud_state()
            except (TypeError, ValueError):
                errors["base"] = "invalid_account"
            else:
                if early_result is not None:
                    return early_result
                result, error = await self._async_authenticate()
                if error:
                    errors["base"] = error
                elif result is not None:
                    return await self._async_route_authentication(result)

        return self.async_show_form(
            step_id="account",
            data_schema=_account_schema(self._cloud_region, user_input),
            errors=errors,
        )

    async def async_step_verification(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Submit one non-persistent verification code continuation."""

        if self._cloud_credentials is None or self._auth_state is None:
            return self.async_abort(reason="invalid_flow_state")
        errors: dict[str, str] = {}
        if user_input is not None:
            resend = self._cloud_credentials.region == REGION_BR and user_input.get("request_new_email_code") is True
            code = None if resend else user_input.get(CONF_VERIFICATION_CODE)
            if self._cloud_credentials.region == REGION_BR and not resend and (not isinstance(code, str) or not code):
                return self._show_verification({CONF_VERIFICATION_CODE: "invalid_verification_code"})
            result, error = await self._async_authenticate(
                verification_code=code,
                allow_session_reclaim=self._anz_session_reclaim_confirmed,
            )
            if error == "russia_session_rejected":
                # The continuation was retired. Return to an explicit sign-in
                # instead of leaving an unusable verification form on screen.
                if self._cloud_mode == "reauth":
                    form = await self.async_step_reauth_confirm()
                elif self._cloud_mode == "reconfigure":
                    form = await self.async_step_reconfigure_account()
                else:
                    form = await self.async_step_account()
                if form["type"] == "form":
                    form["errors"] = {"base": error}
                return form
            if error:
                errors[CONF_VERIFICATION_CODE if error == "invalid_verification_code" else "base"] = error
            elif result is not None:
                if resend and isinstance(result, BrVerificationRequired) and not result.code_requested:
                    return await self._async_route_authentication(result, errors={"base": "rate_limited"})
                return await self._async_route_authentication(result)
        return self._show_verification(errors)

    async def async_step_session_reclaim(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Require explicit consent before an ANZ password login claims the session."""

        if self._cloud_credentials is None or self._auth_state is None:
            return self.async_abort(reason="invalid_flow_state")
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get(CONF_ALLOW_SESSION_RECLAIM) is not True:
                errors[CONF_ALLOW_SESSION_RECLAIM] = "session_reclaim_not_confirmed"
            else:
                self._anz_session_reclaim_confirmed = True
                result, error = await self._async_authenticate(allow_session_reclaim=True)
                if error:
                    self._anz_session_reclaim_confirmed = False
                    errors["base"] = error
                elif result is not None:
                    return await self._async_route_authentication(result)
        return self.async_show_form(
            step_id="session_reclaim",
            data_schema=vol.Schema({vol.Optional(CONF_ALLOW_SESSION_RECLAIM, default=False): bool}),
            errors=errors,
        )

    async def async_step_initialization(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Retry a recoverable China downstream-service initialization."""

        if self._cloud_credentials is None or self._auth_state is None:
            return self.async_abort(reason="invalid_flow_state")
        errors: dict[str, str] = {}
        if user_input is not None:
            result, error = await self._async_authenticate()
            if error:
                errors["base"] = error
            elif result is not None:
                if isinstance(result, ChinaInitializationRequired):
                    errors["base"] = "initialization_failed"
                return await self._async_route_authentication(result, errors=errors)
        return self._show_initialization(errors)

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        """Handle GWM cloud authentication failure."""

        if not _is_cloud(entry_data):
            return self.async_abort(reason="legacy_addon_entry")
        self._cloud_mode = "reauth"
        self._cloud_region = str(entry_data.get(CONF_REGION, ""))
        self._auth_state = None
        self._anz_session_reclaim_confirmed = False
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Reconnect the current GWM cloud account."""

        entry = self._get_reauth_entry()
        if not _is_cloud(entry):
            return self.async_abort(reason="legacy_addon_entry")

        region = str(entry.data.get(CONF_REGION, ""))
        if region not in SUPPORTED_CLOUD_REGIONS:
            return self.async_abort(reason="invalid_flow_state")
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                password = None if region == REGION_CHINA else user_input.get(CONF_PASSWORD)
                authentication_method = None
                if region == REGION_ANZ:
                    authentication_method = str(entry.data.get(CONF_AUTHENTICATION_METHOD, ANZ_AUTHENTICATION_METHOD_LEGACY))
                elif region == REGION_BR:
                    authentication_method = user_input.get(
                        CONF_AUTHENTICATION_METHOD,
                        entry.data.get(CONF_AUTHENTICATION_METHOD, BR_AUTHENTICATION_METHOD_PASSWORD),
                    )
                self._cloud_credentials = GwmCloudCredentials(
                    region=region,
                    country=str(entry.data.get(CONF_COUNTRY, _DEFAULT_COUNTRIES[region])),
                    account=str(entry.data.get(CONF_ACCOUNT, "")),
                    password=password,
                    device_id=generate_device_id(),
                    russia_certificate_enrollment=entry.data.get(CONF_RUSSIA_CERTIFICATE_ENROLLMENT, False),
                    authentication_method=authentication_method,
                )
                self._auth_state = None
                self._anz_session_reclaim_confirmed = False
                early_result = await self._async_restore_cloud_state()
            except (TypeError, ValueError):
                errors["base"] = "invalid_account"
            else:
                if early_result is not None:
                    return early_result
                result, error = await self._async_authenticate()
                if error:
                    errors["base"] = error
                elif result is not None:
                    return await self._async_route_authentication(result)

        schema = (
            vol.Schema({})
            if region == REGION_CHINA
            else vol.Schema({vol.Required(CONF_PASSWORD): _password_selector()})
        )
        if region == REGION_BR:
            schema = vol.Schema(_br_authentication_fields({**entry.data, **(user_input or {})}))
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=schema,
            errors=errors,
        )

    async def async_step_reconfigure(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Reconfigure the GWM cloud account."""

        entry = self._get_reconfigure_entry()
        if not _is_cloud(entry):
            return self.async_abort(reason="legacy_addon_entry")

        self._cloud_mode = "reconfigure"
        if user_input is None:
            return self.async_show_form(
                step_id="reconfigure",
                data_schema=_region_schema(str(entry.data.get(CONF_REGION, REGION_EU))),
            )
        region = str(user_input.get(CONF_REGION, "")).strip().lower()
        if region not in CONFIGURABLE_CLOUD_REGIONS:
            return self.async_show_form(
                step_id="reconfigure",
                data_schema=_region_schema(),
                errors={CONF_REGION: "unsupported_region"},
            )
        self._cloud_region = region
        self._auth_state = None
        self._anz_session_reclaim_confirmed = False
        return await self.async_step_reconfigure_account()

    async def async_step_reconfigure_account(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Authenticate replacement settings, optionally starting a fresh China SMS login."""

        entry = self._get_reconfigure_entry()
        if self._cloud_region not in SUPPORTED_CLOUD_REGIONS:
            return self.async_abort(reason="invalid_flow_state")
        defaults = (
            dict(entry.data)
            if self._cloud_region == entry.data.get(CONF_REGION)
            else {CONF_COUNTRY: _DEFAULT_COUNTRIES[self._cloud_region]}
        )
        if (
            self._cloud_region == REGION_ANZ
            and CONF_AUTHENTICATION_METHOD not in defaults
        ):
            defaults[CONF_AUTHENTICATION_METHOD] = ANZ_AUTHENTICATION_METHOD_LEGACY
        china_account = self._cloud_region == REGION_CHINA
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                if self._cloud_region == REGION_BR:
                    user_input = {
                        CONF_AUTHENTICATION_METHOD: defaults.get(CONF_AUTHENTICATION_METHOD, BR_AUTHENTICATION_METHOD_PASSWORD),
                        **user_input,
                    }
                self._cloud_credentials = self._credentials_from_input(
                    self._cloud_region,
                    user_input,
                )
                self._auth_state = None
                self._anz_session_reclaim_confirmed = False
                early_result = await self._async_restore_cloud_state()
            except (TypeError, ValueError):
                errors["base"] = "invalid_account"
            else:
                if early_result is not None:
                    return early_result
                if china_account and user_input.get("request_new_sms") is True:
                    # Restore the device identity before bypassing the saved session.
                    self._auth_state = None
                result, error = await self._async_authenticate()
                if error:
                    errors["base"] = error
                elif result is not None:
                    return await self._async_route_authentication(result)
        schema = _account_schema(self._cloud_region, {**defaults, **(user_input or {})})
        if china_account:
            schema = schema.extend({vol.Optional("request_new_sms", default=False): bool})
        return self.async_show_form(
            step_id="reconfigure_account",
            data_schema=schema,
            errors=errors,
        )

    def _credentials_from_input(
        self,
        region: str,
        user_input: dict[str, Any],
    ) -> GwmCloudCredentials:
        authentication_method = None
        if region == REGION_ANZ:
            authentication_method = user_input.get(CONF_AUTHENTICATION_METHOD, ANZ_AUTHENTICATION_METHOD_CURRENT)
        elif region == REGION_BR:
            authentication_method = user_input.get(CONF_AUTHENTICATION_METHOD, BR_AUTHENTICATION_METHOD_PASSWORD)
        return GwmCloudCredentials(
            region=region,
            country=str(user_input.get(CONF_COUNTRY, _DEFAULT_COUNTRIES[region])),
            account=user_input[CONF_ACCOUNT],
            password=None if region == REGION_CHINA else user_input.get(CONF_PASSWORD),
            device_id=generate_device_id(),
            russia_certificate_enrollment=user_input.get(CONF_RUSSIA_CERTIFICATE_ENROLLMENT, False),
            authentication_method=authentication_method,
        )

    async def _async_authenticate(
        self,
        *,
        verification_code: object = None,
        allow_session_reclaim: bool = False,
    ) -> tuple[CloudAuthenticationResult | None, str]:
        """Authenticate the selected account and persist regional sign-in continuations."""
        credentials = self._cloud_credentials
        if credentials is None:
            return None, "invalid_account"
        if self._cloud_authenticator is None:
            if credentials.region == REGION_APAC:
                self._cloud_authenticator = GwmCloudAuthenticator(
                    apac_material_loader=lambda: load_installed_apac_material(
                        Path(self.hass.config.path(".storage", "gwm_apac_material"))
                    )
                )
            elif credentials.region == REGION_BR:
                self._cloud_authenticator = GwmCloudAuthenticator(br_context_loader=load_installed_br_context)
            else:
                self._cloud_authenticator = GwmCloudAuthenticator()
        try:
            result = await self._cloud_authenticator.async_authenticate(
                credentials,
                state=self._auth_state,
                verification_code=(
                    verification_code if isinstance(verification_code, str) else None
                ),
                allow_session_reclaim=allow_session_reclaim,
                **(
                    {"apac_session_updated": self._async_apac_session_updated}
                    if credentials.region == REGION_APAC else {}
                ),
                **({"russia_state_updated": self._async_russia_state_updated}
                   if credentials.russia_certificate_enrollment else {}),
            )
        except GwmRateLimitError as error:
            _log_cloud_auth_failure(error, credentials)
            return None, "rate_limited"
        except GwmAuthenticationError as error:
            _log_cloud_auth_failure(error, credentials)
            if credentials.region == REGION_RUSSIA and is_russia_session_rejected(error):
                self._auth_state = None
                await self._async_clear_persisted_auth_state()
                return None, "russia_session_rejected"
            return None, (
                "invalid_verification_code" if verification_code is not None else "invalid_auth"
            )
        except GwmTlsError as error:
            _log_cloud_auth_failure(error, credentials)
            # App sign-in and verification use standard server TLS.
            certificate_rejected = credentials.region == REGION_BR and error.operation not in {
                "login", "request_verification", "verify_code",
            }
            return None, "br_tls_rejected" if certificate_rejected else "cannot_connect"
        except GwmTransportError as error:
            _log_cloud_auth_failure(error, credentials)
            return None, "cannot_connect"
        except (GwmBrMaterialMissingError, GwmBrMaterialInvalidError) as error:
            _LOGGER.error(
                "GWM Brazil authentication files bundled with the integration are %s; reinstall the integration",
                "missing" if isinstance(error, GwmBrMaterialMissingError) else "invalid",
            )
            return None, (
                "br_material_missing" if isinstance(error, GwmBrMaterialMissingError) else "br_material_invalid"
            )
        except GwmConfigurationError as error:
            _log_cloud_auth_failure(error, credentials)
            return None, "local_configuration_error"
        except (EuIdentityError, RussiaIdentityError):
            return None, "local_configuration_error"
        except GwmApiError as error:
            _log_cloud_auth_failure(error, credentials)
            return None, "br_gateway_compatibility" if isinstance(error, GwmBrGatewayCompatibilityError) else "service_error"
        except GwmClientError as error:
            _log_cloud_auth_failure(error, credentials)
            return None, "service_error"
        except (TypeError, ValueError):
            return None, "invalid_account"
        return result, ""

    async def _async_russia_state_updated(self, state: RussiaAuthState) -> None:
        """Keep rotated tokens even when later certificate enrollment cannot finish."""
        self._auth_state = state
        await async_finish_cloud_state_save(self._async_persist_auth_state(state))

    async def _async_apac_session_updated(self, restored: ApacRestored) -> None:
        """Retain and persist refreshed APAC state before subsequent requests."""
        self._auth_state = restored.state
        await async_finish_apac_state_save(self._async_persist_auth_state(restored.state))

    async def _async_route_authentication(
        self,
        result: CloudAuthenticationResult,
        *,
        errors: dict[str, str] | None = None,
    ) -> ConfigFlowResult:
        if isinstance(result, _AUTHENTICATED_TYPES):
            return await self._async_finish_cloud(result)
        if isinstance(result, _VERIFICATION_TYPES):
            await self._async_persist_auth_state(result.state)
            self._auth_state = result.state
            verification_errors = dict(errors or {})
            if result.code_rejected:
                verification_errors[CONF_VERIFICATION_CODE] = "invalid_verification_code"
            return self._show_verification(verification_errors)
        if isinstance(result, AnzSessionReclaimRequired):
            await self._async_persist_auth_state(result.state)
            self._auth_state = result.state
            self._anz_session_reclaim_confirmed = False
            return self.async_show_form(
                step_id="session_reclaim",
                data_schema=vol.Schema(
                    {vol.Optional(CONF_ALLOW_SESSION_RECLAIM, default=False): bool}
                ),
                errors=errors,
            )
        if isinstance(result, ChinaInitializationRequired):
            await self._async_persist_auth_state(result.state)
            self._auth_state = result.state
            self._initialization_failures = result.failures
            return self._show_initialization(errors)
        if isinstance(result, ChinaRiskControlRequired):
            await self._async_clear_persisted_auth_state()
            self._auth_state = None
            return self.async_abort(reason="risk_control_required")
        return self.async_abort(reason="invalid_flow_state")

    async def _async_restore_cloud_state(self) -> ConfigFlowResult | None:
        """Restore a matching continuation before one explicit flow attempt."""

        credentials = self._cloud_credentials
        if credentials is None:
            return self.async_abort(reason="invalid_flow_state")
        unique_id = cloud_unique_id(credentials)
        if self._cloud_mode == "user":
            await self.async_set_unique_id(unique_id)
            self._abort_if_unique_id_configured()
        elif self._cloud_mode == "reauth":
            if self._get_reauth_entry().unique_id != unique_id:
                return self.async_abort(reason="invalid_flow_state")
        elif self._cloud_mode == "reconfigure":
            entry = self._get_reconfigure_entry()
            duplicate = self.hass.config_entries.async_entry_for_domain_unique_id(
                DOMAIN,
                unique_id,
            )
            if duplicate is not None and duplicate.entry_id != entry.entry_id:
                return self.async_abort(reason="already_configured")
        else:
            return self.async_abort(reason="invalid_flow_state")

        state = await cloud_state_store(
            self.hass,
            unique_id,
        ).async_load_auth_state(cloud_entry_data(credentials))
        if state is not None:
            self._cloud_credentials = credentials_for_auth_state(
                cloud_entry_data(credentials),
                state,
            )
            self._auth_state = state
        return None

    async def _async_persist_auth_state(self, state: CloudAuthState) -> None:
        credentials = self._cloud_credentials
        if credentials is None:
            raise ValueError("invalid_flow_state")
        await cloud_state_store(
            self.hass,
            cloud_unique_id(credentials),
        ).async_save_auth_state(credentials, state)

    async def _async_clear_persisted_auth_state(self) -> None:
        credentials = self._cloud_credentials
        if credentials is None:
            return
        await cloud_state_store(
            self.hass,
            cloud_unique_id(credentials),
        ).async_clear_auth_state(cloud_entry_data(credentials))

    async def _async_finish_cloud(
        self,
        result: CloudAuthenticationResult,
    ) -> ConfigFlowResult:
        """Persist the authenticated handoff and complete setup, reauthentication, or reconfiguration."""
        credentials = self._cloud_credentials
        if credentials is None:
            return self.async_abort(reason="invalid_flow_state")
        data = cloud_entry_data(credentials)
        unique_id = cloud_unique_id(credentials)
        title = cloud_entry_title(credentials.region)
        try:
            bootstrap = GwmCloudBootstrap.from_authentication(credentials, result)
        except GwmConfigurationError:
            return self.async_abort(reason="invalid_flow_state")
        self._auth_state = None
        self._anz_session_reclaim_confirmed = False

        if self._cloud_mode == "user":
            await self.async_set_unique_id(unique_id)
            self._abort_if_unique_id_configured()
            await cloud_state_store(
                self.hass,
                unique_id,
            ).async_save_auth_state(credentials, result.state)
            stage_cloud_bootstrap(self.hass, unique_id, bootstrap)
            self._cloud_credentials = None
            return self.async_create_entry(title=title, data=data)

        if self._cloud_mode == "reauth":
            entry = self._get_reauth_entry()
            if entry.unique_id != unique_id:
                return self.async_abort(reason="invalid_flow_state")
            await cloud_state_store(
                self.hass,
                unique_id,
            ).async_save_auth_state(credentials, result.state)
            stage_cloud_bootstrap(self.hass, unique_id, bootstrap)
            self._cloud_credentials = None
            updated_data = dict(entry.data)
            if credentials.region == REGION_BR:
                updated_data.pop(CONF_AUTHENTICATION_METHOD, None)
            updated_data.update(data)
            if credentials.region == REGION_BR and credentials.authentication_method == BR_AUTHENTICATION_METHOD_EMAIL_CODE:
                updated_data.pop(CONF_PASSWORD, None)
            return self.async_update_reload_and_abort(
                entry,
                data=updated_data,
                title=title,
                **(
                    {"options": _apac_options_after_authentication(entry.options, preserve_consent=True)}
                    if credentials.region == REGION_APAC
                    else {
                        "options": _br_options_after_authentication(
                            entry.options, preserve_charging=entry.data.get(CONF_REGION) == REGION_BR
                        )
                    }
                    if credentials.region == REGION_BR
                    else {}
                ),
            )

        if self._cloud_mode == "reconfigure":
            entry = self._get_reconfigure_entry()
            previous_unique_id = entry.unique_id
            duplicate = self.hass.config_entries.async_entry_for_domain_unique_id(
                DOMAIN,
                unique_id,
            )
            if duplicate is not None and duplicate.entry_id != entry.entry_id:
                return self.async_abort(reason="already_configured")
            await cloud_state_store(
                self.hass,
                unique_id,
            ).async_save_auth_state(credentials, result.state)
            stage_cloud_bootstrap(self.hass, unique_id, bootstrap)
            flow_result = self.async_update_reload_and_abort(
                entry,
                unique_id=unique_id,
                title=title,
                data=data,
                **({"options": _apac_options_after_authentication(
                    entry.options,
                    preserve_consent=entry.data.get(CONF_REGION) == REGION_APAC and previous_unique_id == unique_id,
                )} if credentials.region == REGION_APAC
                else {"options": _br_options_after_authentication(
                    entry.options,
                    preserve_charging=entry.data.get(CONF_REGION) == REGION_BR and previous_unique_id == unique_id,
                )}
                if credentials.region == REGION_BR
                # Leaving Brazil: its charging consent does not carry over to another region.
                else {"options": {
                    key: value for key, value in entry.options.items() if key != CONF_ENABLE_CHARGING_CONTROL
                }}
                if entry.data.get(CONF_REGION) == REGION_BR else {}),
            )
            if previous_unique_id != unique_id:
                await async_remove_cloud_state(self.hass, previous_unique_id)
            self._cloud_credentials = None
            return flow_result
        return self.async_abort(reason="invalid_flow_state")

    def _show_verification(self, errors: dict[str, str] | None = None) -> ConfigFlowResult:
        return self.async_show_form(
            step_id="verification",
            data_schema=_verification_schema(
                allow_resend=self._cloud_credentials is not None and self._cloud_credentials.region == REGION_BR
            ),
            errors=errors,
        )

    def _show_initialization(self, errors: dict[str, str] | None = None) -> ConfigFlowResult:
        return self.async_show_form(
            step_id="initialization",
            data_schema=vol.Schema({}),
            errors=errors,
            description_placeholders={
                "failure_count": str(len(self._initialization_failures))
            },
        )

class GwmOptionsFlow(config_entries.OptionsFlowWithReload):
    """Configure GWM cloud polling and opt-in controls."""

    async def async_step_init(
        self,
        user_input: dict[str, Any] | None = None,
    ) -> ConfigFlowResult:
        """Validate region-specific options and explicit control consent."""
        entry = self.config_entry
        if not _is_cloud(entry):
            return self.async_abort(reason="legacy_addon_entry")

        errors: dict[str, str] = {}
        if user_input is not None:
            region = entry.data.get(CONF_REGION)
            normalized = dict(user_input)
            if region == REGION_BR:
                normalized = _br_options_after_authentication(normalized, preserve_charging=True)
                enabled = False
            elif region == REGION_APAC:
                normalized.pop(CONF_ENABLE_APAC_CLIMATE, None)
                normalized.pop(CONF_ENABLE_CHARGING_CONTROL, None)
                normalized.pop(CONF_ENABLE_REMOTE_COMMANDS, None)
                enabled = any(
                    normalized.get(key) is True for key in (CONF_ENABLE_APAC_REMOTE, CONF_ENABLE_APAC_CHARGING)
                )
            else:
                enabled = normalized.get(CONF_ENABLE_REMOTE_COMMANDS) is True
            pin = normalized.pop(CONF_SECURITY_PIN, None)
            normalized_pin = pin.strip() if isinstance(pin, str) else ""
            normalized.pop(CONF_BEAN_TECH_LOCK_CREDENTIAL, None)
            if region == REGION_CHINA:
                if enabled and normalized_pin:
                    try:
                        normalized[CONF_BEAN_TECH_LOCK_CREDENTIAL] = await async_prepare_bean_tech_lock_credential(
                            self.hass, normalized_pin,
                        )
                    except ValueError:
                        errors[CONF_SECURITY_PIN] = "bean_tech_lock_pin_invalid"
                    except BeanTechLockPreparationError:
                        errors[CONF_SECURITY_PIN] = "bean_tech_lock_preparation_failed"
                elif enabled:
                    credential = entry.options.get(CONF_BEAN_TECH_LOCK_CREDENTIAL)
                    if valid_bean_tech_lock_credential(credential):
                        normalized[CONF_BEAN_TECH_LOCK_CREDENTIAL] = credential
                    elif credential not in (None, ""):
                        errors[CONF_SECURITY_PIN] = "bean_tech_lock_pin_invalid"
            elif enabled:
                existing_pin = entry.options.get(CONF_SECURITY_PIN)
                preserved_pin = existing_pin.strip() if isinstance(existing_pin, str) else ""
                if normalized_pin or preserved_pin:
                    normalized[CONF_SECURITY_PIN] = normalized_pin or preserved_pin
                else:
                    errors[CONF_SECURITY_PIN] = "security_pin_required"
            if not errors:
                return self.async_create_entry(data=normalized)

        return self.async_show_form(
            step_id="init",
            data_schema=_cloud_options_schema(entry, user_input),
            errors=errors,
        )
