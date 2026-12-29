"""Config flow tests for the GWM integration."""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest

pytest.importorskip("pytest_asyncio")
pytest.importorskip("homeassistant")

from homeassistant.config_entries import ConfigEntry, ConfigFlowResult
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

from custom_components.gwm_ora import cloud_storage, config_flow
from custom_components.gwm_ora.cloud_auth import cloud_unique_id
from custom_components.gwm_ora.cloud_runtime import consume_cloud_bootstrap
from custom_components.gwm_ora.const import (
    ANZ_AUTHENTICATION_METHOD_CURRENT,
    ANZ_AUTHENTICATION_METHOD_LEGACY,
    CONF_ACCOUNT,
    CONF_ALLOW_SESSION_RECLAIM,
    CONF_AUTHENTICATION_METHOD,
    CONF_BEAN_TECH_LOCK_CREDENTIAL,
    CONF_CONNECTION_TYPE,
    CONF_COUNTRY,
    CONF_ENABLE_CHARGING_CONTROL,
    CONF_ENABLE_REMOTE_COMMANDS,
    CONF_LOG_LEVEL,
    CONF_PASSWORD,
    CONF_POLL_INTERVAL_SECONDS,
    CONF_REGION,
    CONF_RUSSIA_CERTIFICATE_ENROLLMENT,
    CONF_SECURITY_PIN,
    CONF_VERIFICATION_CODE,
    CONNECTION_TYPE_CLOUD,
    DOMAIN,
)
from custom_components.gwm_ora.gwm_client import (
    AnzAuthenticated,
    AnzAuthenticationMethod,
    AnzAuthState,
    AnzCredentials,
    AnzSessionReclaimRequired,
    AnzVerificationRequired,
    ChinaAuthenticated,
    ChinaAuthState,
    ChinaCredentials,
    ChinaInitializationRequired,
    ChinaRiskControlRequired,
    ChinaVerificationRequired,
    EuAuthenticated,
    EuAuthState,
    EuCredentials,
    EuVerificationRequired,
    GwmApiError,
    GwmAuthenticationError,
    GwmConfigurationError,
    GwmNetworkError,
    GwmRateLimitError,
    GwmSchemaError,
    GwmSession,
    RussiaAuthenticated,
    RussiaAuthState,
    RussiaCredentials,
)
from custom_components.gwm_ora.gwm_client.br_request import GwmBrGatewayCompatibilityError

_DEVICE_ID = "0123456789abcdef0123456789abcdef"


@pytest.fixture(autouse=True)
def _memory_cloud_state_store(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep config-flow unit tests independent of Home Assistant disk I/O."""

    stores: dict[str, object] = {}

    class StateStore:
        def __init__(self) -> None:
            self.saved: list[tuple[object, object]] = []
            self.loaded: object | None = None

        async def async_load_auth_state(self, data: object) -> object | None:
            assert data is not None
            return self.loaded

        async def async_save_auth_state(
            self,
            credentials: object,
            state: object,
        ) -> None:
            self.saved.append((credentials, state))

        async def async_clear_auth_state(self, data: object) -> None:
            assert data is not None

    def get_store(hass: object, unique_id: str) -> StateStore:
        assert hass is not None
        if hasattr(hass, "data"):
            hass.data["_test_cloud_state_stores"] = stores  # type: ignore[attr-defined]
        store = stores.setdefault(unique_id, StateStore())
        assert isinstance(store, StateStore)
        return store

    async def remove_store(hass: object, unique_id: str | None) -> None:
        assert hass is not None
        if hasattr(hass, "data"):
            hass.data.setdefault("_test_removed_cloud_states", []).append(  # type: ignore[attr-defined]
                unique_id
            )
        if unique_id is not None:
            stores.pop(unique_id, None)

    monkeypatch.setattr(config_flow, "cloud_state_store", get_store)
    monkeypatch.setattr(config_flow, "async_remove_cloud_state", remove_store)


def _authenticated(credentials: config_flow.GwmCloudCredentials) -> object:
    """Build a valid regional authenticated result without network access."""

    regional = credentials.client_credentials()
    context = ssl.create_default_context()
    if isinstance(regional, EuCredentials):
        state = replace(
            EuAuthState.for_credentials(regional),
            access_token="synthetic-access-token",
        )
        return EuAuthenticated(
            state,
            GwmSession(
                regional.country,
                regional.device_id,
                "synthetic-access-token",
                context,
            ),
        )
    if isinstance(regional, AnzCredentials):
        state = replace(
            AnzAuthState.for_credentials(regional),
            access_token="synthetic-access-token",
        )
        return AnzAuthenticated(
            state,
            GwmSession(
                regional.country,
                regional.device_id,
                "synthetic-access-token",
                context,
            ),
        )
    if isinstance(regional, RussiaCredentials):
        state = replace(
            RussiaAuthState.for_credentials(regional),
            access_token="synthetic-access-token",
        )
        return RussiaAuthenticated(
            state,
            GwmSession(
                regional.country,
                regional.device_id,
                "synthetic-access-token",
                context,
            ),
        )
    if isinstance(regional, ChinaCredentials):
        state = replace(
            ChinaAuthState.for_credentials(regional),
            g_token="synthetic-g-token",
            g_refresh_token="synthetic-g-refresh-token",
            user_id="synthetic-g-user",
            bean_id="synthetic-g-bean",
            bean_tech_access_token="synthetic-bean-access-token",
            auto_ai_token_id="synthetic-auto-token",
            auto_ai_user_id="synthetic-auto-user",
        )
        return ChinaAuthenticated(state)
    from custom_components.gwm_ora.gwm_client.apac_auth import ApacCredentials

    if isinstance(regional, ApacCredentials):
        from custom_components.gwm_ora.gwm_client.apac_auth_client import ApacTokens
        from custom_components.gwm_ora.gwm_client.apac_flow import ApacAuthenticated
        from custom_components.gwm_ora.gwm_client.apac_identity import _register_validated_context
        from custom_components.gwm_ora.gwm_client.apac_material import ApacMaterial
        from custom_components.gwm_ora.gwm_client.apac_read import ApacReadSession
        from custom_components.gwm_ora.gwm_client.apac_state import ApacAuthState
        from custom_components.gwm_ora.gwm_client.eu_identity import EuBootstrapMaterial, EuIssuedIdentity
        from custom_components.gwm_ora.gwm_client.regions import TlsMode

        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        _register_validated_context(context, TlsMode.APAC_ISSUED_MTLS)
        tokens = ApacTokens("synthetic-access", "synthetic-refresh", "synthetic-gw", "synthetic-bean")
        state = replace(ApacAuthState.for_credentials(regional), tokens=tokens, issued_identity=EuIssuedIdentity("c3ludGhldGlj", "c3ludGhldGlj"))
        session = ApacReadSession(regional.device_id, tokens.access_token, context, regional.country)
        material = ApacMaterial(EuBootstrapMaterial(b"fake-cert", b"c3ludGhldGljLWtleQ==", b"fake-ca"), "fake-key", "fake-secret")
        return ApacAuthenticated(state, session, material)
    raise AssertionError("unexpected credentials")


class _ConfigEntries:
    def __init__(self, entry: ConfigEntry | None = None) -> None:
        self.entry = entry

    def async_get_known_entry(self, entry_id: str) -> ConfigEntry:
        assert self.entry is not None and self.entry.entry_id == entry_id
        return self.entry

    def async_entry_for_domain_unique_id(
        self,
        domain: str,
        unique_id: str,
    ) -> ConfigEntry | None:
        assert domain == DOMAIN
        return None


class _Hass:
    def __init__(self, entry: ConfigEntry | None = None) -> None:
        self.config_entries = _ConfigEntries(entry)
        self.data: dict[str, Any] = {}


def _entry(
    *,
    data: dict[str, Any],
    options: dict[str, Any] | None = None,
    entry_id: str = "synthetic-entry",
) -> ConfigEntry:
    unique_id = "synthetic-unique-id"
    if all(key in data for key in (CONF_REGION, CONF_COUNTRY, CONF_ACCOUNT)) and (
        data[CONF_REGION] == "cn" or CONF_PASSWORD in data
    ):
        credentials = config_flow.GwmCloudCredentials(
            str(data[CONF_REGION]),
            str(data[CONF_COUNTRY]),
            str(data[CONF_ACCOUNT]),
            None if data[CONF_REGION] == "cn" else str(data[CONF_PASSWORD]),
            _DEVICE_ID,
            (
                str(data[CONF_AUTHENTICATION_METHOD])
                if isinstance(data.get(CONF_AUTHENTICATION_METHOD), str)
                else None
            ),
        )
        unique_id = cloud_unique_id(credentials)
    return ConfigEntry(
        data=data,
        discovery_keys=MappingProxyType({}),
        domain=DOMAIN,
        entry_id=entry_id,
        minor_version=1,
        options=options or {},
        source="user",
        subentries_data=None,
        title="GWM test",
        unique_id=unique_id,
        version=1,
    )


def _prepare_user_flow(
    monkeypatch: pytest.MonkeyPatch,
    authenticator: object,
) -> config_flow.GwmConfigFlow:
    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass()  # type: ignore[assignment]
    flow.context = {}
    flow._cloud_authenticator = authenticator  # type: ignore[assignment]

    async def set_unique_id(unique_id: str) -> None:
        flow.context["unique_id"] = unique_id

    monkeypatch.setattr(flow, "async_set_unique_id", set_unique_id)
    monkeypatch.setattr(flow, "_abort_if_unique_id_configured", lambda **kwargs: None)
    return flow


@pytest.mark.asyncio
async def test_user_eu_verification_creates_config_only_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Authenticator:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            self.calls.append(kwargs)
            regional = credentials.client_credentials()
            assert isinstance(regional, EuCredentials)
            if kwargs["verification_code"] is None:
                return EuVerificationRequired(
                    EuAuthState.for_credentials(regional),
                    code_requested=True,
                )
            return _authenticated(credentials)

    authenticator = Authenticator()
    flow = _prepare_user_flow(monkeypatch, authenticator)

    region = await flow.async_step_user()
    assert region["type"] is FlowResultType.FORM
    assert region["step_id"] == "user"
    account = await flow.async_step_user({CONF_REGION: "eu"})
    assert account["step_id"] == "account"
    verification = await flow.async_step_account(
        {
            CONF_COUNTRY: "DE",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "password",
        }
    )
    assert verification["step_id"] == "verification"

    result = await flow.async_step_verification({CONF_VERIFICATION_CODE: "123456"})

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "GWM Europe"
    assert result["data"] == {
        CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
        CONF_REGION: "eu",
        CONF_COUNTRY: "DE",
        CONF_ACCOUNT: "account@example.invalid",
        CONF_PASSWORD: "password",
    }
    assert flow.context["unique_id"].startswith("cloud:eu:")
    assert consume_cloud_bootstrap(
        flow.hass,
        flow.context["unique_id"],
    ) is not None
    stores = flow.hass.data["_test_cloud_state_stores"]
    assert len(stores[flow.context["unique_id"]].saved) == 2
    assert authenticator.calls[1]["verification_code"] == "123456"
    assert set(result["data"]).isdisjoint(
        {"access_token", "device_id", "verification_code", "certificate", "private_key"}
    )


@pytest.mark.asyncio
async def test_anz_reclaim_requires_explicit_unchecked_consent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Authenticator:
        def __init__(self) -> None:
            self.calls: list[bool] = []

        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            allow = kwargs["allow_session_reclaim"]
            self.calls.append(allow)
            regional = credentials.client_credentials()
            assert isinstance(regional, AnzCredentials)
            if not allow:
                state = replace(
                    AnzAuthState.for_credentials(regional),
                    session_reclaim_required=True,
                )
                return AnzSessionReclaimRequired(state)
            return _authenticated(credentials)

    authenticator = Authenticator()
    flow = _prepare_user_flow(monkeypatch, authenticator)
    await flow.async_step_user({CONF_REGION: "aus"})
    reclaim = await flow.async_step_account(
        {
            CONF_COUNTRY: "NZ",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "password",
        }
    )
    assert reclaim["step_id"] == "session_reclaim"
    assert reclaim["data_schema"]({})[CONF_ALLOW_SESSION_RECLAIM] is False

    rejected = await flow.async_step_session_reclaim({CONF_ALLOW_SESSION_RECLAIM: False})
    assert rejected["errors"] == {
        CONF_ALLOW_SESSION_RECLAIM: "session_reclaim_not_confirmed"
    }
    assert authenticator.calls == [False]

    result = await flow.async_step_session_reclaim({CONF_ALLOW_SESSION_RECLAIM: True})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert authenticator.calls == [False, True]
    assert consume_cloud_bootstrap(flow.hass, flow.context["unique_id"]) is not None


@pytest.mark.asyncio
async def test_new_anz_setup_defaults_to_current_app_authentication(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            del kwargs
            regional = credentials.client_credentials()
            assert isinstance(regional, AnzCredentials)
            assert (
                regional.authentication_method
                is AnzAuthenticationMethod.CURRENT
            )
            return _authenticated(credentials)

    flow = _prepare_user_flow(monkeypatch, Authenticator())
    form = await flow.async_step_user({CONF_REGION: "aus"})
    validated = form["data_schema"](
        {
            CONF_COUNTRY: "AU",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "password",
        }
    )
    assert (
        validated[CONF_AUTHENTICATION_METHOD]
        == ANZ_AUTHENTICATION_METHOD_CURRENT
    )

    result = await flow.async_step_account(validated)

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_AUTHENTICATION_METHOD] == (
        ANZ_AUTHENTICATION_METHOD_CURRENT
    )


@pytest.mark.asyncio
async def test_existing_anz_entry_without_method_remains_legacy_on_reconfigure() -> None:
    entry = _entry(
        data={
            CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
            CONF_REGION: "aus",
            CONF_COUNTRY: "AU",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "password",
        }
    )
    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}

    form = await flow.async_step_reconfigure({CONF_REGION: "aus"})
    validated = form["data_schema"](
        {
            CONF_COUNTRY: "AU",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "password",
        }
    )

    assert validated[CONF_AUTHENTICATION_METHOD] == (
        ANZ_AUTHENTICATION_METHOD_LEGACY
    )


@pytest.mark.asyncio
async def test_anz_verification_preserves_explicit_session_reclaim_consent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Authenticator:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            self.calls.append(kwargs)
            regional = credentials.client_credentials()
            assert isinstance(regional, AnzCredentials)
            state = replace(
                AnzAuthState.for_credentials(regional),
                session_reclaim_required=True,
            )
            if not kwargs["allow_session_reclaim"]:
                return AnzSessionReclaimRequired(state)
            if kwargs["verification_code"] is None:
                return AnzVerificationRequired(state, code_requested=True)
            return _authenticated(credentials)

    authenticator = Authenticator()
    flow = _prepare_user_flow(monkeypatch, authenticator)
    await flow.async_step_user({CONF_REGION: "aus"})
    reclaim = await flow.async_step_account(
        {
            CONF_COUNTRY: "AU",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "password",
        }
    )
    assert reclaim["step_id"] == "session_reclaim"

    verification = await flow.async_step_session_reclaim(
        {CONF_ALLOW_SESSION_RECLAIM: True}
    )
    assert verification["step_id"] == "verification"

    result = await flow.async_step_verification({CONF_VERIFICATION_CODE: "123456"})

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert [call["allow_session_reclaim"] for call in authenticator.calls] == [
        False,
        True,
        True,
    ]
    assert authenticator.calls[-1]["verification_code"] == "123456"


@pytest.mark.asyncio
@pytest.mark.parametrize("enrollment", [False, True])
async def test_russia_authentication_can_complete_without_verification(
    monkeypatch: pytest.MonkeyPatch,
    enrollment: bool,
) -> None:
    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert credentials.russia_certificate_enrollment is enrollment
            return _authenticated(credentials)

    flow = _prepare_user_flow(monkeypatch, Authenticator())
    await flow.async_step_user({CONF_REGION: "rus"})
    result = await flow.async_step_account(
        {CONF_ACCOUNT: "synthetic-account", CONF_PASSWORD: "password", CONF_RUSSIA_CERTIFICATE_ENROLLMENT: enrollment}
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_COUNTRY] == "RU"
    assert result["title"] == "GWM Russia"
    assert result["data"].get(CONF_RUSSIA_CERTIFICATE_ENROLLMENT, False) is enrollment
    assert consume_cloud_bootstrap(flow.hass, flow.context["unique_id"]) is not None


@pytest.mark.asyncio
async def test_restarted_flow_resumes_persisted_device_bound_continuation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    persisted_device = "f" * 32
    persisted_credentials = config_flow.GwmCloudCredentials(
        "aus",
        "AU",
        "account@example.invalid",
        "password",
        persisted_device,
    )
    regional = persisted_credentials.client_credentials()
    assert isinstance(regional, AnzCredentials)
    persisted_state = replace(
        AnzAuthState.for_credentials(regional),
        access_token="persisted-access-token",
    )

    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert credentials.device_id == persisted_device
            assert kwargs["state"] == persisted_state
            return _authenticated(credentials)

    flow = _prepare_user_flow(monkeypatch, Authenticator())
    unique_id = cloud_unique_id(persisted_credentials)
    store = config_flow.cloud_state_store(flow.hass, unique_id)
    store.loaded = persisted_state

    await flow.async_step_user({CONF_REGION: "aus"})
    result = await flow.async_step_account(
        {
            CONF_COUNTRY: "AU",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "password",
        }
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert flow.context["unique_id"] == unique_id


@pytest.mark.asyncio
async def test_china_setup_is_available_and_risk_result_has_finite_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert credentials.region == "cn"
            assert credentials.country == "CN"
            assert credentials.password is None
            assert kwargs["verification_code"] is None
            return _authenticated(credentials)

    flow = _prepare_user_flow(monkeypatch, Authenticator())
    account = await flow.async_step_user({CONF_REGION: "cn"})
    assert account["type"] is FlowResultType.FORM
    assert account["step_id"] == "account"

    created = await flow.async_step_account({CONF_ACCOUNT: "synthetic-cn-account"})
    assert created["type"] is FlowResultType.CREATE_ENTRY
    assert created["title"] == "GWM China"
    assert created["data"] == {
        CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
        CONF_REGION: "cn",
        CONF_COUNTRY: "CN",
        CONF_ACCOUNT: "synthetic-cn-account",
    }
    bootstrap = consume_cloud_bootstrap(flow.hass, flow.context["unique_id"])
    assert bootstrap is not None
    assert bootstrap.region == "cn"
    assert bootstrap.session is None

    credentials = config_flow.GwmCloudCredentials(
        "cn",
        "CN",
        "synthetic-cn-account",
        None,
        _DEVICE_ID,
    )
    regional = credentials.client_credentials()
    state = ChinaAuthState.for_credentials(regional)
    risk_flow = config_flow.GwmConfigFlow()
    risk_flow.hass = _Hass()  # type: ignore[assignment]
    risk_flow._cloud_credentials = credentials
    result = await risk_flow._async_route_authentication(
        ChinaRiskControlRequired(state)
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "risk_control_required"
    assert risk_flow._auth_state is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "verification_code", "expected"),
    [
        (GwmRateLimitError(operation="login"), None, "rate_limited"),
        (GwmAuthenticationError(operation="login"), None, "invalid_auth"),
        (
            GwmAuthenticationError(operation="verify_code"),
            "123456",
            "invalid_verification_code",
        ),
        (GwmNetworkError(operation="login"), None, "cannot_connect"),
        (GwmConfigurationError(operation="login"), None, "local_configuration_error"),
        (GwmApiError(operation="login", api_code="999999"), None, "service_error"),
        (GwmSchemaError(operation="login"), None, "service_error"),
    ],
)
async def test_cloud_error_taxonomy(
    error: Exception,
    verification_code: str | None,
    expected: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    class Authenticator:
        async def async_authenticate(self, *args: Any, **kwargs: Any) -> object:
            raise error

    flow = config_flow.GwmConfigFlow()
    flow._cloud_authenticator = Authenticator()  # type: ignore[assignment]
    flow._cloud_credentials = config_flow.GwmCloudCredentials(
        "eu",
        "DE",
        "account@example.invalid",
        "password",
        _DEVICE_ID,
    )

    result, mapped = await flow._async_authenticate(verification_code=verification_code)

    assert result is None
    assert mapped == expected
    records = [record for record in caplog.records if record.name == config_flow.__name__]
    assert len(records) == 1
    message = records[0].getMessage()
    assert type(error).__name__ in message
    assert "region=eu" in message
    assert "authentication_method=None" in message
    assert "operation=" in message
    if isinstance(error, GwmApiError):
        assert f"api_code={error.api_code}" in message
    for secret in (
        "account@example.invalid",
        "password",
        _DEVICE_ID,
        verification_code,
    ):
        if secret:
            assert secret not in message


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operation", "api_code", "expected"),
    [
        ("login", "607099", "br_login_gateway_rejected"),
        ("login", "607007", "br_gateway_compatibility"),
        ("login", "607012", "br_gateway_compatibility"),
        ("acquire_vehicles", "607099", "br_gateway_compatibility"),
    ],
)
async def test_brazil_setup_gateway_error(
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    api_code: str,
    expected: str,
) -> None:
    authenticator = Mock(
        async_authenticate=AsyncMock(
            side_effect=GwmBrGatewayCompatibilityError(operation=operation, api_code=api_code)
        )
    )
    flow = _prepare_user_flow(monkeypatch, authenticator)
    await flow.async_step_user({CONF_REGION: "br"})

    result = await flow.async_step_account(
        {
            CONF_COUNTRY: "BR",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "SyntheticPassword!",
        }
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "account"
    assert result["errors"] == {"base": expected}


def test_cloud_error_log_identifies_safe_anz_authentication_route(
    caplog: pytest.LogCaptureFixture,
) -> None:
    credentials = config_flow.GwmCloudCredentials(
        "aus",
        "AU",
        "account@example.invalid",
        "password",
        _DEVICE_ID,
        authentication_method=ANZ_AUTHENTICATION_METHOD_CURRENT,
    )

    config_flow._log_cloud_auth_failure(
        GwmApiError(operation="login", api_code="308001"),
        credentials,
    )

    records = [record for record in caplog.records if record.name == config_flow.__name__]
    assert len(records) == 1
    message = records[0].getMessage()
    assert "region=aus" in message
    assert "authentication_method=current_v2" in message
    for secret in ("account@example.invalid", "password", _DEVICE_ID):
        assert secret not in message


@pytest.mark.asyncio
@pytest.mark.parametrize("code", ["570062", "607501"])
@pytest.mark.parametrize("verification_code", [None, "123456"])
async def test_russia_terminal_session_has_actionable_error_and_clears_flow_state(code, verification_code):
    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass()
    flow._cloud_credentials = config_flow.GwmCloudCredentials("rus", "RU", "a@example.invalid", "password", _DEVICE_ID)
    flow._auth_state = _authenticated(flow._cloud_credentials).state
    flow._async_clear_persisted_auth_state = AsyncMock()
    flow._cloud_authenticator = type("Authenticator", (), {
        "async_authenticate": AsyncMock(side_effect=GwmAuthenticationError(operation="login", api_code=code)),
    })()
    result, error = await flow._async_authenticate(verification_code=verification_code)
    assert result is None
    assert error == "russia_session_rejected"
    assert flow._auth_state is None
    flow._async_clear_persisted_auth_state.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("code", ["570062", "607501"])
@pytest.mark.parametrize("mode,step", [("user", "account"), ("reauth", "reauth_confirm"), ("reconfigure", "reconfigure_account")])
async def test_russia_verification_rejection_returns_to_usable_sign_in(monkeypatch, code, mode, step):
    calls = []
    class Authenticator:
        async def async_authenticate(self, credentials, **kwargs):
            calls.append(kwargs)
            if len(calls) == 1:
                raise GwmAuthenticationError(operation="verify_code", api_code=code)
            return _authenticated(credentials)
    flow = _prepare_user_flow(monkeypatch, Authenticator())
    account = {CONF_ACCOUNT: "a@example.invalid", CONF_PASSWORD: "password"}
    entry = _entry(data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "rus", CONF_COUNTRY: "RU", **account})
    flow.hass = _Hass(entry)
    flow._cloud_mode = mode
    flow._cloud_region = "rus"
    flow._cloud_credentials = config_flow.GwmCloudCredentials("rus", "RU", account[CONF_ACCOUNT], account[CONF_PASSWORD], _DEVICE_ID)
    flow._auth_state = _authenticated(flow._cloud_credentials).state
    monkeypatch.setattr(flow, "_get_reauth_entry", lambda: entry)
    monkeypatch.setattr(flow, "_get_reconfigure_entry", lambda: entry)
    monkeypatch.setattr(flow, "async_update_reload_and_abort", lambda *args, **kwargs: flow.async_abort(reason="test_success"))
    result = await flow.async_step_verification({CONF_VERIFICATION_CODE: "123456"})
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == step
    assert result["errors"] == {"base": "russia_session_rejected"}
    assert flow._auth_state is None
    result = await getattr(flow, "async_step_" + step)(account)
    assert result["type"] is (FlowResultType.CREATE_ENTRY if mode == "user" else FlowResultType.ABORT)
    assert calls[1]["verification_code"] is None


@pytest.mark.asyncio
async def test_cloud_reauth_updates_password_only_after_authentication(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = _entry(
        data={
            CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
            CONF_REGION: "eu",
            CONF_COUNTRY: "DE",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "old-password",
        }
    )
    updates: list[dict[str, Any]] = []

    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert credentials.password == "new-password"
            return _authenticated(credentials)

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reauth", "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()  # type: ignore[assignment]

    def update_and_abort(
        updated_entry: ConfigEntry,
        **kwargs: Any,
    ) -> ConfigFlowResult:
        assert updated_entry is entry
        updates.append(kwargs)
        return flow.async_abort(reason="reauth_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    await flow.async_step_reauth(dict(entry.data))
    result = await flow.async_step_reauth_confirm({CONF_PASSWORD: "new-password"})

    assert result["reason"] == "reauth_successful"
    assert updates[0]["data"][CONF_PASSWORD] == "new-password"
    assert updates[0]["data"][CONF_ACCOUNT] == entry.data[CONF_ACCOUNT]
    assert consume_cloud_bootstrap(flow.hass, entry.unique_id) is not None
    stores = flow.hass.data["_test_cloud_state_stores"]
    assert len(stores[entry.unique_id].saved) == 1


@pytest.mark.asyncio
async def test_existing_anz_entry_without_method_reauthenticates_with_legacy_protocol(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = _entry(
        data={
            CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
            CONF_REGION: "aus",
            CONF_COUNTRY: "AU",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "old-password",
        }
    )

    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            del kwargs
            regional = credentials.client_credentials()
            assert isinstance(regional, AnzCredentials)
            assert regional.authentication_method is AnzAuthenticationMethod.LEGACY
            return _authenticated(credentials)

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reauth", "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()  # type: ignore[assignment]

    def update_and_abort(
        updated_entry: ConfigEntry,
        **kwargs: Any,
    ) -> ConfigFlowResult:
        del kwargs
        assert updated_entry is entry
        return flow.async_abort(reason="reauth_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    await flow.async_step_reauth(dict(entry.data))
    result = await flow.async_step_reauth_confirm({CONF_PASSWORD: "new-password"})

    assert result["reason"] == "reauth_successful"


@pytest.mark.asyncio
async def test_china_reauth_requires_no_password_and_restages_complete_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = _entry(
        data={
            CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
            CONF_REGION: "cn",
            CONF_COUNTRY: "CN",
            CONF_ACCOUNT: "13800138000",
        }
    )
    updates: list[dict[str, Any]] = []

    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert credentials.region == "cn"
            assert credentials.password is None
            return _authenticated(credentials)

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reauth", "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()  # type: ignore[assignment]

    def update_and_abort(
        updated_entry: ConfigEntry,
        **kwargs: Any,
    ) -> ConfigFlowResult:
        assert updated_entry is entry
        updates.append(kwargs)
        return flow.async_abort(reason="reauth_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    confirm = await flow.async_step_reauth(dict(entry.data))
    assert confirm["type"] is FlowResultType.FORM
    assert confirm["step_id"] == "reauth_confirm"
    result = await flow.async_step_reauth_confirm({})

    assert result["reason"] == "reauth_successful"
    assert CONF_PASSWORD not in updates[0]["data"]
    bootstrap = consume_cloud_bootstrap(flow.hass, entry.unique_id)
    assert bootstrap is not None
    assert bootstrap.region == "cn"
    assert bootstrap.session is None


@pytest.mark.asyncio
async def test_cloud_reconfigure_authenticates_before_replacing_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Replace a regional entry only after the new account has authenticated successfully."""
    entry = _entry(
        data={
            CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
            CONF_REGION: "eu",
            CONF_COUNTRY: "DE",
            CONF_ACCOUNT: "old@example.invalid",
            CONF_PASSWORD: "old-password",
        }
    )
    updates: list[dict[str, Any]] = []

    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert credentials.region == "rus"
            return _authenticated(credentials)

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()  # type: ignore[assignment]

    def update_and_abort(
        updated_entry: ConfigEntry,
        **kwargs: Any,
    ) -> ConfigFlowResult:
        assert updated_entry is entry
        updates.append(kwargs)
        return flow.async_abort(reason="reconfigure_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    await flow.async_step_reconfigure({CONF_REGION: "rus"})
    result = await flow.async_step_reconfigure_account(
        {CONF_ACCOUNT: "replacement", CONF_PASSWORD: "new-password"}
    )

    assert result["reason"] == "reconfigure_successful"
    assert updates[0]["data"][CONF_REGION] == "rus"
    assert "options" not in updates[0]
    assert updates[0]["data"][CONF_ACCOUNT] == "replacement"
    assert updates[0]["unique_id"].startswith("cloud:rus:")
    assert consume_cloud_bootstrap(flow.hass, updates[0]["unique_id"]) is not None
    assert flow.hass.data["_test_removed_cloud_states"] == [entry.unique_id]


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_russia_reconfigure_can_enable_and_disable_enrollment(monkeypatch, enabled):
    entry = _entry(data={
        CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "rus", CONF_COUNTRY: "RU",
        CONF_ACCOUNT: "same@example.invalid", CONF_PASSWORD: "password",
        CONF_RUSSIA_CERTIFICATE_ENROLLMENT: not enabled,
    })
    updates = []

    class Authenticator:
        async def async_authenticate(self, credentials, **kwargs):
            assert credentials.russia_certificate_enrollment is enabled
            return _authenticated(credentials)

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()

    def update_and_abort(updated_entry, **kwargs):
        assert updated_entry is entry
        updates.append(kwargs)
        return flow.async_abort(reason="reconfigure_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    await flow.async_step_reconfigure({CONF_REGION: "rus"})
    result = await flow.async_step_reconfigure_account({
        CONF_ACCOUNT: "same@example.invalid", CONF_PASSWORD: "password",
        CONF_RUSSIA_CERTIFICATE_ENROLLMENT: enabled,
    })
    assert result["reason"] == "reconfigure_successful"
    assert updates[0]["data"].get(CONF_RUSSIA_CERTIFICATE_ENROLLMENT, False) is enabled
    if not enabled:
        assert CONF_RUSSIA_CERTIFICATE_ENROLLMENT not in updates[0]["data"]
    assert updates[0]["unique_id"] == entry.unique_id


@pytest.mark.asyncio
async def test_cloud_reconfigure_can_replace_overseas_account_with_china(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = _entry(
        data={
            CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
            CONF_REGION: "eu",
            CONF_COUNTRY: "DE",
            CONF_ACCOUNT: "old@example.invalid",
            CONF_PASSWORD: "old-password",
        }
    )
    updates: list[dict[str, Any]] = []

    class Authenticator:
        async def async_authenticate(
            self,
            credentials: config_flow.GwmCloudCredentials,
            **kwargs: Any,
        ) -> object:
            assert credentials.region == "cn"
            assert credentials.password is None
            return _authenticated(credentials)

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()  # type: ignore[assignment]

    def update_and_abort(
        updated_entry: ConfigEntry,
        **kwargs: Any,
    ) -> ConfigFlowResult:
        assert updated_entry is entry
        updates.append(kwargs)
        return flow.async_abort(reason="reconfigure_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    account = await flow.async_step_reconfigure({CONF_REGION: "cn"})
    assert account["type"] is FlowResultType.FORM
    assert account["step_id"] == "reconfigure_account"
    result = await flow.async_step_reconfigure_account(
        {CONF_ACCOUNT: "13800138000"}
    )

    assert result["reason"] == "reconfigure_successful"
    assert updates[0]["data"] == {
        CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
        CONF_REGION: "cn",
        CONF_COUNTRY: "CN",
        CONF_ACCOUNT: "13800138000",
    }
    assert updates[0]["unique_id"].startswith("cloud:cn:")
    bootstrap = consume_cloud_bootstrap(flow.hass, updates[0]["unique_id"])
    assert bootstrap is not None
    assert bootstrap.session is None


@pytest.mark.asyncio
@pytest.mark.parametrize("region", ["cn", "eu", "aus", "rus", "ap"])
@pytest.mark.parametrize("request_new_sms", [None, False, True])
async def test_reconfigure_sms_request_is_explicit_and_china_only(
    monkeypatch: pytest.MonkeyPatch, region: str, request_new_sms: bool | None,
) -> None:
    """Bypass saved state only for an explicit China request, retaining device identity."""
    country = {"cn": "CN", "eu": "DE", "aus": "AU", "rus": "RU", "ap": "PK"}[region]
    credentials = config_flow.GwmCloudCredentials(
        region, country, "13800138000" if region == "cn" else "account@example.invalid",
        None if region == "cn" else "password", "f" * 32,
    )
    saved_state = _authenticated(credentials).state
    entry = _entry(data=config_flow.cloud_entry_data(credentials))
    calls: list[dict[str, Any]] = []

    class Authenticator:
        async def async_authenticate(self, selected: config_flow.GwmCloudCredentials, **kwargs: Any) -> object:
            assert selected == credentials
            calls.append(kwargs)
            raise GwmRateLimitError(operation="request_verification")

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()  # type: ignore[assignment]
    store = config_flow.cloud_state_store(flow.hass, entry.unique_id)
    store.loaded = saved_state
    update = Mock()
    monkeypatch.setattr(flow, "async_update_reload_and_abort", update)
    form = await flow.async_step_reconfigure({CONF_REGION: region})
    assert ("request_new_sms" in form["data_schema"].schema) == (region == "cn")
    user_input = config_flow.cloud_entry_data(credentials)
    if region == "cn":
        assert form["data_schema"]({CONF_ACCOUNT: credentials.account})["request_new_sms"] is False
    if request_new_sms is not None:
        user_input["request_new_sms"] = request_new_sms

    failed = await flow.async_step_reconfigure_account(user_input)

    assert failed["errors"] == {"base": "rate_limited"}
    assert len(calls) == 1
    assert calls[0]["state"] is (None if region == "cn" and request_new_sms else saved_state)
    assert calls[0]["verification_code"] is None
    assert store.saved == []
    update.assert_not_called()
    if region == "cn":
        assert failed["data_schema"]({CONF_ACCOUNT: credentials.account})["request_new_sms"] is False


@pytest.mark.asyncio
async def test_china_fresh_sms_reconfigure_preserves_continuations_and_entry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Persist fresh SMS recovery across restarts while preserving the same-account journal."""
    credentials = config_flow.GwmCloudCredentials("cn", "CN", "13800138000", None, "f" * 32)
    data = config_flow.cloud_entry_data(credentials)
    authenticated = _authenticated(credentials)
    old_state = replace(authenticated.state, g_token="old-g-token")
    continuation = replace(
        ChinaAuthState.for_credentials(credentials.client_credentials()),
        verification_requested_at=datetime.now(UTC),
    )
    rejected = replace(continuation, verification_requested_at=None)
    partial = replace(
        authenticated.state, bean_tech_access_token=None, auto_ai_token_id=None, auto_ai_user_id=None,
    )
    responses = iter([
        ChinaVerificationRequired(continuation, code_requested=True),
        ChinaVerificationRequired(rejected, code_requested=False, code_rejected=True),
        GwmRateLimitError(operation="login"),
        ChinaInitializationRequired(partial, failures=("bean_tech",)),
        authenticated,
    ])
    calls: list[dict[str, Any]] = []

    class Authenticator:
        async def async_authenticate(self, selected: config_flow.GwmCloudCredentials, **kwargs: Any) -> object:
            assert selected == credentials
            calls.append(kwargs)
            result = next(responses)
            if isinstance(result, Exception):
                raise result
            return result

    entry = _entry(data=data, options={CONF_ENABLE_REMOTE_COMMANDS: True, CONF_POLL_INTERVAL_SECONDS: 120})
    storage_hass = HomeAssistant(str(tmp_path))
    store = cloud_storage.cloud_state_store(storage_hass, entry.unique_id)
    await store.async_save_auth_state(credentials, old_state)
    await store.async_record_accepted_command(
        credentials, vehicle_id="SYNTHETIC-VEHICLE", command_name="climate",
        cloud_command_id="SYNTHETIC-COMMAND", accepted_at=datetime.now(UTC),
    )
    journal = await store.async_get_command_journal(data)
    monkeypatch.setattr(
        config_flow, "cloud_state_store",
        lambda _hass, unique_id: cloud_storage.cloud_state_store(storage_hass, unique_id),
    )
    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()  # type: ignore[assignment]
    update = Mock(return_value={"type": FlowResultType.ABORT, "reason": "reconfigure_successful"})
    monkeypatch.setattr(flow, "async_update_reload_and_abort", update)

    await flow.async_step_reconfigure({CONF_REGION: "cn"})
    verification = await flow.async_step_reconfigure_account({CONF_ACCOUNT: credentials.account, "request_new_sms": True})
    assert verification["step_id"] == "verification"
    restarted = cloud_storage.cloud_state_store(HomeAssistant(str(tmp_path)), entry.unique_id)
    assert await restarted.async_load_auth_state(data) == continuation
    assert await restarted.async_get_command_journal(data) == journal
    assert (await flow.async_step_verification())["step_id"] == "verification"
    assert len(calls) == 1
    update.assert_not_called()
    rejected_form = await flow.async_step_verification({CONF_VERIFICATION_CODE: "111111"})
    assert rejected_form["errors"] == {CONF_VERIFICATION_CODE: "invalid_verification_code"}
    assert await store.async_load_auth_state(data) == rejected
    limited = await flow.async_step_verification({CONF_VERIFICATION_CODE: "222222"})
    assert limited["errors"] == {"base": "rate_limited"}
    assert await store.async_load_auth_state(data) == rejected
    initialization = await flow.async_step_verification({CONF_VERIFICATION_CODE: "333333"})
    assert initialization["step_id"] == "initialization"
    restarted = cloud_storage.cloud_state_store(HomeAssistant(str(tmp_path)), entry.unique_id)
    assert await restarted.async_load_auth_state(data) == partial
    assert (await flow.async_step_initialization())["step_id"] == "initialization"
    assert len(calls) == 4
    update.assert_not_called()
    result = await flow.async_step_initialization({})

    assert result["reason"] == "reconfigure_successful"
    assert [call["state"] for call in calls] == [None, continuation, rejected, rejected, partial]
    assert [call["verification_code"] for call in calls] == [None, "111111", "222222", "333333", None]
    update.assert_called_once_with(entry, unique_id=entry.unique_id, title="GWM China", data=data)
    assert entry.options == {CONF_ENABLE_REMOTE_COMMANDS: True, CONF_POLL_INTERVAL_SECONDS: 120}
    assert "_test_removed_cloud_states" not in flow.hass.data
    bootstrap = consume_cloud_bootstrap(flow.hass, entry.unique_id)
    assert bootstrap is not None and bootstrap.state == authenticated.state
    restarted = cloud_storage.cloud_state_store(HomeAssistant(str(tmp_path)), entry.unique_id)
    assert await restarted.async_load_auth_state(data) == authenticated.state
    assert await restarted.async_get_command_journal(data) == journal


@pytest.mark.asyncio
async def test_china_fresh_sms_reconfigure_checks_duplicates_before_authentication(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Do not request an SMS for an account owned by another entry."""
    data = {CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "cn", CONF_COUNTRY: "CN", CONF_ACCOUNT: "13800138000"}
    entry = _entry(data=data)
    duplicate = _entry(data=data, entry_id="other-entry")
    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}
    authenticator = AsyncMock()
    flow._cloud_authenticator = authenticator
    monkeypatch.setattr(flow.hass.config_entries, "async_entry_for_domain_unique_id", lambda *_: duplicate)
    await flow.async_step_reconfigure({CONF_REGION: "cn"})

    result = await flow.async_step_reconfigure_account({CONF_ACCOUNT: "13800138000", "request_new_sms": True})

    assert result["reason"] == "already_configured"
    authenticator.async_authenticate.assert_not_called()
    assert "_test_cloud_state_stores" not in flow.hass.data


@pytest.mark.asyncio
async def test_china_fresh_sms_cancellation_keeps_saved_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancellation before a new continuation returns does not overwrite saved authentication."""
    credentials = config_flow.GwmCloudCredentials("cn", "CN", "13800138000", None, "f" * 32)
    entry = _entry(data=config_flow.cloud_entry_data(credentials))
    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}
    authenticator = AsyncMock()
    authenticator.async_authenticate.side_effect = asyncio.CancelledError
    flow._cloud_authenticator = authenticator
    store = config_flow.cloud_state_store(flow.hass, entry.unique_id)
    store.loaded = _authenticated(credentials).state
    update = Mock()
    monkeypatch.setattr(flow, "async_update_reload_and_abort", update)
    await flow.async_step_reconfigure({CONF_REGION: "cn"})

    with pytest.raises(asyncio.CancelledError):
        await flow.async_step_reconfigure_account({CONF_ACCOUNT: credentials.account, "request_new_sms": True})

    assert store.saved == []
    update.assert_not_called()


@pytest.mark.asyncio
async def test_cloud_options_show_masked_pin_and_enforce_opt_in() -> None:
    """Preserve the existing PIN rules for overseas accounts."""
    entry = _entry(
        data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "eu"},
        options={CONF_SECURITY_PIN: "existing-pin"},
    )
    flow = config_flow.GwmOptionsFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.handler = entry.entry_id

    form = await flow.async_step_init()
    assert CONF_BEAN_TECH_LOCK_CREDENTIAL not in form["data_schema"].schema
    assert form["data_schema"]({
        CONF_POLL_INTERVAL_SECONDS: 60,
        CONF_ENABLE_REMOTE_COMMANDS: False,
        CONF_ENABLE_CHARGING_CONTROL: False,
        CONF_LOG_LEVEL: "info",
    })[CONF_SECURITY_PIN] == "existing-pin"

    preserved = await flow.async_step_init(
        {
            CONF_POLL_INTERVAL_SECONDS: 120,
            CONF_ENABLE_REMOTE_COMMANDS: True,
            CONF_ENABLE_CHARGING_CONTROL: False,
            CONF_LOG_LEVEL: "debug",
            CONF_SECURITY_PIN: "",
        }
    )
    assert preserved["type"] is FlowResultType.CREATE_ENTRY
    assert preserved["data"][CONF_SECURITY_PIN] == "existing-pin"

    disabled = await flow.async_step_init(
        {
            CONF_POLL_INTERVAL_SECONDS: 120,
            CONF_ENABLE_REMOTE_COMMANDS: False,
            CONF_ENABLE_CHARGING_CONTROL: False,
            CONF_LOG_LEVEL: "debug",
            CONF_SECURITY_PIN: "unused-pin",
        }
    )
    assert disabled["type"] is FlowResultType.CREATE_ENTRY
    assert CONF_SECURITY_PIN not in disabled["data"]

    new_entry = _entry(
        data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "eu"}
    )
    required_flow = config_flow.GwmOptionsFlow()
    required_flow.hass = _Hass(new_entry)  # type: ignore[assignment]
    required_flow.handler = new_entry.entry_id
    required = await required_flow.async_step_init(
        {
            CONF_POLL_INTERVAL_SECONDS: 60,
            CONF_ENABLE_REMOTE_COMMANDS: True,
            CONF_ENABLE_CHARGING_CONTROL: False,
            CONF_LOG_LEVEL: "info",
            CONF_SECURITY_PIN: "",
        }
    )
    assert required["errors"] == {CONF_SECURITY_PIN: "security_pin_required"}


@pytest.mark.asyncio
async def test_china_options_prepare_and_preserve_lock_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    """Accept a PIN and keep only the encoded credential in the China options."""
    credential = "A" * 64
    entry = _entry(
        data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "cn"},
        options={CONF_BEAN_TECH_LOCK_CREDENTIAL: credential},
    )
    flow = config_flow.GwmOptionsFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.handler = entry.entry_id
    form = await flow.async_step_init()
    fields = form["data_schema"].schema
    assert CONF_BEAN_TECH_LOCK_CREDENTIAL not in fields
    assert fields[CONF_SECURITY_PIN].config["type"] == "password"
    assert fields[CONF_SECURITY_PIN].config["autocomplete"] == "off"

    enabled = {
        CONF_POLL_INTERVAL_SECONDS: 60,
        CONF_ENABLE_REMOTE_COMMANDS: True,
        CONF_ENABLE_CHARGING_CONTROL: False,
        CONF_LOG_LEVEL: "info",
    }
    invalid = await flow.async_step_init({**enabled, CONF_SECURITY_PIN: "１２３４５６"})
    assert invalid["errors"] == {CONF_SECURITY_PIN: "bean_tech_lock_pin_invalid"}
    assert invalid["data_schema"](enabled)[CONF_SECURITY_PIN] == ""

    replacement = "B" * 64
    prepare = AsyncMock(return_value=replacement)
    monkeypatch.setattr(config_flow, "async_prepare_bean_tech_lock_credential", prepare)
    accepted = await flow.async_step_init({**enabled, CONF_SECURITY_PIN: "000123"})
    assert accepted["type"] is FlowResultType.CREATE_ENTRY
    assert accepted["data"][CONF_BEAN_TECH_LOCK_CREDENTIAL] == replacement
    assert CONF_SECURITY_PIN not in accepted["data"]
    prepare.assert_awaited_once_with(flow.hass, "000123")

    preserved = await flow.async_step_init({**enabled, CONF_SECURITY_PIN: ""})
    assert preserved["data"][CONF_BEAN_TECH_LOCK_CREDENTIAL] == credential
    disabled = await flow.async_step_init({**enabled, CONF_ENABLE_REMOTE_COMMANDS: False, CONF_SECURITY_PIN: "000123"})
    assert CONF_BEAN_TECH_LOCK_CREDENTIAL not in disabled["data"]
    assert CONF_SECURITY_PIN not in disabled["data"]
    prepare.assert_awaited_once()

    prepare.side_effect = config_flow.BeanTechLockPreparationError("synthetic-error")
    failed = await flow.async_step_init({**enabled, CONF_SECURITY_PIN: "000123"})
    assert failed["errors"] == {CONF_SECURITY_PIN: "bean_tech_lock_preparation_failed"}
    assert failed["data_schema"](enabled)[CONF_SECURITY_PIN] == ""


@pytest.mark.asyncio
async def test_legacy_addon_options_require_a_fresh_entry() -> None:
    entry = _entry(data={CONF_CONNECTION_TYPE: "addon"})
    flow = config_flow.GwmOptionsFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.handler = entry.entry_id

    result = await flow.async_step_init()

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "legacy_addon_entry"

@pytest.mark.asyncio
@pytest.mark.parametrize("country", ["PK", "TH", "MY", "ID"])
async def test_apac_setup_verification_creates_read_only_entry(monkeypatch: pytest.MonkeyPatch, country: str) -> None:
    """APAC flow persists private state and never stores tokens in the entry."""
    import custom_components.gwm_ora.cloud_runtime as runtime
    from custom_components.gwm_ora.gwm_client.apac_auth import ApacCredentials
    from custom_components.gwm_ora.gwm_client.apac_auth_client import ApacTokens
    from custom_components.gwm_ora.gwm_client.apac_flow import ApacAuthenticated, ApacVerificationRequired
    from custom_components.gwm_ora.gwm_client.apac_material import ApacMaterial
    from custom_components.gwm_ora.gwm_client.apac_read import ApacReadSession
    from custom_components.gwm_ora.gwm_client.apac_state import ApacAuthState
    from custom_components.gwm_ora.gwm_client.eu_identity import EuBootstrapMaterial, EuIssuedIdentity

    class Authenticator:
        async def async_authenticate(self, credentials, **kwargs):
            """Return a synthetic regional authentication result for the test."""
            regional = credentials.client_credentials()
            assert isinstance(regional, ApacCredentials)
            state = ApacAuthState.for_credentials(regional)
            if kwargs["verification_code"] is None:
                return ApacVerificationRequired(state, code_requested=True)
            tokens = ApacTokens("synthetic-access", "synthetic-refresh", "synthetic-gw", "synthetic-bean")
            state = replace(state, tokens=tokens, issued_identity=EuIssuedIdentity("c3ludGhldGlj", "c3ludGhldGlj"))
            session = ApacReadSession(regional.device_id, tokens.access_token, ssl.create_default_context(), regional.country)
            material = ApacMaterial(EuBootstrapMaterial(b"fake-cert", b"c3ludGhldGljLWtleQ==", b"fake-ca"), "fake-key", "fake-secret")
            return ApacAuthenticated(state, session, material)

    monkeypatch.setattr(runtime, "_is_validated_context", lambda context, mode: True)
    flow = _prepare_user_flow(monkeypatch, Authenticator())
    account = await flow.async_step_user({CONF_REGION: "ap"})
    assert account["step_id"] == "account"
    verification = await flow.async_step_account({CONF_COUNTRY: country, CONF_ACCOUNT: "account@example.invalid", CONF_PASSWORD: "password"})
    assert verification["step_id"] == "verification"
    result = await flow.async_step_verification({CONF_VERIFICATION_CODE: "123456"})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "GWM Asia-Pacific"
    assert result["data"][CONF_REGION] == "ap"
    assert result["data"][CONF_COUNTRY] == country
    assert set(result["data"]).isdisjoint({"access_token", "refresh_token", "device_id", "verification_code", "certificate", "private_key"})
    assert consume_cloud_bootstrap(flow.hass, flow.context["unique_id"]) is not None


def test_apac_options_offer_vehicle_and_charging_controls() -> None:
    """Offer one vehicle-controls toggle and a separate charging toggle."""
    entry = _entry(data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "ap", CONF_COUNTRY: "PK", CONF_ACCOUNT: "account@example.invalid", CONF_PASSWORD: "password"}, options={CONF_ENABLE_REMOTE_COMMANDS: True, CONF_ENABLE_CHARGING_CONTROL: True})
    fields = {marker.schema for marker in config_flow._cloud_options_schema(entry).schema}
    assert CONF_POLL_INTERVAL_SECONDS in fields
    assert CONF_ENABLE_REMOTE_COMMANDS not in fields
    assert CONF_ENABLE_CHARGING_CONTROL not in fields
    assert CONF_SECURITY_PIN in fields
    assert "enable_apac_climate" not in fields
    assert "enable_apac_remote" in fields
    assert "enable_apac_charging" in fields


@pytest.mark.asyncio
async def test_apac_vehicle_opt_in_requires_pin_and_keeps_charging_disabled() -> None:
    """Require vehicle-control consent and a PIN, without enabling charging."""
    entry = _entry(data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "ap", CONF_COUNTRY: "PK", CONF_ACCOUNT: "account@example.invalid", CONF_PASSWORD: "password"})
    flow = config_flow.GwmOptionsFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.handler = entry.entry_id
    values = {CONF_POLL_INTERVAL_SECONDS: 120, CONF_LOG_LEVEL: "debug", "enable_apac_remote": True}
    rejected = await flow.async_step_init(values)
    assert rejected["type"] is FlowResultType.FORM
    assert rejected["errors"][CONF_SECURITY_PIN] == "security_pin_required"
    accepted = await flow.async_step_init({**values, CONF_SECURITY_PIN: "1234", CONF_ENABLE_CHARGING_CONTROL: True})
    assert accepted["type"] is FlowResultType.CREATE_ENTRY
    assert accepted["data"]["enable_apac_remote"] is True
    assert CONF_ENABLE_CHARGING_CONTROL not in accepted["data"]


@pytest.mark.asyncio
@pytest.mark.parametrize("option", ["enable_apac_remote", "enable_apac_charging"])
async def test_apac_extra_controls_require_pin_and_stay_separate(option) -> None:
    """Each APAC control family requires explicit consent and a PIN."""
    entry = _entry(data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "ap", CONF_COUNTRY: "PK", CONF_ACCOUNT: "account@example.invalid", CONF_PASSWORD: "password"})
    flow = config_flow.GwmOptionsFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.handler = entry.entry_id
    values = {CONF_POLL_INTERVAL_SECONDS: 120, CONF_LOG_LEVEL: "debug", option: True}
    rejected = await flow.async_step_init(values)
    assert rejected["errors"][CONF_SECURITY_PIN] == "security_pin_required"
    accepted = await flow.async_step_init({**values, CONF_SECURITY_PIN: "1234"})
    assert accepted["type"] is FlowResultType.CREATE_ENTRY
    assert accepted["data"][option] is True
    assert not accepted["data"].get("enable_apac_climate", False)
    other = "enable_apac_charging" if option == "enable_apac_remote" else "enable_apac_remote"
    assert not accepted["data"].get(other, False)

    flow.hass = _Hass(_entry(data=dict(entry.data), options=accepted["data"]))  # type: ignore[assignment]
    preserved = await flow.async_step_init({**values, CONF_SECURITY_PIN: ""})
    assert preserved["type"] is FlowResultType.CREATE_ENTRY
    assert preserved["data"] == accepted["data"]


@pytest.mark.asyncio
async def test_apac_options_submission_discards_write_consent_and_pin() -> None:
    """Store APAC polling and logging options without submitted control credentials."""
    entry = _entry(
        data={
            CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD,
            CONF_REGION: "ap",
            CONF_COUNTRY: "PK",
            CONF_ACCOUNT: "account@example.invalid",
            CONF_PASSWORD: "synthetic-password",
        },
        options={
            CONF_ENABLE_REMOTE_COMMANDS: True,
            CONF_ENABLE_CHARGING_CONTROL: True,
            CONF_SECURITY_PIN: "synthetic-pin",
        },
    )
    flow = config_flow.GwmOptionsFlow()
    flow.hass = _Hass(entry)  # type: ignore[assignment]
    flow.handler = entry.entry_id
    result = await flow.async_step_init({
        CONF_POLL_INTERVAL_SECONDS: 120,
        CONF_LOG_LEVEL: "debug",
        CONF_ENABLE_REMOTE_COMMANDS: True,
        CONF_ENABLE_CHARGING_CONTROL: True,
        CONF_SECURITY_PIN: "synthetic-pin",
    })
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == {CONF_POLL_INTERVAL_SECONDS: 120, CONF_LOG_LEVEL: "debug"}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["reconfigure", "reauth"])
async def test_apac_configuration_retires_previous_write_consent(monkeypatch, mode: str) -> None:
    """Require a fresh opt-in if an APAC entry later becomes a writable region."""
    source_region = "eu" if mode == "reconfigure" else "ap"
    country = "DE" if source_region == "eu" else "PK"
    entry = _entry(data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: source_region, CONF_COUNTRY: country, CONF_ACCOUNT: "account@example.invalid", CONF_PASSWORD: "synthetic-password"}, options={CONF_ENABLE_REMOTE_COMMANDS: True, CONF_ENABLE_CHARGING_CONTROL: True, CONF_SECURITY_PIN: "synthetic-pin", CONF_POLL_INTERVAL_SECONDS: 300, CONF_LOG_LEVEL: "debug"})
    updates = []

    class Authenticator:
        async def async_authenticate(self, credentials, **kwargs):
            """Return a synthetic APAC session without vehicle traffic."""
            return _authenticated(credentials)

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)
    flow.context = {"source": mode, "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()

    def update_and_abort(updated_entry, **kwargs):
        """Capture the options that Home Assistant would persist."""
        assert updated_entry is entry
        updates.append(kwargs)
        return flow.async_abort(reason=f"{mode}_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    if mode == "reconfigure":
        await flow.async_step_reconfigure({CONF_REGION: "ap"})
        result = await flow.async_step_reconfigure_account({CONF_COUNTRY: "PK", CONF_ACCOUNT: "account@example.invalid", CONF_PASSWORD: "synthetic-password"})
    else:
        await flow.async_step_reauth(dict(entry.data))
        result = await flow.async_step_reauth_confirm({CONF_PASSWORD: "synthetic-password"})
    assert result["reason"] == f"{mode}_successful"
    assert updates[0]["options"] == {CONF_POLL_INTERVAL_SECONDS: 300, CONF_LOG_LEVEL: "debug"}

@pytest.mark.asyncio
@pytest.mark.parametrize(("mode", "same_account"), [("reauth", True), ("reconfigure", True), ("reconfigure", False)])
async def test_apac_authentication_preserves_consent_only_for_same_account(monkeypatch, mode, same_account):
    """Keep explicit APAC options on reconnection, but retire them on account changes."""
    options = {"enable_apac_remote": True, "enable_apac_charging": True,
               CONF_SECURITY_PIN: "synthetic-pin", CONF_POLL_INTERVAL_SECONDS: 300}
    entry = _entry(data={CONF_CONNECTION_TYPE: CONNECTION_TYPE_CLOUD, CONF_REGION: "ap", CONF_COUNTRY: "PK", CONF_ACCOUNT: "account@example.invalid", CONF_PASSWORD: "synthetic-password"}, options=options)
    updates = []

    class Authenticator:
        """Supply a newly authenticated version of the selected account."""
        async def async_authenticate(self, credentials, **kwargs):
            """Return a synthetic account-bound authentication result."""
            return _authenticated(credentials)

    flow = config_flow.GwmConfigFlow()
    flow.hass = _Hass(entry)
    flow.context = {"source": mode, "entry_id": entry.entry_id}
    flow._cloud_authenticator = Authenticator()

    def update_and_abort(updated_entry, **kwargs):
        """Capture persisted options from the public flow completion."""
        updates.append(kwargs)
        return flow.async_abort(reason=f"{mode}_successful")

    monkeypatch.setattr(flow, "async_update_reload_and_abort", update_and_abort)
    if mode == "reauth":
        await flow.async_step_reauth(dict(entry.data))
        result = await flow.async_step_reauth_confirm({CONF_PASSWORD: "new-password"})
    else:
        await flow.async_step_reconfigure({CONF_REGION: "ap"})
        result = await flow.async_step_reconfigure_account({CONF_COUNTRY: "PK", CONF_ACCOUNT: "account@example.invalid" if same_account else "other@example.invalid", CONF_PASSWORD: "new-password"})
    assert result["reason"] == f"{mode}_successful"
    assert updates[0]["options"] == (options if same_account else {CONF_POLL_INTERVAL_SECONDS: 300})
