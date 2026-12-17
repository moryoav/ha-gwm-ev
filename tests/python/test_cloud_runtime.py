"""Offline tests for the GWM cloud read runtime and bounded handoff."""

from __future__ import annotations

import asyncio
import json
import ssl
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

pytest.importorskip("homeassistant")

from homeassistant.core import HomeAssistant

from custom_components.gwm_ora import cloud_runtime
from custom_components.gwm_ora.cloud_auth import (
    GwmCloudCredentials,
    cloud_entry_data,
    cloud_unique_id,
)
from custom_components.gwm_ora.cloud_runtime import (
    GwmCloudBootstrap,
    GwmCloudClient,
    consume_cloud_bootstrap,
    stage_cloud_bootstrap,
)
from custom_components.gwm_ora.const import ANZ_AUTHENTICATION_METHOD_CURRENT
from custom_components.gwm_ora.gwm_client import (
    AnzAuthenticated,
    AnzAuthState,
    AnzCredentials,
    CabinCleanCommand,
    ChargingPlanCommand,
    ChargingPlanInfo,
    ChinaAuthenticated,
    ChinaAuthState,
    ChinaClient,
    ChinaClientConfig,
    ChinaVehicle,
    ChinaVehicleControlCommand,
    ClimateCommand,
    CloseWindowsCommand,
    CloudClimateConfiguration,
    CloudStatusItem,
    CloudVehicle,
    CloudVehicleBasics,
    CloudVehicleStatus,
    DoorLockCommand,
    EuAuthenticated,
    EuAuthState,
    EuCredentials,
    FrontDefrosterCommand,
    GwmApiError,
    GwmAuthenticationError,
    GwmClient,
    GwmConfigurationError,
    GwmNetworkError,
    GwmOptionalEndpointError,
    GwmRateLimitError,
    GwmRoutePolicyError,
    GwmSession,
    RemoteCommandAcceptance,
    VehicleIdentifier,
)
from custom_components.gwm_ora.gwm_client.china_transport import _ChinaTransportRequest, _ChinaTransportResponse

_DEVICE_ID = "0123456789abcdef0123456789abcdef"
_REFRESHED_AT = datetime(2026, 8, 28, 12, 0, tzinfo=UTC)


def _china_bootstrap() -> tuple[GwmCloudCredentials, GwmCloudBootstrap]:
    credentials = GwmCloudCredentials("cn", "CN", "13800138000", None, _DEVICE_ID)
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
    return credentials, GwmCloudBootstrap.from_authentication(credentials, ChinaAuthenticated(state))


def _bootstrap() -> tuple[GwmCloudCredentials, GwmCloudBootstrap]:
    credentials = GwmCloudCredentials(
        "aus",
        "AU",
        "account@example.invalid",
        "password",
        _DEVICE_ID,
        ANZ_AUTHENTICATION_METHOD_CURRENT,
    )
    regional = credentials.client_credentials()
    state = replace(
        AnzAuthState.for_credentials(regional),
        access_token="synthetic-access-token",
        refresh_token="synthetic-refresh-token",
        gw_id="synthetic-gw-id",
    )
    session = GwmSession(
        "AU",
        _DEVICE_ID,
        "synthetic-access-token",
        ssl.create_default_context(),
        gw_id="synthetic-gw-id",
    )
    return credentials, GwmCloudBootstrap.from_authentication(
        credentials,
        AnzAuthenticated(state, session),
    )


class _ReadClient:
    def __init__(self) -> None:
        self.authenticated = True
        self.closed = False
        self.vehicles = (
            CloudVehicle(
                identifier=VehicleIdentifier("SYNTHETIC-VEHICLE-A"),
                app_show_series_name="Synthetic One",
                brand_name="GWM",
                vehicle_type="ORA",
            ),
            CloudVehicle(
                identifier=VehicleIdentifier("SYNTHETIC-VEHICLE-B"),
                vehicle_nickname="Synthetic Two",
                brand_name="GWM",
                vehicle_type="HAVAL",
            ),
        )
        self.statuses = {
            "SYNTHETIC-VEHICLE-A": CloudVehicleStatus(
                device_id="SYNTHETIC-SERIAL-A",
                items=(
                    CloudStatusItem("2013021", 80, "%"),
                    CloudStatusItem("2078020", 0),
                    CloudStatusItem("2222001", 0),
                ),
            ),
            "SYNTHETIC-VEHICLE-B": CloudVehicleStatus(
                device_id="SYNTHETIC-SERIAL-B",
                items=(CloudStatusItem("2013021", 55, "%"),),
            ),
        }
        self.basics: dict[str, CloudVehicleBasics | Exception] = {
            "SYNTHETIC-VEHICLE-A": CloudVehicleBasics(CloudClimateConfiguration(temperature="23", operation_time="15")),
            "SYNTHETIC-VEHICLE-B": GwmOptionalEndpointError(
                operation="vehicle_basics",
                api_code="607099",
            ),
        }
        self.calls: list[tuple[str, str | None]] = []
        self.charging_commands: list[ChargingPlanCommand] = []
        self.front_defroster_commands: list[FrontDefrosterCommand] = []
        self.cabin_clean_commands: list[CabinCleanCommand] = []

    async def acquire_vehicles(self) -> tuple[CloudVehicle, ...]:
        self.calls.append(("vehicles", None))
        return self.vehicles

    async def get_last_status(self, identifier: VehicleIdentifier) -> CloudVehicleStatus:
        self.calls.append(("status", identifier.value))
        return self.statuses[identifier.value]

    async def get_vehicle_basics(self, identifier: VehicleIdentifier) -> CloudVehicleBasics:
        self.calls.append(("basics", identifier.value))
        value = self.basics[identifier.value]
        if isinstance(value, Exception):
            raise value
        return value

    async def get_charging_plan(
        self,
        identifier: VehicleIdentifier,
    ) -> ChargingPlanInfo:
        self.calls.append(("charging", identifier.value))
        return ChargingPlanInfo()

    async def set_charging_plan(self, command: ChargingPlanCommand) -> None:
        self.charging_commands.append(command)

    async def send_front_defroster_command(
        self,
        command: FrontDefrosterCommand,
        *,
        security_password_hash: str,
    ) -> RemoteCommandAcceptance:
        assert len(security_password_hash) == 32
        self.front_defroster_commands.append(command)
        return RemoteCommandAcceptance("provider-command-defrost")

    async def send_cabin_clean_command(
        self,
        command: CabinCleanCommand,
        *,
        security_password_hash: str,
    ) -> RemoteCommandAcceptance:
        assert len(security_password_hash) == 32
        self.cabin_clean_commands.append(command)
        return RemoteCommandAcceptance("provider-command-cabin-clean")

    async def aclose(self) -> None:
        self.closed = True
        self.authenticated = False


@pytest.mark.asyncio
async def test_handoff_is_one_shot_and_validates_entry_identity() -> None:
    credentials, bootstrap = _bootstrap()
    hass = HomeAssistant("synthetic-config")
    unique_id = cloud_unique_id(credentials)

    stage_cloud_bootstrap(hass, unique_id, bootstrap)
    consumed = consume_cloud_bootstrap(hass, unique_id)

    assert consumed is bootstrap
    assert consume_cloud_bootstrap(hass, unique_id) is None
    runtime = GwmCloudClient.from_entry_data(
        cloud_entry_data(credentials),
        unique_id,
        bootstrap,
    )
    assert runtime.region == "aus"
    assert runtime.reusable_bootstrap is bootstrap
    assert isinstance(runtime._client, GwmClient)
    assert runtime._client._config.anz_authentication_method == ANZ_AUTHENTICATION_METHOD_CURRENT
    await runtime.aclose()


def test_handoff_rejects_a_different_entry_unique_id() -> None:
    credentials, bootstrap = _bootstrap()

    with pytest.raises(GwmConfigurationError):
        GwmCloudClient.from_entry_data(
            cloud_entry_data(credentials),
            "cloud:aus:different-account",
            bootstrap,
        )


@pytest.mark.asyncio
async def test_multi_vehicle_refresh_maps_snapshots_and_anz_optional_basics() -> None:
    client = _ReadClient()
    runtime = GwmCloudClient("aus", client, clock=lambda: _REFRESHED_AT)

    result = await runtime.async_get_vehicle_data()

    assert result["region"] == "aus"
    assert result["remote_commands_enabled"] is False
    assert result["charging_control_enabled"] is False
    vehicles = result["vehicles"]
    assert isinstance(vehicles, list)
    assert [vehicle["vin"] for vehicle in vehicles] == [
        "SYNTHETIC-VEHICLE-A",
        "SYNTHETIC-VEHICLE-B",
    ]
    assert vehicles[0]["values"]["soc"] == 80.0
    assert vehicles[0]["climate"]["target_temperature_c"] == 23
    assert vehicles[1]["values"]["soc"] == 55.0
    assert vehicles[1]["climate"]["target_temperature_c"] == 22
    assert all(vehicle["timestamps"]["last_refresh"] == "2026-08-28T12:00:00+00:00" for vehicle in vehicles)


@pytest.mark.asyncio
async def test_optional_basics_is_not_hidden_outside_anz() -> None:
    client = _ReadClient()
    runtime = GwmCloudClient("eu", client, clock=lambda: _REFRESHED_AT)

    with pytest.raises(GwmOptionalEndpointError):
        await runtime.async_get_vehicle_data()


@pytest.mark.asyncio
async def test_charging_capability_and_typed_delegation_follow_independent_opt_in() -> None:
    client = _ReadClient()
    runtime = GwmCloudClient(
        "aus",
        client,
        clock=lambda: _REFRESHED_AT,
        charging_control_enabled=True,
    )

    result = await runtime.async_get_vehicle_data()
    assert result["charging_control_enabled"] is True
    assert all(vehicle["capabilities"]["charging_control"] is True for vehicle in result["vehicles"])
    identifier = VehicleIdentifier("SYNTHETIC-VEHICLE-A")
    assert await runtime.async_get_charging_plan(identifier) == ChargingPlanInfo()
    command = ChargingPlanCommand(identifier, False)
    await runtime.async_set_charging_plan(command)
    assert client.charging_commands == [command]


@pytest.mark.asyncio
async def test_overseas_comfort_controls_require_reported_status_and_delegate_typed_commands() -> None:
    client = _ReadClient()
    runtime = GwmCloudClient(
        "aus",
        client,
        clock=lambda: _REFRESHED_AT,
        climate_commands_enabled=True,
    )

    result = await runtime.async_get_vehicle_data()
    vehicles = result["vehicles"]
    assert isinstance(vehicles, list)
    assert vehicles[0]["capabilities"]["front_defroster_commands"] is True
    assert vehicles[0]["capabilities"]["cabin_clean_commands"] is True
    assert vehicles[1]["capabilities"]["front_defroster_commands"] is False
    assert vehicles[1]["capabilities"]["cabin_clean_commands"] is False

    identifier = VehicleIdentifier("SYNTHETIC-VEHICLE-A")
    defrost = FrontDefrosterCommand(identifier, True)
    cabin_clean = CabinCleanCommand(identifier)
    await runtime.async_send_front_defroster_command(
        defrost,
        security_password_hash="0123456789abcdef0123456789abcdef",
    )
    await runtime.async_send_cabin_clean_command(
        cabin_clean,
        security_password_hash="0123456789abcdef0123456789abcdef",
    )

    assert client.front_defroster_commands == [defrost]
    assert client.cabin_clean_commands == [cabin_clean]


@pytest.mark.asyncio
async def test_refresh_is_atomic_when_any_vehicle_read_fails() -> None:
    client = _ReadClient()

    async def failed_status(identifier: VehicleIdentifier) -> CloudVehicleStatus:
        if identifier.value == "SYNTHETIC-VEHICLE-B":
            raise GwmNetworkError(operation="get_last_status")
        return client.statuses[identifier.value]

    client.get_last_status = failed_status  # type: ignore[method-assign]
    runtime = GwmCloudClient("aus", client, clock=lambda: _REFRESHED_AT)

    with pytest.raises(GwmNetworkError):
        await runtime.async_get_vehicle_data()


@pytest.mark.asyncio
async def test_expired_current_anz_session_rotates_once_persists_and_retries() -> None:
    credentials, bootstrap = _bootstrap()

    class RenewingReadClient(_ReadClient):
        def __init__(self) -> None:
            super().__init__()
            self.expired = True
            self.refresh_calls = 0

        async def acquire_vehicles(self) -> tuple[CloudVehicle, ...]:
            if self.expired:
                await asyncio.sleep(0)
                raise GwmApiError(
                    operation="acquire_vehicles",
                    api_code="550004",
                )
            return await super().acquire_vehicles()

        async def refresh_current_anz_session(
            self,
            regional_credentials: AnzCredentials,
            state: AnzAuthState,
        ) -> AnzAuthenticated:
            assert regional_credentials == credentials.client_credentials()
            self.refresh_calls += 1
            await asyncio.sleep(0.01)
            self.expired = False
            updated_state = replace(
                state,
                access_token="synthetic-rotated-access-token",
                refresh_token="synthetic-rotated-refresh-token",
            )
            return AnzAuthenticated(
                updated_state,
                GwmSession(
                    "AU",
                    _DEVICE_ID,
                    "synthetic-rotated-access-token",
                    ssl.create_default_context(),
                    gw_id="synthetic-gw-id",
                ),
            )

    class StateStore:
        def __init__(self) -> None:
            self.saved: list[AnzAuthState] = []
            self.cleared = False

        async def async_save_auth_state(
            self,
            saved_credentials: GwmCloudCredentials,
            state: AnzAuthState,
        ) -> None:
            assert saved_credentials is credentials
            self.saved.append(state)

        async def async_clear_auth_state(self, data: dict[str, object]) -> None:
            del data
            self.cleared = True

    client = RenewingReadClient()
    state_store = StateStore()
    runtime = GwmCloudClient(
        "aus",
        client,
        clock=lambda: _REFRESHED_AT,
        bootstrap=bootstrap,
        credentials=credentials,
        state_store=state_store,
        entry_data=cloud_entry_data(credentials),
    )

    first, second = await asyncio.gather(
        runtime.async_get_vehicle_data(),
        runtime.async_get_vehicle_data(),
    )

    assert first["vehicles"] == second["vehicles"]
    assert client.refresh_calls == 1
    assert len(state_store.saved) == 1
    assert state_store.saved[0].access_token == "synthetic-rotated-access-token"
    assert state_store.saved[0].refresh_token == "synthetic-rotated-refresh-token"
    assert not state_store.cleared
    assert runtime.reusable_bootstrap is not None
    assert runtime.reusable_bootstrap.state == state_store.saved[0]


@pytest.mark.asyncio
async def test_expired_eu_session_rotates_persists_and_retries() -> None:
    credentials = GwmCloudCredentials(
        "eu",
        "IL",
        "account@example.invalid",
        "password",
        _DEVICE_ID,
    )
    regional = credentials.client_credentials()
    assert type(regional) is EuCredentials
    state = replace(
        EuAuthState.for_credentials(regional),
        access_token="synthetic-eu-access-token",
        refresh_token="synthetic-eu-refresh-token",
        gw_id="synthetic-eu-gw-id",
        bean_id="synthetic-eu-bean-id",
    )
    bootstrap = GwmCloudBootstrap.from_authentication(
        credentials,
        EuAuthenticated(
            state,
            GwmSession(
                "IL",
                _DEVICE_ID,
                "synthetic-eu-access-token",
                ssl.create_default_context(),
            ),
        ),
    )

    class RenewingReadClient(_ReadClient):
        def __init__(self) -> None:
            super().__init__()
            self.basics["SYNTHETIC-VEHICLE-B"] = CloudVehicleBasics()
            self.expired = True
            self.refresh_calls = 0

        async def acquire_vehicles(self) -> tuple[CloudVehicle, ...]:
            if self.expired:
                raise GwmApiError(
                    operation="acquire_vehicles",
                    api_code="550004",
                )
            return await super().acquire_vehicles()

        async def refresh_eu_session(
            self,
            regional_credentials: EuCredentials,
            expired_state: EuAuthState,
        ) -> EuAuthenticated:
            assert regional_credentials == regional
            self.refresh_calls += 1
            self.expired = False
            updated_state = replace(
                expired_state,
                access_token="synthetic-eu-rotated-access-token",
                refresh_token="synthetic-eu-rotated-refresh-token",
            )
            return EuAuthenticated(
                updated_state,
                GwmSession(
                    "IL",
                    _DEVICE_ID,
                    "synthetic-eu-rotated-access-token",
                    ssl.create_default_context(),
                ),
            )

    class StateStore:
        def __init__(self) -> None:
            self.saved: list[EuAuthState] = []

        async def async_save_auth_state(
            self,
            saved_credentials: GwmCloudCredentials,
            saved_state: EuAuthState,
        ) -> None:
            assert saved_credentials is credentials
            self.saved.append(saved_state)

        async def async_clear_auth_state(self, data: dict[str, object]) -> None:
            del data
            raise AssertionError("renewed state must not be cleared")

    client = RenewingReadClient()
    state_store = StateStore()
    runtime = GwmCloudClient(
        "eu",
        client,
        bootstrap=bootstrap,
        credentials=credentials,
        state_store=state_store,
        entry_data=cloud_entry_data(credentials),
    )

    result = await runtime.async_get_vehicle_data()

    assert len(result["vehicles"]) == 2
    assert client.refresh_calls == 1
    assert len(state_store.saved) == 1
    assert state_store.saved[0].access_token == "synthetic-eu-rotated-access-token"
    assert state_store.saved[0].refresh_token == "synthetic-eu-rotated-refresh-token"


@pytest.mark.asyncio
@pytest.mark.parametrize("code", ["550002", "1013"])
async def test_unknown_refresh_error_preserves_durable_session(code: str) -> None:
    credentials, bootstrap = _bootstrap()

    class FailingRefreshClient(_ReadClient):
        async def acquire_vehicles(self) -> tuple[CloudVehicle, ...]:
            raise GwmApiError(
                operation="acquire_vehicles",
                api_code="550004",
            )

        async def refresh_current_anz_session(
            self,
            regional_credentials: AnzCredentials,
            state: AnzAuthState,
        ) -> AnzAuthenticated:
            del regional_credentials, state
            raise GwmApiError(
                operation="refresh_token",
                api_code=code,
            )

    class StateStore:
        cleared = False

        async def async_save_auth_state(
            self,
            saved_credentials: GwmCloudCredentials,
            saved_state: AnzAuthState,
        ) -> None:
            del saved_credentials, saved_state
            raise AssertionError("a failed refresh must not be saved")

        async def async_clear_auth_state(self, data: dict[str, object]) -> None:
            del data
            self.cleared = True

    state_store = StateStore()
    runtime = GwmCloudClient(
        "aus",
        FailingRefreshClient(),
        bootstrap=bootstrap,
        credentials=credentials,
        state_store=state_store,
        entry_data=cloud_entry_data(credentials),
    )

    with pytest.raises(GwmApiError) as raised:
        await runtime.async_get_vehicle_data()

    assert raised.value.api_code == code
    assert not state_store.cleared
    assert runtime.reusable_bootstrap == bootstrap


@pytest.mark.asyncio
async def test_rotated_session_is_not_retried_until_durable_save_succeeds() -> None:
    credentials, bootstrap = _bootstrap()

    class RenewingReadClient(_ReadClient):
        def __init__(self) -> None:
            super().__init__()
            self.expired = True
            self.refresh_calls = 0
            self.read_calls = 0

        async def acquire_vehicles(self) -> tuple[CloudVehicle, ...]:
            self.read_calls += 1
            if self.expired:
                raise GwmApiError(
                    operation="acquire_vehicles",
                    api_code="550004",
                )
            return await super().acquire_vehicles()

        async def refresh_current_anz_session(
            self,
            regional_credentials: AnzCredentials,
            state: AnzAuthState,
        ) -> AnzAuthenticated:
            assert regional_credentials == credentials.client_credentials()
            self.refresh_calls += 1
            self.expired = False
            updated_state = replace(
                state,
                access_token="synthetic-rotated-access-token",
                refresh_token="synthetic-rotated-refresh-token",
            )
            return AnzAuthenticated(
                updated_state,
                GwmSession(
                    "AU",
                    _DEVICE_ID,
                    "synthetic-rotated-access-token",
                    ssl.create_default_context(),
                    gw_id="synthetic-gw-id",
                ),
            )

    class StateStore:
        def __init__(self) -> None:
            self.save_calls = 0
            self.cleared = False

        async def async_save_auth_state(
            self,
            saved_credentials: GwmCloudCredentials,
            saved_state: AnzAuthState,
        ) -> None:
            del saved_credentials, saved_state
            self.save_calls += 1
            if self.save_calls == 1:
                raise OSError("synthetic storage failure")

        async def async_clear_auth_state(self, data: dict[str, object]) -> None:
            del data
            self.cleared = True

    client = RenewingReadClient()
    state_store = StateStore()
    runtime = GwmCloudClient(
        "aus",
        client,
        bootstrap=bootstrap,
        credentials=credentials,
        state_store=state_store,
        entry_data=cloud_entry_data(credentials),
    )

    with pytest.raises(GwmNetworkError):
        await runtime.async_get_vehicle_data()

    assert client.refresh_calls == 1
    assert client.read_calls == 1
    assert state_store.save_calls == 1
    assert not state_store.cleared

    result = await runtime.async_get_vehicle_data()

    assert result["vehicles"]
    assert client.refresh_calls == 1
    assert client.read_calls == 2
    assert state_store.save_calls == 2


@pytest.mark.asyncio
async def test_expired_current_session_without_refresh_token_requests_reauth() -> None:
    credentials, bootstrap = _bootstrap()
    state = replace(bootstrap.state, refresh_token=None)
    bootstrap = GwmCloudBootstrap(
        region=bootstrap.region,
        account_binding=bootstrap.account_binding,
        state=state,
        session=bootstrap.session,
    )

    class ExpiredReadClient(_ReadClient):
        async def acquire_vehicles(self) -> tuple[CloudVehicle, ...]:
            raise GwmApiError(
                operation="acquire_vehicles",
                api_code="550004",
            )

    class StateStore:
        cleared = False

        async def async_save_auth_state(
            self,
            saved_credentials: GwmCloudCredentials,
            saved_state: AnzAuthState,
        ) -> None:
            del saved_credentials, saved_state
            raise AssertionError("expired state must not be saved")

        async def async_clear_auth_state(self, data: dict[str, object]) -> None:
            del data
            self.cleared = True

    state_store = StateStore()
    runtime = GwmCloudClient(
        "aus",
        ExpiredReadClient(),
        bootstrap=bootstrap,
        credentials=credentials,
        state_store=state_store,
        entry_data=cloud_entry_data(credentials),
    )

    with pytest.raises(GwmAuthenticationError) as raised:
        await runtime.async_get_vehicle_data()

    assert raised.value.api_code == "550004"
    assert state_store.cleared
    assert runtime.reusable_bootstrap is None


@pytest.mark.asyncio
async def test_rejected_runtime_revision_cannot_be_restaged() -> None:
    credentials, bootstrap = _bootstrap()

    class StateStore:
        cleared: dict[str, object] | None = None

        async def async_save_auth_state(
            self,
            saved_credentials: GwmCloudCredentials,
            state: AnzAuthState,
        ) -> None:
            del saved_credentials, state

        async def async_clear_auth_state(self, data: dict[str, object]) -> None:
            self.cleared = data

    state_store = StateStore()
    runtime = GwmCloudClient(
        "aus",
        _ReadClient(),
        bootstrap=bootstrap,
        state_store=state_store,
        entry_data=cloud_entry_data(credentials),
    )

    await runtime.async_authentication_rejected()

    assert runtime.reusable_bootstrap is None
    assert state_store.cleared == cloud_entry_data(credentials)


@pytest.mark.asyncio
@pytest.mark.parametrize("error_type", [GwmApiError, GwmAuthenticationError])
async def test_china_status_expiry_renews_once_saves_and_retries_concurrent_reads(error_type: type) -> None:
    credentials, bootstrap = _china_bootstrap()
    rotated = replace(bootstrap.state, g_token="rotated-g-token", bean_tech_access_token="rotated-bean-token")
    client = _ReadClient()
    expired = True

    async def status(identifier: VehicleIdentifier) -> CloudVehicleStatus:
        if expired:
            await asyncio.sleep(0)
            raise error_type(operation="get_last_status", api_code="550004")
        return client.statuses[identifier.value]

    partial = replace(rotated, bean_tech_access_token=None, auto_ai_token_id=None, auto_ai_user_id=None)

    async def refresh(
        regional: object, state: ChinaAuthState, *, on_state: Callable[[ChinaAuthState], Awaitable[None]],
    ) -> ChinaAuthenticated:
        nonlocal expired
        assert regional == credentials.client_credentials()
        assert state is bootstrap.state
        await on_state(partial)
        await asyncio.sleep(0)
        expired = False
        return ChinaAuthenticated(rotated)

    client.get_last_status = status
    client.refresh_session = AsyncMock(side_effect=refresh)
    store = AsyncMock()
    runtime = GwmCloudClient(
        "cn", client, bootstrap=bootstrap, credentials=credentials,
        state_store=store, entry_data=cloud_entry_data(credentials),
    )

    results = await asyncio.gather(*(runtime.async_get_vehicle_data() for _ in range(3)))

    assert all(result["vehicles"][0]["values"]["soc"] == 80 for result in results)
    client.refresh_session.assert_awaited_once()
    assert store.async_save_auth_state.await_args_list == [
        ((credentials, partial), {}), ((credentials, rotated), {}),
    ]
    store.async_clear_auth_state.assert_not_called()
    assert runtime.reusable_bootstrap.state is rotated
    restored = GwmCloudClient.from_entry_data(
        cloud_entry_data(credentials), cloud_unique_id(credentials), runtime.reusable_bootstrap,
    )
    assert restored.reusable_bootstrap.state is rotated
    await restored.aclose()


@pytest.mark.asyncio
async def test_china_session_expired_api_code_minus_101_renews_once_and_retries() -> None:
    credentials, bootstrap = _china_bootstrap()
    rotated = replace(bootstrap.state, g_token="rotated-g-token", bean_tech_access_token="rotated-bean-token")
    client = _ReadClient()
    expired = True

    async def status(identifier: VehicleIdentifier) -> CloudVehicleStatus:
        nonlocal expired
        if expired:
            raise GwmApiError(operation="get_last_status", api_code="-101")
        return client.statuses[identifier.value]

    async def refresh(
        regional: object, state: ChinaAuthState, *, on_state: Callable[[ChinaAuthState], Awaitable[None]],
    ) -> ChinaAuthenticated:
        nonlocal expired
        assert regional == credentials.client_credentials()
        assert state is bootstrap.state
        expired = False
        return ChinaAuthenticated(rotated)

    client.get_last_status = status
    client.refresh_session = AsyncMock(side_effect=refresh)
    store = AsyncMock()
    runtime = GwmCloudClient(
        "cn", client, bootstrap=bootstrap, credentials=credentials,
        state_store=store, entry_data=cloud_entry_data(credentials),
    )

    result = await runtime.async_get_vehicle_data()

    assert result["vehicles"][0]["values"]["soc"] == 80
    client.refresh_session.assert_awaited_once()
    store.async_clear_auth_state.assert_not_called()
    assert runtime.reusable_bootstrap.state is rotated


@pytest.mark.asyncio
@pytest.mark.parametrize("region,kind", [
    ("cn", "climate"), ("aus", "climate"),
    ("cn", "lock"), ("aus", "lock"),
    ("cn", "windows"), ("aus", "windows"),
    ("cn", "charging"), ("aus", "charging"),
    ("cn", "control"), ("aus", "defroster"), ("aus", "cabin_clean"),
])
@pytest.mark.parametrize("error_type", [GwmApiError, GwmAuthenticationError])
async def test_expired_command_renews_session_without_replaying_or_retiring_it(
    region: str, kind: str, error_type: type,
) -> None:
    credentials, bootstrap = _china_bootstrap() if region == "cn" else _bootstrap()
    rotated = replace(bootstrap.state, **({"g_token": "rotated-token"} if region == "cn" else {"access_token": "rotated-token"}))
    client = _ReadClient()
    identifier = client.vehicles[0].identifier
    operations = {
        "climate": ("send_climate_command", ClimateCommand(identifier, "auto", 22, 10)),
        "lock": ("send_lock_command", DoorLockCommand(identifier, True)),
        "windows": ("send_close_windows_command", CloseWindowsCommand(identifier)),
        "charging": ("set_charging_plan", ChargingPlanCommand(identifier, False)),
        "control": ("send_vehicle_control_command", ChinaVehicleControlCommand(identifier, "horn")),
        "defroster": ("send_front_defroster_command", FrontDefrosterCommand(identifier, True)),
        "cabin_clean": ("send_cabin_clean_command", CabinCleanCommand(identifier)),
    }
    operation, command = operations[kind]

    async def rejected(*_args: object, **_kwargs: object) -> None:
        client.authenticated = False
        raise error_type(operation=operation, api_code="550004")

    writer = AsyncMock(side_effect=rejected)
    setattr(client, operation, writer)

    async def renew(*_args: object, **_kwargs: object) -> object:
        client.authenticated = True
        if region == "cn":
            return ChinaAuthenticated(rotated)
        return AnzAuthenticated(rotated, replace(bootstrap.session, access_token=rotated.access_token))

    renewal = AsyncMock(side_effect=renew)
    setattr(client, "refresh_session" if region == "cn" else "refresh_current_anz_session", renewal)
    store = AsyncMock()
    runtime = GwmCloudClient(
        region, client, bootstrap=bootstrap, credentials=credentials,
        state_store=store, entry_data=cloud_entry_data(credentials),
    )
    send = getattr(runtime, "async_" + operation)
    kwargs = {} if region == "cn" or kind == "charging" else {"security_password_hash": "0" * 32}

    with pytest.raises(GwmApiError) as raised:
        await send(command, **kwargs)

    assert raised.value.api_code == "550004"
    writer.assert_awaited_once()
    renewal.assert_awaited_once()
    store.async_save_auth_state.assert_awaited_once_with(credentials, rotated)
    store.async_clear_auth_state.assert_not_called()
    assert runtime.reusable_bootstrap.state is rotated
    assert (await runtime.async_get_vehicle_data())["vehicles"]

    writer.side_effect = None
    writer.return_value = RemoteCommandAcceptance("manual-command")
    await send(command, **kwargs)
    assert writer.await_count == 2
    renewal.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("cancelled", [False, True])
async def test_waiting_poll_resumes_partial_china_renewal_after_failure_or_cancellation(
    tmp_path: Path, cancelled: bool,
) -> None:
    from custom_components.gwm_ora.cloud_storage import cloud_state_store

    fixture_dir = Path(__file__).parent / "client" / "fixtures"
    contracts = json.loads((fixture_dir / "china_auth_contracts_v1.json").read_text(encoding="utf-8"))
    bean_contracts = json.loads((fixture_dir / "china_beantech_status_v1.json").read_text(encoding="utf-8"))
    clock = datetime.fromisoformat(contracts["clock"])

    discovery_entered = asyncio.Event()
    release_discovery = asyncio.Event()
    initialization_entered = asyncio.Event()
    second_poll_started = asyncio.Event()

    async def wait_for_cancellation() -> None:
        await asyncio.Event().wait()

    class Transport:
        def __init__(self, **plans: list[object]) -> None:
            self.plans = {operation: deque(items) for operation, items in plans.items()}
            self.calls: list[_ChinaTransportRequest] = []

        async def execute(self, request: _ChinaTransportRequest, **_kwargs: object) -> _ChinaTransportResponse:
            if request.operation == "acquire_vehicles" and not discovery_entered.is_set():
                discovery_entered.set()
                await release_discovery.wait()
            if request.operation == "initialize_bean_tech":
                initialization_entered.set()
            self.calls.append(request)
            item = self.plans[request.operation].popleft()
            if callable(item):
                item = await item()
            if isinstance(item, BaseException):
                raise item
            return _ChinaTransportResponse(status=200, headers={}, body=json.dumps(item).encode())

        async def aclose(self) -> None:
            pass

    class Runtime(GwmCloudClient):
        started = 0

        async def _async_get_vehicle_data_once(self) -> dict[str, object]:
            self.started += 1
            if self.started == 2:
                second_poll_started.set()
            return await super()._async_get_vehicle_data_once()

    discovery = {"code": "000000", "data": {"acquireVehiclesList": [
        vehicle for vehicle in contracts["responses"]["discovery"]["data"]["acquireVehiclesList"]
        if vehicle.get("belongPlatform") == "beantech"
    ]}}
    transport = Transport(
        acquire_vehicles=[{"code": "550004"}, discovery, discovery],
        refresh_token=[{"code": "000000", "data": {
            "token": "ROTATED-G-TOKEN", "refreshToken": "ROTATED-G-REFRESH",
        }}],
        initialize_bean_tech=([wait_for_cancellation] if cancelled else [GwmNetworkError(operation="initialize_bean_tech")] * 3)
        + [contracts["responses"]["bean_tech"]],
        initialize_auto_ai=[contracts["responses"]["auto_ai"]] * 2,
        get_last_status=[bean_contracts["response"]],
    )
    credentials = GwmCloudCredentials("cn", "CN", contracts["credentials"]["phone"], None, _DEVICE_ID)
    state = ChinaAuthState(
        account_binding=credentials.account_binding, device_id=credentials.device_id,
        **contracts["g_app_state"], **contracts["complete_state"],
    )
    client = ChinaClient(
        ChinaClientConfig(), transport=transport, clock=lambda: clock,
        salt_source=lambda: bytes.fromhex(contracts["salt_hex"]),
        nonce_source=lambda: contracts["nonce"], authenticated_state=state,
        sleeper=lambda _seconds: asyncio.sleep(0),
    )
    bootstrap = GwmCloudBootstrap.from_authentication(credentials, ChinaAuthenticated(state))
    store = cloud_state_store(HomeAssistant(str(tmp_path)), cloud_unique_id(credentials))
    await store.async_save_auth_state(credentials, state)
    runtime = Runtime(
        "cn", client, bootstrap=bootstrap, credentials=credentials,
        state_store=store, entry_data=cloud_entry_data(credentials),
    )

    first = asyncio.create_task(runtime.async_get_vehicle_data())
    await asyncio.wait_for(discovery_entered.wait(), 5)
    second = asyncio.create_task(runtime.async_get_vehicle_data())
    await asyncio.wait_for(second_poll_started.wait(), 5)
    release_discovery.set()
    await asyncio.wait_for(initialization_entered.wait(), 5)
    if cancelled:
        first.cancel()
    results = await asyncio.wait_for(asyncio.gather(first, second, return_exceptions=True), 5)

    assert isinstance(results[0], asyncio.CancelledError if cancelled else GwmNetworkError)
    assert isinstance(results[1], dict) and results[1]["vehicles"]
    assert runtime.reusable_bootstrap is not None
    restarted = cloud_state_store(HomeAssistant(str(tmp_path)), cloud_unique_id(credentials))
    saved = await restarted.async_load_auth_state(cloud_entry_data(credentials))
    assert saved.complete and saved.g_refresh_token == "ROTATED-G-REFRESH"
    assert sum(request.operation == "refresh_token" for request in transport.calls) == 1
    assert not any(request.operation in {"login", "request_verification"} for request in transport.calls)
    await runtime.aclose()



@pytest.mark.asyncio
@pytest.mark.parametrize("cancelled", [False, True])
async def test_china_partial_rotation_survives_later_failure_and_resumes(
    tmp_path: Path, cancelled: bool,
) -> None:
    from custom_components.gwm_ora.cloud_storage import cloud_state_store

    credentials, bootstrap = _china_bootstrap()
    partial = replace(
        bootstrap.state, g_token="rotated-g-token", g_refresh_token="rotated-g-refresh",
        bean_tech_access_token=None, auto_ai_token_id=None, auto_ai_user_id=None,
    )
    client = _ReadClient()
    client.get_last_status = AsyncMock(side_effect=GwmAuthenticationError(operation="get_last_status", api_code="550004"))
    store = cloud_state_store(HomeAssistant(str(tmp_path)), cloud_unique_id(credentials))
    await store.async_save_auth_state(credentials, bootstrap.state)
    entered = asyncio.Event()

    async def refresh(
        regional: object, state: ChinaAuthState, *, on_state: Callable[[ChinaAuthState], Awaitable[None]],
    ) -> ChinaAuthenticated:
        assert regional == credentials.client_credentials()
        if state.complete:
            await on_state(partial)
            entered.set()
            if cancelled:
                await asyncio.Event().wait()
            raise GwmNetworkError(operation="initialize_bean_tech")
        assert state == partial
        client.get_last_status = AsyncMock(side_effect=lambda identifier: client.statuses[identifier.value])
        return ChinaAuthenticated(replace(
            partial, bean_tech_access_token="rotated-bean-token",
            auto_ai_token_id="rotated-auto-token", auto_ai_user_id="synthetic-auto-user",
        ))

    client.refresh_session = AsyncMock(side_effect=refresh)
    runtime = GwmCloudClient(
        "cn", client, bootstrap=bootstrap, credentials=credentials,
        state_store=store, entry_data=cloud_entry_data(credentials),
    )
    task = asyncio.create_task(runtime.async_get_vehicle_data())
    await entered.wait()
    if cancelled:
        task.cancel()
    with pytest.raises(asyncio.CancelledError if cancelled else GwmNetworkError):
        await task

    assert runtime._current_auth_state() == partial
    assert runtime.reusable_bootstrap is None
    restored_store = cloud_state_store(HomeAssistant(str(tmp_path)), cloud_unique_id(credentials))
    assert await restored_store.async_load_auth_state(cloud_entry_data(credentials)) == partial

    recovered = await runtime.async_get_vehicle_data()

    assert recovered["vehicles"]
    assert client.refresh_session.await_count == 2
    assert runtime.reusable_bootstrap.state.g_refresh_token == "rotated-g-refresh"


@pytest.mark.asyncio
@pytest.mark.parametrize("renewal_error", [
    GwmAuthenticationError(operation="refresh_token", api_code="550004"),
    GwmApiError(operation="initialize_auto_ai", api_code="550004"),
    None,
])
async def test_china_expiry_requests_reauth_after_rejected_renewal_or_single_retry(
    renewal_error: Exception | None,
) -> None:
    from homeassistant.exceptions import ConfigEntryAuthFailed

    from custom_components.gwm_ora.coordinator import GwmDataUpdateCoordinator

    credentials, bootstrap = _china_bootstrap()
    client = _ReadClient()
    client.get_last_status = AsyncMock(side_effect=GwmApiError(operation="get_last_status", api_code="550004"))
    client.refresh_session = AsyncMock(
        side_effect=renewal_error,
        return_value=ChinaAuthenticated(replace(bootstrap.state, g_token="rotated-g-token")),
    )
    store = AsyncMock()
    runtime = GwmCloudClient(
        "cn", client, bootstrap=bootstrap, credentials=credentials,
        state_store=store, entry_data=cloud_entry_data(credentials),
    )
    coordinator = GwmDataUpdateCoordinator(HomeAssistant("synthetic-config"), AsyncMock(), cloud_client=runtime)

    with pytest.raises(ConfigEntryAuthFailed):
        await coordinator._async_update_data()

    client.refresh_session.assert_awaited_once()
    assert client.get_last_status.await_count == (1 if renewal_error is not None else 2)
    assert runtime.reusable_bootstrap is None
    store.async_clear_auth_state.assert_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", [
    "refresh_token", "initialize_bean_tech", "initialize_auto_ai", "acquire_vehicles",
])
async def test_china_risk_control_during_renewal_stops_repeated_refreshes(
    tmp_path: Path, operation: str,
) -> None:
    from homeassistant.exceptions import ConfigEntryAuthFailed

    from custom_components.gwm_ora.cloud_storage import cloud_state_store
    from custom_components.gwm_ora.coordinator import GwmDataUpdateCoordinator

    credentials, bootstrap = _china_bootstrap()
    client = _ReadClient()
    client.get_last_status = AsyncMock(side_effect=GwmAuthenticationError(operation="get_last_status"))
    partial = replace(
        bootstrap.state, g_token="rotated-g-token", bean_tech_access_token=None,
        auto_ai_token_id=None, auto_ai_user_id=None,
    )

    async def refresh(
        _credentials: object, _state: ChinaAuthState, *, on_state: Callable[[ChinaAuthState], Awaitable[None]],
    ) -> ChinaAuthenticated:
        client.authenticated = False
        if operation != "refresh_token":
            await on_state(partial)
        raise GwmApiError(operation=operation, api_code="1013")

    client.refresh_session = AsyncMock(side_effect=refresh)
    store = cloud_state_store(HomeAssistant(str(tmp_path)), cloud_unique_id(credentials))
    await store.async_save_auth_state(credentials, bootstrap.state)
    runtime = GwmCloudClient(
        "cn", client, bootstrap=bootstrap, credentials=credentials,
        state_store=store, entry_data=cloud_entry_data(credentials),
    )
    coordinator = GwmDataUpdateCoordinator(HomeAssistant(str(tmp_path)), AsyncMock(), cloud_client=runtime)

    for _ in range(4):
        with pytest.raises(ConfigEntryAuthFailed):
            await coordinator._async_update_data()

    client.refresh_session.assert_awaited_once()
    assert runtime.reusable_bootstrap is None
    assert runtime._current_auth_state() is None
    restarted = cloud_state_store(HomeAssistant(str(tmp_path)), cloud_unique_id(credentials))
    assert await restarted.async_load_auth_state(cloud_entry_data(credentials)) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_at_write", [1, 2])
async def test_china_renewal_waits_for_confirmed_writer_before_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_at_write: int,
) -> None:
    from homeassistant.helpers.storage import WriteError

    from custom_components.gwm_ora.cloud_storage import cloud_state_store

    credentials, bootstrap = _china_bootstrap()
    rotated = replace(bootstrap.state, g_token="rotated-access", g_refresh_token="rotated-refresh")
    partial = replace(rotated, bean_tech_access_token=None, auto_ai_token_id=None, auto_ai_user_id=None)
    unique_id = cloud_unique_id(credentials)
    store = cloud_state_store(HomeAssistant(str(tmp_path)), unique_id)
    await store.async_save_auth_state(credentials, bootstrap.state)
    write_data = store._store._write_data
    writes = 0

    def fail_once(data: dict) -> None:
        nonlocal writes
        writes += 1
        if writes == fail_at_write:
            raise WriteError("synthetic writer failure")
        write_data(data)

    monkeypatch.setattr(store._store, "_write_data", fail_once)
    client = _ReadClient()
    expired = True

    async def status(identifier: VehicleIdentifier) -> CloudVehicleStatus:
        if expired:
            raise GwmApiError(operation="get_last_status", api_code="550004")
        return client.statuses[identifier.value]

    async def refresh(
        regional: object, state: ChinaAuthState, *, on_state: Callable[[ChinaAuthState], Awaitable[None]],
    ) -> ChinaAuthenticated:
        nonlocal expired
        assert regional == credentials.client_credentials()
        assert state in (bootstrap.state, partial)
        await on_state(partial)
        expired = False
        return ChinaAuthenticated(rotated)

    client.get_last_status = AsyncMock(side_effect=status)
    client.refresh_session = AsyncMock(side_effect=refresh)
    runtime = GwmCloudClient(
        "cn", client, bootstrap=bootstrap, credentials=credentials,
        state_store=store, entry_data=cloud_entry_data(credentials),
    )

    with pytest.raises(GwmNetworkError):
        await runtime.async_get_vehicle_data()

    assert client.get_last_status.await_count == 1
    assert runtime._pending_auth_state == (partial if fail_at_write == 1 else rotated)
    failed_restart = cloud_state_store(HomeAssistant(str(tmp_path)), unique_id)
    assert await failed_restart.async_load_auth_state(cloud_entry_data(credentials)) == (
        bootstrap.state if fail_at_write == 1 else partial
    )

    result = await runtime.async_get_vehicle_data()

    assert result["vehicles"]
    assert runtime._pending_auth_state is None
    assert client.refresh_session.await_count == (2 if fail_at_write == 1 else 1)
    successful_restart = cloud_state_store(HomeAssistant(str(tmp_path)), unique_id)
    assert await successful_restart.async_load_auth_state(cloud_entry_data(credentials)) == rotated


@pytest.mark.asyncio
@pytest.mark.parametrize("code", ["7654321", "551004"])
async def test_china_unknown_api_failures_do_not_renew_or_discard_state(code: str) -> None:
    credentials, bootstrap = _china_bootstrap()
    client = _ReadClient()
    client.get_last_status = AsyncMock(side_effect=GwmApiError(operation="get_last_status", api_code=code))
    client.refresh_session = AsyncMock()
    store = AsyncMock()
    runtime = GwmCloudClient("cn", client, bootstrap=bootstrap, credentials=credentials, state_store=store)

    with pytest.raises(GwmApiError) as raised:
        await runtime.async_get_vehicle_data()

    assert raised.value.api_code == code
    client.refresh_session.assert_not_called()
    store.async_clear_auth_state.assert_not_called()
    assert runtime.reusable_bootstrap is bootstrap


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [GwmNetworkError(operation="refresh_token"), GwmRateLimitError(operation="refresh_token")])
async def test_china_transient_renewal_failure_keeps_saved_state(error: Exception) -> None:
    credentials, bootstrap = _china_bootstrap()
    client = _ReadClient()
    client.get_last_status = AsyncMock(side_effect=GwmApiError(operation="get_last_status", api_code="550004"))
    client.refresh_session = AsyncMock(side_effect=error)
    store = AsyncMock()
    runtime = GwmCloudClient("cn", client, bootstrap=bootstrap, credentials=credentials, state_store=store)

    with pytest.raises(type(error)):
        await runtime.async_get_vehicle_data()

    client.refresh_session.assert_awaited_once()
    store.async_clear_auth_state.assert_not_called()
    assert runtime.reusable_bootstrap is bootstrap


@pytest.mark.asyncio
async def test_china_runtime_handoff_maps_platform_capabilities_and_no_pin_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    credentials = GwmCloudCredentials(
        "cn",
        "CN",
        "13800138000",
        None,
        _DEVICE_ID,
    )
    regional = credentials.client_credentials()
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
    bootstrap = GwmCloudBootstrap.from_authentication(
        credentials,
        ChinaAuthenticated(state),
    )
    navinfo = ChinaVehicle(
        identifier=VehicleIdentifier("LGWTEST0000000001"),
        app_show_series_name="Synthetic NavInfo",
        platform="navinfo",
    )
    beantech = ChinaVehicle(
        identifier=VehicleIdentifier("LGWTEST0000000002"),
        app_show_series_name="Synthetic BeanTech",
        platform="beantech",
    )

    class ChinaReadClient:
        authenticated = True

        def __init__(self) -> None:
            self.climate: list[ClimateCommand] = []
            self.locks: list[DoorLockCommand] = []
            self.windows: list[CloseWindowsCommand] = []
            self.controls: list[ChinaVehicleControlCommand] = []
            self.charging: list[ChargingPlanCommand] = []
            self.closed = False

        async def acquire_vehicles(self) -> tuple[ChinaVehicle, ...]:
            return (navinfo, beantech, ChinaVehicle(identifier=VehicleIdentifier("LGWTEST0000000003"), platform="gtsp"))

        async def get_last_status(
            self,
            identifier: VehicleIdentifier,
        ) -> CloudVehicleStatus:
            return CloudVehicleStatus(device_id=f"serial-{identifier.value[-1]}")

        async def get_charging_plan(
            self,
            identifier: VehicleIdentifier,
        ) -> ChargingPlanInfo:
            assert identifier == navinfo.identifier
            return ChargingPlanInfo()

        async def set_charging_plan(self, command: ChargingPlanCommand) -> None:
            self.charging.append(command)

        async def send_climate_command(
            self,
            command: ClimateCommand,
        ) -> RemoteCommandAcceptance:
            self.climate.append(command)
            return RemoteCommandAcceptance("china-climate-command")

        async def send_lock_command(
            self,
            command: DoorLockCommand,
        ) -> RemoteCommandAcceptance:
            self.locks.append(command)
            return RemoteCommandAcceptance("china-lock-command")

        async def send_close_windows_command(
            self,
            command: CloseWindowsCommand,
        ) -> RemoteCommandAcceptance:
            self.windows.append(command)
            return RemoteCommandAcceptance("china-window-command")

        async def send_vehicle_control_command(
            self,
            command: ChinaVehicleControlCommand,
        ) -> RemoteCommandAcceptance:
            self.controls.append(command)
            return RemoteCommandAcceptance("china-control-command")

        async def get_remote_command_results(
            self,
            identifier: VehicleIdentifier,
            command_id: str,
        ) -> tuple[()]:
            del identifier, command_id
            return ()

        async def aclose(self) -> None:
            self.authenticated = False
            self.closed = True

    client = ChinaReadClient()

    def create_china_client(*args: object, **kwargs: object) -> ChinaReadClient:
        assert kwargs["authenticated_state"] == state
        return client

    monkeypatch.setattr(cloud_runtime, "ChinaClient", create_china_client)
    runtime = GwmCloudClient.from_entry_data(
        cloud_entry_data(credentials),
        cloud_unique_id(credentials),
        bootstrap,
        climate_commands_enabled=True,
        lock_window_commands_enabled=True,
        charging_control_enabled=True,
    )

    result = await runtime.async_get_vehicle_data()
    snapshots = result["vehicles"]
    assert isinstance(snapshots, list)
    assert snapshots[0]["capabilities"] == {
        "remote_commands": True,
        "charging_control": True,
        "climate_commands": True,
        "lock_window_commands": True,
        "china_vehicle_commands": True,
        "front_defroster_commands": False,
        "cabin_clean_commands": False,
    }
    assert snapshots[1]["capabilities"] == {
        "beantech_charging_commands": True,
        "remote_commands": True,
        "charging_control": False,
        "climate_commands": True,
        "lock_window_commands": True,
        "china_vehicle_commands": True,
        "front_defroster_commands": False,
        "cabin_clean_commands": False,
    }

    assert snapshots[2]["platform"] == "gtsp"
    assert all(value is False for value in snapshots[2]["capabilities"].values())

    context = await runtime.async_get_climate_context(
        navinfo.identifier,
        include_status=False,
    )
    assert context.basics.climate == CloudClimateConfiguration("22", "900")
    await runtime.async_update_climate_defaults(
        navinfo.identifier,
        temperature=25,
        operation_time_minutes=20,
    )
    updated = await runtime.async_get_climate_context(
        navinfo.identifier,
        include_status=False,
    )
    assert updated.basics.climate == CloudClimateConfiguration("25", "1200")

    climate = ClimateCommand(navinfo.identifier, "auto", 25, 20, False)
    lock = DoorLockCommand(beantech.identifier, True)
    windows = CloseWindowsCommand(beantech.identifier)
    control = ChinaVehicleControlCommand(beantech.identifier, "horn")
    charging = ChargingPlanCommand(navinfo.identifier, False)
    await runtime.async_send_climate_command(climate)
    await runtime.async_send_lock_command(lock)
    await runtime.async_send_close_windows_command(windows)
    await runtime.async_send_vehicle_control_command(control)
    await runtime.async_set_charging_plan(charging)

    assert client.climate == [climate]
    assert client.locks == [lock]
    assert client.windows == [windows]
    assert client.controls == [control]
    assert client.charging == [charging]
    bean_context = await runtime.async_get_climate_context(
        beantech.identifier, include_status=False,
    )
    assert bean_context.basics.climate == CloudClimateConfiguration("22", "900")
    await runtime.aclose()
    assert client.closed


@pytest.mark.asyncio
@pytest.mark.parametrize("region,action", [
    *[("cn", action) for action in (None, "horn", "flash_lights", "horn_and_lights", "climate", "comfort_mode", "comfort_off", "cabin_clean")],
    *[(region, action) for region in ("eu", "aus", "rus") for action in (None, "horn")],
])
async def test_horn_result_routing_keyword_stays_inside_china(region: str, action: str | None) -> None:
    client = SimpleNamespace(get_remote_command_results=AsyncMock(return_value=()))
    runtime = GwmCloudClient(region, client)
    identifier = VehicleIdentifier("LGWTEST0000000001")
    assert await runtime.async_get_remote_command_results(identifier, "command-id", control_action=action) == ()  # type: ignore[arg-type]
    if region == "cn" and action is not None:
        client.get_remote_command_results.assert_awaited_once_with(identifier, "command-id", control_action=action)
    else:
        client.get_remote_command_results.assert_awaited_once_with(identifier, "command-id")


@pytest.mark.asyncio
@pytest.mark.parametrize("region", ["cn", "eu", "aus", "rus"])
@pytest.mark.parametrize("method,client_method,kwargs,result", [
    ("async_get_bean_tech_comfort_modes", "get_bean_tech_comfort_modes", {}, ({"modeId": "123", "type": "1", "commonUseMode": 1},)),
    ("async_set_bean_tech_comfort_mode", "set_bean_tech_comfort_mode", {"mode_type": "warm"}, "provider-mode-id"),
    ("async_set_bean_tech_cabin_clean_appointment", "set_bean_tech_cabin_clean_appointment", {"time_ms": 1788375600000}, None),
    ("async_get_bean_tech_cabin_clean_appointment", "get_bean_tech_cabin_clean_appointment", {}, 1788375600000),
])
async def test_beantech_runtime_adapters_are_china_only_and_preserve_values(region, method, client_method, kwargs, result):
    call = AsyncMock(return_value=result)
    client = SimpleNamespace(**{client_method: call})
    runtime = GwmCloudClient(region, client)
    identifier = VehicleIdentifier("LGWTEST0000000003")
    if region == "cn":
        assert await getattr(runtime, method)(identifier, **kwargs) == result
        call.assert_awaited_once_with(identifier, **kwargs)
    else:
        with pytest.raises(GwmRoutePolicyError):
            await getattr(runtime, method)(identifier, **kwargs)
        call.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("region,platform", [("cn", "beantech"), ("cn", "navinfo"), ("cn", None), ("eu", "beantech"), ("aus", "beantech"), ("rus", "beantech")])
@pytest.mark.parametrize("method,kwargs,result", [
    ("get_bean_tech_charge_setting", {}, {"chargingMode": 0, "chargeStrategy": 5, "chargeSetParam": {}}),
    ("set_bean_tech_charging_mode", {"enable": True}, "seq-mode"),
    ("get_bean_tech_switch_status", {}, {"activeKeepWarm": None, "insertGunKeepWarm": True}),
    ("get_bean_tech_battery_heating_appointment", {}, None),
    ("set_bean_tech_battery_heating_appointment", {"enable": True, "use_car_time_ms": 1789200000000}, "seq-appointment"),
    ("set_bean_tech_charge_soc", {"percent": 80}, "seq-soc"),
    ("set_bean_tech_charge_window", {"start_time": None, "end_time": "07:07"}, "seq-window"),
])
async def test_charging_runtime_adapters_require_discovered_beantech_vehicle(region, platform, method, kwargs, result):
    call = AsyncMock(return_value=result)
    runtime = GwmCloudClient(region, SimpleNamespace(**{method: call}))
    identifier = VehicleIdentifier("LGWTEST0000000003")
    if platform is not None:
        runtime._vehicles[identifier.value] = ChinaVehicle(identifier=identifier, platform=platform)
    if (region, platform) == ("cn", "beantech"):
        assert await getattr(runtime, "async_" + method)(identifier, **kwargs) == result
        call.assert_awaited_once_with(identifier, **kwargs)
    else:
        with pytest.raises(GwmRoutePolicyError):
            await getattr(runtime, "async_" + method)(identifier, **kwargs)
        call.assert_not_awaited()
    with pytest.raises(GwmConfigurationError):
        await getattr(runtime, "async_" + method)(identifier.value, **kwargs)
