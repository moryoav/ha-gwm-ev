"""Cloud command orchestration, journal recovery, timeout, and isolation tests."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

pytest.importorskip("homeassistant")

from homeassistant.core import HomeAssistant

from custom_components.gwm_ora.cloud_auth import (
    GwmCloudCredentials,
    cloud_entry_data,
    cloud_unique_id,
)
from custom_components.gwm_ora.cloud_commands import GwmCommandApi
from custom_components.gwm_ora.cloud_runtime import GwmClimateContext
from custom_components.gwm_ora.cloud_storage import cloud_state_store
from custom_components.gwm_ora.errors import GwmCommandError, GwmCommandForbidden
from custom_components.gwm_ora.gwm_client import (
    AnzAuthState,
    ChargingPlanCommand,
    ChargingPlanInfo,
    ChargingPlanItem,
    ChinaAuthState,
    ChinaCredentials,
    ChinaVehicleControlCommand,
    CloudClimateConfiguration,
    CloudStatusItem,
    CloudVehicle,
    CloudVehicleBasics,
    CloudVehicleStatus,
    EuAuthState,
    EuIssuedIdentity,
    GwmApiError,
    RemoteCommandAcceptance,
    RemoteCommandResultItem,
    RussiaAuthState,
    VehicleIdentifier,
)
from custom_components.gwm_ora.gwm_client.commands import BEANTECH_BATTERY_HEAT_ACTIONS, BEANTECH_COMFORT_ACTIONS

_NOW = datetime(2026, 8, 28, 18, 0, tzinfo=UTC)
_VIN = "LGWEEUA50PK000001"
_DEVICE_ID = "0123456789abcdef0123456789abcdef"


class _Clock:
    def __init__(self) -> None:
        self.value = _NOW

    def __call__(self) -> datetime:
        return self.value


class _Cloud:
    region = "eu"

    def __init__(self, *, currently_on: bool = True) -> None:
        self.currently_on = currently_on
        self.updated: list[tuple[int, int]] = []
        self.sent = []
        self.lock_sent = []
        self.windows_sent = []
        self.front_defroster_sent = []
        self.cabin_clean_sent = []
        self.vehicle_controls_sent: list[ChinaVehicleControlCommand] = []
        self.charging_sent: list[ChargingPlanCommand] = []
        self.charging_info = ChargingPlanInfo()
        self.charging_error: BaseException | None = None
        self.poll_results: list[tuple[RemoteCommandResultItem, ...]] = []
        self.send_error: BaseException | None = None
        self.poll_actions: list[str | None] = []

    async def async_get_climate_context(
        self,
        identifier: VehicleIdentifier,
        *,
        include_status: bool,
    ) -> GwmClimateContext:
        status = (
            CloudVehicleStatus(
                items=(CloudStatusItem("2202001", "1" if self.currently_on else "0"),)
            )
            if include_status
            else None
        )
        return GwmClimateContext(
            vehicle=CloudVehicle(identifier),
            basics=CloudVehicleBasics(CloudClimateConfiguration("22", "900")),
            status=status,
        )

    async def async_update_climate_defaults(
        self,
        identifier: VehicleIdentifier,
        *,
        temperature: int,
        operation_time_minutes: int,
    ) -> None:
        assert identifier.value == _VIN
        self.updated.append((temperature, operation_time_minutes))

    async def async_send_climate_command(
        self,
        command: object,
        *,
        security_password_hash: str | None = None,
    ) -> RemoteCommandAcceptance:
        if self.send_error is not None:
            raise self.send_error
        if self.region == "cn":
            assert security_password_hash is None
        else:
            assert security_password_hash is not None
            assert len(security_password_hash) == 32
        self.sent.append(command)
        return RemoteCommandAcceptance("provider-command-1")

    async def async_get_remote_command_results(
        self,
        identifier: VehicleIdentifier,
        command_id: str,
        *,
        control_action: str | None = None,
    ) -> tuple[RemoteCommandResultItem, ...]:
        assert identifier.value == _VIN
        assert command_id.startswith("provider-command-")
        assert control_action is None or self.region == "cn"
        self.poll_actions.append(control_action)
        return self.poll_results.pop(0) if self.poll_results else ()

    async def async_send_lock_command(
        self,
        command: object,
        *,
        security_password_hash: str | None = None,
    ) -> RemoteCommandAcceptance:
        if self.send_error is not None:
            raise self.send_error
        if self.region == "cn":
            assert security_password_hash is None
        else:
            assert security_password_hash is not None
            assert len(security_password_hash) == 32
        self.lock_sent.append(command)
        return RemoteCommandAcceptance("provider-command-lock")

    async def async_send_close_windows_command(
        self,
        command: object,
        *,
        security_password_hash: str | None = None,
    ) -> RemoteCommandAcceptance:
        if self.send_error is not None:
            raise self.send_error
        if self.region == "cn":
            assert security_password_hash is None
        else:
            assert security_password_hash is not None
            assert len(security_password_hash) == 32
        self.windows_sent.append(command)
        return RemoteCommandAcceptance("provider-command-windows")

    async def async_send_front_defroster_command(
        self,
        command: object,
        *,
        security_password_hash: str | None = None,
    ) -> RemoteCommandAcceptance:
        if self.send_error is not None:
            raise self.send_error
        assert self.region != "cn"
        assert security_password_hash is not None
        assert len(security_password_hash) == 32
        self.front_defroster_sent.append(command)
        return RemoteCommandAcceptance("provider-command-defrost")

    async def async_send_cabin_clean_command(
        self,
        command: object,
        *,
        security_password_hash: str | None = None,
    ) -> RemoteCommandAcceptance:
        if self.send_error is not None:
            raise self.send_error
        assert self.region != "cn"
        assert security_password_hash is not None
        assert len(security_password_hash) == 32
        self.cabin_clean_sent.append(command)
        return RemoteCommandAcceptance("provider-command-cabin-clean")

    async def async_send_vehicle_control_command(
        self,
        command: ChinaVehicleControlCommand,
    ) -> RemoteCommandAcceptance:
        if self.send_error is not None:
            raise self.send_error
        self.vehicle_controls_sent.append(command)
        return RemoteCommandAcceptance("provider-command-control")

    async def async_get_vehicle_data(self) -> dict[str, object]:
        return {"region": self.region, "vehicles": []}

    async def async_get_charging_plan(
        self,
        identifier: VehicleIdentifier,
    ) -> ChargingPlanInfo:
        assert identifier.value == _VIN
        if self.charging_error is not None:
            raise self.charging_error
        return self.charging_info

    async def async_set_charging_plan(self, command: ChargingPlanCommand) -> None:
        if self.charging_error is not None:
            raise self.charging_error
        self.charging_sent.append(command)


def _credentials(region: str = "eu") -> GwmCloudCredentials:
    country = {"eu": "DE", "aus": "AU", "rus": "RU"}[region]
    return GwmCloudCredentials(
        region,
        country,
        "private-account",
        "private-password",
        _DEVICE_ID,
    )


def _state(credentials: GwmCloudCredentials) -> Any:
    client_credentials = credentials.client_credentials()
    if credentials.region == "eu":
        return replace(
            EuAuthState.for_credentials(client_credentials),  # type: ignore[arg-type]
            access_token="private-access",
            refresh_token="private-refresh",
            gw_id="private-gw",
            bean_id="private-bean",
            issued_identity=EuIssuedIdentity(
                certificate=base64.b64encode(b"synthetic-certificate").decode(),
                private_key=base64.b64encode(b"synthetic-private-key").decode(),
            ),
        )
    if credentials.region == "aus":
        return replace(
            AnzAuthState.for_credentials(client_credentials),  # type: ignore[arg-type]
            access_token="private-access",
            refresh_token="private-refresh",
        )
    return replace(
        RussiaAuthState.for_credentials(client_credentials),  # type: ignore[arg-type]
        access_token="private-access",
        refresh_token="private-refresh",
        gw_id="private-gw",
        bean_id="private-bean",
    )


async def _api(
    tmp_path: Path,
    cloud: _Cloud,
    clock: _Clock,
    *,
    enabled: bool = True,
    charging_enabled: bool = False,
    region: str = "eu",
) -> tuple[GwmCommandApi, Any, GwmCloudCredentials]:
    credentials = _credentials(region)
    cloud.region = region
    hass = HomeAssistant(str(tmp_path))
    store = cloud_state_store(hass, cloud_unique_id(credentials))
    await store.async_save_auth_state(credentials, _state(credentials))
    api = GwmCommandApi(
        cloud,  # type: ignore[arg-type]
        store,
        credentials,
        enabled=enabled,
        charging_enabled=charging_enabled,
        security_pin="1234" if enabled else None,
        clock=clock,
    )
    return api, store, credentials


async def _china_api(
    tmp_path: Path,
    cloud: _Cloud,
    clock: _Clock,
    *,
    enabled: bool = True,
    charging_enabled: bool = False,
) -> tuple[GwmCommandApi, Any, GwmCloudCredentials]:
    credentials = GwmCloudCredentials(
        "cn",
        "CN",
        "13800138000",
        None,
        _DEVICE_ID,
    )
    hass = HomeAssistant(str(tmp_path))
    store = cloud_state_store(hass, cloud_unique_id(credentials))
    await store.async_save_auth_state(
        credentials,
        ChinaAuthState.for_credentials(
            ChinaCredentials(credentials.account, credentials.device_id)
        ),
    )
    cloud.region = "cn"
    api = GwmCommandApi(
        cloud,  # type: ignore[arg-type]
        store,
        credentials,
        enabled=enabled,
        charging_enabled=charging_enabled,
        security_pin=None,
        clock=clock,
    )
    return api, store, credentials


@pytest.mark.asyncio
async def test_acceptance_is_journaled_before_polling_and_reaches_terminal_result(
    tmp_path: Path,
) -> None:
    cloud = _Cloud()
    cloud.poll_results = [
        (RemoteCommandResultItem("provider-command-1", "0x04", "2000", "Waiting"),),
        (RemoteCommandResultItem("provider-command-1", "0x04", "0", "Success"),),
    ]
    clock = _Clock()
    api, store, credentials = await _api(tmp_path, cloud, clock)

    accepted = await api.async_set_climate(_VIN, mode="auto", temperature=21)
    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert accepted["state"] == "in_progress"
    assert len(journal) == 1
    assert journal[0].cloud_command_id == "provider-command-1"
    assert journal[0].state == "accepted"
    assert cloud.updated == [(21, 15)]
    assert len(cloud.sent) == 1

    pending = await api.async_get_command(str(accepted["id"]))
    assert pending["state"] == "in_progress"
    assert (await store.async_get_command_journal(cloud_entry_data(credentials)))[
        0
    ].state == "polling"
    completed = await api.async_get_command(str(accepted["id"]))
    assert completed["state"] == "completed"
    assert "Success [0]" in str(completed["status"])
    assert (await store.async_get_command_journal(cloud_entry_data(credentials)))[
        0
    ].state == "completed"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("replies", "counts", "state"),
    [
        ([("provider-command-1", "1014")], (1, 0, 0), "failed"),
        ([("other", "1014")], (0, 0, 1), "in_progress"),
        ([(None, "1014")], (0, 1, 0), "failed"),
        ([("", "1014")], (0, 1, 0), "failed"),
        ([("other", "1014"), ("PROVIDER-COMMAND-1", "0")], (1, 0, 1), "completed"),
        ([("other", "0"), ("provider-command-1", "1014")], (1, 0, 1), "failed"),
        ([("other", "1014"), (None, "0")], (0, 1, 1), "in_progress"),
        ([(None, "0"), ("other", "1014")], (0, 1, 1), "in_progress"),
        ([], (0, 0, 0), "in_progress"),
    ],
)
async def test_anz_ac_result_diagnostics(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    replies: list[tuple[str | None, str]],
    counts: tuple[int, int, int],
    state: str,
) -> None:
    """Report counts without allowing an unrelated ID to settle an A/C command."""
    cloud = _Cloud()
    cloud.poll_results = [
        tuple(RemoteCommandResultItem(key, "0x04", code, "private-message") for key, code in replies)
    ]
    api, _, _ = await _api(tmp_path, cloud, _Clock(), region="aus")
    accepted = await api.async_set_climate(_VIN, mode="off")
    with caplog.at_level("DEBUG", logger="custom_components.gwm_ora.cloud_commands"):
        result = await api.async_get_command(str(accepted["id"]))
    assert result["state"] == state
    assert len(cloud.sent) == len(cloud.poll_actions) == 1
    if state == "failed":
        assert "[1014]" in result["status"]
    matched, missing, different = counts
    assert [m for m in caplog.messages if m.startswith("ANZ command result")] == [
        f"ANZ command result candidates={len(replies)} matching_id={matched} "
        f"missing_id={missing} different_id={different}"
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(("region", "level"), [("aus", "INFO"), ("eu", "DEBUG")])
async def test_anz_result_counts_require_anz_debug_logging(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, region: str, level: str,
) -> None:
    cloud = _Cloud()
    cloud.poll_results = [(RemoteCommandResultItem("other", "0x04", "1014", "private-message"),)]
    api, _, _ = await _api(tmp_path, cloud, _Clock(), region=region)
    accepted = await api.async_set_climate(_VIN, mode="off")
    with caplog.at_level(level, logger="custom_components.gwm_ora.cloud_commands"):
        result = await api.async_get_command(str(accepted["id"]))
    assert result["state"] == ("in_progress" if region == "aus" else "failed")
    assert "command result candidates=" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stale", "current", "expected"),
    [("1014", "0", "completed"), ("0", "1014", "failed")],
)
async def test_anz_ac_stop_waits_for_its_own_result(
    tmp_path: Path, stale: str, current: str, expected: str,
) -> None:
    cloud = _Cloud()
    cloud.poll_results = [
        (RemoteCommandResultItem("previous", "0x04", stale),),
        (RemoteCommandResultItem("provider-command-1", "0x04", current),),
    ]
    api, _, _ = await _api(tmp_path, cloud, _Clock(), region="aus")
    accepted = await api.async_set_climate(_VIN, mode="off")
    command_id = str(accepted["id"])

    assert (await api.async_get_command(command_id))["state"] == "in_progress"
    result = await api.async_get_command(command_id)
    assert result["state"] == expected
    assert f"[{current}]" in result["status"]
    assert len(cloud.sent) == 1
    assert len(cloud.poll_actions) == 2


@pytest.mark.asyncio
async def test_anz_ac_mismatched_result_does_not_extend_deadline(tmp_path: Path) -> None:
    clock = _Clock()
    cloud = _Cloud()
    cloud.poll_results = [(RemoteCommandResultItem("previous", "0x04", "0"),)]
    api, _, _ = await _api(tmp_path, cloud, clock, region="aus")
    accepted = await api.async_set_climate(_VIN, mode="auto")
    command_id = str(accepted["id"])

    clock.value += timedelta(seconds=85)
    assert (await api.async_get_command(command_id))["state"] == "in_progress"
    clock.value += timedelta(seconds=5)
    assert (await api.async_get_command(command_id))["state"] == "timeout"
    assert len(cloud.sent) == len(cloud.poll_actions) == 1


@pytest.mark.asyncio
async def test_timeout_is_persisted_without_an_extra_poll(tmp_path: Path) -> None:
    cloud = _Cloud()
    clock = _Clock()
    api, store, credentials = await _api(tmp_path, cloud, clock)
    accepted = await api.async_set_climate(_VIN, mode="auto")
    clock.value += timedelta(seconds=91)

    timed_out = await api.async_get_command(str(accepted["id"]))
    assert timed_out["state"] == "timeout"
    assert cloud.poll_results == []
    assert (await store.async_get_command_journal(cloud_entry_data(credentials)))[
        0
    ].state == "failed"


@pytest.mark.asyncio
async def test_rejection_and_disabled_mode_never_create_a_journal_entry(
    tmp_path: Path,
) -> None:
    cloud = _Cloud()
    cloud.send_error = GwmApiError(operation="send_climate_command", api_code="607777")
    clock = _Clock()
    api, store, credentials = await _api(tmp_path, cloud, clock)
    with pytest.raises(GwmApiError):
        await api.async_set_climate(_VIN, mode="auto")
    assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()

    disabled, _store, _credentials_value = await _api(
        tmp_path / "disabled", _Cloud(), clock, enabled=False
    )
    with pytest.raises(GwmCommandForbidden):
        await disabled.async_set_climate(_VIN, mode="auto")


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy_mode", ["cool", "heat"])
@pytest.mark.parametrize("region", ["eu", "aus", "rus", "cn"])
async def test_legacy_climate_modes_are_rejected_before_write(
    tmp_path: Path,
    legacy_mode: str,
    region: str,
) -> None:
    cloud = _Cloud()
    clock = _Clock()
    if region == "cn":
        api, store, credentials = await _china_api(tmp_path, cloud, clock)
    else:
        api, store, credentials = await _api(tmp_path, cloud, clock, region=region)

    with pytest.raises(GwmCommandError, match="'auto' or 'off'"):
        await api.async_set_climate(_VIN, mode=legacy_mode)

    assert cloud.updated == []
    assert cloud.sent == []
    assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()


@pytest.mark.asyncio
async def test_runtime_only_and_temperature_while_off_save_without_command(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud(currently_on=False)
    api, _store, _credentials_value = await _api(tmp_path, cloud, clock)

    runtime = await api.async_set_climate(_VIN, operation_time_minutes=20)
    temperature = await api.async_set_climate(_VIN, temperature=24)
    assert runtime["state"] == "completed"
    assert temperature["state"] == "completed"
    assert cloud.updated == [(22, 20), (24, 20)]
    assert cloud.sent == []


@pytest.mark.asyncio
async def test_temperature_change_while_active_uses_auto_mode(tmp_path: Path) -> None:
    clock = _Clock()
    cloud = _Cloud(currently_on=True)
    api, _store, _credentials_value = await _api(tmp_path, cloud, clock)

    accepted = await api.async_set_climate(_VIN, temperature=24)

    assert accepted["state"] == "in_progress"
    assert len(cloud.sent) == 1
    assert cloud.sent[0].mode == "auto"


@pytest.mark.asyncio
async def test_saved_runtime_is_used_by_immediate_climate_start(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud(currently_on=False)
    api, _store, _credentials_value = await _api(tmp_path, cloud, clock)

    saved = await api.async_set_climate(_VIN, operation_time_minutes=5)
    started = await api.async_set_climate(_VIN, mode="auto")

    assert saved["state"] == "completed"
    assert started["state"] == "in_progress"
    assert cloud.updated == [(22, 5), (22, 5)]
    assert len(cloud.sent) == 1
    assert cloud.sent[0].operation_time_minutes == 5
    assert api.climate_operation_time_minutes(_VIN) == 5


@pytest.mark.asyncio
async def test_lock_window_validation_rejection_and_disabled_mode_are_fail_closed(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    api, store, credentials = await _api(tmp_path, cloud, clock)

    with pytest.raises(GwmCommandError, match="action must be"):
        await api.async_lock(_VIN, "open")
    with pytest.raises(GwmCommandError, match="valid vehicle"):
        await api.async_close_windows(" ")
    assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()
    assert cloud.lock_sent == cloud.windows_sent == []

    cloud.send_error = GwmApiError(operation="send_lock_command", api_code="607777")
    with pytest.raises(GwmApiError):
        await api.async_lock(_VIN, "unlock")
    assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()

    disabled, _store, _credentials_value = await _api(
        tmp_path / "disabled-lock",
        _Cloud(),
        clock,
        enabled=False,
    )
    with pytest.raises(GwmCommandForbidden):
        await disabled.async_close_windows(_VIN)


@pytest.mark.asyncio
async def test_charging_plan_write_read_and_clear_persist_exact_ownership(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    start = int(_NOW.timestamp() * 1000)
    end = start + 60 * 60 * 1000
    cloud.charging_info = ChargingPlanInfo(
        (ChargingPlanItem(42, "0", start, end, ""),)
    )
    api, store, credentials = await _api(
        tmp_path,
        cloud,
        clock,
        charging_enabled=True,
    )

    assert await api.async_set_charging_plan(
        _VIN,
        enable=True,
        start_time=start,
        end_time=end,
        plan_type=0,
    ) == {}
    owned = await store.async_get_owned_charging_plans(cloud_entry_data(credentials))
    assert len(owned) == 1
    assert owned[0].plan_id == 42
    assert owned[0].start_time_ms == start
    assert (await api.async_get_charging_plan(_VIN))["charge_plan_list"][0][
        "plan_id"
    ] == 42

    assert await api.async_set_charging_plan(_VIN, enable=False) == {}
    assert len(cloud.charging_sent) == 2
    assert cloud.charging_sent[1] == ChargingPlanCommand(
        VehicleIdentifier(_VIN),
        False,
    )
    assert await store.async_get_owned_charging_plans(
        cloud_entry_data(credentials)
    ) == ()


@pytest.mark.asyncio
async def test_charging_opt_out_clears_exact_match_but_preserves_app_replacement(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    start = int(_NOW.timestamp() * 1000)
    end = start + 60 * 60 * 1000
    cloud.charging_info = ChargingPlanInfo(
        (ChargingPlanItem(42, "0", start, end, ""),)
    )
    enabled, store, credentials = await _api(
        tmp_path,
        cloud,
        clock,
        charging_enabled=True,
    )
    await enabled.async_set_charging_plan(
        _VIN,
        enable=True,
        start_time=start,
        end_time=end,
    )
    disabled = GwmCommandApi(
        cloud,  # type: ignore[arg-type]
        store,
        credentials,
        enabled=False,
        charging_enabled=False,
        security_pin=None,
        clock=clock,
    )

    await disabled.async_cleanup_owned_charging_plans(cloud_entry_data(credentials))
    assert [command.enable for command in cloud.charging_sent] == [True, False]
    assert await store.async_get_owned_charging_plans(
        cloud_entry_data(credentials)
    ) == ()

    cloud.charging_info = ChargingPlanInfo(
        (ChargingPlanItem(50, "0", start, end, ""),)
    )
    await enabled.async_set_charging_plan(
        _VIN,
        enable=True,
        start_time=start,
        end_time=end,
    )
    cloud.charging_info = ChargingPlanInfo(
        (ChargingPlanItem(99, "0", start + 1000, end + 1000, ""),)
    )
    before = len(cloud.charging_sent)
    await disabled.async_cleanup_owned_charging_plans(cloud_entry_data(credentials))

    assert len(cloud.charging_sent) == before
    assert await store.async_get_owned_charging_plans(
        cloud_entry_data(credentials)
    ) == ()


@pytest.mark.asyncio
async def test_charging_disabled_and_provider_rejection_are_fail_closed(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    disabled, _store, _credentials_value = await _api(tmp_path, cloud, clock)
    with pytest.raises(GwmCommandForbidden):
        await disabled.async_set_charging_plan(_VIN, enable=False)
    assert cloud.charging_sent == []

    enabled, provider_store, provider_credentials = await _api(
        tmp_path / "provider-error",
        cloud,
        clock,
        charging_enabled=True,
    )
    cloud.charging_error = GwmApiError(
        operation="set_charging_plan",
        api_code="607777",
    )
    with pytest.raises(GwmApiError):
        await enabled.async_set_charging_plan(_VIN, enable=False)
    assert cloud.charging_sent == []
    assert await provider_store.async_get_owned_charging_plans(
        cloud_entry_data(provider_credentials)
    ) == ()


@pytest.mark.asyncio
async def test_close_windows_timeout_is_terminal_without_an_extra_poll(
    tmp_path: Path,
) -> None:
    cloud = _Cloud()
    clock = _Clock()
    api, store, credentials = await _api(tmp_path, cloud, clock)
    accepted = await api.async_close_windows(_VIN)
    clock.value += timedelta(seconds=91)

    timed_out = await api.async_get_command(str(accepted["id"]))

    assert timed_out["state"] == "timeout"
    assert cloud.poll_results == []
    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert journal[0].state == "failed"


@pytest.mark.asyncio
async def test_china_vehicle_control_is_no_pin_journaled_and_restart_safe(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    first_cloud = _Cloud()
    first, store, credentials = await _china_api(tmp_path, first_cloud, clock)

    accepted = await first.async_vehicle_control(
        _VIN,
        "remote_start",
        run_time_minutes=20,
    )
    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert accepted["state"] == "in_progress"
    assert len(first_cloud.vehicle_controls_sent) == 1
    assert first_cloud.vehicle_controls_sent[0].run_time_minutes == 20
    assert journal[0].command_name == "Remote start"
    assert journal[0].cloud_command_id == "provider-command-control"

    second_cloud = _Cloud()
    second_cloud.region = "cn"
    second_cloud.poll_results = [
        (
            RemoteCommandResultItem(
                "provider-command-control",
                None,
                "0",
                "Success",
            ),
        )
    ]
    second = GwmCommandApi(
        second_cloud,  # type: ignore[arg-type]
        store,
        credentials,
        enabled=True,
        security_pin=None,
        clock=clock,
    )
    restored = await second.async_restore(cloud_entry_data(credentials))
    assert restored[0]["id"] == accepted["id"]
    assert second_cloud.vehicle_controls_sent == []
    completed = await second.async_get_command(str(accepted["id"]))
    assert completed["state"] == "completed"
    assert second_cloud.vehicle_controls_sent == []


@pytest.mark.asyncio
async def test_china_vehicle_control_validation_rejection_and_region_gate_are_local(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    api, store, credentials = await _china_api(tmp_path, cloud, clock)

    with pytest.raises(GwmCommandError, match="Unsupported China vehicle control"):
        await api.async_vehicle_control(_VIN, "tailgate_open", run_time_minutes=15)
    assert cloud.vehicle_controls_sent == []
    assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()

    cloud.send_error = GwmApiError(
        operation="send_vehicle_control_command",
        api_code="607777",
    )
    with pytest.raises(GwmApiError):
        await api.async_vehicle_control(_VIN, "horn")
    assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()

    overseas, _overseas_store, _overseas_credentials = await _api(
        tmp_path / "overseas-control",
        _Cloud(),
        clock,
    )
    with pytest.raises(GwmCommandForbidden, match="only for mainland China"):
        await overseas.async_vehicle_control(_VIN, "horn")


@pytest.mark.asyncio
@pytest.mark.parametrize("region", ["eu", "aus", "rus"])
async def test_overseas_write_lifecycle_matrix_resumes_every_family_without_resend(
    tmp_path: Path,
    region: str,
) -> None:
    clock = _Clock()
    first_cloud = _Cloud()
    first, store, credentials = await _api(
        tmp_path,
        first_cloud,
        clock,
        region=region,
    )

    accepted = (
        await first.async_set_climate(_VIN, mode="auto"),
        await first.async_lock(_VIN, "lock"),
        await first.async_close_windows(_VIN),
        await first.async_set_front_defroster(_VIN, enabled=True),
        await first.async_start_cabin_clean(_VIN),
    )
    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert [item.command_name for item in journal] == [
        "A/C", "Door lock", "Window close", "Front defroster", "Air circulation",
    ]
    assert [len(sent) for sent in (
        first_cloud.sent, first_cloud.lock_sent, first_cloud.windows_sent,
        first_cloud.front_defroster_sent, first_cloud.cabin_clean_sent,
    )] == [1, 1, 1, 1, 1]

    second_cloud = _Cloud()
    second_cloud.region = region
    command_contracts = (
        ("provider-command-1", "0x04"),
        ("provider-command-lock", "0x05"),
        ("provider-command-windows", "0x08"),
        ("provider-command-defrost", "0x0B"),
        ("provider-command-cabin-clean", "0x11"),
    )
    second_cloud.poll_results = [
        (
            RemoteCommandResultItem("stale-command", "0xff", "9", "Wrong command"),
            RemoteCommandResultItem(
                None if region == "rus" else command_id,
                remote_type,
                "6",
                "Success",
            ),
        )
        for command_id, remote_type in command_contracts
    ]
    second = GwmCommandApi(
        second_cloud,  # type: ignore[arg-type]
        store,
        credentials,
        enabled=True,
        security_pin="1234",
        clock=clock,
    )

    restored = await second.async_restore(cloud_entry_data(credentials))
    assert {item["id"] for item in restored} == {item["id"] for item in accepted}
    assert second_cloud.sent == []
    assert second_cloud.lock_sent == []
    assert second_cloud.windows_sent == []
    assert second_cloud.front_defroster_sent == []
    assert second_cloud.cabin_clean_sent == []

    for item in accepted:
        assert (await second.async_get_command(str(item["id"])))["state"] == "completed"

    assert second_cloud.sent == []
    assert second_cloud.lock_sent == []
    assert second_cloud.windows_sent == []
    assert second_cloud.front_defroster_sent == []
    assert second_cloud.cabin_clean_sent == []
    assert {
        entry.state
        for entry in await store.async_get_command_journal(
            cloud_entry_data(credentials)
        )
    } == {"completed"}


@pytest.mark.asyncio
async def test_china_no_pin_lifecycle_journals_auto_lock_window_and_extended_controls(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    first_cloud = _Cloud()
    first, store, credentials = await _china_api(tmp_path, first_cloud, clock)

    accepted = (
        await first.async_set_climate(_VIN, mode="auto", temperature=26),
        await first.async_lock(_VIN, "unlock"),
        await first.async_close_windows(_VIN),
        await first.async_vehicle_control(_VIN, "sunroof_close"),
    )
    assert [
        entry.command_name
        for entry in await store.async_get_command_journal(
            cloud_entry_data(credentials)
        )
    ] == [
        "A/C",
        "Door unlock",
        "Window close",
        "Sunroof close",
    ]

    second_cloud = _Cloud()
    second_cloud.region = "cn"
    command_ids = (
        "provider-command-1",
        "provider-command-lock",
        "provider-command-windows",
        "provider-command-control",
    )
    second_cloud.poll_results = [
        (RemoteCommandResultItem(command_id, None, "0", "Success"),)
        for command_id in command_ids
    ]
    second = GwmCommandApi(
        second_cloud,  # type: ignore[arg-type]
        store,
        credentials,
        enabled=True,
        security_pin=None,
        clock=clock,
    )

    restored = await second.async_restore(cloud_entry_data(credentials))
    assert {item["id"] for item in restored} == {item["id"] for item in accepted}
    for item in accepted:
        assert (await second.async_get_command(str(item["id"])))["state"] == "completed"
    assert second_cloud.sent == []
    assert second_cloud.lock_sent == []
    assert second_cloud.windows_sent == []
    assert second_cloud.vehicle_controls_sent == []


@pytest.mark.asyncio
async def test_china_climate_uses_captured_temperature_range(tmp_path: Path) -> None:
    clock = _Clock()
    cloud = _Cloud(currently_on=False)
    api, _store, _credentials_value = await _china_api(tmp_path, cloud, clock)

    for temperature in (16, 32):
        with pytest.raises(GwmCommandError, match="from 17 to 31"):
            await api.async_set_climate(_VIN, temperature=temperature)

    saved = await api.async_set_climate(_VIN, temperature=17)
    assert saved["state"] == "completed"
    assert cloud.updated == [(17, 15)]


@pytest.mark.asyncio
async def test_command_context_region_mismatch_fails_before_any_write(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    _api_value, store, credentials = await _api(tmp_path, cloud, clock)
    cloud.region = "aus"

    with pytest.raises(ValueError, match="gwm_command_api_invalid"):
        GwmCommandApi(
            cloud,  # type: ignore[arg-type]
            store,
            credentials,
            enabled=True,
            security_pin="1234",
            clock=clock,
        )

    assert cloud.sent == []
    assert cloud.lock_sent == []
    assert cloud.windows_sent == []


@pytest.mark.asyncio
async def test_cancellation_after_provider_acceptance_finishes_recovery_journal(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    api, store, credentials = await _api(tmp_path, cloud, clock)
    original = store.async_record_accepted_command
    started = asyncio.Event()
    release = asyncio.Event()

    async def delayed_record(*args: Any, **kwargs: Any) -> Any:
        started.set()
        await release.wait()
        return await original(*args, **kwargs)

    store.async_record_accepted_command = delayed_record  # type: ignore[method-assign]
    task = asyncio.create_task(api.async_lock(_VIN, "lock"))
    await started.wait()
    task.cancel()
    release.set()

    with pytest.raises(asyncio.CancelledError):
        await task

    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert len(cloud.lock_sent) == 1
    assert len(journal) == 1
    assert journal[0].cloud_command_id == "provider-command-lock"
    assert journal[0].state == "accepted"


@pytest.mark.asyncio
async def test_cancelled_apac_dispatch_persists_accepted_command(tmp_path: Path) -> None:
    """Finish an APAC send and save its real private journal before cancellation."""
    from custom_components.gwm_ora.gwm_client.apac_auth_client import ApacTokens
    from custom_components.gwm_ora.gwm_client.apac_dispatch import mark_apac_dispatch_started
    from custom_components.gwm_ora.gwm_client.apac_state import ApacAuthState

    credentials = GwmCloudCredentials("ap", "PK", "synthetic@example.invalid", "synthetic-password", _DEVICE_ID)
    state = replace(
        ApacAuthState.for_credentials(credentials.client_credentials()),
        tokens=ApacTokens("synthetic-access", "synthetic-refresh", "synthetic-gw", "synthetic-bean"),
        issued_identity=EuIssuedIdentity("c3ludGhldGlj", "c3ludGhldGlj"),
    )
    hass = HomeAssistant(str(tmp_path))
    store = cloud_state_store(hass, cloud_unique_id(credentials))
    await store.async_save_auth_state(credentials, state)
    cloud = _Cloud()
    cloud.region = "ap"
    api = GwmCommandApi(cloud, store, credentials, enabled=False, security_pin=None, clock=_Clock())
    started = asyncio.Event()
    release = asyncio.Event()
    async def send():
        """Mark a dispatched fake write and wait for synthetic provider acceptance."""
        mark_apac_dispatch_started()
        started.set()
        await release.wait()
        return RemoteCommandAcceptance("synthetic-command")
    task = asyncio.create_task(api._async_submit_apac(VehicleIdentifier(_VIN), "A/C", send))
    await started.wait()
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert len(journal) == 1
    assert journal[0].cloud_command_id == "synthetic-command"
    assert journal[0].state == "accepted"


@pytest.mark.asyncio
async def test_cancellation_after_terminal_result_finishes_journal_transition(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    cloud.poll_results = [
        (RemoteCommandResultItem("provider-command-lock", "0x05", "6", "Success"),)
    ]
    api, store, credentials = await _api(tmp_path, cloud, clock)
    accepted = await api.async_lock(_VIN, "lock")
    original = store.async_update_command
    started = asyncio.Event()
    release = asyncio.Event()

    async def delayed_update(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("state") == "completed":
            started.set()
            await release.wait()
        return await original(*args, **kwargs)

    store.async_update_command = delayed_update  # type: ignore[method-assign]
    task = asyncio.create_task(api.async_get_command(str(accepted["id"])))
    await started.wait()
    task.cancel()
    release.set()

    with pytest.raises(asyncio.CancelledError):
        await task

    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert journal[0].state == "completed"
    assert await api.async_restore(cloud_entry_data(credentials)) == ()


@pytest.mark.asyncio
async def test_charging_acceptance_finishes_ownership_save_before_cancellation(
    tmp_path: Path,
) -> None:
    clock = _Clock()
    cloud = _Cloud()
    api, store, credentials = await _api(
        tmp_path,
        cloud,
        clock,
        charging_enabled=True,
    )
    original = store.async_set_owned_charging_plan
    started = asyncio.Event()
    release = asyncio.Event()

    async def delayed_save(*args: Any, **kwargs: Any) -> None:
        started.set()
        await release.wait()
        await original(*args, **kwargs)

    store.async_set_owned_charging_plan = delayed_save  # type: ignore[method-assign]
    start = int(_NOW.timestamp() * 1000)
    task = asyncio.create_task(
        api.async_set_charging_plan(
            _VIN,
            enable=True,
            start_time=start,
            end_time=start + 60 * 60 * 1000,
        )
    )
    await started.wait()
    task.cancel()
    release.set()

    with pytest.raises(asyncio.CancelledError):
        await task

    owned = await store.async_get_owned_charging_plans(cloud_entry_data(credentials))
    assert len(cloud.charging_sent) == 1
    assert len(owned) == 1
    assert owned[0].vehicle_id == _VIN


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["horn", "flash_lights", "horn_and_lights", *sorted(BEANTECH_COMFORT_ACTIONS | BEANTECH_BATTERY_HEAT_ACTIONS)])
@pytest.mark.parametrize("terminal_code,terminal_state", [("0", "completed"), ("7", "failed")])
async def test_china_timely_controls_resume_polling_after_restart_without_resending(
    tmp_path: Path, action: str, terminal_code: str, terminal_state: str,
) -> None:
    clock = _Clock()
    first_cloud = _Cloud()
    first, store, credentials = await _china_api(tmp_path, first_cloud, clock)
    accepted = await first.async_vehicle_control(_VIN, action)
    assert accepted["state"] == "in_progress"
    assert len(first_cloud.vehicle_controls_sent) == 1
    assert first_cloud.vehicle_controls_sent[0].action == action

    cloud = _Cloud()
    cloud.region = "cn"
    cloud.poll_results = [
        (RemoteCommandResultItem("provider-command-control", "remote", "2000", "Pending"),),
        (RemoteCommandResultItem("provider-command-control", "remote", terminal_code, "Vehicle result"),),
    ]
    restored = GwmCommandApi(cloud, store, credentials, enabled=True, security_pin=None, clock=clock)  # type: ignore[arg-type]
    recovery = await restored.async_restore(cloud_entry_data(credentials))
    assert recovery[0]["id"] == accepted["id"]
    assert (await restored.async_get_command(str(accepted["id"])))["state"] == "in_progress"
    assert (await restored.async_get_command(str(accepted["id"])))["state"] == terminal_state
    assert cloud.poll_actions == [action, action]
    assert cloud.vehicle_controls_sent == []
    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert journal[0].state == terminal_state
    # A terminal command is never polled or submitted again.
    await restored.async_get_command(str(accepted["id"]))
    assert cloud.poll_actions == [action, action]


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["horn", "flash_lights", "horn_and_lights", *sorted(BEANTECH_COMFORT_ACTIONS | BEANTECH_BATTERY_HEAT_ACTIONS)])
async def test_china_timely_controls_timeout_without_resending(tmp_path: Path, action: str) -> None:
    cloud = _Cloud()
    clock = _Clock()
    api, _, _ = await _china_api(tmp_path, cloud, clock)
    accepted = await api.async_vehicle_control(_VIN, action)
    assert (await api.async_get_command(str(accepted["id"])))["state"] == "in_progress"
    clock.value += timedelta(seconds=91)
    assert (await api.async_get_command(str(accepted["id"])))["state"] == "timeout"
    assert cloud.poll_actions == [action]
    assert len(cloud.vehicle_controls_sent) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("region", ["eu", "aus", "rus", "cn"])
@pytest.mark.parametrize("action", ["horn", "flash_lights", "horn_and_lights", *sorted(BEANTECH_COMFORT_ACTIONS | BEANTECH_BATTERY_HEAT_ACTIONS)])
async def test_timely_controls_require_china_and_remote_command_opt_in(
    tmp_path: Path, region: str, action: str,
) -> None:
    cloud = _Cloud()
    cloud.region = region
    if region == "cn":
        api, store, credentials = await _china_api(tmp_path, cloud, _Clock(), enabled=False)
    else:
        api, store, credentials = await _api(tmp_path, cloud, _Clock())
    with pytest.raises(GwmCommandForbidden):
        await api.async_vehicle_control(_VIN, action)
    assert cloud.vehicle_controls_sent == []
    assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()


@pytest.mark.asyncio
@pytest.mark.parametrize("family,command_id", [("climate", "provider-command-1"), ("comfort_mode", "provider-command-comfort")])
@pytest.mark.parametrize("outcome", ["completed", "failed", "timeout"])
async def test_beantech_climate_and_dynamic_comfort_resume_after_restart(tmp_path, family, command_id, outcome):
    clock = _Clock()
    cloud = _Cloud()
    async def set_mode(identifier, *, mode_type):
        assert identifier.value == _VIN and mode_type == "warm"
        return command_id
    cloud.async_set_bean_tech_comfort_mode = set_mode
    api, store, credentials = await _china_api(tmp_path, cloud, clock)
    accepted = (
        await api.async_set_climate(_VIN, mode="auto") if family == "climate"
        else await api.async_set_comfort_mode(_VIN, mode_type="warm")
    )
    cloud = _Cloud()
    cloud.region = "cn"
    cloud.poll_results = [
        (RemoteCommandResultItem(command_id, "remote", "2000", "Waiting"),),
        (RemoteCommandResultItem(command_id, "remote", "0" if outcome == "completed" else "7", "Result"),),
    ]
    recovered = GwmCommandApi(cloud, store, credentials, enabled=True, security_pin=None, clock=clock)
    await recovered.async_restore(cloud_entry_data(credentials))
    assert (await recovered.async_get_command(accepted["id"]))["state"] == "in_progress"
    if outcome == "timeout":
        clock.value += timedelta(seconds=91)
    assert (await recovered.async_get_command(accepted["id"]))["state"] == outcome
    assert cloud.poll_actions == [family] * (1 if outcome == "timeout" else 2)
    assert cloud.sent == cloud.vehicle_controls_sent == []
    journal = await store.async_get_command_journal(cloud_entry_data(credentials))
    assert journal[0].cloud_command_id == command_id
    assert journal[0].state == ("failed" if outcome == "timeout" else outcome)


@pytest.mark.asyncio
@pytest.mark.parametrize("region", ["eu", "aus", "rus", "cn"])
@pytest.mark.parametrize("method,kwargs", [
    ("async_set_comfort_mode", {"mode_type": "warm"}),
    ("async_set_cabin_clean_appointment", {"time_ms": 1735689600000}),
    ("async_get_cabin_clean_appointment", {}),
])
async def test_beantech_additional_apis_require_china_and_opt_in(tmp_path, region, method, kwargs):
    cloud = _Cloud()
    if region == "cn":
        api, _, _ = await _china_api(tmp_path, cloud, _Clock(), enabled=False)
    else:
        api, _, _ = await _api(tmp_path, cloud, _Clock(), region=region)
    with pytest.raises(GwmCommandForbidden):
        await getattr(api, method)(_VIN, **kwargs)


@pytest.mark.asyncio
async def test_beantech_appointment_api_maps_the_exact_epoch_value(tmp_path):
    cloud = _Cloud()
    written = []
    async def write(identifier, *, time_ms):
        assert identifier.value == _VIN
        written.append(time_ms)
    async def read(identifier):
        assert identifier.value == _VIN
        return 1788375600000
    cloud.async_set_bean_tech_cabin_clean_appointment = write
    cloud.async_get_bean_tech_cabin_clean_appointment = read
    api, store, credentials = await _china_api(tmp_path, cloud, _Clock())
    await api.async_set_cabin_clean_appointment(_VIN, time_ms=1788375600000)
    assert written == [1788375600000]
    assert await api.async_get_cabin_clean_appointment(_VIN) == 1788375600000
    assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["bad", None, []])
async def test_comfort_mode_api_rejects_invalid_mode_before_cloud_access(tmp_path, mode):
    api, _, _ = await _china_api(tmp_path, _Cloud(), _Clock())
    with pytest.raises(GwmCommandError, match="Unsupported comfort mode"):
        await api.async_set_comfort_mode(_VIN, mode_type=mode)


_BEANTECH_CHARGING_CALLS = [
    ("async_get_charging_mode", "async_get_bean_tech_charge_setting", {}, {"chargingMode": 0, "chargeSetParam": {}}, True),
    ("async_set_charging_mode", "async_set_bean_tech_charging_mode", {"enable": True}, "provider-command-charge", True),
    ("async_set_charge_window", "async_set_bean_tech_charge_window", {"start_time": "23:00", "end_time": None}, "provider-command-charge", True),
    ("async_set_charge_soc", "async_set_bean_tech_charge_soc", {"percent": 60}, "provider-command-charge", True),
    ("async_get_battery_heat_status", "async_get_bean_tech_switch_status", {}, {}, False),
    ("async_get_battery_heating_appointment", "async_get_bean_tech_battery_heating_appointment", {}, None, False),
    ("async_set_battery_heating_appointment", "async_set_bean_tech_battery_heating_appointment", {"enable": True, "use_car_time_ms": 1789200000000}, "provider-command-charge", False),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("region,remote,charging", [
    ("cn", True, True), ("cn", False, True), ("cn", True, False), ("cn", False, False),
    ("eu", True, True), ("aus", True, True), ("rus", True, True),
])
@pytest.mark.parametrize("method,cloud_method,kwargs,result,requires_charging", _BEANTECH_CHARGING_CALLS)
async def test_beantech_charging_api_enforces_region_and_independent_consent(tmp_path, region, remote, charging, method, cloud_method, kwargs, result, requires_charging):
    cloud = _Cloud()
    call = AsyncMock(return_value=result)
    setattr(cloud, cloud_method, call)
    factory = _china_api if region == "cn" else _api
    api, store, credentials = await factory(tmp_path, cloud, _Clock(), enabled=remote, charging_enabled=charging, **({} if region == "cn" else {"region": region}))
    allowed = region == "cn" and (charging if requires_charging else remote)
    if allowed:
        await getattr(api, method)(_VIN, **kwargs)
        call.assert_awaited_once_with(VehicleIdentifier(_VIN), **kwargs)
    else:
        with pytest.raises(GwmCommandForbidden):
            await getattr(api, method)(_VIN, **kwargs)
        call.assert_not_awaited()
        assert await store.async_get_command_journal(cloud_entry_data(credentials)) == ()


@pytest.mark.asyncio
@pytest.mark.parametrize("method,kwargs,action,result_type", [
    ("charging_mode", {"enable": True}, "charging_mode", "charge"),
    ("charge_window", {"end_time": "07:00"}, "charge_window", "charge"),
    ("charge_soc", {"percent": 80}, "charge_soc", "remote"),
    ("battery_heating_appointment", {"enable": False}, "battery_appointment", "remote"),
])
@pytest.mark.parametrize("outcome", ["completed", "failed", "timeout"])
async def test_beantech_charging_recovery_uses_durable_action_and_never_resubmits(tmp_path, method, kwargs, action, result_type, outcome):
    clock = _Clock()
    cloud = _Cloud()
    send = AsyncMock(return_value="provider-command-charge")
    setattr(cloud, "async_set_bean_tech_" + method, send)
    api, store, credentials = await _china_api(tmp_path, cloud, clock, charging_enabled=True)
    accepted = await getattr(api, "async_set_" + method)(_VIN, **kwargs)
    assert accepted["state"] == "in_progress"
    cloud = _Cloud()
    cloud.region = "cn"
    cloud.poll_results = [
        (RemoteCommandResultItem("unrelated", result_type, "0", "Other command"), RemoteCommandResultItem("provider-command-charge", result_type, "2000", "Pending")),
        (RemoteCommandResultItem("provider-command-charge", result_type, "0" if outcome == "completed" else "7", "Result"),),
    ]
    recovered = GwmCommandApi(cloud, store, credentials, enabled=True, charging_enabled=True, security_pin=None, clock=clock)
    assert (await recovered.async_restore(cloud_entry_data(credentials)))[0]["id"] == accepted["id"]
    assert (await recovered.async_get_command(accepted["id"]))["state"] == "in_progress"
    if outcome == "timeout":
        clock.value += timedelta(seconds=91)
    assert (await recovered.async_get_command(accepted["id"]))["state"] == outcome
    assert cloud.poll_actions == [action] * (1 if outcome == "timeout" else 2)
    assert cloud.sent == cloud.vehicle_controls_sent == cloud.charging_sent == []
    send.assert_awaited_once()
    assert (await store.async_get_command_journal(cloud_entry_data(credentials)))[0].state == ("failed" if outcome == "timeout" else outcome)
    await recovered.async_get_command(accepted["id"])
    assert cloud.poll_actions == [action] * (1 if outcome == "timeout" else 2)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,custom,expected", [(0, {"startTime": "23:03", "endTime": "07:07"}, (True, "23:03", "07:07")), (1, None, (False, None, None))])
async def test_beantech_charging_state_and_confirmed_departure_context(tmp_path, mode, custom, expected):
    cloud = _Cloud()
    cloud.async_get_bean_tech_charge_setting = AsyncMock(return_value={"chargingMode": mode, "chargeSetParam": {"customTime": custom}})
    cloud.async_get_bean_tech_switch_status = AsyncMock(return_value={"insertGunKeepWarm": True, "activeKeepWarm": None})
    cloud.async_get_bean_tech_battery_heating_appointment = AsyncMock(return_value=None)
    api, _, _ = await _china_api(tmp_path, cloud, _Clock(), charging_enabled=True)
    assert await api.async_get_charging_mode(_VIN) == dict(zip(("enabled", "start_time", "end_time"), expected, strict=True))
    assert await api.async_get_battery_heat_status(_VIN) == {"gun_warm": True, "active_warm": None}
    assert await api.async_get_battery_heating_appointment(_VIN) == {"enabled": None}
    assert api.battery_heating_departure_time(_VIN) is None
    api.remember_battery_heating_departure_time(_VIN, 1789200000000)
    assert api.battery_heating_departure_time(_VIN) == 1789200000000
    assert api.battery_heating_departure_time("another-vehicle") is None
    api.remember_battery_heating_departure_time(_VIN, None)
    assert api.battery_heating_departure_time(_VIN) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["async_set_charging_mode", "async_set_battery_heating_appointment"])
@pytest.mark.parametrize("enable", [None, 0, 1, "true", []])
async def test_beantech_charging_api_rejects_ambiguous_on_off_values(tmp_path, method, enable):
    api, _, _ = await _china_api(tmp_path, _Cloud(), _Clock(), charging_enabled=True)
    with pytest.raises(GwmCommandError):
        await getattr(api, method)(_VIN, enable=enable)

@pytest.mark.asyncio
@pytest.mark.parametrize(("action", "remote_type"), [
    ("horn", "0x06"), ("horn_and_lights", "0x06"), ("flash_lights", "0x06"),
    ("tailgate_open", "0x09"), ("tailgate_close", "0x09"),
    ("charge_now", "0x01"), ("charge_off", "0x01"),
    ("steering_wheel_heating", "0x19"), ("steering_wheel_heatless", "0x19"),
    ("remote_start", "0x04"), ("remote_stop", "0x04"),
    ("sunroof_close", "0x08"), ("defrost_back_start", "0x0B"), ("defrost_back_stop", "0x0B"),
] + [
    (f"seat_{kind}_{operation}{passenger}", "0x0A")
    for kind in ("heating", "ventilation") for operation in ("start", "stop")
    for passenger in ("", "_passenger")
] + [
    (f"seat_{kind}{passenger}_level_{level}", "0x0A")
    for kind in ("heating", "ventilation") for passenger in ("", "_passenger") for level in (1, 2, 3)
])
async def test_apac_control_results_survive_restart(tmp_path, action, remote_type):
    """Recover every APAC control family from disk and finish without resending."""
    from custom_components.gwm_ora.gwm_client.apac_auth_client import ApacTokens
    from custom_components.gwm_ora.gwm_client.apac_state import ApacAuthState

    credentials = GwmCloudCredentials("ap", "PK", "synthetic@example.invalid", "synthetic-password", _DEVICE_ID)
    state = replace(
        ApacAuthState.for_credentials(credentials.client_credentials()),
        tokens=ApacTokens("synthetic-access", "synthetic-refresh", "synthetic-gw", "synthetic-bean"),
        issued_identity=EuIssuedIdentity("c3ludGhldGlj", "c3ludGhldGlj"),
    )
    store = cloud_state_store(HomeAssistant(str(tmp_path)), cloud_unique_id(credentials))
    await store.async_save_auth_state(credentials, state)
    cloud = _Cloud()
    cloud.region = "ap"
    provider_id = "b" * 32 + "1234"
    cloud.async_send_apac_control = AsyncMock(return_value=RemoteCommandAcceptance(provider_id))
    cloud.async_get_remote_command_results = AsyncMock(
        return_value=(RemoteCommandResultItem(provider_id, remote_type, "0", "Success"),)
    )

    def make_api(store):
        """Create an opted-in APAC adapter with an independent in-memory journal."""
        return GwmCommandApi(cloud, store, credentials, enabled=True,
                             apac_remote_enabled=True, apac_charging_enabled=True,
                             security_pin="1234", clock=_Clock())

    accepted = await make_api(store).async_apac_control(_VIN, action)
    restarted_store = cloud_state_store(HomeAssistant(str(tmp_path)), cloud_unique_id(credentials))
    restarted = make_api(restarted_store)
    await restarted.async_restore(cloud_entry_data(credentials))
    result = await restarted.async_get_command(accepted["id"])
    assert result["state"] == "completed"
    assert (await restarted_store.async_get_command_journal(cloud_entry_data(credentials)))[0].state == "completed"
    cloud.async_send_apac_control.assert_awaited_once()
