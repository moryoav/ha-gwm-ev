"""Constants for the GWM integration."""

from __future__ import annotations

from homeassistant.const import Platform

DOMAIN = "gwm_ora"
DEFAULT_NAME = "GWM"
CONF_CONNECTION_TYPE = "connection_type"
CONNECTION_TYPE_CLOUD = "cloud"
CONF_REGION = "region"
CONF_COUNTRY = "country"
CONF_ACCOUNT = "account"
CONF_PASSWORD = "password"
CONF_AUTHENTICATION_METHOD = "authentication_method"
CONF_RUSSIA_CERTIFICATE_ENROLLMENT = "russia_certificate_enrollment"
CONF_VERIFICATION_CODE = "verification_code"
CONF_ALLOW_SESSION_RECLAIM = "allow_session_reclaim"
CONF_ENABLE_REMOTE_COMMANDS = "enable_remote_commands"
# Retired test-build option, retained only to discard stale consent.
CONF_ENABLE_APAC_CLIMATE = "enable_apac_climate"
CONF_ENABLE_APAC_REMOTE = "enable_apac_remote"
CONF_ENABLE_APAC_CHARGING = "enable_apac_charging"
CONF_ENABLE_CHARGING_CONTROL = "enable_charging_control"
CONF_SECURITY_PIN = "security_pin"
CONF_BEAN_TECH_LOCK_CREDENTIAL = "bean_tech_lock_credential"
CONF_POLL_INTERVAL_SECONDS = "poll_interval_seconds"
CONF_LOG_LEVEL = "log_level"

REGION_EU = "eu"
REGION_APAC = "ap"
REGION_ANZ = "aus"
REGION_RUSSIA = "rus"
REGION_CHINA = "cn"
REGION_BR = "br"
SUPPORTED_CLOUD_REGIONS = (REGION_EU, REGION_ANZ, REGION_RUSSIA, REGION_CHINA, REGION_APAC, REGION_BR)
CONFIGURABLE_CLOUD_REGIONS = SUPPORTED_CLOUD_REGIONS
# Regions whose client cannot read the charging plan back (BR is write-only: assumed state).
CHARGING_PLAN_UNREADABLE_REGIONS = frozenset({REGION_APAC, REGION_BR})

ANZ_AUTHENTICATION_METHOD_CURRENT = "current_v2"
ANZ_AUTHENTICATION_METHOD_LEGACY = "legacy_v1"
BR_AUTHENTICATION_METHOD_PASSWORD = "password"
BR_AUTHENTICATION_METHOD_EMAIL_CODE = "email_code"

DEFAULT_POLL_INTERVAL_SECONDS = 60
MIN_POLL_INTERVAL_SECONDS = 30
MAX_POLL_INTERVAL_SECONDS = 3600
DEFAULT_LOG_LEVEL = "info"
LOG_LEVELS = ("trace", "debug", "info", "warning", "error")

PLATFORMS: list[Platform] = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
    Platform.DEVICE_TRACKER,
    Platform.CLIMATE,
    Platform.LOCK,
    Platform.BUTTON,
    Platform.NUMBER,
    Platform.SELECT,
    Platform.SWITCH,
]

# Brazil is read-only except the opt-in charging schedule: no command, climate or lock platform is ever loaded.
BR_COUNTRY = "BR"
BR_PLATFORMS: list[Platform] = [Platform.SENSOR, Platform.BINARY_SENSOR, Platform.DEVICE_TRACKER]


def platforms_for_region(region: object, *, charging_control: bool = False) -> list[Platform]:
    """Return the platforms loaded for one region.

    Brazil loads read-only platforms; the switch platform (which only holds the
    "Scheduled charging" switch there) is added only when charging control is on.
    """
    if region != REGION_BR:
        return PLATFORMS
    return [*BR_PLATFORMS, Platform.SWITCH] if charging_control else BR_PLATFORMS


# Charging schedule control (behind the integration option).
SERVICE_SET_CHARGING_PLAN = "set_charging_plan"
SERVICE_CLEAR_CHARGING_PLAN = "clear_charging_plan"
ATTR_VIN = "vin"
ATTR_START_TIME = "start_time"
ATTR_END_TIME = "end_time"
MIN_CHARGE_WINDOW_MINUTES = 5
# Duration of the window the manual switch sets when turned on.
DEFAULT_CHARGE_WINDOW_HOURS = 8
