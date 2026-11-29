"""BR private account credentials and the persisted installation ID."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

_DEVICE_ID = re.compile(r"[0-9a-f]{32}\Z")
_MAX_ACCOUNT = 256
_MAX_PASSWORD = 256


class BrAuthenticationMethod(StrEnum):
    """Explicit Brazil sign-in choices."""

    PASSWORD = "password"
    EMAIL_CODE = "email_code"


def br_password_md5(password: str) -> str:
    """Lower-case MD5 hex of the plain password, as the BR login expects."""
    if not isinstance(password, str) or not password or len(password) > _MAX_PASSWORD:
        raise ValueError("br_credentials_invalid")
    return hashlib.md5(password.encode("utf-8"), usedforsecurity=False).hexdigest()


def generate_br_device_id() -> str:
    """MD5 hex of a random value; generate once per installation and persist it."""
    return hashlib.md5(secrets.token_bytes(16), usedforsecurity=False).hexdigest()


def validate_br_device_id(device_id: object) -> str:
    """Accept only a lower-case 32-hex installation ID."""
    if not isinstance(device_id, str) or _DEVICE_ID.fullmatch(device_id) is None:
        raise ValueError("br_device_id_invalid")
    return device_id


def load_or_create_br_device_id(path: Path) -> str:
    """Read or create a private file holding the installation ID (development helper).

    Home Assistant persists the ID in its own storage; this helper serves offline
    tools. The path must be supplied by the caller and kept outside the repository.
    """
    if not isinstance(path, Path) or not path.is_absolute():
        raise ValueError("br_device_id_invalid")
    try:
        return validate_br_device_id(path.read_text(encoding="ascii").strip())
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError):
        raise ValueError("br_device_id_invalid") from None
    device_id = generate_br_device_id()
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(device_id)
    except OSError:
        raise ValueError("br_device_id_invalid") from None
    return device_id


@dataclass(frozen=True, slots=True)
class BrCredentials:
    """Private login credentials and installation ID. Never log or repr this object."""

    account: str = field(repr=False)
    password_md5: str | None = field(repr=False)
    device_id: str = field(repr=False)
    password: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Reject malformed private state."""
        if (
            not isinstance(self.account, str)
            or not self.account.strip()
            or len(self.account) > _MAX_ACCOUNT
            or (self.password_md5 is None and "@" not in self.account)
            or (self.password_md5 is not None and (
                not isinstance(self.password_md5, str)
                or re.fullmatch(r"[0-9a-f]{32}", self.password_md5) is None
            ))
        ):
            raise ValueError("br_credentials_invalid")
        validate_br_device_id(self.device_id)
        if self.password is not None and br_password_md5(self.password) != self.password_md5:
            raise ValueError("br_credentials_invalid")

    @classmethod
    def from_password(cls, account: str, password: str, device_id: str) -> BrCredentials:
        """Build credentials for the official app's password login."""
        return cls(account, br_password_md5(password), device_id, password)

    @classmethod
    def from_email_code(cls, account: str, device_id: str) -> BrCredentials:
        """Build an email sign-in identity without a password."""
        if not isinstance(account, str) or "@" not in account:
            raise ValueError("br_credentials_invalid")
        return cls(account, None, device_id)

    def login_body(self, verification_code: str | None = None) -> dict[str, object]:
        """Password-login payload used by My GWM Brasil 1.4.3 on the H5 app gateway."""
        if self.password is None:
            raise ValueError("br_credentials_invalid")
        validate_br_verification_code(verification_code)
        body: dict[str, object] = {
            "account": self.account,
            "accountType": "2" if "@" in self.account else "1",
            "countryCode": "55",
            "agreement": [1, 2],
            "password": self.password,
            "deviceId": self.device_id,
            "appType": "0",
            "pushToken": None,
            "country": "BR",
        }
        if verification_code is not None:
            body.update(verifyCode=verification_code, validCodeMode="1")
        return body

    def code_login_body(self, code: str | None) -> dict[str, object]:
        """My GWM Brasil 1.4.3 VerifyCodeController._getParams for code-first login."""
        validate_br_verification_code(code)
        if self.password_md5 is not None:
            raise ValueError("br_credentials_invalid")
        if code is None:
            raise ValueError("br_verification_invalid")
        return {
            "account": self.account,
            "verifyCode": code,
            "accountType": "2",
            "deviceId": self.device_id,
            "appType": "0",
            "countryCode": "55",
            "agreement": [1, 2],
            "pushToken": None,
            "country": "BR",
            "validCodeMode": 1,
        }

    def verification_body(self, code: str | None = None) -> dict[str, object]:
        """Request or check the app's account-login verification code."""
        validate_br_verification_code(code)
        body: dict[str, object] = {
            "type": "3" if self.password_md5 is None else "17", "account": self.account,
            "accountType": "2" if "@" in self.account else "1",
            "countryCode": "55", "validCodeMode": 1,
        }
        if code is None:
            body.update(operateCode="", captchaType="", captchaId="", token="")
        else:
            body["verifyCode"] = code
        return body


def validate_br_verification_code(code: str | None) -> None:
    """Reject malformed transient codes without retaining or displaying them."""
    if code is not None and (
        not isinstance(code, str) or not 0 < len(code) <= 64
        or any(not 0x21 <= ord(character) <= 0x7e for character in code)
    ):
        raise ValueError("br_verification_invalid")
