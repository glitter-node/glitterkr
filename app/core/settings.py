# pylint: disable=superfluous-parens,trailing-whitespace
"""
app.core.settings Docstring
"""
import json
import os
import re
import sys
from functools import lru_cache
from urllib.parse import urlparse

from pydantic import PrivateAttr, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

import data.config._conf_ as const

py_path = os.getenv("PYTHONPATH", "")
for path_item in py_path.split(os.pathsep):
    path_item = path_item.strip()
    if path_item and os.path.isdir(path_item) and path_item not in sys.path:
        sys.path.append(path_item)


class Settings(BaseSettings):
    ALBUM_FS_ROOT: str = os.getenv("ALBUM_FS_ROOT", "/data/album")
    ALBUM_THUMB_MAX_EDGE: int = 960
    ALBUM_UPLOAD_MAX_BYTES: int = 20971520
    ALBUM_ALLOWED_MIMES: str = "image/jpeg,image/png,image/webp"

    APP_NAME: str = "glitterkr"
    DEBUG: bool = False
    BASE_URL: str = ""
    DATABASE_URL: str = ""

    SECRET_KEY: str = ""
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 14

    MAIL_ENABLED: bool = False
    MAIL_ALLOW_INVALID_CERT: bool = False
    MAIL_FROM: str = ""
    MAIL_FROM_NAME: str = ""
    MAIL_SERVER: str = ""
    MAIL_PORT: int = 587
    MAIL_USE_TLS: bool = True
    MAIL_USE_SSL: bool = False
    MAIL_USERNAME: str = ""
    MAIL_SENDERNAME: str = ""
    MAIL_PASSWORD: str = ""
    MAIL_SENDERPASSWORD: str = ""
    MAIL_REQUIRE_TLS: bool = True

    POST_VERIFY_REDIRECT_PATH: str = "/"

    UPLOAD_TOKEN: str = ""
    UPLOAD_GRANT_TTL_SEC: int = 120
    UPLOAD_AVATAR_MAX_BYTES: int = 2097152
    GOOGLE_GEOCODING_API_KEY: str = ""
    KAKAO_JS_KEY: str = ""

    EMAIL_VERIFIER_MAX_CONCURRENCY: int = 8
    EMAIL_VERIFIER_RATE_LIMIT_COUNT: int = 12
    EMAIL_VERIFIER_RATE_LIMIT_WINDOW_SEC: int = 60
    EMAIL_VERIFIER_MAX_MX_HOSTS: int = 3
    EMAIL_VERIFIER_MAX_IPS_PER_MX: int = 1
    EMAIL_VERIFIER_SMTP_TIMEOUT_SEC: float = 4.0

    BRIDGE_WS_URL: str = "wss://msg.glitter.kr/ws"
    BRIDGE_ACTIVE_KID: str = ""
    BRIDGE_KEYRING_JSON: str = ""
    BRIDGE_TOKEN_TTL_SEC: int = 300
    TRUSTED_PROXIES: str = "127.0.0.1/32,::1/128"

    _bridge_keyring: dict[str, str] = PrivateAttr(default_factory=dict)

    def _normalize_base_url(self) -> None:
        raw = (self.BASE_URL or "").strip()
        if not raw:
            raise ValueError("BASE_URL is required")
        parsed = urlparse(raw)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError("BASE_URL must be an absolute URL")
        schemes = ("https", "http") if self.DEBUG else ("https",)
        if parsed.scheme not in schemes:
            raise ValueError("BASE_URL scheme is not allowed")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("BASE_URL must not include path, query, or fragment")
        if not (parsed.hostname or "").strip():
            raise ValueError("BASE_URL hostname is invalid")
        self.BASE_URL = raw.rstrip("/")

    @model_validator(mode="after")
    def _post_init(self) -> "Settings":
        missing: list[str] = []
        base_raw = (self.BASE_URL or "").strip()
        if not base_raw:
            missing.append("BASE_URL")
        keyring_raw = (self.BRIDGE_KEYRING_JSON or "").strip()
        if not keyring_raw:
            missing.append("BRIDGE_KEYRING_JSON")
        active_kid = (self.BRIDGE_ACTIVE_KID or "").strip()
        if not active_kid:
            missing.append("BRIDGE_ACTIVE_KID")

        mail_enabled = bool(self.MAIL_ENABLED)
        if mail_enabled:
            mail_server = (self.MAIL_SERVER or "").strip()
            mail_from = (self.MAIL_FROM or "").strip()
            mail_from_name = (self.MAIL_FROM_NAME or "").strip()
            if not mail_server:
                missing.append("MAIL_SERVER")
            if not mail_from:
                missing.append("MAIL_FROM")
            if not mail_from_name:
                missing.append("MAIL_FROM_NAME")

            user = (self.MAIL_USERNAME or "").strip()
            passwd = (self.MAIL_PASSWORD or "").strip()
            sender_user = (self.MAIL_SENDERNAME or "").strip()
            sender_passwd = (self.MAIL_SENDERPASSWORD or "").strip()

            has_primary = bool(user or passwd)
            has_sender = bool(sender_user or sender_passwd)
            if has_primary:
                if not user:
                    missing.append("MAIL_USERNAME")
                if not passwd:
                    missing.append("MAIL_PASSWORD")
            elif has_sender:
                if not sender_user:
                    missing.append("MAIL_SENDERNAME")
                if not sender_passwd:
                    missing.append("MAIL_SENDERPASSWORD")
            else:
                missing.append("MAIL_USERNAME")
                missing.append("MAIL_PASSWORD")

            if self.MAIL_USE_TLS and self.MAIL_USE_SSL:
                raise ValueError("MAIL_USE_TLS and MAIL_USE_SSL cannot both be true")
            if not (1 <= int(self.MAIL_PORT) <= 65535):
                raise ValueError("MAIL_PORT must be between 1 and 65535")
            if self.MAIL_REQUIRE_TLS and not self.MAIL_USE_TLS:
                raise ValueError("MAIL_REQUIRE_TLS requires MAIL_USE_TLS=true")     
                  
        if missing:
            raise ValueError("Missing required settings: " + ", ".join(missing))

        self._normalize_base_url()

        try:
            data = json.loads(keyring_raw)
        except Exception as exc:
            raise ValueError("BRIDGE_KEYRING_JSON must be a JSON object") from exc
        if not isinstance(data, dict) or not data:
            raise ValueError("BRIDGE_KEYRING_JSON must be a non-empty JSON object")
        keyring: dict[str, str] = {}
        for k, v in data.items():
            if not isinstance(k, str) or not k.strip():
                raise ValueError("BRIDGE_KEYRING_JSON keys must be non-empty strings")
            if not isinstance(v, str) or not v.strip():
                raise ValueError("BRIDGE_KEYRING_JSON values must be non-empty strings")
            keyring[k.strip()] = v.strip()
        if active_kid not in keyring:
            raise ValueError("BRIDGE_ACTIVE_KID is not present in BRIDGE_KEYRING_JSON")
        if any(v == "change-this-bridge-key" for v in keyring.values()):
            raise ValueError("BRIDGE key must not use placeholder value")
        self.BRIDGE_ACTIVE_KID = active_kid
        self._bridge_keyring = keyring
        return self

    @property
    def BRIDGE_SHARED_KEY(self) -> str:
        return self._bridge_keyring[self.BRIDGE_ACTIVE_KID]

    INFRA_HTTP_TARGETS: str = "https://glitter.kr/"
    INFRA_TLS_TARGETS: str = "glitter.kr:443"
    INFRA_DNS_TARGETS: str = "glitter.kr A"
    INFRA_TIMEOUT_SEC: int = 3
    INFRA_CACHE_TTL_SEC: int = 10


    model_config = SettingsConfigDict(
        env_file=const.GKR_ENV,
        env_file_encoding="utf-8",
        extra="ignore",
    )

def _format_settings_error(exc: ValidationError) -> str:
    missing: set[str] = set()
    msgs: list[str] = []
    for err in exc.errors():
        msg = str(err.get("msg") or "")
        msgs.append(msg)
        if "Missing required settings:" in msg:
            missing.update(re.findall(r"[A-Z0-9_]+", msg))
        elif " is required" in msg:
            missing.update(re.findall(r"[A-Z0-9_]+", msg))
    missing_list = sorted(k for k in missing if k.isupper())
    if missing_list:
        return "Missing required environment variables: " + ", ".join(missing_list)
    joined = "; ".join(m for m in msgs if m)
    return joined or str(exc)

@lru_cache
def get_settings() -> Settings:
    try:
        return Settings()
    except ValidationError as exc:
        raise RuntimeError(_format_settings_error(exc)) from exc


class LazySettings:
    __slots__ = ("_value",)

    def __init__(self):
        self._value: Settings | None = None

    def load(self) -> Settings:
        if self._value is None:
            self._value = get_settings()
        return self._value

    def __getattr__(self, name: str):
        return getattr(self.load(), name)

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}({self._value!r})"

settings = LazySettings()
