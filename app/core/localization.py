from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from fastapi import Request
from fastapi.responses import Response
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context

DEFAULT_LANGUAGE = "en"
PREFERENCE_COOKIE = "gkr_locale"
PREFERENCE_MAX_AGE = 60 * 60 * 24 * 365
LOCALES = MappingProxyType({
    "en": ("en_US", "English"),
    "ko": ("ko_KR", "한국어"),
    "ja": ("ja_JP", "日本語"),
    "zh-CN": ("zh_CN", "简体中文"),
    "zh-TW": ("zh_TW", "繁體中文"),
    "es": ("es_ES", "Español"),
    "de": ("de_DE", "Deutsch"),
    "fr": ("fr_FR", "Français"),
    "pt": ("pt_BR", "Português"),
    "ru": ("ru_RU", "Русский"),
})
_CATALOG_DIR = Path(__file__).resolve().parents[1] / "web" / "locales"
_LANGUAGE_RANGE = re.compile(r"[a-zA-Z]{1,8}(?:-[a-zA-Z0-9]{1,8})*")
_QUALITY = re.compile(r"(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)")
_PLACEHOLDER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_.-]*\}|%\([A-Za-z_][A-Za-z0-9_]*\)s")
_EXPLICIT = {language.lower(): language for language in LOCALES}
_FULLY_LOCALIZED = frozenset({
    "index.html", "g7_signing_key.html", "search_ip.html", "infra_struct.html", "infra.html",
    "guest_service_request.html", "guest_service_request_submitted.html",
    "login.html", "register.html", "register_success.html", "reset_password.html",
    "change_password.html", "admin_login.html",
    "profile.html", "work_list.html", "work_new_request.html", "work_reviews.html",
    "album/album_index.html", "album/album_category.html", "album/album_detail.html",
    "album/album_photobook.html",
    "admin_users.html", "admin_audit.html", "admin_audit_digest.html",
    "admin_block_candidates.html", "admin_block_candidate_detail.html",
    "admin_presence.html", "admin_guest_requests.html", "admin_guest_request_detail.html",
    "admin_album.html", "email_verifier.html", "hwi_about.html", "vlog.html", "partials/email_verifier_result.html",
})
_SHARED_SHELL = frozenset({
    "index.html", "admin_audit.html", "admin_audit_digest.html",
    "admin_block_candidate_detail.html", "admin_block_candidates.html",
    "admin_guest_request_detail.html", "admin_guest_requests.html",
    "admin_login.html", "admin_presence.html", "admin_users.html",
    "change_password.html", "g7_signing_key.html", "guest_service_request.html",
    "guest_service_request_submitted.html", "infra.html", "infra_struct.html",
    "login.html", "profile.html", "register.html", "register_success.html",
    "reset_password.html", "search_ip.html", "work_list.html",
    "work_new_request.html", "work_reviews.html",
    "album/album_index.html", "album/album_category.html", "album/album_detail.html",
    "album/album_photobook.html", "admin_album.html", "email_verifier.html",
    "hwi_about.html", "vlog.html", "partials/email_verifier_result.html",
})



@dataclass(frozen=True)
class LocaleSelection:
    language: str
    preference: str | None = None
    selected_option: str = "auto"

    @property
    def locale(self) -> str:
        return LOCALES[self.language][0]


def enabled() -> bool:
    return os.getenv("GKR_LOCALE_ENABLED", "1").strip().lower() in {"1", "true", "yes", "on"}


def explicit_language(value: str | None) -> str | None:
    if value is None or len(value) > 32:
        return None
    return _EXPLICIT.get(value.lower())


def language_from_range(value: str) -> str | None:
    if not _LANGUAGE_RANGE.fullmatch(value):
        return None
    parts = value.lower().split("-")
    base = parts[0]
    if base == "zh":
        for script in parts[1:]:
            if script == "hant":
                return "zh-TW"
            if script == "hans":
                return "zh-CN"
        if any(region in {"tw", "hk", "mo"} for region in parts[1:]):
            return "zh-TW"
        return "zh-CN"
    return base if base in LOCALES else None


def negotiate_language(header: str | None) -> str:
    if not header or len(header) > 4096:
        return DEFAULT_LANGUAGE
    preferences: list[tuple[str, float, int]] = []
    for position, entry in enumerate(header.split(",")[:64]):
        parts = [part.strip() for part in entry.split(";")]
        value = parts[0]
        if value != "*" and not _LANGUAGE_RANGE.fullmatch(value):
            continue
        quality = 1.0
        if len(parts) == 2:
            name, separator, raw = parts[1].partition("=")
            raw = raw.strip()
            if not separator or name.strip().lower() != "q" or not _QUALITY.fullmatch(raw):
                continue
            quality = float(raw)
        elif len(parts) != 1:
            continue
        preferences.append((value, quality, position))
    candidates: list[tuple[float, int, int, str]] = []
    for order, language in enumerate(LOCALES):
        matches: list[tuple[int, float, int]] = []
        for value, quality, position in preferences:
            if value == "*":
                matches.append((0, quality, position))
            elif value.lower() == "zh" and language in {"zh-CN", "zh-TW"}:
                matches.append((1, quality, position))
            elif language_from_range(value) == language:
                matches.append((len(value.split("-")), quality, position))
        if matches:
            _, quality, position = max(
                matches, key=lambda item: (item[0], item[1], -item[2])
            )
            if quality > 0:
                candidates.append((-quality, position, order, language))
    return min(candidates)[3] if candidates else DEFAULT_LANGUAGE


def select_locale(request: Request) -> LocaleSelection:
    if not enabled():
        return LocaleSelection(DEFAULT_LANGUAGE)
    values = request.query_params.getlist("lang") if request.method == "GET" else []
    query = values[0] if len(values) == 1 else None
    language = explicit_language(query)
    if language:
        return LocaleSelection(language, language, language)
    header = ",".join(request.headers.getlist("accept-language"))
    if query == "auto":
        return LocaleSelection(negotiate_language(header), "auto")
    language = explicit_language(request.cookies.get(PREFERENCE_COOKIE))
    return LocaleSelection(language, selected_option=language) if language else LocaleSelection(negotiate_language(header))


def _unique_messages(pairs):
    messages = {}
    for key, value in pairs:
        if key in messages:
            raise ValueError(f"Duplicate locale key: {key}")
        messages[key] = value
    return messages


@lru_cache(maxsize=len(LOCALES))
def catalog(language: str) -> Mapping[str, str]:
    if language not in LOCALES:
        return MappingProxyType({})
    with (_CATALOG_DIR / f"{language}.json").open(encoding="utf-8") as source:
        messages = json.load(source, object_pairs_hook=_unique_messages)
    if not isinstance(messages, dict) or any(
        not isinstance(key, str) or not isinstance(value, str) or not value.strip()
        for key, value in messages.items()
    ):
        raise ValueError(f"Invalid locale catalog: {language}")
    if language == DEFAULT_LANGUAGE:
        if any(key != value for key, value in messages.items()):
            raise ValueError("Invalid source locale catalog")
    elif messages.keys() != catalog(DEFAULT_LANGUAGE).keys():
        raise ValueError(f"Incomplete locale catalog: {language}")
    if any(Counter(_PLACEHOLDER.findall(key)) != Counter(_PLACEHOLDER.findall(value))
           for key, value in messages.items()):
        raise ValueError(f"Invalid locale placeholders: {language}")
    return MappingProxyType(messages)


@lru_cache(maxsize=1)
def russian_count_forms() -> Mapping[str, tuple[str, str, str]]:
    with (_CATALOG_DIR / "counts" / "ru.json").open(encoding="utf-8") as source:
        forms = json.load(source, object_pairs_hook=_unique_messages)
    if not isinstance(forms, dict) or set(forms) != {"project", "contract", "review"}:
        raise ValueError("Invalid Russian count forms")
    if any(not isinstance(values, list) or len(values) != 3 or
           any(not isinstance(value, str) or not value.strip() for value in values)
           for values in forms.values()):
        raise ValueError("Invalid Russian count forms")
    return MappingProxyType({key: tuple(values) for key, values in forms.items()})


@pass_context
def translate(context, message: str) -> str:
    language = context.get("gkr_language", DEFAULT_LANGUAGE)
    return message if language == DEFAULT_LANGUAGE else catalog(language).get(message, message)


def localized_context(request: Request, name: str = "index.html") -> tuple[LocaleSelection, dict]:
    selection = select_locale(request)
    active = enabled()
    if active and selection.language != DEFAULT_LANGUAGE:
        try:
            catalog(selection.language)
            if selection.language == "ru":
                russian_count_forms()
        except (OSError, ValueError, TypeError):
            selection = LocaleSelection(DEFAULT_LANGUAGE)
    document_language = selection.language if active and name in _FULLY_LOCALIZED else DEFAULT_LANGUAGE
    return selection, {
        "gkr_language": selection.language,
        "gkr_document_language": document_language,
        "gkr_locale": LOCALES[document_language][0],
        "gkr_locale_switch_enabled": request.method == "GET",
        "gkr_locale_active": active,
        "gkr_selected_option": selection.selected_option,
        "gkr_locales": LOCALES,
    }


def apply_locale_response(response: Response, selection: LocaleSelection, document_language: str) -> Response:
    response.headers["Content-Language"] = document_language
    response.headers.add_vary_header("Accept-Language")
    response.headers.add_vary_header("Cookie")
    response.headers["Cache-Control"] = "private, no-store"
    if selection.preference == "auto":
        response.delete_cookie(PREFERENCE_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    elif selection.preference:
        response.set_cookie(
            PREFERENCE_COOKIE,
            selection.preference,
            max_age=PREFERENCE_MAX_AGE,
            path="/",
            secure=True,
            httponly=True,
            samesite="lax",
        )
    return response


@pass_context
def translate_document(context, message: str) -> str:
    language = context.get("gkr_document_language", DEFAULT_LANGUAGE)
    return message if language == DEFAULT_LANGUAGE else catalog(language).get(message, message)


@pass_context
def translate_document_count(context, singular: str, plural: str, count: int) -> str:
    if context.get("gkr_document_language", DEFAULT_LANGUAGE) != "ru":
        return translate_document(context, singular if count == 1 else plural)
    last = count % 10
    last_two = count % 100
    index = 0 if last == 1 and last_two != 11 else 1 if 2 <= last <= 4 and not 12 <= last_two <= 14 else 2
    return russian_count_forms()[singular][index]


class LocalizedTemplates(Jinja2Templates):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.env.filters["gkr_t"] = translate
        self.env.filters["gkr_document_t"] = translate_document
        self.env.filters["gkr_document_count"] = translate_document_count

    def TemplateResponse(self, request: Request, name: str, context: dict | None = None, **kwargs) -> Response:
        if name not in _SHARED_SHELL:
            return super().TemplateResponse(request, name, context, **kwargs)
        selection, locale_context = localized_context(request, name)
        response = super().TemplateResponse(request, name, {**(context or {}), **locale_context}, **kwargs)
        if locale_context["gkr_locale_active"]:
            return apply_locale_response(response, selection, locale_context["gkr_document_language"])
        return response
