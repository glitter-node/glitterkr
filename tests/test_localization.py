from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import ast
from datetime import datetime
import html
import hashlib
import json
import os
import re
import unittest
from unittest.mock import patch

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from jinja2 import nodes
from fastapi.testclient import TestClient

from app.core import localization as loc

TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "app" / "web" / "templates"


def make_app():
    app = FastAPI()
    app.add_middleware(GZipMiddleware, minimum_size=256)
    templates = loc.LocalizedTemplates(directory=str(TEMPLATE_DIR))
    app.mount("/static", StaticFiles(directory=TEMPLATE_DIR.parent / "static"), name="static")

    @app.get("/")
    def home(request: Request):
        return templates.TemplateResponse(
            request, "index.html", {"page": "home", "title": "glitter.kr"}
        )

    @app.get("/other")
    @app.get("/g7-signing-key")
    def other(request: Request):
        return templates.TemplateResponse(
            request, "g7_signing_key.html",
            {"page": "g7_signing_key", "title": "G7 Package Signing", "signing": {
                "publisher": "Test publisher", "brand": "Test brand", "status": request.query_params.get("status", "active"),
                "public_key": "test-key==", "label": "glitter-gim", "vendors": ["glitter"],
                "key_id": "glitter-gim:test", "algorithm": "ed25519", "digest": "sha256",
                "created_at": "2025-01-01T00:00:00Z",
            }},
        )

    @app.get("/login")
    def login(request: Request):
        return templates.TemplateResponse(request, "login.html", {"page": "login", "next_path": request.query_params.get("next", "")})

    @app.get("/register")
    def register(request: Request):
        return templates.TemplateResponse(request, "register.html", {"email_verified": request.query_params.get("stage") == "verified", "verified_email": "member@example.test"})

    @app.get("/register_success")
    def register_success(request: Request):
        return templates.TemplateResponse(request, "register_success.html", {})

    @app.get("/reset-password")
    def reset_password(request: Request):
        return templates.TemplateResponse(request, "reset_password.html", {"token": request.query_params.get("token")})

    @app.get("/change_password")
    def change_password(request: Request):
        return templates.TemplateResponse(request, "change_password.html", {})

    @app.get("/test-admin-login")
    def admin_login(request: Request):
        return templates.TemplateResponse(request, "admin_login.html", {})

    @app.get("/infra")
    def infra(request: Request):
        return templates.TemplateResponse(request, "infra.html", {"page": "infra"})

    @app.get("/infra_struct")
    def infra_struct(request: Request):
        return templates.TemplateResponse(request, "infra_struct.html", {"page": "infra_struct"})

    @app.get("/guest/service-request")
    def guest(request: Request):
        if request.cookies.get("test_guest") != "verified":
            raise HTTPException(401, "Unauthorized")
        return templates.TemplateResponse(request, "guest_service_request.html", {"email": "guest@example.test"})

    @app.post("/ip")
    def ip_post(request: Request):
        error = request.query_params.get("test_error")
        info = None if error else {"ip": "192.0.2.1", "country": "Example Country", "region": "Example Region", "city": "Example City", "timezone": "Etc/UTC", "company": {"name": "Example ISP"}, "loc": "1,2"}
        return templates.TemplateResponse(request, "search_ip.html", {"error": error, "ip_info": info})

    @app.get("/ip")
    def ip(request: Request):
        return templates.TemplateResponse(request, "search_ip.html", {
            "page": "ip", "ip_info": None, "error": None, "bg_ip": None,
            "kakao_js_key": "test-key",
        })

    @app.get("/profile")
    def profile(request: Request):
        if request.cookies.get("test_session") != "member":
            raise HTTPException(401, "Unauthorized")
        user = SimpleNamespace(
            user_id="member@example.test", user_email="member@example.test",
            display_name="Member", is_superadmin=request.query_params.get("role") == "superadmin",
            is_admin=request.query_params.get("role") == "admin",
            is_verified=True, avatar_image="/data/test-avatar.png", avatar_icon=None,
        )
        return templates.TemplateResponse(request, "profile.html", {"page": "profile", "user": user})

    @app.get("/admin/console/users")
    def admin(request: Request):
        if request.cookies.get("test_session") != "admin":
            raise HTTPException(401, "Unauthorized")
        return templates.TemplateResponse(request, "admin_users.html", {"page": "admin_users"})

    @app.get("/admin/audit")
    @app.get("/admin/audit/digest")
    @app.get("/admin/audit/block-candidates")
    @app.get("/admin/audit/block-candidates/{candidate_id}")
    @app.get("/admin/console/presence")
    @app.get("/admin/console/guest-requests")
    @app.get("/admin/console/guest-requests/{no}")
    @app.get("/admin/console/album")
    def admin_other(request: Request, candidate_id: int = 1, no: int = 1):
        if request.cookies.get("test_session") != "admin":
            raise HTTPException(401, "Unauthorized")
        path = request.url.path
        populated = request.query_params.get("populated") == "1"
        event = SimpleNamespace(id=7, event_type="test_event", user_id=17, ip="192.0.2.7",
                                method="GET", path="/test", status_code=200,
                                created_at=datetime(2026, 12, 29), detail_json='{"data": "<test>"}',
                                bucket_start=datetime(2026, 12, 29), total=2)
        candidate = SimpleNamespace(id=candidate_id, ip_key="192.0.2.7",
                                    score=12, hit_count=3, window_seconds=600, priority=1,
                                    last_seen_at=datetime(2026, 12, 29), event_types="test_event",
                                    status=request.query_params.get("status", "open"))
        if path == "/admin/audit":
            name, data = "admin_audit", {"rows": [event] if populated else [], "event_types": ["test_event"],
                                         "filters": {"event_type": "test_event", "user_id": "17", "ip": "192.0.2.7"}}
        elif path == "/admin/audit/digest":
            name, data = "admin_audit_digest", {}
        elif path == "/admin/audit/block-candidates":
            name, data = "admin_block_candidates", {"rows": [candidate] if populated else [],
                                                    "status": candidate.status, "ip_key": "192.0.2.7",
                                                    "msg": request.query_params.get("msg", "")}
        elif path.startswith("/admin/audit/block-candidates/"):
            name, data = "admin_block_candidate_detail", {"candidate": candidate, "evidence_rows": [event] if populated else []}
        elif path.startswith("/admin/console/guest-requests/"):
            name, data = "admin_guest_request_detail", {"no": no}
        else:
            name, data = "admin_" + path.rsplit("/", 1)[-1].replace("-", "_"), {}
        return templates.TemplateResponse(request, name + ".html", {"page": name, **data})

    @app.get("/work")
    def work(request: Request):
        if request.cookies.get("test_session") != "member":
            raise HTTPException(401, "Unauthorized")
        populated = request.query_params.get("populated") == "1"
        count = request.query_params.get("count")
        return templates.TemplateResponse(request, "work_list.html", {
            "page": "work",
            "work_overview": {
                "client": {"total_projects": int(count)} if count is not None else {"total_projects": 1} if populated else {},
                "dev": {"total_contracts": int(count)} if count is not None else {"total_contracts": 2} if populated else {},
                "reviews": {"total_reviews": int(count)} if count is not None else {"total_reviews": 1} if populated else {},
                "active_contracts": [
                    {"role": "Client", "project_no": 7, "project_title": "<Example project>", "status_code": "active", "status_label": "Active", "updated_at_human": "2026-12-29 12:00"},
                    {"role": "Developer", "project_no": 8, "project_title": "Example 2", "status_code": "in_review", "status_label": "In review", "updated_at_human": "2026-12-29 12:00"},
                ] if populated else [],
                "recent_reviews": [
                    {"severity_code": code, "severity_label": code.capitalize(), "created_at_human": "2026-12-29 12:00", "title": "<Example review>", "project_no": 7, "project_title": "<Example project>", "role_label": "Reviewer"}
                    for code in ("high", "medium", "low", "unspecified")
                ] if populated else [],
            },
        })

    @app.get("/work/new-request")
    @app.post("/work/new-request")
    def new_work(request: Request):
        if request.cookies.get("test_session") != "member":
            raise HTTPException(401, "Unauthorized")
        return templates.TemplateResponse(request, "work_new_request.html", {
            "page": "work", "form": {"title": "<Example project>", "description": "<Example description>"},
            "error_message": "Title and description are required." if request.method == "POST" else "",
        })

    @app.get("/work/reviews")
    def work_reviews(request: Request):
        if request.cookies.get("test_session") != "member":
            raise HTTPException(401, "Unauthorized")
        severity = request.query_params.get("filter", "")
        return templates.TemplateResponse(request, "work_reviews.html", {
            "page": "work_reviews", "filter": severity,
            "reviews": [
                {"severity_code": code, "severity_label": code.capitalize(), "title": "<Example review>", "project_title": "<Example project>", "created_at_human": "2026-12-29 12:00"}
                for code in ("high", "medium", "low", "unspecified") if not severity or severity == code
            ] if request.query_params.get("populated") == "1" else [],
        })

    def album_fixture(category):
        return SimpleNamespace(
            id=17, category=category, slug="sample-slug", cover_item_id=27,
            title='Example <album> & "title" 100%', og_image_relpath="album/sample/cover.webp",
        )

    @app.get("/album")
    def album(request: Request):
        albums = [album_fixture(c) for c in ("photo", "media", "project", "archive")] if request.query_params.get("populated") == "1" else []
        return templates.TemplateResponse(request, "album/album_index.html", {"albums": albums})

    @app.get("/album/{category}")
    def album_category(request: Request, category: str):
        albums = [album_fixture(category)] if request.query_params.get("populated") == "1" else []
        return templates.TemplateResponse(request, "album/album_category.html", {"category": category, "albums": albums})

    @app.get("/album/{category}/{slug}")
    @app.get("/album/{category}/{slug}/photobook")
    def album_detail(request: Request, category: str, slug: str):
        if slug != "sample-slug":
            raise HTTPException(404, "Album not found")
        book = request.url.path.endswith("/photobook")
        items = []
        if request.query_params.get("populated") == "1":
            items = [
                SimpleNamespace(kind=kind, title="Example <item> " + kind, original_relpath=f"album/sample/{kind}.bin",
                                thumb_relpath="album/sample/photo.webp" if kind == "photo" else None)
                for kind in (("photo",) if book else ("photo", "video", "audio", "file", "custom-kind"))
            ]
        return templates.TemplateResponse(request, "album/album_photobook.html" if book else "album/album_detail.html",
                                          {"album": album_fixture(category), "items": items})

    @app.get("/email_verifier/")
    def email_verifier(request: Request):
        return templates.TemplateResponse(request, "email_verifier.html", {})

    @app.post("/lookup/email")
    def email_verifier_result(request: Request):
        variant = request.query_params.get("fixture", "complete")
        payload = {
            "input": "<member>@example.test",
            "status": "LIKELY_EXISTS",
            "verdict": {"code": "likely_exists", "label": "LIKELY EXISTS", "reason": "Target accepted but random rejected"},
            "domain": "example.test",
            "dns": {"mx": ["mx.example.test"], "a": True, "aaaa": False},
            "checks": [{"mx": {"host": "mx.example.test"}, "smtp": {
                "tcp": True, "starttls": False, "banner": "<SMTP banner>", "ehlo": "250-STARTTLS",
                "capabilities": ["PIPELINING", "SIZE"], "error": "<raw diagnostic>"
            }}],
        }
        status = 200
        if variant == "missing":
            payload = {"input": "<invalid>", "status": "INVALID", "verdict": {
                "code": "invalid", "label": "INVALID", "reason": "Invalid email format"}}
            status = 400
        elif variant == "limited":
            payload = {"input": "<invalid>", "status": "ERROR", "verdict": {
                "code": "rate_limited", "label": "ERROR", "reason": "Too many requests"}}
            status = 429
        elif variant == "not-found":
            payload.update(status="DOES_NOT_EXIST", verdict={"code": "does_not_exist", "label": "NOT FOUND",
                           "reason": "Server explicitly rejected recipient (definitive)"})
        elif variant == "empty":
            payload.update(dns={"mx": [], "a": False, "aaaa": False}, checks=[])
        if request.query_params.get("format") == "json":
            from fastapi.responses import JSONResponse
            return JSONResponse(payload, status_code=status)
        return templates.TemplateResponse(request, "partials/email_verifier_result.html",
                                          {"result": payload}, status_code=status)

    @app.post("/result")
    def result(request: Request):
        return templates.TemplateResponse(request, "guest_service_request_submitted.html", {"ticket_no": "test"})

    @app.get("/vlog")
    def vlog(request: Request):
        return templates.TemplateResponse(request, "vlog.html", {"user": None})

    @app.get("/api/test")
    def api():
        return {"message": "English"}

    return app, templates


class LocaleNegotiationTests(unittest.TestCase):
    def test_weighted_negotiation(self):
        cases = {
            "ko-KR,ko;q=0.9,en-US;q=0.8": "ko",
            "en-US;q=0.4,ja-JP;q=0.9": "ja",
            "es-MX,es;q=0.8": "es",
            "de-CH": "de",
            "fr-CA": "fr",
            "ZH-hant-HK": "zh-TW",
            "zh-Hans-TW": "zh-CN",
            "zh-MO": "zh-TW",
            "zh-SG": "zh-CN",
            "zh": "zh-CN",
            "zh;q=0,zh-TW;q=0.9": "zh-TW",
            "zh-TW;q=0,zh;q=1": "zh-CN",
            "ko;q=0,fr;q=0.3": "fr",
            "fr;q=0.3,ja;q=0.3": "fr",
            "en;q=0,*;q=0.9": "ko",
            "fr;q=0.8,*;q=0.1": "fr",
            "ru,pt-BR;q=0.7": "ru",
            "fi,pt-BR;q=0.7": "pt",
            "pt-BR,pt;q=0.9,en;q=0.8": "pt",
            "PT-pt": "pt",
            "pt-AO": "pt",
            "pt-MZ": "pt",
            "ru-RU,fi;q=0.5": "ru",
            "ru-RU,ru;q=0.9,en;q=0.8": "ru",
            "RU-by": "ru",
            "ru-KZ": "ru",
            "ru-UA": "ru",
            "ru-KG": "ru",
            "uk-UA,ru;q=0.6": "ru",
            "uk-UA,be-BY;q=0.8,kk-KZ;q=0.7": "en",
            "ru;q=0,pt;q=0.5": "pt",
            "ru-RU;q=0,ru;q=0.8,en;q=0.5": "en",
            "fi-FI,sv;q=0.5": "en",
            "pt;q=0,fr;q=0.5": "fr",
            "pt-BR;q=0,pt;q=0.8,en;q=0.5": "en",
            "ja;q=NaN,ko;q=1.1,de;q=0.7": "de",
            "ja;q=-1,es;q=0.5": "es",
            "en;q=0,*;q=0": "en",
            "ko;q=1.0000,fr;q=0.5": "fr",
            "ko_KR": "en",
            "": "en",
            "\x00ko": "en",
            "a" * 4097: "en",
        }
        for header, expected in cases.items():
            with self.subTest(header=header[:80]):
                self.assertEqual(loc.negotiate_language(header), expected)
        self.assertEqual(loc.negotiate_language(None), "en")

    def test_locale_order_and_portuguese_catalog(self):
        self.assertEqual(tuple(loc.LOCALES), ("en", "ko", "ja", "zh-CN", "zh-TW", "es", "de", "fr", "pt", "ru"))
        self.assertEqual(loc.LOCALES["pt"], ("pt_BR", "Português"))
        self.assertEqual(len(loc.catalog("pt")), 1079)
        self.assertEqual(loc.catalog("pt")["Home"], "Início")
        self.assertEqual(loc.catalog("pt")["Change Password"], "Alterar senha")
        self.assertEqual(sum(value.count("ns1–ns4") for value in loc.catalog("pt").values()), 4)

    def test_russian_catalog(self):
        self.assertEqual(loc.LOCALES["ru"], ("ru_RU", "Русский"))
        self.assertEqual(len(loc.catalog("ru")), 1079)
        self.assertEqual(loc.catalog("ru")["Home"], "Главная")
        self.assertEqual(loc.catalog("ru")["Change Password"], "Изменить пароль")
        self.assertEqual(sum(value.count("ns1–ns4") for value in loc.catalog("ru").values()), 4)

    def test_catalog_rejects_invalid_named_percent_placeholder(self):
        with TemporaryDirectory() as tempdir:
            loc.catalog.cache_clear()
            self.addCleanup(loc.catalog.cache_clear)
            folder = Path(tempdir)
            message = "%(title)s album"
            (folder / "en.json").write_text(json.dumps({message: message}))
            (folder / "pt.json").write_text(json.dumps({message: "Álbum %(name)s"}))
            with patch.object(loc, "_CATALOG_DIR", folder):
                with self.assertRaisesRegex(ValueError, "Invalid locale placeholders"):
                    loc.catalog("pt")

    def test_explicit_language_allowlist(self):
        for code in loc.LOCALES:
            self.assertEqual(loc.explicit_language(code.upper()), code)
        for value in (None, "", "../ko", "<script>", "en-US", "pt-BR", "pt-PT", "ru-RU", "ru-BY", "fi", "x" * 100):
            self.assertIsNone(loc.explicit_language(value))


class LocaleRenderingTests(unittest.TestCase):
    def setUp(self):
        self.enabled = patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "1"})
        self.enabled.start()
        self.addCleanup(self.enabled.stop)
        self.app, self.templates = make_app()
        self.client = TestClient(self.app, base_url="https://testserver")
        self.addCleanup(self.client.close)

    def assert_language(self, response, language, home=True):
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-language"], language)
        self.assertIn(f'<html lang="{language}">', response.text)
        self.assertIn(f'<meta property="og:locale" content="{loc.LOCALES[language][0]}">', response.text)
        if home:
            self.assertIn(f'<link rel="canonical" href="https://glitter.kr/?lang={language}">', response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        self.assertTrue({"accept-language", "cookie", "accept-encoding"}.issubset(
            {item.strip().lower() for item in response.headers["vary"].split(",")}
        ))

    def test_all_catalogs_home_and_metadata(self):
        expected = loc.catalog("en")
        for language in loc.LOCALES:
            with self.subTest(language=language):
                self.assertEqual(loc.catalog(language).keys(), expected.keys())
                response = self.client.get("/", headers={"Accept-Language": language})
                self.assert_language(response, language)
                for key in ("Quiet infrastructure,", "personal operating system.", "Consulting", "Life and traces", "Home · glitter"):
                    self.assertIn(loc.catalog(language)[key], response.text)
                self.assertIn('value="auto" selected', response.text)
                self.assertNotIn("set-cookie", response.headers)
                for alternate in loc.LOCALES:
                    self.assertIn(f'hreflang="{alternate}"', response.text)
                self.assertIn('data-auth-link="1"', response.text)
                self.assertIn(f'id="login-modal" lang="{language}"', response.text)

    def test_language_selector_precedes_home_in_header(self):
        for language in loc.LOCALES:
            with self.subTest(language=language):
                response = self.client.get("/", headers={"Accept-Language": language})
                self.assert_language(response, language)
                text = response.text
                self.assertEqual(text.count('class="locale-form"'), 1)
                header = text.split(f'<header class="app-header app-header-localized" lang="{language}">', 1)[1].split("</header>", 1)[0]
                right = header.split('<div class="nav-right">', 1)[1]
                nav_tag = '<nav class="nav-links" data-nav-menu>'
                self.assertTrue(right.startswith('<div class="nav-utilities"><form class="locale-form"'))
                utilities, navigation = right.split(nav_tag, 1)
                self.assertIn('</form><button', utilities)
                self.assertEqual(utilities.count("data-gkr-theme-settings-open"), 1)
                self.assertLess(utilities.index("</form>"), utilities.index("data-gkr-theme-settings-open"))
                self.assertTrue(utilities.endswith("</div>"))
                self.assertTrue(navigation.startswith('<a href="/" class="nav-link active"'))
                self.assertNotIn("data-gkr-theme-settings-open", navigation)
                nav = right.split(nav_tag, 1)[1].split("</nav>", 1)[0]
                self.assertNotIn('class="locale-form"', nav)
                self.assertNotIn('class="locale-form"', text.split("</header>", 1)[1])
                self.assertIn('/static/css/locale.css?v=8', text)
                self.assertIn('/static/js/locale.js?v=2', text)
                form = right.split('<form class="locale-form"', 1)[1].split("</form>", 1)[0]
                self.assertIn('<span class="locale-compact" aria-hidden="true">', form)
                self.assertIn(f'<span class="locale-code">{language.upper()}</span>', form)
                self.assertIn('data-selected-label=', form)
                self.assertEqual(form.count('<select'), 1)
                self.assertEqual(text.count('id="gkr-language"'), 1)
                self.assertIn('aria-label=', form)
                self.assertNotIn("<label", form)
                self.assertNotIn("<button", form)
                self.assertNotIn("onchange=", form)

    def test_url_cookie_browser_and_reset_priority(self):
        response = self.client.get("/?lang=ja", headers={"Accept-Language": "ko"})
        self.assert_language(response, "ja")
        cookie = response.headers["set-cookie"].lower()
        for attribute in ("gkr_locale=ja", "httponly", "secure", "samesite=lax", "path=/", "max-age="):
            self.assertIn(attribute, cookie)
        self.assertIn('value="ja" lang="ja" selected', response.text)
        self.assertIn('<span class="locale-code">JA</span>', response.text)
        self.assert_language(self.client.get("/", headers={"Accept-Language": "de"}), "ja")
        self.assert_language(self.client.get("/?lang=zh-TW", headers={"Accept-Language": "fr"}), "zh-TW")
        self.assert_language(self.client.get("/?lang=auto", headers={"Accept-Language": "fr"}), "fr")
        self.assert_language(self.client.get("/", headers={"Accept-Language": "de"}), "de")

    def test_portuguese_preference_and_reset(self):
        for header in ("pt-BR", "pt-PT", "pt-AO", "pt-MZ"):
            response = self.client.get("/", headers={"Accept-Language": header})
            self.assert_language(response, "pt")
            self.assertIn('<option value="pt" lang="pt">Português</option>', response.text)
        response = self.client.get("/?lang=pt", headers={"Accept-Language": "ko"})
        self.assert_language(response, "pt")
        self.assertIn("gkr_locale=pt", response.headers["set-cookie"])
        self.assert_language(self.client.get("/login", headers={"Accept-Language": "fr"}), "pt", home=False)
        response = self.client.get("/?lang=auto", headers={"Accept-Language": "fi-FI"})
        self.assert_language(response, "en")
        self.assertIn("max-age=0", response.headers["set-cookie"].lower())
        self.assert_language(self.client.get("/", headers={"Accept-Language": "pt-PT"}), "pt")

    def test_russian_preference_and_reset(self):
        for header in ("ru", "ru-RU", "ru-BY", "ru-KZ", "ru-UA", "ru-KG"):
            response = self.client.get("/", headers={"Accept-Language": header})
            self.assert_language(response, "ru")
            self.assertIn('<option value="ru" lang="ru">Русский</option>', response.text)
            self.assertIn('hreflang="ru"', response.text)
        response = self.client.get("/?lang=ru", headers={"Accept-Language": "ko"})
        self.assert_language(response, "ru")
        self.assertIn("gkr_locale=ru", response.headers["set-cookie"])
        self.assert_language(self.client.get("/login", headers={"Accept-Language": "pt-BR"}), "ru", home=False)
        response = self.client.get("/?lang=auto", headers={"Accept-Language": "uk-UA"})
        self.assert_language(response, "en")
        self.assertIn("max-age=0", response.headers["set-cookie"].lower())
        self.assert_language(self.client.get("/", headers={"Accept-Language": "ru-KZ"}), "ru")

    def test_invalid_query_and_cookie_not_reflected(self):
        for query in ("lang=fi", "lang=ru-RU", "lang=../ko", "lang=ko&lang=ja", "lang=%3Cscript%3E"):
            with self.subTest(query=query):
                response = self.client.get("/?" + query, headers={"Accept-Language": "fr", "Cookie": "gkr_locale=../ko"})
                self.assert_language(response, "fr")
                self.assertNotIn("set-cookie", response.headers)
                self.assertNotIn("<script></script>", response.text)

    def test_default_and_unsupported(self):
        self.assert_language(self.client.get("/"), "en")
        self.assert_language(self.client.get("/", headers={"Accept-Language": "fi-FI"}), "en")

    def test_disabled_and_api_routes(self):
        self.client.get("/?lang=ko")
        with patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "0"}):
            response = self.client.get("/?lang=ja", headers={"Accept-Language": "ko"})
            self.assertIn('<html lang="en">', response.text)
            self.assertNotIn("locale-form", response.text)
            self.assertNotIn("set-cookie", response.headers)
            self.assertNotIn("content-language", response.headers)
        response = self.client.get("/other", headers={"Accept-Language": "ko"})
        self.assert_localized_page(response, "ko", "/g7-signing-key", "G7 Package Signing")
        response = self.client.get("/vlog", headers={"Accept-Language": "ko"})
        self.assertEqual(response.status_code, 200)
        self.assert_localized_page(response, "ko", "/vlog", "Glitter Gim · Lifestyle Vlog")
        response = self.client.get("/api/test", headers={"Accept-Language": "ja"})
        self.assertEqual(response.json(), {"message": "English"})
        self.assertNotIn("content-language", response.headers)

    def test_vlog_all_languages_and_shared_components(self):
        for language in loc.LOCALES:
            with self.subTest(language=language):
                result = self.client.get("/vlog", params={"lang": language, "sent": "1"})
                self.assert_localized_page(result, language, "/vlog", "Glitter Gim · Lifestyle Vlog")
                rendered = html.unescape(result.text)
                for key in ("Glitter's lifestyle", "Connect to Glitter", "Manager information",
                            "Your message has been sent.", "Failed to load Kakao Map.",
                            "View original image", "Send a message to Glitter"):
                    self.assertIn(loc.catalog(language)[key], rendered)
                for marker in ('id="gkr-language"', 'id="login-modal"', 'id="location-trigger"',
                               'action="/send_message"', 'name="website"', 'href="/hwi/about/"',
                               'id="km-first-load"', 'id="kakao-map-section"', 'id="vlog-notice"'):
                    self.assertIn(marker, rendered)
                self.assertNotIn("/static/css/vlog/glitter.css", rendered)
                self.assertNotIn("/static/js/vlog/theme-toggle.js", rendered)
                self.assertEqual(rendered.count("<main "), 1)
                self.assertEqual(rendered.count('id="gkr-language"'), 1)
                self.assertEqual(rendered.count('id="kakao-map-section"'), 1)
                failure = self.client.get("/vlog", params={"lang": language, "sent": "0"})
                self.assertIn(loc.catalog(language)["Message could not be sent."], html.unescape(failure.text))
        self.client.get("/vlog?lang=ja")
        self.assertEqual(self.client.get("/").headers["content-language"], "ja")
        self.assertEqual(self.client.get("/vlog?lang=auto", headers={"Accept-Language": "ko"}).headers["content-language"], "ko")
        with patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "0"}):
            result = self.client.get("/vlog?lang=ja")
            self.assertIn('<html lang="en">', result.text)
            self.assertNotIn('id="gkr-language"', result.text)

    def test_invalid_catalog_falls_back(self):
        with TemporaryDirectory() as tempdir:
            loc.catalog.cache_clear()
            self.addCleanup(loc.catalog.cache_clear)
            folder = Path(tempdir)
            (folder / "ko.json").write_text(json.dumps({"Home": "Home"}))
            (folder / "en.json").write_text(json.dumps({"Home": "Home", "Work": "Work"}))
            with patch.object(loc, "_CATALOG_DIR", folder):
                response = self.client.get("/?lang=ko")
                self.assert_language(response, "en")
                self.assertNotIn("set-cookie", response.headers)

    def test_parallel_requests_do_not_share_locale(self):
        def request_language(language):
            with TestClient(self.app, base_url="https://testserver") as client:
                response = client.get("/", headers={"Accept-Language": language})
                return language, response.headers["content-language"], f'<html lang="{language}">' in response.text

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(request_language, list(loc.LOCALES) * 3))
        self.assertTrue(all(expected == actual and present for expected, actual, present in results))

    def assert_mixed(self, response, language, standalone=False):
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-language"], "en")
        self.assertIn('<html lang="en">', response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        self.assertTrue({"accept-language", "cookie"}.issubset(
            {item.strip().lower() for item in response.headers["vary"].split(",")}
        ))
        self.assertIn(f'<span class="locale-code">{language.upper()}</span>', response.text)
        self.assertIn(f'class="locale-form" method="get" lang="{language}"', response.text)
        self.assertIn('/static/css/locale.css?v=8', response.text)
        self.assertIn('/static/js/locale.js?v=2', response.text)
        if not standalone:
            self.assertIn(f'<header class="app-header app-header-localized" lang="{language}">', response.text)
            self.assertIn(f'<footer class="site-footer-bar" lang="{language}">', response.text)
            self.assertIn('<meta property="og:locale" content="en_US">', response.text)
            self.assertIn('/static/css/common-shell.css?v=1', response.text)

    def test_auth_page_language_persistence(self):
        for language in loc.LOCALES:
            response = self.client.get(f"/infra?lang={language}", headers={"Accept-Language": "en"})
            self.assert_localized_page(response, language, "/infra", "Self-Verified Security, Without External Proxies")
            for path in ("/login?next=/admin/console/users", "/register"):
                with self.subTest(language=language, path=path):
                    response = self.client.get(path, headers={"Accept-Language": "fr"})
                    self.assert_language(response, language, home=False)
                    if path.startswith("/login"):
                        self.assertIn('data-next="/admin/console/users"', response.text)
            self.assert_language(self.client.get("/", headers={"Accept-Language": "fr"}), language)
        self.assert_localized_page(self.client.get("/infra?lang=auto", headers={"Accept-Language": "ko"}), "ko", "/infra", "Self-Verified Security, Without External Proxies")
        self.assert_language(self.client.get("/", headers={"Accept-Language": "ja"}), "ja")

    def test_auth_full_documents_and_modal_messages(self):
        for language in loc.LOCALES:
            for path, markers in (
                ("/login", ("Account login", "Log in with a passkey")),
                ("/register", ("Create your account", "Send verification email")),
                ("/register?stage=verified", ("Terms of Service", "Article 13 (Jurisdiction)", "I agree to the Terms of Service")),
                ("/register_success", ("Check your email",)),
                ("/reset-password?token=test-reset-token", ("Choose a new password", "Update password")),
                ("/change_password", ("Change Password", "Current Password")),
                ("/test-admin-login", ("Admin access only",)),
            ):
                with self.subTest(language=language, path=path):
                    response = self.client.get(path, headers={"Accept-Language": language})
                    self.assert_language(response, language, home=False)
                    plain = html.unescape(response.text)
                    for marker in markers:
                        self.assertIn(loc.catalog(language)[marker], plain)
                    for modal in ("login-modal", "password-reset-modal", "temp-access-modal"):
                        self.assertIn(f'id="{modal}" lang="{language}"', response.text)
                        self.assertEqual(response.text.count(f'id="{modal}"'), 1)
                    data = re.search(r"data-auth-messages='([^']*)'", response.text)
                    self.assertIsNotNone(data)
                    messages = json.loads(data.group(1))
                    for key, value in messages.items():
                        self.assertEqual(value, loc.catalog(language)[key])
                    self.assertIn("If an eligible account exists, a password reset link will be sent.", messages)
                    self.assertNotIn("Not a member.", messages)
                    if path.startswith("/login"):
                        self.assertNotIn('id="login-password-reset-modal"', response.text)
                    if path.startswith("/reset-password"):
                        self.assertIn('value="test-reset-token"', response.text)
                        self.assertNotRegex(response.text, r'<(?:meta|link)[^>]*test-reset-token')
        response = self.client.get("/login", headers={"Accept-Language": "fi-FI"})
        self.assert_language(response, "en", home=False)

    def test_ip_footer_uses_shared_locale(self):
        for language in loc.LOCALES:
            with self.subTest(language=language):
                response = self.client.get(f"/ip?lang={language}")
                self.assert_localized_page(response, language, "/ip", "IP Info / Loc. Ver.")
                text = response.text
                footer = text.split(f'<footer class="site-footer-bar" lang="{language}">', 1)[1].split("</footer>", 1)[0]
                for key in ("Business Registration No.:", "Mail Order Business:", "Location", "Address:", "Personal Information Manager:", "All rights reserved."):
                    self.assertIn(loc.catalog(language)[key], footer)
                self.assertIn(f'<a id="location-trigger" href="#kakao-map-section">{loc.catalog(language)["Location"]}</a>', footer)
                self.assertEqual(text.count('id="location-trigger"'), 1)
                self.assertEqual(text.count('id="kakao-map-section"'), 1)
                self.assertIn(f'id="kakao-map-section" class="km-sheet" lang="{language}"', text)
                for key in ("Loading map...", "Failed to load Kakao Map.", "Failed to initialize Kakao Map.", "JS key missing: check Kakao JS key."):
                    self.assertIn(loc.catalog(language)[key], html.unescape(text))
                self.assertIn('id="kakao-sdk"', text)
                self.assertIn('/static/js/footer/footer-bottomsheet.js?v=1', text)
                self.assertNotIn('id="location-trigger"', self.client.get("/").text)

    def test_member_and_admin_shells(self):
        for path in ("/profile", "/work", "/work/new-request", "/work/reviews", "/admin/console/users"):
            response = self.client.get(path + "?lang=ja")
            self.assertEqual(response.status_code, 401)
            self.assertNotIn("set-cookie", response.headers)
            self.assertNotIn("content-language", response.headers)

        self.client.cookies.set("test_session", "member")
        response = self.client.get("/profile?lang=ko")
        self.assert_language(response, "ko", home=False)
        self.assertIn('id="profile-email" hidden', response.text)
        self.assertIn('/static/css/profile.css?v=1', response.text)
        self.assert_language(self.client.get("/work"), "ko", home=False)
        self.assertEqual(self.client.get("/admin/console/users").status_code, 401)

        self.client.cookies.set("test_session", "admin")
        self.assert_language(self.client.get("/admin/console/users"), "ko", home=False)
        self.client.cookies.delete("test_session")
        self.assert_language(self.client.get("/login"), "ko", home=False)
        self.assert_language(self.client.get("/"), "ko")

    def test_member_pages_all_languages(self):
        self.client.cookies.set("test_session", "member")
        for language in loc.LOCALES:
            self.client.get(f"/profile?lang={language}")
            for path, markers in (
                ("/profile", ("Account info", "Change image", "Change password", "Current password", "Save changes", "user", "verified")),
                ("/work", ("Work overview", "My requests", "My contracts", "Active contracts", "Quick actions", "No active contracts for now.", "No recent reviews.")),
                ("/work?tab=client", ("Client dashboard", "Work overview")),
                ("/work?tab=developer", ("Developer dashboard", "Work overview")),
                ("/work/new-request", ("Create new request", "Title", "Description", "Create request")),
                ("/work/reviews", ("Review history", "No reviews.", "All", "High", "Medium", "Low")),
            ):
                with self.subTest(language=language, path=path):
                    response = self.client.get(path, headers={"Accept-Language": "en"})
                    self.assert_language(response, language, home=False)
                    for key in markers:
                        self.assertIn(loc.catalog(language)[key], html.unescape(response.text))
                    if path == "/profile":
                        self.assertIn('value="Member"', response.text)
                        self.assertIn('member@example.test', response.text)
                        self.assertIn(f'alt="{loc.catalog(language)["Avatar"]}"', response.text)
                        self.assertIn('/static/js/auth_client.js?v=3', response.text)
                        messages = json.loads(re.search(r"data-auth-messages='([^']*)'", response.text)[1])
                        for key in ("Profile updated.", "Profile update failed.", "New passwords do not match.", "Incorrect password", "Avatar updated.", "Unsupported image type", "Avatar grant failed."):
                            self.assertEqual(messages[key], loc.catalog(language)[key])
            for role in ("admin", "superadmin"):
                response = self.client.get("/profile", params={"role": role})
                self.assertIn(f'>{loc.catalog(language)[role]}</span>', html.unescape(response.text))
            response = self.client.get("/work?populated=1")
            self.assert_language(response, language, home=False)
            for key in ("Client", "Developer", "Active", "In review", "High", "Medium", "Low", "Unspecified", "Reviewer", "project", "review"):
                self.assertIn(loc.catalog(language)[key], html.unescape(response.text))
            expected_contract = loc.russian_count_forms()["contract"][1] if language == "ru" else loc.catalog(language)["contracts"]
            self.assertIn(f'>{expected_contract}</span>', html.unescape(response.text))
            for value in ("&lt;Example project&gt;", "&lt;Example review&gt;", "2026-12-29 12:00", 'href="/work/projects/7"', "work-status-in_review", "work-role-client"):
                self.assertIn(value, response.text)
            for severity in ("high", "medium", "low"):
                response = self.client.get(f"/work/reviews?populated=1&filter={severity}")
                self.assert_language(response, language, home=False)
                self.assertIn(f'sev-{severity}', response.text)
                self.assertIn(loc.catalog(language)[severity.capitalize()], html.unescape(response.text))
                self.assertIn("&lt;Example review&gt;", response.text)
            response = self.client.post("/work/new-request?lang=en")
            self.assert_language(response, language, home=False)
            self.assertIn(loc.catalog(language)["Title and description are required."], html.unescape(response.text))
            self.assertIn('value="&lt;Example project&gt;"', response.text)
            self.assertIn("&lt;Example description&gt;", response.text)
            self.assertNotIn("set-cookie", response.headers)
        self.client.cookies.delete("gkr_locale")
        self.assert_language(self.client.get("/profile", headers={"Accept-Language": "fi-FI"}), "en", home=False)
        with patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "0"}):
            response = self.client.get("/work?lang=ja")
            self.assertIn('<html lang="en">', response.text)
            self.assertIn("Work overview", response.text)
            self.assertNotIn("content-language", response.headers)

    def test_work_count_labels_all_languages(self):
        self.client.cookies.set("test_session", "member")
        sample = {0: 2, 1: 0, 2: 1, 3: 1, 4: 1, 5: 2, 10: 2, 11: 2, 12: 2, 13: 2, 14: 2,
                  19: 2, 20: 2, 21: 0, 22: 1, 24: 1, 25: 2, 100: 2, 101: 0, 102: 1, 111: 2,
                  112: 2, 114: 2, 121: 0, 122: 1, 1001: 0, 1002: 1}
        russian = [
            ("проект", "проекта", "проектов"),
            ("контракт", "контракта", "контрактов"),
            ("проверка", "проверки", "проверок"),
        ]
        pairs = (("project", "projects"), ("contract", "contracts"), ("review", "reviews"))
        for language in loc.LOCALES:
            counts = sample if language == "ru" else (0, 1, 2, 21)
            for count in counts:
                with self.subTest(language=language, count=count):
                    response = self.client.get("/work", params={"lang": language, "count": count})
                    self.assert_language(response, language, home=False)
                    pills = re.findall(r'class="work-summary-pill-value">([^<]+)</span><span class="work-summary-pill-text">([^<]+)</span>', html.unescape(response.text))
                    labels = [forms[sample[count]] for forms in russian] if language == "ru" else [
                        loc.catalog(language)[singular if count == 1 else plural] for singular, plural in pairs
                    ]
                    self.assertEqual(pills, [(str(count), label) for label in labels])
        with patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "0"}):
            response = self.client.get("/work?lang=ru&count=21")
            self.assertIn('class="work-summary-pill-text">projects</span>', response.text)
            self.assertIn('<html lang="en">', response.text)

    def test_invalid_russian_count_forms_fallback(self):
        self.client.cookies.set("test_session", "member")
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "counts").mkdir()
            for language in ("en", "ru"):
                (root / f"{language}.json").write_bytes((loc._CATALOG_DIR / f"{language}.json").read_bytes())
            path = root / "counts" / "ru.json"
            invalid = (
                None, "{}", '{"project": ["a", "b", "c"], "project": ["a", "b", "c"]}',
                json.dumps({"project": ["a", "b", "c"], "contract": ["a", "b", "c"], "review": ["a", "", "c"]}),
            )
            with patch.object(loc, "_CATALOG_DIR", root):
                loc.catalog.cache_clear()
                loc.russian_count_forms.cache_clear()
                try:
                    for source in invalid:
                        with self.subTest(source=source):
                            if source is not None:
                                path.write_text(source, encoding="utf-8")
                            loc.russian_count_forms.cache_clear()
                            response = self.client.get("/work?lang=ru&count=2")
                            self.assert_language(response, "en", home=False)
                            self.assertIn('class="work-summary-pill-text">projects</span>', response.text)
                            self.assertNotIn("set-cookie", response.headers)
                finally:
                    loc.catalog.cache_clear()
                    loc.russian_count_forms.cache_clear()

    def test_language_selector_order_and_count(self):
        for language in loc.LOCALES:
            with self.subTest(language=language):
                response = self.client.get("/", headers={"Accept-Language": language})
                source = response.text.split('id="gkr-language"', 1)[1].split("</select>", 1)[0]
                self.assertEqual(re.findall(r'<option value="([^"]+)"', source), ["auto", *loc.LOCALES])
                self.assertEqual(source.count(" selected"), 1)
                for code, (_, name) in loc.LOCALES.items():
                    self.assertIn(f'value="{code}" lang="{code}">{name}</option>', html.unescape(source))

    def test_admin_documents_all_languages(self):
        routes = {
            "/admin/console/users": ("Admin Users", "Verified only"),
            "/admin/audit": ("Audit Trail", "Event Type"),
            "/admin/audit/digest": ("Audit Digest", "Anomaly Flags"),
            "/admin/audit/block-candidates": ("Block Candidates", "Manual approval queue"),
            "/admin/audit/block-candidates/1": ("Block Candidate Detail", "Evidence Timeline (Last 60 Minutes)"),
            "/admin/console/presence": ("Global Presence", "Rooms summary"),
            "/admin/console/guest-requests": ("Guest Requests", "Submitted one-time service requests"),
            "/admin/console/guest-requests/1": ("Guest Request #%(no)s", "View, edit and manage request"),
            "/admin/console/album": ("Create Album", "Upload Item"),
        }
        for session in (None, "member"):
            if session:
                self.client.cookies.set("test_session", session)
            for path in routes:
                response = self.client.get(path + "?lang=fr")
                self.assertEqual(response.status_code, 401)
                self.assertNotIn("set-cookie", response.headers)
                self.assertNotIn("admin-locale-data", response.text)
        self.client.cookies.set("test_session", "admin")
        for language in loc.LOCALES:
            catalog = loc.catalog(language)
            for path, labels in routes.items():
                with self.subTest(language=language, path=path):
                    response = self.client.get(path + "?lang=" + language)
                    self.assert_language(response, language, home=False)
                    self.assertEqual(response.text.count('class="locale-form"'), 1)
                    self.assertIn('/static/js/admin_locale.js?v=1', response.text)
                    self.assertIn('data-admin-messages=', response.text)
                    for label in labels:
                        value = catalog[label]
                        if "%(no)s" in value:
                            value %= {"no": 1}
                        self.assertIn(value, html.unescape(response.text))
                    messages = json.loads(html.unescape(re.search(r"data-admin-messages='([^']*)'", response.text)[1]))
                    for key, value in messages.items():
                        self.assertEqual(catalog[key], value)
                        self.assertEqual(sorted(re.findall(r"\{\w+\}", key)), sorted(re.findall(r"\{\w+\}", value)))
                    if path.endswith("/album"):
                        for key in ("photo", "video", "audio", "file", "public", "unlisted", "private", "1", "0"):
                            self.assertIn(f'value="{key}"', response.text)
                        self.assertIn('/static/js/album/admin_album.js?v=2', response.text)

    def test_admin_audit_data_and_candidate_status(self):
        self.client.cookies.set("test_session", "admin")
        for language in loc.LOCALES:
            catalog = loc.catalog(language)
            response = self.client.get("/admin/audit?populated=1&lang=" + language)
            self.assertIn('value="test_event"', response.text)
            self.assertIn('<td>test_event</td>', response.text)
            self.assertIn('192.0.2.7', response.text)
            self.assertIn('&lt;test&gt;', response.text)
            self.assertNotIn('<test>', response.text)
            for status in ("open", "approved", "rejected", "expired", "custom<code>"):
                response = self.client.get("/admin/audit/block-candidates", params={"populated": "1", "status": status, "msg": "approve_failed:ExampleError"})
                self.assertIn(catalog["Failed to approve candidate."], html.unescape(response.text))
                if status == "custom<code>":
                    self.assertIn('custom&lt;code&gt;', response.text)
                    self.assertNotIn('custom<code>', response.text)
                else:
                    self.assertIn(f'class="block-candidate-status status-{status}">{catalog[status.capitalize()]}</span>', html.unescape(response.text))
                    self.assertIn(f'value="{status}" selected', response.text)
                self.assertEqual('data-action="approve"' in response.text, status == "open")
                response = self.client.get("/admin/audit/block-candidates/1", params={"status": status, "populated": "1"})
                self.assertIn('test_event', response.text)
                self.assertIn('192.0.2.7', response.text)
            response = self.client.get("/admin/audit/block-candidates")
            self.assertIn(catalog["No candidates found"], html.unescape(response.text))
        with patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "0"}):
            response = self.client.get("/admin/console/users?lang=ja")
            self.assertIn('<html lang="en">', response.text)
            self.assertIn("Admin Users", response.text)
            self.assertNotIn("content-language", response.headers)

    def test_email_verifier_documents_and_fragments(self):
        for language in loc.LOCALES:
            with self.subTest(language=language):
                catalog = loc.catalog(language)
                response = self.client.get("/email_verifier/", params={"lang": language})
                self.assert_language(response, language, home=False)
                self.assertIn(f'<link rel="canonical" href="https://glitter.kr/email_verifier/?lang={language}">', response.text)
                self.assertEqual(response.text.count('class="locale-form"'), 1)
                self.assertIn('/static/js/email_verifier.js?v=2', response.text)
                for key in ("Email Verifier", "Probe", "MX + SMTP probe (mailbox existence is best-effort)", "Loading...", "Network error."):
                    self.assertIn(catalog[key], html.unescape(response.text))
                for alternate in loc.LOCALES:
                    self.assertIn(f'hreflang="{alternate}" href="https://glitter.kr/email_verifier/?lang={alternate}"', response.text)
                for variant, expected_status, status_code, keys in (
                    ("complete", "LIKELY_EXISTS", 200, ("Summary", "Likely exists", "Target accepted but random rejected", "Capabilities", "Yes", "No")),
                    ("missing", "INVALID", 400, ("Invalid", "Invalid email format")),
                    ("limited", "ERROR", 429, ("Error", "Too many requests")),
                    ("not-found", "DOES_NOT_EXIST", 200, ("Not found", "Server explicitly rejected recipient (definitive)")),
                    ("empty", "LIKELY_EXISTS", 200, ("No MX record", "No SMTP checks")),
                ):
                    result = self.client.post("/lookup/email", params={"fixture": variant, "lang": "ru" if language != "ru" else "ko"}, headers={"Accept-Language": "ru" if language != "ru" else "ko"})
                    self.assertEqual(result.status_code, status_code)
                    self.assertEqual(result.headers["content-language"], language)
                    self.assertEqual(result.headers["cache-control"], "private, no-store")
                    self.assertNotIn("set-cookie", result.headers)
                    self.assertIn(f'data-ev-fragment lang="{language}" data-status="{expected_status}"', result.text)
                    self.assertNotIn("locale-form", result.text)
                    for key in keys:
                        self.assertIn(catalog[key], html.unescape(result.text))
                    if variant == "complete":
                        for raw in ("&lt;SMTP banner&gt;", "&lt;raw diagnostic&gt;", "PIPELINING", "mx.example.test", "&lt;member&gt;@example.test"):
                            self.assertIn(raw, result.text)
                        self.assertIn('data-verdict="likely_exists"', result.text)
                    if variant in ("missing", "limited", "not-found"):
                        self.assertNotIn('>DNS</h2>', result.text)
                json_result = self.client.post("/lookup/email?format=json")
                self.assertEqual(json_result.json()["status"], "LIKELY_EXISTS")
                self.assertEqual(json_result.json()["verdict"]["label"], "LIKELY EXISTS")
                self.assertNotIn("content-language", json_result.headers)
        response = self.client.get("/email_verifier/?lang=auto", headers={"Accept-Language": "fi-FI,sv;q=0.5"})
        self.assert_language(response, "en", home=False)
        self.assertIn("max-age=0", response.headers["set-cookie"].lower())
        with patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "0"}):
            response = self.client.get("/email_verifier/?lang=ja")
            self.assertIn('<html lang="en">', response.text)
            self.assertNotIn("locale-form", response.text)
            result = self.client.post("/lookup/email?fixture=missing")
            self.assertIn('data-ev-fragment lang="en"', result.text)
            self.assertNotIn("content-language", result.headers)

    def assert_album_document(self, response, language, canonical):
        self.assert_language(response, language, home=False)
        self.assertIn(f'<link rel="canonical" href="https://glitter.kr{canonical}">', response.text)
        self.assertIn(f'<meta property="og:url" content="https://glitter.kr{canonical}">', response.text)
        self.assertIn('/static/css/album/album.css?v=2', response.text)
        self.assertIn('/static/js/album/album.js', response.text)
        self.assertEqual(response.text.count('class="locale-form"'), 1)
        self.assertIn(f'method="get" lang="{language}"', response.text)
        self.assertIn('/static/css/locale.css?v=8', response.text)
        self.assertIn('/static/js/locale.js?v=2', response.text)

    def test_album_documents_all_languages(self):
        categories = ("photo", "media", "project", "archive")
        title = 'Example <album> & "title" 100%'
        for language in loc.LOCALES:
            catalog = loc.catalog(language)
            with self.subTest(language=language):
                response = self.client.get(f"/album?lang={language}&populated=1")
                self.assert_album_document(response, language, "/album")
                plain = html.unescape(response.text)
                self.assertIn(f'<title>{catalog["Album · glitter"]}</title>', plain)
                self.assertIn(f'<h1>{catalog["Album"]}</h1>', plain)
                self.assertIn(title, plain)
                self.assertNotIn("Example <album>", response.text)
                self.assertIn('data-cover="27" data-album-id="17"', response.text)
                for category in categories:
                    self.assertIn(f'href="/album/{category}/sample-slug"', response.text)
                    self.assertIn(f'href="/album/{category}">{catalog[category.capitalize()]}</a>', plain)
                    category_response = self.client.get(f"/album/{category}?populated=1", headers={"Accept-Language": "en"})
                    self.assert_album_document(category_response, language, f"/album/{category}")
                    cplain = html.unescape(category_response.text)
                    expected = catalog["%(category)s Albums · glitter"] % {"category": catalog[category.capitalize()]}
                    self.assertIn(f'<title>{expected}</title>', cplain)
                    self.assertIn(f'<h1>{catalog[category.capitalize()]}</h1>', cplain)
                for book in (False, True):
                    path = "/album/photo/sample-slug" + ("/photobook" if book else "")
                    response = self.client.get(path + "?populated=1")
                    self.assert_album_document(response, language, path)
                    plain = html.unescape(response.text)
                    key = "%(title)s · Photobook · glitter" if book else "%(title)s · Album · glitter"
                    self.assertIn(f'<title>{catalog[key] % {"title": title}}</title>', plain)
                    self.assertIn(title, plain)
                    self.assertNotIn("Example <album>", response.text)
                    self.assertNotIn('"title" 100%', response.text)
                    self.assertIn('https://glitter.kr/data/album/sample/cover.webp', response.text)
                    self.assertIn('src="/data/album/sample/photo.webp"', response.text)
                    if book:
                        self.assertIn(catalog["Grid"], plain)
                        self.assertNotIn("custom-kind", plain)
                    else:
                        self.assertIn(catalog["Photobook"], plain)
                        self.assertIn(catalog["Back"], plain)
                        for kind in ("video", "audio", "file"):
                            self.assertIn(f'<div class="file-box">{catalog[kind.capitalize()]}</div>', plain)
                            self.assertIn(f'href="/data/album/sample/{kind}.bin"', response.text)
                        self.assertIn('<div class="file-box">custom-kind</div>', response.text)
                        self.assertIn("Example &lt;item&gt;", response.text)

    def test_album_empty_and_unknown_categories(self):
        for language in loc.LOCALES:
            self.client.get(f"/album?lang={language}")
            for path, key in (("/album", "No albums."), ("/album/media", "No albums."),
                              ("/album/photo/sample-slug", "No items in this album."),
                              ("/album/photo/sample-slug/photobook", "No photos in this album.")):
                response = self.client.get(path)
                self.assert_album_document(response, language, path)
                self.assertIn(loc.catalog(language)[key], html.unescape(response.text))
            response = self.client.get("/album/custom%3Ctag%3E%26")
            self.assertIn("custom&lt;tag&gt;&amp;", response.text)
            self.assertNotIn("custom<tag>", response.text)
            response = self.client.get("/album/photo/missing?lang=fr")
            self.assertEqual(response.status_code, 404)
            self.assertEqual(response.json(), {"detail": "Album not found"})
            self.assertNotIn("set-cookie", response.headers)

    def test_album_language_priority_and_disabled(self):
        self.assert_album_document(self.client.get("/album?lang=auto", headers={"Accept-Language": "fi-FI"}), "en", "/album")
        response = self.client.get("/album/photo?lang=de", headers={"Accept-Language": "ko"})
        self.assert_album_document(response, "de", "/album/photo")
        self.assertIn("gkr_locale=de", response.headers["set-cookie"])
        self.assert_album_document(self.client.get("/album/photo/sample-slug/photobook", headers={"Accept-Language": "ja"}), "de", "/album/photo/sample-slug/photobook")
        response = self.client.get("/album?lang=auto", headers={"Accept-Language": "fr"})
        self.assert_album_document(response, "fr", "/album")
        self.assertIn("Max-Age=0", response.headers["set-cookie"])
        self.assert_album_document(self.client.get("/album", headers={"Accept-Language": "ko"}), "ko", "/album")
        with patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "0"}):
            response = self.client.get("/album?lang=ja")
            self.assertIn('<html lang="en">', response.text)
            self.assertIn("<h1>Album</h1>", response.text)
            self.assertNotIn("locale-form", response.text)
            self.assertNotIn("content-language", response.headers)

    def test_post_result_does_not_switch_or_set_cookie(self):
        self.client.get("/?lang=ko")
        response = self.client.post("/result?lang=ja")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-language"], "ko")
        self.assertIn('lang="ko"', response.text)
        self.assertIn(loc.catalog("ko")["Request submitted"], response.text)
        self.assertIn('name="lang" disabled', response.text)
        self.assertNotIn("set-cookie", response.headers)
        self.assert_language(self.client.get("/"), "ko")

    def test_shared_shell_template_coverage_and_wiring(self):
        for name in self.templates.env.list_templates(extensions=["html"]):
            source, _, _ = self.templates.env.loader.get_source(self.templates.env, name)
            tree = self.templates.env.parse(source)
            if any(isinstance(node.template, nodes.Const) and node.template.value == "base.html"
                   for node in tree.find_all(nodes.Extends)):
                self.assertIn(name, loc._SHARED_SHELL)
        for filename in ("routers.py", "album_web.py"):
            source = (TEMPLATE_DIR.parents[1] / "core" / filename).read_text()
            tree = ast.parse(source)
            self.assertTrue(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                                and node.func.id == "LocalizedTemplates" for node in ast.walk(tree)))

    def test_catalog_integrity_and_js_literal_coverage(self):
        from collections import Counter
        catalog_dir = TEMPLATE_DIR.parent / "locales"
        expected = set(loc.catalog("en"))
        placeholder = re.compile(r"\{[A-Za-z_][A-Za-z0-9_.-]*\}")
        for language in loc.LOCALES:
            raw = json.loads((catalog_dir / f"{language}.json").read_text(), object_pairs_hook=loc._unique_messages)
            self.assertEqual(set(raw), expected)
            for key, value in raw.items():
                self.assertEqual(Counter(placeholder.findall(key)), Counter(placeholder.findall(value)), (language, key))
                self.assertNotIn("\ufffd", value, (language, key))
                self.assertNotRegex(value, r"ns1[–-]ns5")
        for path in (TEMPLATE_DIR.parent / "static" / "js").rglob("*.js"):
            source = path.read_text(encoding="utf-8")
            for match in re.finditer(r"\b(?:gkrAuthText|gkrAdminText|gkrAdminHTML|gkrInfraText)\(\s*(['\"])([^'\"]+)\1", source):
                self.assertIn(match[2], expected, str(path))
        with self.assertRaises(ValueError):
            loc._unique_messages([("A", "A"), ("A", "B")])

    def test_source_identical_terms_are_allowlisted(self):
        allowed = {
            "de": {"Album", "Hosting", "Whitepaper", "Region:", "ISP:", "🌐 Edge", "🧩 Microservices",
                   "🖥️ Host", "Port(s)", "Loopback", "Isolation", "Optional", "Domain (optional)",
                   "Mail (SMTP / IMAP)", "Mail (SMTP/IMAP/POP)", "Status", "Server", "OK", "SPF/DMARC",
                   "%(title)s · Album · glitter", "Album · glitter", "Audio", "Video", "Audit", "Host",
                   "Normal", "Online", "Online:", "Slug", "Ticket", "glitter (global)", "Banner", "Catch-all",
                   "Kim Gwanghwi · Glitter Gim"},
            "es": {"ISP:", "🖥️ Host", "SPF/DMARC", "Avatar", "Audio", "Host", "No", "Normal",
                   "Slug", "Ticket", "Total", "glitter (global)", "Banner", "Error",
                   "Kim Gwanghwi · Glitter Gim"},
            "fr": {"Album", "Service", "Active", "🧩 Microservices", "Port(s)", "Public", "Isolation",
                   "Introduction", "Conclusion", "01 · Introduction", "Note", "Notes", "12 · Conclusion",
                   "OK", "SPF/DMARC", "Avatar", "Client", "Description", "%(title)s · Album · glitter",
                   "Album · glitter", "Audio", "Actions", "Albums", "Audit", "Normal", "Score", "Slug",
                   "Source", "Ticket", "Total", "Zones", "glitter (global)", "Verdict",
                   "Kim Gwanghwi · Glitter Gim"},
            "ja": {"ISP:", "SPF/DMARC"},
            "ko": {"ISP:", "SPF/DMARC"},
            "pt": {"Div.", "core_SVC", "🖥️ Host", "Loopback", "Status", "OK", "SPF/DMARC", "Avatar",
                   "Host", "Normal", "Online", "Online:", "Total", "glitter (global)", "Banner", "Catch-all",
                   "Kakao Map", "Kim Gwanghwi · Glitter Gim"},
            "ru": {"core_SVC", "Loopback", "OK", "SPF/DMARC", "Catch-all", "Kakao Map"},
            "zh-CN": {"SPF/DMARC"},
            "zh-TW": {"SPF/DMARC"},
        }
        self.assertEqual(set(allowed), set(loc.LOCALES) - {"en"})
        for language, terms in allowed.items():
            with self.subTest(language=language):
                identical = {key for key, value in loc.catalog(language).items() if key == value}
                self.assertLessEqual(identical, terms)

    def test_localized_mobile_menu_assets(self):
        css = (TEMPLATE_DIR.parent / "static" / "css" / "locale.css").read_text()
        desktop = css.split("@media (min-width: 1025px)", 1)[1].split("@media (max-width: 1024px)", 1)[0]
        for rule in ("field-sizing: content;", "padding-inline: 24px;", "text-align: center;", "text-align-last: center;", "@supports not (field-sizing: content)", "content: attr(data-selected-label);"):
            self.assertIn(rule, desktop)
        mobile = css.split("@media (max-width: 1024px)", 1)[1].split("@media (max-width: 360px)", 1)[0]
        self.assertIn("overflow-y: auto;", mobile)
        self.assertIn("overscroll-behavior: contain;", mobile)
        self.assertRegex(mobile, r"\.app-header-localized \.nav-user-menu\s*\{\s*position: static;")
        self.assertIn("overflow-wrap: anywhere;", mobile)
        for name in self.templates.env.list_templates(extensions=["html"]):
            source, _, _ = self.templates.env.loader.get_source(self.templates.env, name)
            if "/static/css/locale.css" in source:
                self.assertIn("/static/css/locale.css?v=8", source, name)
                self.assertNotIn("/static/css/locale.css?v=7", source, name)
                self.assertNotIn("/static/css/locale.css?v=6", source, name)

    def test_locale_catalog_rejects_placeholder_mismatch(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "en.json").write_text(json.dumps({"Delete user {user}?": "Delete user {user}?"}))
            (root / "fr.json").write_text(json.dumps({"Delete user {user}?": "Supprimer cet utilisateur ?"}))
            with patch.object(loc, "_CATALOG_DIR", root):
                loc.catalog.cache_clear()
                try:
                    with self.assertRaises(ValueError):
                        loc.catalog("fr")
                finally:
                    loc.catalog.cache_clear()

    def test_templates_compile_and_catalog_keys_match(self):
        for name in self.templates.env.list_templates(extensions=["html"]):
            with self.subTest(template=name):
                self.templates.env.get_template(name)
        keys = set()
        for name in self.templates.env.list_templates(extensions=["html"]):
            source, _, _ = self.templates.env.loader.get_source(self.templates.env, name)
            tree = self.templates.env.parse(source)
            keys.update(node.node.value for node in tree.find_all(nodes.Filter)
                        if node.name in {"gkr_t", "gkr_document_t"}
                        and isinstance(node.node, nodes.Const) and isinstance(node.node.value, str))
            for node in tree.find_all(nodes.Filter):
                if node.name == "gkr_document_count":
                    self.assertIsInstance(node.node, nodes.Const)
                    self.assertIsInstance(node.args[0], nodes.Const)
                    keys.update((node.node.value, node.args[0].value))
        self.assertEqual(keys, set(loc.catalog("en")))

    def assert_localized_page(self, response, language, path, heading):
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-language"], language)
        self.assertIn(f'<html lang="{language}">', response.text)
        self.assertIn(f'<meta property="og:locale" content="{loc.LOCALES[language][0]}">', response.text)
        self.assertIn(f'<link rel="canonical" href="https://glitter.kr{path}?lang={language}">', response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        self.assertIn(loc.catalog(language)[heading], html.unescape(response.text))
        for alternate in loc.LOCALES:
            self.assertIn(f'hreflang="{alternate}" href="https://glitter.kr{path}?lang={alternate}"', response.text)
        self.assertIn(f'<span class="locale-code">{language.upper()}</span>', response.text)
        self.assertIn(f'<footer class="site-footer-bar" lang="{language}">', response.text)

    def test_public_page_bodies_all_languages(self):
        routes = (
            ("/g7-signing-key", "G7 Package Signing", ("Public Key", "Signer Name", "Signature Algorithm", "Copied.")),
            ("/infra_struct", "Glitter infrastructure, structured overview.", ("Network Exposure Model", "Trust Boundary", "Verifying listener bindings...")),
            ("/ip", "IP Info / Loc. Ver.", ("Enter IP address:", "IP Information / Location Check", "Example: 8.8.8.8")),
        )
        for language in loc.LOCALES:
            for path, heading, messages in routes:
                with self.subTest(language=language, path=path):
                    response = self.client.get(f"{path}?lang={language}")
                    self.assert_localized_page(response, language, path, heading)
                    rendered = html.unescape(response.text)
                    for key in messages:
                        self.assertIn(loc.catalog(language)[key], rendered)
                    if path == "/g7-signing-key":
                        for value in ("test-key==", "glitter-gim:test", "ED25519", "SHA256", "2025-01-01T00:00:00Z"):
                            self.assertIn(value, response.text)
                        self.assertIn('href="/.well-known/g7-signing-key.json"', response.text)
                        self.assertIn('/static/js/g7_signing_key.js?v=2', response.text)
                    if path == "/infra_struct":
                        self.assertIn('/static/js/infra_exposure_model.js?v=2', response.text)

    def test_infra_full_document_all_languages(self):
        source, _, _ = self.templates.env.loader.get_source(self.templates.env, "infra.html")
        tree = self.templates.env.parse(source)
        keys = {node.node.value for node in tree.find_all(nodes.Filter)
                if node.name == "gkr_document_t" and isinstance(node.node, nodes.Const)}
        self.assertGreaterEqual(len(keys), 209)
        panes = ("overview", "concept", "dns", "network", "mail", "apps", "captcha",
                 "operations", "customers", "observability", "policy-drift", "summary")
        for language in loc.LOCALES:
            with self.subTest(language=language):
                response = self.client.get(f"/infra?lang={language}")
                self.assert_localized_page(response, language, "/infra", "Self-Verified Security, Without External Proxies")
                rendered = html.unescape(response.text)
                self.assertEqual(re.findall(r'data-infra-pane="([^"]+)"', response.text), list(panes))
                self.assertEqual(re.findall(r'data-infra-tab="([^"]+)"', response.text), list(panes))
                messages = json.loads(re.search(r"data-infra-messages='([^']*)'", response.text)[1])
                for key in keys - messages.keys():
                    value = loc.catalog(language)[key]
                    self.assertTrue(value)
                    self.assertIn(value, rendered)
                self.assertEqual(rendered.count("ns1–ns4"), 4)
                self.assertNotIn("ns1–ns5", rendered)
                self.assertIn('https://whitepaper.glitter.kr/docs/whitepaper_v1.1.pdf', rendered)
                self.assertIn('href="https://whitepaper.glitter.kr/"', rendered)
                self.assertIn('https://mta-sts.glitter.kr/.well-known/mta-sts.txt', rendered)
                block = re.search(r'<pre>.*?</pre>', response.text, re.S)
                self.assertIsNotNone(block)
                self.assertEqual(hashlib.sha256(block[0].encode()).hexdigest(), "43d20da4a8b6335b988fe412e6384405d0190fbc3a0a2b75d735bad1a4fa5d10")
                for asset in ("infra_locale.js?v=1", "infra_observability.js?v=2", "infra_policy_drift.js?v=2"):
                    self.assertIn(f'/static/js/{asset}', response.text)
                self.assertEqual(len(messages), 55)
                for key, value in messages.items():
                    self.assertEqual(value, loc.catalog(language)[key])
                    self.assertEqual(re.findall(r'\{\w+\}', key), re.findall(r'\{\w+\}', value))
                self.assertIn(f'<meta property="og:url" content="https://glitter.kr/infra?lang={language}">', response.text)

    def test_infra_disabled_locale_preserves_english(self):
        with patch.dict(os.environ, {"GKR_LOCALE_ENABLED": "0"}):
            response = self.client.get("/infra?lang=ko")
            self.assertEqual(response.status_code, 200)
            self.assertIn('<html lang="en">', response.text)
            self.assertIn('Self-Verified Security, Without External Proxies', response.text)
            self.assertIn('<link rel="canonical" href="https://glitter.kr/infra">', response.text)
            self.assertNotIn('ns1–ns5', response.text)

    def test_signing_key_status_distinction(self):
        for language in loc.LOCALES:
            for status in ("active", "retired", "revoked"):
                response = self.client.get(f"/g7-signing-key?lang={language}&status={status}")
                self.assertIn(f'<strong>{loc.catalog(language)[status.capitalize()]}</strong>', html.unescape(response.text))
                self.assertEqual('role="alert"' in response.text, status != "active")

    def test_ip_results_and_errors_all_languages(self):
        errors = ("This is not a valid IP.", "Searching for that server location is not permitted.",
                  "Private/internal/special IP ranges are not eligible for query.",
                  "'192.0.2.1' Failed to retrieve information.")
        for language in loc.LOCALES:
            self.client.get(f"/ip?lang={language}")
            response = self.client.post("/ip?lang=en")
            self.assertEqual(response.headers["content-language"], language)
            self.assertIn('name="lang" disabled', response.text)
            self.assertNotIn("set-cookie", response.headers)
            for key in ("Country:", "Region:", "City:", "ISP:", "View on Google Maps"):
                self.assertIn(loc.catalog(language)[key], html.unescape(response.text))
            for value in ("192.0.2.1", "Example Country", "Example ISP", "Etc/UTC"):
                self.assertIn(value, response.text)
            for error in errors:
                response = self.client.post("/ip", params={"test_error": error})
                key = error if error in loc.catalog("en") else "Failed to retrieve information."
                self.assertIn(loc.catalog(language)[key], html.unescape(response.text))

    def test_guest_form_and_result_all_languages(self):
        self.assertEqual(self.client.get("/guest/service-request").status_code, 401)
        self.client.cookies.set("test_guest", "verified")
        for language in loc.LOCALES:
            response = self.client.get(f"/guest/service-request?lang={language}")
            self.assertEqual(response.headers["content-language"], language)
            for key in ("Guest service request", "Request ticket", "Submit request", "Request e-mail service"):
                self.assertIn(loc.catalog(language)[key], html.unescape(response.text))
            self.assertIn('name="email" value="guest@example.test"', response.text)
            self.assertIn('name="request_python_hosting" value="1"', response.text)
            response = self.client.post("/result?lang=en")
            self.assertEqual(response.headers["content-language"], language)
            self.assertIn(loc.catalog(language)["Request submitted"], html.unescape(response.text))
            self.assertIn(loc.catalog(language)["Ticket number"], html.unescape(response.text))
            self.assertIn('class="g-value">test</div>', response.text)
            self.assertNotIn("set-cookie", response.headers)



if __name__ == "__main__":
    unittest.main()
