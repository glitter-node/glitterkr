# pylint: disable=too-many-lines,unused-argument,no-member,trailing-whitespace,import-outside-toplevel
"""
Route inspection and policy verification for glitter.kr.
"""
from __future__ import annotations

import argparse
import importlib
import inspect
import json
import os
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Set, Tuple


def _extract_missing_module(e: BaseException) -> str:
    if isinstance(e, ModuleNotFoundError):
        name = getattr(e, "name", "") or ""
        if name:
            return name
    msg = str(e)
    m = re.search(r"No module named '([^']+)'", msg)
    if m:
        return m.group(1)
    m = re.search(r'No module named "([^"]+)"', msg)
    if m:
        return m.group(1)
    return ""


def load_app(skip_dotenv: bool):
    if not skip_dotenv:
        os.environ.setdefault("GKR_LOAD_DOTENV", "1")
    else:
        os.environ.setdefault("GKR_LOAD_DOTENV", "0")
    from app.main import create_app
    return create_app()


def _safe_source(endpoint: Any) -> Tuple[str, int]:
    try:
        fp = inspect.getsourcefile(endpoint) or ""
    except Exception:
        fp = ""
    try:
        _, ln = inspect.getsourcelines(endpoint)
    except Exception:
        ln = 0
    return fp, ln


def _qname(fn: Any) -> str:
    mod = getattr(fn, "__module__", "") or ""
    name = getattr(fn, "__name__", "") or ""
    if mod and name:
        return f"{mod}:{name}"
    if mod:
        return f"{mod}:"
    if name:
        return f":{name}"
    return ""


def _route_type(r: Any) -> str:
    cls = type(r).__name__
    if cls.lower().startswith("websocket"):
        return "ws"
    if cls.lower() == "mount":
        return "mount"
    if getattr(r, "methods", None):
        return "http"
    return "other"


def _iter_dependencies(route: Any) -> Iterable[Any]:
    dep_root = getattr(route, "dependant", None)
    if dep_root is None:
        return []
    out: List[Any] = []
    q: deque[Any] = deque()
    seen: Set[int] = set()
    q.append(dep_root)
    while q:
        cur = q.popleft()
        cid = id(cur)
        if cid in seen:
            continue
        seen.add(cid)
        deps = getattr(cur, "dependencies", None) or []
        for d in deps:
            out.append(d)
            q.append(d)
    return out


def _dependency_calls(route: Any) -> Set[str]:
    calls: Set[str] = set()
    for d in _iter_dependencies(route):
        call = getattr(d, "call", None)
        if call is None:
            continue
        calls.add(_qname(call))
    return calls


def _has_admin_guard(dep_calls: Set[str]) -> bool:
    for c in dep_calls:
        if c.endswith(".require_admin") or c.endswith(":require_admin"):
            return True
        if c.endswith(".require_admin_dep") or c.endswith(":require_admin_dep"):
            return True
    return False


def _has_dependency(dep_calls: Set[str], name: str) -> bool:
    for c in dep_calls:
        if c.endswith("." + name) or c.endswith(":" + name):
            return True
    return False


def _has_all_dependencies(dep_calls: Set[str], names: Tuple[str, ...]) -> bool:
    for n in names:
        if not _has_dependency(dep_calls, n):
            return False
    return True


def _has_any_dependency(dep_calls: Set[str], names: Tuple[str, ...]) -> bool:
    for c in dep_calls:
        for n in names:
            if c.endswith("." + n) or c.endswith(":" + n):
                return True
    return False


@dataclass(frozen=True)
class ZonePolicy:
    name: str
    allow_modules: Tuple[str, ...]
    allow_exact_modules: Tuple[str, ...]
    require_admin: bool
    require_deps: Tuple[str, ...] = ()
    forbid_deps: Tuple[str, ...] = ()


def _zone_for_path(path: str) -> str:
    if path.startswith("/_ops/"):
        return "ops"
    if path.startswith("/api/admin"):
        return "api_admin"
    if path.startswith("/users"):
        return "users"
    if path.startswith("/auth"):
        return "auth"
    if path.startswith("/bridge"):
        return "bridge"
    if path == "/admin/console/login":
        return "admin_console_public"
    if path.startswith("/admin/console"):
        return "admin_console"
    if path.startswith("/admin/audit"):
        return "admin_console"
    return "web"


def _module_allowed(module: str, allow_prefixes: Tuple[str, ...], allow_exact: Tuple[str, ...]) -> bool:
    if module in allow_exact:
        return True
    for p in allow_prefixes:
        if module.startswith(p):
            return True
    return False


def iter_routes(app) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    pending = [(r, "") for r in getattr(app, "routes", [])]
    seen = set()
    while pending:
        r, parent_prefix = pending.pop(0)
        identity = (id(r), parent_prefix)
        if identity in seen:
            continue
        seen.add(identity)
        if type(r).__name__ == "_IncludedRouter":
            router = r.original_router
            prefix = getattr(router, "prefix", "") or ""
            if prefix and not parent_prefix.endswith(prefix):
                parent_prefix += prefix
            pending[0:0] = [(child, parent_prefix) for child in getattr(router, "routes", [])]
            continue
        r_type = _route_type(r)
        path = getattr(r, "path", None) or ""
        if parent_prefix and not path.startswith(parent_prefix):
            segments = parent_prefix.rstrip("/").split("/")
            prefix = parent_prefix
            for count in range(len(segments), 0, -1):
                suffix = "/" + "/".join(segments[-count:])
                if path == suffix or path.startswith(suffix + "/"):
                    prefix = "/".join(segments[:-count])
                    if prefix and not prefix.startswith("/"):
                        prefix = "/" + prefix
                    break
            path = prefix.rstrip("/") + path
        endpoint = getattr(r, "endpoint", None)
        methods = getattr(r, "methods", None)
        name = getattr(r, "name", "") or ""

        if r_type == "http" and path and methods:
            dep_calls = _dependency_calls(r)
            admin_guard = _has_admin_guard(dep_calls)
            mod = getattr(endpoint, "__module__", "") if endpoint else ""
            fn = getattr(endpoint, "__name__", "") if endpoint else ""
            src_file, src_line = _safe_source(endpoint) if endpoint else ("", 0)
            zone = _zone_for_path(path)

            for m in sorted(methods):
                items.append(
                    {
                        "type": "http",
                        "zone": zone,
                        "method": m,
                        "path": path,
                        "name": name,
                        "module": mod,
                        "func": fn,
                        "endpoint": _qname(endpoint) if endpoint else "",
                        "source": f"{src_file}:{src_line}" if src_file else "",
                        "admin_guard": admin_guard,
                        "dependency_calls": sorted(dep_calls),
                    }
                )
            continue

        if r_type in ("ws", "mount", "other") and path:
            mod = getattr(endpoint, "__module__", "") if endpoint else ""
            fn = getattr(endpoint, "__name__", "") if endpoint else ""
            src_file, src_line = _safe_source(endpoint) if endpoint else ("", 0)
            items.append(
                {
                    "type": r_type,
                    "zone": _zone_for_path(path),
                    "method": "",
                    "path": path,
                    "name": name,
                    "module": mod,
                    "func": fn,
                    "endpoint": _qname(endpoint) if endpoint else "",
                    "source": f"{src_file}:{src_line}" if src_file else "",
                    "admin_guard": False,
                    "dependency_calls": [],
                }
            )

    return items


def find_duplicates(items: List[Dict[str, Any]]) -> List[Tuple[str, str, List[Dict[str, Any]]]]:
    bucket: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for it in items:
        if it.get("type") != "http":
            continue
        bucket[(it.get("method", ""), it.get("path", ""))].append(it)
    out: List[Tuple[str, str, List[Dict[str, Any]]]] = []
    for (m, p), arr in bucket.items():
        if m and p and len(arr) > 1:
            out.append((m, p, arr))
    out.sort(key=lambda x: (x[1], x[0]))
    return out


def verify_rules(items: List[Dict[str, Any]]) -> List[str]:
    policies: Dict[str, ZonePolicy] = {
        "ops": ZonePolicy(
            name="ops",
            allow_modules=(),
            allow_exact_modules=("app.api.observability", "app.api.event_ingest"),
            require_admin=False,
        ),
        "api_admin": ZonePolicy(
            name="api_admin",
            allow_modules=("app.api.",),
            allow_exact_modules=("app.core.album_admin",),
            require_admin=True,
            require_deps=("get_current_user", "get_db"),
        ),
        "users": ZonePolicy(
            name="users",
            allow_modules=("app.api.",),
            allow_exact_modules=(),
            require_admin=True,
            require_deps=("get_current_user", "get_db"),
        ),
        "auth": ZonePolicy(
            name="auth",
            allow_modules=("app.api.",),
            allow_exact_modules=(),
            require_admin=False,
            require_deps=("get_db",),
        ),
        "bridge": ZonePolicy(
            name="bridge",
            allow_modules=("app.api.",),
            allow_exact_modules=(),
            require_admin=False,
        ),
        "admin_console": ZonePolicy(
            name="admin_console",
            allow_modules=("app.core.routers",),
            allow_exact_modules=(),
            require_admin=True,
            require_deps=("get_current_user", "get_db"),
        ),
        "admin_console_public": ZonePolicy(
            name="admin_console_public",
            allow_modules=("app.core.routers",),
            allow_exact_modules=(),
            require_admin=False,
            forbid_deps=("require_admin", "require_admin_dep"),
        ),
        "web": ZonePolicy(
            name="web",
            allow_modules=("app.core.",),
            allow_exact_modules=("app.main",),
            require_admin=False,
        ),
    }

    violations: List[str] = []
    for it in items:
        if it.get("type") != "http":
            continue

        method = it.get("method", "")
        path = it.get("path", "")
        module = it.get("module", "")
        endpoint = it.get("endpoint", "")
        source = it.get("source", "")
        zone_name = it.get("zone", "web")
        admin_guard = bool(it.get("admin_guard", False))
        dep_calls = set(it.get("dependency_calls", []) or [])

        if path.startswith("/upload"):
            violations.append(f"E_RESERVED_UPLOAD {method} {path} -> {endpoint} [{source}]")
            continue

        if path.startswith("/api/") and not path.startswith("/api/admin"):
            violations.append(f"E_RESERVED_API {method} {path} -> {endpoint} [{source}]")
            continue

        pol = policies.get(zone_name, policies["web"])

        if not _module_allowed(module, pol.allow_modules, pol.allow_exact_modules):
            violations.append(
                f"E_MODULE_ZONE {method} {path} zone={zone_name} module={module} -> {endpoint} [{source}]"
            )

        if pol.require_admin and not admin_guard:
            violations.append(f"E_ADMIN_REQUIRED {method} {path} -> {endpoint} [{source}]")

        if (not pol.require_admin) and admin_guard:
            violations.append(f"E_ADMIN_FORBIDDEN {method} {path} -> {endpoint} [{source}]")

        if pol.require_deps and not _has_all_dependencies(dep_calls, pol.require_deps):
            violations.append(
                f"E_REQUIRED_DEPS {method} {path} zone={zone_name} need_all={','.join(pol.require_deps)} -> {endpoint} [{source}]"
            )

        if pol.forbid_deps and _has_any_dependency(dep_calls, pol.forbid_deps):
            violations.append(
                f"E_FORBIDDEN_DEPS {method} {path} zone={zone_name} forbidden_any={','.join(pol.forbid_deps)} -> {endpoint} [{source}]"
            )

        if zone_name == "bridge" and path != "/bridge/public_session":
            if not _has_dependency(dep_calls, "get_db"):
                violations.append(f"E_BRIDGE_DB_REQUIRED {method} {path} -> {endpoint} [{source}]")

        if path.startswith("/album") and zone_name == "web":
            if module not in ("app.core.album_web", "app.core.routers"):
                violations.append(f"E_ALBUM_MODULE {method} {path} module={module} -> {endpoint} [{source}]")

    return violations


def _run_selftest() -> List[str]:
    samples: List[Dict[str, Any]] = [
        {
            "type": "http",
            "zone": "api_admin",
            "method": "GET",
            "path": "/api/admin/selftest",
            "name": "selftest",
            "module": "app.api.selftest",
            "func": "x",
            "endpoint": "app.api.selftest:x",
            "source": "selftest:0",
            "admin_guard": True,
            "dependency_calls": ["app.core.auth.current_user:get_current_user"],
        },
        {
            "type": "http",
            "zone": "auth",
            "method": "POST",
            "path": "/auth/selftest",
            "name": "selftest",
            "module": "app.api.selftest",
            "func": "x",
            "endpoint": "app.api.selftest:x",
            "source": "selftest:0",
            "admin_guard": False,
            "dependency_calls": [],
        },
        {
            "type": "http",
            "zone": "bridge",
            "method": "GET",
            "path": "/bridge/session",
            "name": "selftest",
            "module": "app.api.selftest",
            "func": "x",
            "endpoint": "app.api.selftest:x",
            "source": "selftest:0",
            "admin_guard": False,
            "dependency_calls": [],
        },
        {
            "type": "http",
            "zone": "admin_console_public",
            "method": "GET",
            "path": "/admin/console/login",
            "name": "selftest",
            "module": "app.core.routers",
            "func": "x",
            "endpoint": "app.core.routers:x",
            "source": "selftest:0",
            "admin_guard": True,
            "dependency_calls": ["app.core.auth.current_user:require_admin_dep"],
        },
        {
            "type": "http",
            "zone": "admin_console_public",
            "method": "POST",
            "path": "/admin/console/login",
            "name": "selftest",
            "module": "app.core.routers",
            "func": "x",
            "endpoint": "app.core.routers:x",
            "source": "selftest:0",
            "admin_guard": False,
            "dependency_calls": [],
        },
        {
            "type": "http",
            "zone": "web",
            "method": "POST",
            "path": "/send_message",
            "name": "selftest",
            "module": "app.core.routers",
            "func": "x",
            "endpoint": "app.core.routers:x",
            "source": "selftest:0",
            "admin_guard": False,
            "dependency_calls": [],
        },
    ]

    v = verify_rules(samples)
    want = (
        "E_REQUIRED_DEPS",
        "E_BRIDGE_DB_REQUIRED",
        "E_ADMIN_FORBIDDEN",
        "E_FORBIDDEN_DEPS",
        "E_ADMIN_CONSOLE_PUBLIC_GET_ONLY",
        "E_PUBLIC_POST_RATE_LIMIT_REQUIRED",
    )
    if not any(any(x.startswith(w) for w in want) for x in v):
        return ["E_SELFTEST_FAILED no_expected_violation_detected"]
    return []


def _render_table(items: List[Dict[str, Any]], include_deps: bool) -> str:
    rows = [it for it in items if it.get("type") == "http"]
    rows.sort(key=lambda x: (x.get("path", ""), x.get("method", ""), x.get("endpoint", "")))

    w_method = max(6, max((len(r.get("method", "")) for r in rows), default=6))
    w_path = max(4, max((len(r.get("path", "")) for r in rows), default=4))
    w_zone = max(4, max((len(r.get("zone", "")) for r in rows), default=4))

    parts: List[str] = []
    header = f"{'ZONE'.ljust(w_zone)}  {'METHOD'.ljust(w_method)}  {'PATH'.ljust(w_path)}  ENDPOINT"
    parts.append(header)
    parts.append("-" * len(header))

    for r in rows:
        parts.append(
            f"{str(r.get('zone','')).ljust(w_zone)}  {str(r.get('method','')).ljust(w_method)}  {str(r.get('path','')).ljust(w_path)}  {r.get('endpoint','')}"
        )
        if include_deps:
            dep_calls = r.get("dependency_calls", []) or []
            if dep_calls:
                parts.append(f"{'':{w_zone}}  {'':{w_method}}  {'':{w_path}}  DEPS {', '.join(dep_calls)}")
    return "\n".join(parts)


def _load_baseline(path: str) -> Set[Tuple[str, str]]:
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    routes = obj.get("routes", [])
    out: Set[Tuple[str, str]] = set()
    for r in routes:
        m = r.get("method", "")
        p = r.get("path", "")
        t = r.get("type", "http")
        if t == "http" and m and p:
            out.add((m, p))
    return out


def _build_signature(items: List[Dict[str, Any]]) -> Set[Tuple[str, str]]:
    out: Set[Tuple[str, str]] = set()
    for it in items:
        if it.get("type") != "http":
            continue
        m = it.get("method", "")
        p = it.get("path", "")
        if m and p:
            out.add((m, p))
    return out


def _require_modules(mods: List[str]) -> Tuple[bool, List[str]]:
    problems: List[str] = []
    for m in mods:
        try:
            importlib.import_module(m)
        except ModuleNotFoundError as e:
            name = getattr(e, "name", "") or ""
            if name == m or name.startswith(m + "."):
                problems.append(f"MISSING {m}")
            else:
                problems.append(f"DEPENDENCY_MISSING {m} missing={name}")
        except Exception as e:
            problems.append(f"ERROR {m} {type(e).__name__}: {e}")
    return (len(problems) == 0), problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", dest="json_path", default="")
    ap.add_argument("--table", action="store_true")
    ap.add_argument("--deps", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--baseline", default="")
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--skip-dotenv", action="store_true")
    ap.add_argument("--import-only", action="store_true")
    ap.add_argument("--require", action="append", default=[])
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.require:
        ok, problems = _require_modules(args.require)
        if not ok:
            for p in problems:
                if p.startswith("MISSING "):
                    print(f"E_REQUIRED_MODULE_MISSING {p[len('MISSING '):]}")
                elif p.startswith("DEPENDENCY_MISSING "):
                    rest = p[len("DEPENDENCY_MISSING "):]
                    print(f"E_REQUIRED_MODULE_DEP_MISSING {rest}")
                elif p.startswith("ERROR "):
                    rest = p[len("ERROR "):]
                    print(f"E_REQUIRED_MODULE_ERROR {rest}")
                else:
                    print(f"E_REQUIRED_MODULE_ERROR {p}")
            return 13

    try:
        app = load_app(skip_dotenv=args.skip_dotenv)
    except Exception as e:
        missing = _extract_missing_module(e)
        print(f"E_APP_LOAD {type(e).__name__}: {e}")
        if missing:
            print(f"E_MISSING_MODULE {missing}")
        if args.import_only:
            return 0
        return 10

    items = iter_routes(app)
    dups = find_duplicates(items)
    violations = verify_rules(items) if args.verify else []
    if args.selftest and args.verify:
        st = _run_selftest()
        if st:
            for x in st:
                print(x)
            return 14

    if args.write_baseline:
        if not args.baseline:
            print("E_BASELINE_PATH_REQUIRED")
            return 11
        sig = sorted(list(_build_signature(items)), key=lambda x: (x[1], x[0]))
        payload = {"routes": [{"type": "http", "method": m, "path": p} for m, p in sig]}
        with open(args.baseline, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        print(f"OK_BASELINE_WRITTEN {args.baseline} routes={len(sig)}")
        return 0

    if args.baseline:
        try:
            base = _load_baseline(args.baseline)
        except Exception as e:
            print(f"E_BASELINE_LOAD {type(e).__name__}: {e}")
            return 12
        now = _build_signature(items)
        added = sorted(list(now - base), key=lambda x: (x[1], x[0]))
        removed = sorted(list(base - now), key=lambda x: (x[1], x[0]))
        if added or removed:
            for m, p in added:
                print(f"BASELINE_ADDED {m} {p}")
            for m, p in removed:
                print(f"BASELINE_REMOVED {m} {p}")
            return 4

    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "routes": items,
                    "duplicates": [{"method": m, "path": p, "items": arr} for m, p, arr in dups],
                    "violations": violations,
                },
                f,
                ensure_ascii=False,
                indent=2,
            )

    if args.table:
        print(_render_table(items, include_deps=args.deps))

    if violations:
        for v in violations:
            print(v)
        return 3

    if dups:
        for m, p, arr in dups:
            print(f"DUPLICATE {m} {p}")
            for it in arr:
                print(f"  {it.get('endpoint','')} [{it.get('source','')}]")
        return 2

    http_count = sum(1 for it in items if it.get("type") == "http")
    print(f"OK routes={http_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
