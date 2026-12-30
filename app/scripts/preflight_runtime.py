"""
app.scripts.preflight_runtime Docstring
"""
import json
import multiprocessing as mp
import os
import sys
import traceback

REQUIRED_ENVS = ["DATABASE_URL", "BASE_URL", "SECRET_KEY"]
STATIC_PATHS = ["/data/album", "/data/Media", "/data/thumb", "/data/user", "/static"]

def _bool_env(name: str) -> bool:
    v = os.getenv(name)
    return bool(v and v.strip())

def _check_env_layering() -> dict:
    before = {k: _bool_env(k) for k in REQUIRED_ENVS}
    err = None
    try:
        import app.main
    except Exception:
        err = traceback.format_exc()
    after = {k: _bool_env(k) for k in REQUIRED_ENVS}
    return {"before": before, "after": after, "import_error": err}

def _child_env_probe(q):
    q.put({k: _bool_env(k) for k in REQUIRED_ENVS})

def _check_spawn_env_inheritance() -> dict:
    q = mp.Queue()
    p = mp.Process(target=_child_env_probe, args=(q,))
    p.start()
    p.join(10)
    child = None
    if not q.empty():
        child = q.get()
    return {"child": child, "exitcode": p.exitcode}

def _resolve_static_directory_from_route(route) -> str | None:
    app_obj = getattr(route, "app", None)
    if app_obj is None:
        return None
    directory = getattr(app_obj, "directory", None)
    if directory:
        return directory
    inner = getattr(app_obj, "app", None)
    if inner is None:
        return None
    return getattr(inner, "directory", None)

def _check_static_mounts() -> dict:
    import os as _os

    import app.main as main

    routes = getattr(main.app, "routes", [])
    results = []
    for path in STATIC_PATHS:
        route = next((r for r in routes if getattr(r, "path", "") == path), None)
        directory = _resolve_static_directory_from_route(route) if route else None
        ok_isdir = bool(directory and _os.path.isdir(directory))
        ok_access = bool(directory and _os.access(directory, _os.R_OK | _os.X_OK))
        results.append(
            {
                "path": path,
                "mounted": bool(route),
                "directory": directory,
                "isdir": ok_isdir,
                "read_exec_ok": ok_access,
            }
        )
    return {"static": results}

def _check_db_connect() -> dict:
    try:
        from app.core.db import engine
        with engine.connect() as c:
            v = c.exec_driver_sql("SELECT 1").scalar()
        return {"ok": True, "result": v}
    except Exception:
        return {"ok": False, "error": traceback.format_exc()}

def main() -> int:
    report = {"ok": True, "checks": {}}

    report["checks"]["env_layering"] = _check_env_layering()
    if report["checks"]["env_layering"]["import_error"]:
        report["ok"] = False

    report["checks"]["spawn_env"] = _check_spawn_env_inheritance()
    child = report["checks"]["spawn_env"]["child"]
    if child is None:
        report["ok"] = False

    if report["ok"]:
        try:
            report["checks"]["static_mounts"] = _check_static_mounts()
        except Exception:
            report["checks"]["static_mounts"] = {"error": traceback.format_exc()}
            report["ok"] = False

        report["checks"]["db_connect"] = _check_db_connect()
        if not report["checks"]["db_connect"]["ok"]:
            report["ok"] = False

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 2

if __name__ == "__main__":
    raise SystemExit(main())
