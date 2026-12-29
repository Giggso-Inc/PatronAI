# =============================================================
# FILE: tests/unit/test_api_auth.py
# VERSION: 1.1.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: Guard every /agent, /score, /ravenhub and /raven-enterprise route
#          the app serves, included routers' too, against silently
#          missing the _auth bearer-key dependency. This repo had zero test
#          coverage over api.py's auth posture before this file (PR#10
#          review, M2) — nothing would have caught /agent/url-refresh/{token}
#          shipping without Depends(_auth) if that had been an oversight
#          rather than a deliberate, documented trade-off.
#          Static route introspection only — no S3/AWS/DB calls needed.
# =============================================================

import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "src"))
sys.path.insert(0, str(_ROOT))

# api.py hard-fails at import time if API_KEY is unset (by design — see
# api.py's own module-level check). Set a throwaway value before importing.
os.environ.setdefault("API_KEY", "test-key-for-test-api-auth")

import api as api_module   # noqa: E402 — must follow the sys.path/env setup above

try:
    # Newer FastAPI keeps an included router as one entry in app.routes; this
    # walks into it and applies the include's prefix and dependencies.
    from fastapi.routing import iter_route_contexts
except ImportError:  # older FastAPI copies every included route into app.routes
    iter_route_contexts = None

GUARDED_PREFIXES = ("/agent", "/score", "/ravenhub", "/raven-enterprise")

# Routes intentionally public (no API key) — anything else under
# GUARDED_PREFIXES must depend on api_module._auth. Add here, with a reason in the
# PR/commit, if a future route is deliberately exempt; don't just delete the
# assertion.
PUBLIC_ROUTES = {
    ("/agent/url-refresh/{token}", "GET"),  # the token itself is the credential
    ("/agent/update-check", "GET"),          # install token in X-PatronAI-Token (auto-update Phase 7)
    ("/agent/update-report", "POST"),        # same
    ("/raven-enterprise/bootstrap/provision-admin", "POST"),  # X-Bootstrap-Token, checked by the route
    ("/healthz", "GET"),
}


def _served_routes():
    """Every route the app serves, included routers' routes with their effective path and dependencies."""
    routes = api_module.app.routes
    return list(iter_route_contexts(routes)) if iter_route_contexts else list(routes)


def _dependency_callables(dependant):
    """Flatten every dependency callable in a route's dependency tree
    (direct dependencies + their own sub-dependencies)."""
    found = []
    for sub in dependant.dependencies:
        found.append(sub.call)
        found.extend(_dependency_callables(sub))
    return found


def test_the_walk_reaches_routes_of_included_routers():
    """Without this, a FastAPI that stores included routers differently would leave the auth test
    below checking only the routes declared on the app itself."""
    served = {(getattr(r, "path", None), m) for r in _served_routes() for m in (getattr(r, "methods", None) or [])}
    for path, method in (("/agent/update-check", "GET"), ("/agent/status", "POST")):
        assert (path, method) in served
    for prefix in GUARDED_PREFIXES:
        if prefix != "/score":  # /score has no routes today; the prefix stays guarded
            assert any((path or "").startswith(prefix + "/") for path, _ in served), f"no {prefix} route found"


def test_every_guarded_route_requires_auth_unless_public():
    checked = 0
    for route in _served_routes():
        path = getattr(route, "path", "") or ""
        if not path.startswith(GUARDED_PREFIXES):
            continue
        dependant = getattr(route, "dependant", None)
        if dependant is None:
            continue
        for method in sorted(getattr(route, "methods", None) or [""]):
            checked += 1
            if (path, method) in PUBLIC_ROUTES:
                continue
            deps = _dependency_callables(dependant)
            assert api_module._auth in deps, (
                f"{method} {path} has no Depends(_auth) and isn't in "
                f"PUBLIC_ROUTES — either add the dependency or explicitly "
                f"allowlist it here with a reason."
            )
    assert checked > 0, "no guarded routes found — path filter is stale"


def test_public_routes_list_is_still_accurate():
    """Every entry in PUBLIC_ROUTES must correspond to a route that actually
    exists and genuinely lacks _auth — catches a stale allowlist entry."""
    served = {
        (getattr(r, "path", ""), m): r
        for r in _served_routes()
        for m in (getattr(r, "methods", None) or [""])
    }
    for path, method in PUBLIC_ROUTES:
        assert (path, method) in served, (
            f"PUBLIC_ROUTES entry {method} {path} no longer matches any "
            f"route — remove it or fix the path/method."
        )
        assert api_module._auth not in _dependency_callables(served[(path, method)].dependant), (
            f"{method} {path} now requires the API key — remove it from PUBLIC_ROUTES."
        )
