# =============================================================
# FILE: api.py
# VERSION: 2.2.0
# UPDATED: 2026-12-28
# OWNER: Giggso Inc
# PURPOSE: Standalone REST API for querying Deploy Agents data
#          and AI-governance posture scoring.
#          POST /agent/status      — deployment status + whitelisted tools by email.
#          GET  /agent/report      — User Risk Report (R3) PDF or HTML.
#          GET  /agent/url-refresh/{token} — re-mint presigned agent URLs;
#                                     no API key, token is the credential.
#          GET  /agent/update-check, POST /agent/update-report — the signed
#                                     updater's relay to the Raven Hub
#                                     (routers/agent_update.py); no API key,
#                                     the install token in a header is the
#                                     credential.
#          GET  /score             — 7-component posture score for one developer.
#          GET  /score/fleet       — Fleet roll-up: % FAIR, weakest-link, hygiene.
# AUDIT LOG:
#   v2.2.0  2026-12-28  /agent/update-check and /agent/update-report
#                       (routers/agent_update.py) — auto-update Phase 7,
#                       Odoo task 20138: relay to the Raven Hub.
#   v2.1.0  2026-07-21  /agent/url-refresh/{token} — fallback for the heartbeat
#                       script when urls_refresh_url.txt (itself a presigned
#                       URL, same 7-day TTL, no auto-renewal) expires. RCA:
#                       2026-06-10 to 2026-06-19 fleet heartbeat outage, all
#                       12 agents 403-ing with no self-recovery path.
# USAGE:
#   uvicorn api:app --host 0.0.0.0 --port 8002
# ENV:
#   MARAUDER_SCAN_BUCKET  — S3 bucket name (required)
#   AWS_REGION            — AWS region (default: us-east-1)
#   API_KEY               — bearer token for auth (required)
# =============================================================

import contextlib
import csv
import functools
import json
import logging
import os
import secrets
import sys
from datetime import date, datetime, timedelta, timezone
from typing import Optional

logger = logging.getLogger(__name__)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
# scripts/ carries render_agent_package used by /agent/provision below.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "scripts"))

from fastapi import FastAPI, HTTPException, Depends, Security, Query, Response
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr

from store.agent_store import AgentStore
from blob_index_store import BlobIndexStore  # noqa: E402
from dashboard.ui.reports import r3_user  # noqa: E402
from dashboard.ui.reports._logo import fetch_logo_b64  # noqa: E402
from dashboard.ui.reports._pdf import html_to_pdf  # noqa: E402
from scoring.posture_score import (
    build_approved_set,
    compute_user_score,
    is_approved_provider,
)
from routers.ravenhub import router as ravenhub_router
from routers.ravenhub import _org_bucket_for
from routers.ravenhub_retina import router as ravenhub_retina_router
from routers.ravenhub_governance_reads import router as ravenhub_governance_reads_router
from routers.ravenhub_governance_writes_lists import router as ravenhub_governance_writes_lists_router
from routers.ravenhub_projects import router as ravenhub_projects_router
from routers.ravenhub_users import router as ravenhub_users_router
from routers.ravenhub_settings import router as ravenhub_settings_router
from routers.raven_enterprise_projects import router as raven_enterprise_projects_router
from routers.raven_enterprise_users import router as raven_enterprise_users_router
from routers.raven_enterprise_mcp_flags import router as raven_enterprise_mcp_flags_router
from routers.raven_enterprise_bootstrap import router as raven_enterprise_bootstrap_router
from routers.agent_update import router as agent_update_router

_log = logging.getLogger("patronai.api")


@contextlib.asynccontextmanager
async def _lifespan(app: "FastAPI"):
    """On startup, bring the policy DB schema to head (auto-migrate) and
    seed it from S3 (ADR_2026-07-31 — every service restart re-syncs, not
    just main.py's container entrypoint). No-op when DATABASE_URL is unset
    (CSV-backed path). Best-effort: a failure is logged, not fatal — a
    later query surfaces the real error. This is the local-dev path's
    actual "service restart" when only `run_be.ps1` (uvicorn) is used
    without main.py — without this, a standalone API run never seeds."""
    if os.environ.get("DATABASE_URL"):
        try:
            from db.seed_bootstrap import seed_policy_db_from_s3
            result = seed_policy_db_from_s3()
            _log.info("[startup] policy DB migrated + seeded: %s", result)
        except Exception as exc:                     # noqa: BLE001 — best effort
            _log.warning("[startup] policy DB migration/seed skipped/failed: %s", exc)
    yield


app = FastAPI(
    title="PatronAI API",
    description="Deploy Agents status, user risk reports, and AI-governance posture scores.",
    version="2.0.0",
    lifespan=_lifespan,
    docs_url=None,
    redoc_url=None,
    servers=[{"url": "./"}],
)


# Docs pages load the definition by a relative address, and the definition names
# its own folder as the server. Behind a prefix such as /api/ghost they then stay
# on this service instead of reaching whatever sits at the site root.
@app.get("/docs", include_in_schema=False)
def swagger_docs():
    return get_swagger_ui_html(openapi_url="openapi.json", title=f"{app.title} - Swagger UI")


@app.get("/redoc", include_in_schema=False)
def redoc_docs():
    return get_redoc_html(openapi_url="openapi.json", title=f"{app.title} - ReDoc")

_bearer  = HTTPBearer(auto_error=False)
_API_KEY = os.environ.get("API_KEY", "")
if not _API_KEY:
    raise RuntimeError(
        "API_KEY environment variable is not set. "
        "Endpoints expose PII — refusing to start without authentication. "
        "Set API_KEY to a strong random secret before running."
    )

_CONFIG_DIR = os.path.join(os.path.dirname(__file__), "config")


# ── Auth / store helpers ──────────────────────────────────────

def _auth(creds: HTTPAuthorizationCredentials | None = Security(_bearer)) -> None:
    if creds is None or not secrets.compare_digest(creds.credentials, _API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


app.include_router(
    ravenhub_router,
    prefix="/ravenhub",
    tags=["ravenhub"],
    dependencies=[Depends(_auth)],
)
# RavenHub Card — Patron side link endpoints (POST/GET/DELETE /ravenhub/retina/link/{token})
app.include_router(
    ravenhub_retina_router,
    prefix="/ravenhub",
    tags=["ravenhub-retina"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    ravenhub_governance_reads_router,
    prefix="/ravenhub",
    tags=["ravenhub-governance"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    ravenhub_governance_writes_lists_router,
    prefix="/ravenhub",
    tags=["ravenhub-governance"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    ravenhub_projects_router,
    prefix="/ravenhub",
    tags=["ravenhub-controls"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    ravenhub_users_router,
    prefix="/ravenhub",
    tags=["ravenhub-controls"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    ravenhub_settings_router,
    prefix="/ravenhub",
    tags=["ravenhub-controls"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    raven_enterprise_projects_router,
    prefix="/raven-enterprise",
    tags=["raven-enterprise"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    # Mounted WITH _auth, matching the projects router above — not the bootstrap
    # router below, which is the sole /raven-enterprise router deliberately
    # mounted without it.
    raven_enterprise_users_router,
    prefix="/raven-enterprise",
    tags=["raven-enterprise"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    raven_enterprise_mcp_flags_router,
    prefix="/raven-enterprise",
    tags=["raven-enterprise"],
    dependencies=[Depends(_auth)],
)
app.include_router(
    raven_enterprise_bootstrap_router,
    prefix="/raven-enterprise",
    tags=["raven-enterprise-bootstrap"],
)
# The signed updater's update check and report (no API key: the install token is the credential).
app.include_router(agent_update_router, tags=["agent-update"])


# review-pr C1: these two used to read MARAUDER_SCAN_BUCKET unconditionally,
# the same cross-tenant bug routers/ravenhub.py's _blob_store already fixed —
# reusing that module's _org_bucket_for rather than a second copy of the
# lookup, so there is exactly one place that knows how to resolve an org's
# bucket. Every call site below that has a caller email now passes it;
# /agent/score/fleet and /agent/url-refresh/{token} have no caller identity
# at all (no email param, no verified JWT) and are left unscoped -- fixing
# those needs an actual identity mechanism added to those endpoints, not
# just a bucket lookup, which is a bigger decision than this fix.
def _get_store(email: Optional[str] = None) -> AgentStore:
    bucket = (_org_bucket_for(email) if email else None) or os.environ.get("MARAUDER_SCAN_BUCKET", "")
    if not bucket:
        raise HTTPException(status_code=503, detail="MARAUDER_SCAN_BUCKET not configured")
    region = os.environ.get("AWS_REGION", "us-east-1")
    return AgentStore(bucket, region)


def _blob_store(email: Optional[str] = None) -> BlobIndexStore:
    bucket = (_org_bucket_for(email) if email else None) or os.environ.get("MARAUDER_SCAN_BUCKET", "")
    region = os.environ.get("AWS_REGION", "us-east-1")
    if not bucket:
        raise HTTPException(status_code=503, detail="MARAUDER_SCAN_BUCKET not configured")
    return BlobIndexStore(bucket, region)


# ── CSV loaders (disk) ────────────────────────────────────────

@functools.lru_cache(maxsize=None)
def _load_authorized_csv(filename: str) -> list[dict]:
    """Load an authorized-list CSV, skipping blank lines and comment rows."""
    path = os.path.join(_CONFIG_DIR, filename)
    rows: list[dict] = []
    try:
        with open(path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                first = next(iter(row.values()), "").strip()
                if not first or first.startswith("#"):
                    continue
                rows.append({k.strip(): v.strip() for k, v in row.items()})
    except FileNotFoundError:
        logger.warning("Authorized CSV not found: %s", path)
    except Exception as exc:
        logger.error("Failed to load %s: %s", path, exc)
    return rows


# ── S3 helpers ────────────────────────────────────────────────

def _read_heartbeat(store: BlobIndexStore, token: str) -> Optional[dict]:
    """Fetch the latest heartbeat JSON for a given agent token. Returns None if absent."""
    raw = store.agent._get(f"ocsf/agent/heartbeats/{token}/latest.json")
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception as exc:
        logger.warning("Heartbeat parse failed [%s...]: %s", token[:8], exc)
        return None


def _freshest_heartbeat(store: BlobIndexStore, tokens: list) -> Optional[dict]:
    """Return the heartbeat with the most recent timestamp across all tokens.
    Any fresh agent wins — catalog ordering is not authoritative."""
    best: Optional[dict] = None
    best_ts = ""
    for token in tokens:
        hb = _read_heartbeat(store, token)
        if hb is None:
            continue
        ts = hb.get("timestamp") or hb.get("time") or ""
        if best is None or ts > best_ts:
            best, best_ts = hb, ts
    return best


def _list_finding_dates(store: BlobIndexStore, d_from: str, d_to: str) -> list[str]:
    """Return sorted list of finding dates (YYYY-MM-DD) in [d_from, d_to]."""
    try:
        paginator = store.findings.s3.get_paginator("list_objects_v2")
        dates: set = set()
        for page in paginator.paginate(Bucket=store.bucket, Prefix="findings/"):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if not key.endswith(".jsonl"):
                    continue
                parts = key.split("/")
                if len(parts) >= 5:
                    dt = f"{parts[1]}-{parts[2]}-{parts[3]}"
                    if d_from <= dt <= d_to:
                        dates.add(dt)
        return sorted(dates)
    except Exception as exc:
        logger.error("Failed to list findings dates: %s", exc)
        return []


def _fetch_all_events(store: BlobIndexStore, dates: list[str]) -> list[dict]:
    """Read all finding events across the given dates (no owner filter).
    Events per date are capped at 2 000 to protect memory on large fleets."""
    events: list = []
    for dt in dates:
        try:
            df = store.findings.read(dt, limit=2000)
            if not df.is_empty():
                events.extend(df.to_dicts())
        except Exception as exc:
            logger.warning("Failed to read findings for date %s: %s", dt, exc)
    return events


def _filter_user_events(all_events: list, email: str) -> list:
    """Post-filter org events to those belonging to a single user.
    Checks both the 'owner' and 'email' fields for compatibility with
    older event formats that used 'email' as the primary key."""
    em = email.lower()
    return [
        e for e in all_events
        if (e.get("owner") or "").lower() == em
        or (e.get("email") or "").lower() == em
    ]


def _default_dates(d_from: Optional[str], d_to: Optional[str]) -> tuple[str, str]:
    today = datetime.now(timezone.utc).date()
    return (
        d_from or (today - timedelta(days=30)).isoformat(),
        d_to   or today.isoformat(),
    )


# ── Request / Response models ─────────────────────────────────

class StatusRequest(BaseModel):
    email: str


class DeploymentRecord(BaseModel):
    name: str
    email: str
    platform: str
    status: str
    created: str
    whitelisted_tools: list[str]


class StatusResponse(BaseModel):
    email: str
    deployments: list[DeploymentRecord]


class ComponentScore(BaseModel):
    weight: int
    earned: int
    detail: dict


class ScoreResponse(BaseModel):
    email: str
    period: dict
    score: int
    band: str
    components: dict[str, ComponentScore]
    improvements: list[dict]


class FleetUserSummary(BaseModel):
    email: str
    score: int
    band: str


class FleetMetrics(BaseModel):
    total_users: int
    users_at_or_above_fair: int
    pct_at_or_above_fair: float
    weakest_link_score: int
    weakest_link_email: str
    authorised_tools_hygiene: float


class FleetResponse(BaseModel):
    period: dict
    fleet: FleetMetrics
    user_scores: list[FleetUserSummary]


class UrlBundleResponse(BaseModel):
    minted_at: str
    expires_at: str
    heartbeat_put_url: str
    scan_put_url: str
    authorized_get_url: str


class ProvisionRequest(BaseModel):
    recipient_name:     str
    recipient_email:    EmailStr
    # Matches render_agent_package: mac | linux | windows. Callers using
    # the Raven platform naming (macos) should map before calling.
    os_type:            str
    authorized_domains: list[str] = []
    # When set, this 6-digit string is hashed into meta.json instead of
    # a freshly generated OTP. Raven Hub passes its own invite OTP here
    # so the recipient enters exactly one code that BOTH products
    # validate — no unauthenticated trust-mode bypass on this side.
    otp_override:       str | None = None


class ProvisionResponse(BaseModel):
    token:          str
    installer_url:  str
    # Rendered installer script — Raven inlines this via a quoted
    # heredoc so the recipient downloads one self-contained file.
    script_content: str


# ── Endpoints: agent ──────────────────────────────────────────

@app.post("/agent/status", response_model=StatusResponse)
def get_agent_status(
    body: StatusRequest,
    _: None = Depends(_auth),
) -> StatusResponse:
    """
    Return deployment status and whitelisted tools for a given email.
    Matches all packages in the catalog where recipient_email equals the
    supplied email (case-insensitive). Returns an empty deployments list
    if no packages are found — 404 only when S3 is unreachable.
    """
    lookup = body.email.strip().lower()
    store = _get_store(lookup)

    try:
        catalog = store.refresh_statuses(store.list_catalog())
    except Exception as exc:
        logger.error("Could not read catalog: %s", exc, exc_info=True)
        raise HTTPException(status_code=502, detail="Could not read catalog") from exc

    matched: list[DeploymentRecord] = []
    for entry in catalog:
        if entry.get("recipient_email", "").strip().lower() != lookup:
            continue

        token = entry.get("token", "")
        try:
            domains = store.get_authorized_domains(token)
        except Exception:
            domains = entry.get("authorized_domains", [])

        matched.append(DeploymentRecord(
            name=entry.get("recipient_name", ""),
            email=entry.get("recipient_email", ""),
            platform=entry.get("os_type", ""),
            status=entry.get("status", "pending"),
            created=entry.get("created_at", ""),
            whitelisted_tools=domains,
        ))

    return StatusResponse(email=body.email, deployments=matched)


@app.post("/agent/provision", response_model=ProvisionResponse)
def provision_agent(
    body: ProvisionRequest,
    _: None = Depends(_auth),
) -> ProvisionResponse:
    """Render a PatronAI installer package for a specific recipient.

    Thin HTTP wrapper around scripts/render_agent_package.render_agent_package
    for use by Raven Hub's invite flow. `send_email=False` — Raven owns the
    invite email and OTP delivery. The returned `script_content` is the
    freshly rendered installer, inlined into the Raven installer via a
    quoted heredoc so the recipient downloads one self-contained file.
    """
    if body.os_type not in ("mac", "linux", "windows"):
        raise HTTPException(
            status_code=400,
            detail=f"os_type must be one of mac|linux|windows, got: {body.os_type}",
        )

    from store import agent_renderer                              # noqa: E402
    from render_agent_package import render_agent_package         # noqa: E402

    store = _get_store(body.recipient_email.strip().lower())
    try:
        result = render_agent_package(
            recipient_name     = body.recipient_name,
            recipient_email    = body.recipient_email,
            os_type            = body.os_type,
            store              = store,
            renderer           = agent_renderer,
            send_email         = False,
            authorized_domains = body.authorized_domains,
            otp_override       = body.otp_override,
        )
    except Exception as exc:                                      # noqa: BLE001
        logger.error("PatronAI provision failed: %s", exc, exc_info=True)
        # Generic detail — the real error is in server logs. Even
        # authenticated callers shouldn't see raw traceback / S3 paths.
        raise HTTPException(
            status_code=502,
            detail="PatronAI provisioning failed. See PatronAI hub logs for details.",
        ) from exc

    if not result.get("success"):
        # render_agent_package returns its own message string; the endpoint
        # deliberately does not forward it — internal render/S3 details
        # stay on the server side, matching the exception branch above.
        logger.error("PatronAI provision reported failure: %s", result.get("error"))
        raise HTTPException(
            status_code=502,
            detail="PatronAI provisioning failed. See PatronAI hub logs for details.",
        )

    ext        = "ps1" if body.os_type == "windows" else "sh"
    script_key = f"config/HOOK_AGENTS/{result['token']}/setup_agent.{ext}"
    script     = store.get_object_text(script_key)
    if not script:
        logger.error("Rendered installer missing at %s", script_key)
        raise HTTPException(
            status_code=502,
            detail="PatronAI provisioning failed. See PatronAI hub logs for details.",
        )

    return ProvisionResponse(
        token          = result["token"],
        installer_url  = result.get("installer_url", ""),
        script_content = script,
    )


@app.get("/agent/url-refresh/{token}", response_model=UrlBundleResponse)
def url_refresh(token: str) -> UrlBundleResponse:
    """Re-mint and return this agent's presigned URL bundle.

    Fallback for the heartbeat script when urls_refresh_url.txt (itself a
    presigned URL with the same 7-day TTL) has expired and nothing has
    re-pushed a fresh one down to the laptop — see the AUDIT LOG above.

    ACCEPTED TRADE-OFF (PR#10 review): no API key required — the token (a
    UUID from create_package) is the sole credential. This is DELIBERATELY
    weaker than the rest of HOOK_AGENTS: every other artifact there is an
    AWS-signed presigned URL (HMAC-bound to one S3 key + a short expiry,
    unforgeable without the AWS secret), whereas this checks only that the
    token's meta.json still exists — no cryptographic binding, no expiry.
    That's inherent to the fix: agents must keep self-healing indefinitely,
    not just within meta.json's 48h install window. get_url_bundle()
    throttles re-mints and logs every call so leaked-token abuse is at
    least visible; it does not prevent it.

    KNOWN GAP (review-pr C1 follow-up, unresolved): same as get_fleet_score
    above -- this endpoint is keyed by an opaque token, not an email, so
    there is no caller identity to resolve an org bucket from. Left
    unscoped rather than guessing at a token-to-org mapping that doesn't
    exist yet."""
    store = _get_store()
    bundle = store.get_url_bundle(token)
    if bundle is None:
        raise HTTPException(status_code=404, detail="Token not found")
    return UrlBundleResponse(**bundle)


@app.get("/agent/report")
def user_report(
    email: EmailStr = Query(..., description="Recipient email for the user risk report"),
    d_from: Optional[str] = Query(None, description="Start date (YYYY-MM-DD), defaults to 30 days ago"),
    d_to: Optional[str] = Query(None, description="End date (YYYY-MM-DD), defaults to today"),
    format: str = Query("pdf", description="Output format: 'pdf' or 'html'"),
    _: None = Depends(_auth),
) -> Response:
    """
    Generate and return the User Risk Report (R3) for the given email.
    Supports returning either PDF (default) or HTML.
    """
    if format.lower() not in ("pdf", "html"):
        raise HTTPException(
            status_code=400,
            detail="Invalid format. Supported formats are 'pdf' or 'html'."
        )

    d_from, d_to = _default_dates(d_from, d_to)
    store = _blob_store(str(email).strip().lower())

    try:
        paginator = store.findings.s3.get_paginator("list_objects_v2")
        keys_to_read = []
        for page in paginator.paginate(Bucket=store.bucket, Prefix="findings/"):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if not key.endswith(".jsonl"):
                    continue
                parts = key.split("/")
                if len(parts) >= 5:
                    date_str = f"{parts[1]}-{parts[2]}-{parts[3]}"
                    if d_from <= date_str <= d_to:
                        keys_to_read.append(date_str)
    except Exception as exc:
        logger.error("Failed to list findings from S3: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list findings")

    unique_dates = sorted(set(keys_to_read))

    events = []
    for dt in unique_dates:
        try:
            df = store.findings.read(dt, limit=1000)
            if not df.is_empty():
                events.extend(df.to_dicts())
        except Exception:
            pass

    company = os.environ.get("COMPANY_NAME", "PatronAI")
    logo_b64 = fetch_logo_b64(store.bucket, store.region)

    try:
        html_str = r3_user.build_html(
            events=events,
            d_from=d_from,
            d_to=d_to,
            admin_email=str(email),
            company=company,
            logo_b64=logo_b64,
            target_email=str(email),
        )
    except Exception as exc:
        logger.error("Failed to build report HTML: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to build report")

    if format.lower() == "pdf":
        try:
            pdf_bytes = html_to_pdf(html_str)
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f"attachment; filename=user_report_{email}.pdf"},
            )
        except Exception as exc:
            logger.error("Failed to generate report PDF: %s", exc, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to generate report PDF")

    return Response(content=html_str, media_type="text/html")


# ── Endpoints: scoring ────────────────────────────────────────

@app.get("/agent/score", response_model=ScoreResponse)
def get_score(
    email: EmailStr = Query(..., description="Developer email to score"),
    d_from: Optional[str] = Query(None, description="Start date YYYY-MM-DD (default: 30 days ago)"),
    d_to:   Optional[str] = Query(None, description="End date YYYY-MM-DD (default: today)"),
    _: None = Depends(_auth),
) -> ScoreResponse:
    """
    Compute the 7-component AI-governance posture score (0-100) for one developer.

    Components and weights:
      approved_tools (30)    All AI tools on the approved list.
      no_ghost_assets (20)   No abandoned assets > 30 days old.
      mcp_hygiene (20)       MCP servers registered and scope-bounded.
      no_high_findings (10)  No open HIGH or CRITICAL findings in period.
      domain_compliance (10) Authorised domains actually in use.
      provider_count (5)     Unique providers within 1.5× org average.
      identity_binding (5)   device_uuid + valid MAC + fresh heartbeat.
    """
    d_from, d_to = _default_dates(d_from, d_to)
    email_lower  = str(email).strip().lower()
    store        = _blob_store(email_lower)

    auth_csv      = _load_authorized_csv("authorized.csv")
    auth_code_csv = _load_authorized_csv("authorized_code.csv")

    catalog      = store.agent.list_catalog()
    user_entries = [e for e in catalog
                    if (e.get("recipient_email") or "").lower() == email_lower]
    per_user_domains: list = []
    user_tokens: list = []
    for entry in user_entries:
        per_user_domains.extend(entry.get("authorized_domains") or [])
        if entry.get("token"):
            user_tokens.append(entry["token"])

    approved_set = build_approved_set(auth_csv, auth_code_csv, list(set(per_user_domains)))

    dates      = _list_finding_dates(store, d_from, d_to)
    org_events = _fetch_all_events(store, dates)
    user_events = _filter_user_events(org_events, email_lower)

    # Pick the freshest heartbeat across all agent tokens so a user with multiple
    # devices (e.g. mac + windows) is not failed because the first catalog entry
    # happens to be stale.
    heartbeat = _freshest_heartbeat(store, user_tokens)

    result = compute_user_score(
        user_events=user_events,
        org_events=org_events,
        approved_set=approved_set,
        authorized_domains=list(set(per_user_domains)),
        heartbeat=heartbeat,
        period_end=d_to,
    )

    return ScoreResponse(
        email=email_lower,
        period={"from": d_from, "to": d_to},
        score=result["score"],
        band=result["band"],
        components={k: ComponentScore(**v) for k, v in result["components"].items()},
        improvements=result["improvements"],
    )


@app.get("/agent/score/fleet", response_model=FleetResponse)
def get_fleet_score(
    d_from: Optional[str] = Query(None, description="Start date YYYY-MM-DD (default: 30 days ago)"),
    d_to:   Optional[str] = Query(None, description="End date YYYY-MM-DD (default: today)"),
    _: None = Depends(_auth),
) -> FleetResponse:
    """
    Fleet roll-up across all provisioned developers.

    Returns:
      pct_at_or_above_fair        — % of fleet scoring ≥ 65 (FAIR or better).
      weakest_link_score/email    — lowest-scored developer (blast-radius metric).
      authorised_tools_hygiene    — Σ events from approved providers / Σ all events.
      user_scores                 — per-developer (email, score, band), sorted low-first.

    NOTE: One S3 heartbeat read per catalog user. On large fleets (> 200 users)
    consider pre-warming heartbeat data or running this as an async background job.

    KNOWN GAP (review-pr C1 follow-up, unresolved): this endpoint has no
    caller-identity parameter at all (no email, no verified JWT via _auth),
    so there is nothing to resolve an org bucket from -- it still reads
    whichever org last owned MARAUDER_SCAN_BUCKET, same as before the
    org-scoping fix. Closing this needs an actual identity mechanism added
    to this endpoint (e.g. the same verified-JWT pattern routers/ravenhub.py
    uses), not just a bucket lookup -- a bigger decision than this fix,
    left open rather than guessed at.
    """
    d_from, d_to = _default_dates(d_from, d_to)
    store = _blob_store()

    auth_csv      = _load_authorized_csv("authorized.csv")
    auth_code_csv = _load_authorized_csv("authorized_code.csv")

    catalog = store.agent.list_catalog()
    user_map: dict[str, dict] = {}
    for entry in catalog:
        em = (entry.get("recipient_email") or "").strip().lower()
        if em:
            user_map[em] = entry

    dates      = _list_finding_dates(store, d_from, d_to)
    org_events = _fetch_all_events(store, dates)

    user_event_map: dict[str, list] = {}
    for e in org_events:
        u = (e.get("owner") or e.get("email") or "").lower()
        if u:
            user_event_map.setdefault(u, []).append(e)

    user_scores: list[dict] = []
    for email_lower, entry in user_map.items():
        token            = entry.get("token")
        per_user_domains = entry.get("authorized_domains") or []
        approved_set     = build_approved_set(auth_csv, auth_code_csv, per_user_domains)
        heartbeat        = _read_heartbeat(store, token) if token else None
        u_events         = user_event_map.get(email_lower, [])

        result = compute_user_score(
            user_events=u_events,
            org_events=org_events,
            approved_set=approved_set,
            authorized_domains=per_user_domains,
            heartbeat=heartbeat,
            period_end=d_to,
        )
        user_scores.append({
            "email": email_lower,
            "score": result["score"],
            "band":  result["band"],
        })

    total      = len(user_scores)
    above_fair = [u for u in user_scores if u["score"] >= 65]
    pct_fair   = round(len(above_fair) / total * 100, 1) if total else 0.0
    weakest    = min(user_scores, key=lambda u: u["score"]) if user_scores else {}

    global_approved = build_approved_set(auth_csv, auth_code_csv, [])
    finding_evts    = [e for e in org_events if e.get("outcome") == "ENDPOINT_FINDING"]
    approved_evts   = [e for e in finding_evts
                       if is_approved_provider(e.get("provider") or "", global_approved)]
    hygiene = round(len(approved_evts) / len(finding_evts), 3) if finding_evts else 0.0

    user_scores.sort(key=lambda u: u["score"])

    return FleetResponse(
        period={"from": d_from, "to": d_to},
        fleet=FleetMetrics(
            total_users=total,
            users_at_or_above_fair=len(above_fair),
            pct_at_or_above_fair=pct_fair,
            weakest_link_score=weakest.get("score", 0),
            weakest_link_email=weakest.get("email", ""),
            authorised_tools_hygiene=hygiene,
        ),
        user_scores=[FleetUserSummary(**u) for u in user_scores],
    )


# ── Health ────────────────────────────────────────────────────

@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}
