# =============================================================
# FILE: routers/agent_update.py
# VERSION: 1.0.0
# UPDATED: 2026-12-28
# OWNER: Giggso Inc
# PURPOSE: The signed-update endpoints a PatronAI machine's updater calls
#          (auto-update Phase 7, slice 4; Odoo task 20138). HTTP glue only:
#          src/agent_update_relay.py does the relay to the Raven Hub.
#          GET  /agent/update-check   — ?api=1&device_id=&current_version=
#                                       &release=&os= (build optional);
#                                       the Hub's offer with 15-minute links.
#          POST /agent/update-report  — {api: 1, device_id, last_update};
#                                       answers {api, relayed, reason}.
#          The install token is the credential, in the X-PatronAI-Token
#          header — never in the URL, where proxies and access logs keep
#          it — as /agent/url-refresh/{token} uses it (no API key; listed
#          in tests/unit/test_api_auth.py's PUBLIC_ROUTES).
#          Today's agents never call these: they read urls.json, unchanged.
# AUDIT LOG:
#   v1.0.0  2026-12-28  Initial — update check and report.
# =============================================================
from __future__ import annotations

import os
import re
from typing import Any, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel

import agent_update_relay as relay

router = APIRouter()

TOKEN_HEADER = "X-PatronAI-Token"


def get_store() -> Any:
    """The store /agent/url-refresh/{token} uses: tokens carry no email to pick an org bucket by.
    AgentStore is imported here, not at the top, so the routes can be tested without the store
    package (which loads polars)."""
    bucket = os.environ.get("MARAUDER_SCAN_BUCKET", "")
    if not bucket:
        raise HTTPException(status_code=503, detail="MARAUDER_SCAN_BUCKET not configured")
    from store.agent_store import AgentStore
    return AgentStore(bucket, os.environ.get("AWS_REGION", "us-east-1"))


def _token(value: Optional[str]) -> str:
    token = relay.canonical_token(value)
    if token is None:
        raise HTTPException(status_code=401, detail="unknown_token")
    return token


def _api(value: Any) -> None:
    """Only `api: 1` callers are relayed: 1 in a JSON body, "1" in a query string."""
    if isinstance(value, bool) or value not in (relay.RELAY_API, str(relay.RELAY_API)):
        raise HTTPException(status_code=400, detail="unsupported_api")


def _meta(store: Any, token: str) -> dict:
    meta = relay.read_meta(store, token)
    if meta is None:
        raise HTTPException(status_code=401, detail="unknown_token")
    return meta


def _build(value: Optional[str]) -> Optional[int]:
    return int(value) if value is not None and re.fullmatch(r"[0-9]{1,9}", value) else None


@router.get("/agent/update-check")
def update_check(
    # No length limits here: past the token and api, an odd value is left out or answered with a
    # relay code (the relay bounds every field), never a 422.
    api: Optional[str] = Query(None),
    device_id: Optional[str] = Query(None),
    current_version: Optional[str] = Query(None),
    release: Optional[str] = Query(None),
    os_name: Optional[str] = Query(None, alias="os"),
    build: Optional[str] = Query(None),
    token_header: Optional[str] = Header(None, alias=TOKEN_HEADER),
    store: Any = Depends(get_store),
) -> dict:
    token = _token(token_header)
    _api(api)
    meta = _meta(store, token)
    return relay.check(store, token, meta, device_id=device_id, version=current_version, build=_build(build),
                       os_name=os_name, release=release)


class UpdateReport(BaseModel):
    api: Any = None
    device_id: Any = None
    last_update: Any = None


@router.post("/agent/update-report")
def update_report(
    body: UpdateReport,
    token_header: Optional[str] = Header(None, alias=TOKEN_HEADER),
    store: Any = Depends(get_store),
) -> dict:
    token = _token(token_header)
    _api(body.api)
    meta = _meta(store, token)
    try:
        last_update = relay.clean_last_update(body.last_update)
    except ValueError as bad:
        raise HTTPException(status_code=422, detail=str(bad)) from None
    return relay.report(store, token, meta, device_id=body.device_id, last_update=last_update)
