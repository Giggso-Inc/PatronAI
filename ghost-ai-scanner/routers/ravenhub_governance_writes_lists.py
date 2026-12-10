# =============================================================
# FILE: routers/ravenhub_governance_writes_lists.py
# VERSION: 2.0.0
# UPDATED: 2026-07-31
# OWNER: Giggso Inc
# PURPOSE: Write actions for Provider Governance's Newly Found triage
#          and This-scope lists — approve, block, flip (allow<->block),
#          remove. Mirrors provider_governance.py's _newly_found() and
#          _list_block() action buttons. Fully open (ADR_2026-07-31) — no
#          reason/approver/expiry requirement anywhere; there is no more
#          guarded-override endpoint to route around.
#          POST /governance/approve          — add_approved (plain).
#          POST /governance/block            — add_blacklisted.
#          POST /governance/move-to-allowed   — flip block->allow.
#          POST /governance/move-to-blocked   — flip allow->block.
#          POST /governance/remove            — remove an entry.
#          All authz is enforced by db/governance_crud.py
#          (_check_scope_authz, plus the OQ-4 opposite-polarity guard)
#          against the `actor` resolved from the verified X-Raven-Identity
#          email via db.policy_queries.get_identity — never trust a
#          client-supplied actor/org_id. PolicyAuthzError -> 403.
# AUDIT LOG:
#   v1.0.0  2026-07-21  Initial — 5 write endpoints.
#   v2.0.0  2026-07-31  ADR_2026-07-31: dropped the guarded-override framing
#                       and the now-removed valid_until param from
#                       move-to-allowed (that flip is plain and reasonless).
# =============================================================

import datetime as _dt
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from routers._raven_actor import resolve_actor as _resolve_actor
from routers._raven_identity import verify_ravenhub_identity

router = APIRouter(dependencies=[Depends(verify_ravenhub_identity)])


def _notify_governance_changed(email: str) -> None:
    """Best-effort: tell <person@7> the allowed-provider set changed (call after commit)."""
    from raven_notify import notify_raven_governance_changed_async
    notify_raven_governance_changed_async(changed_by=email)


def _date(s: Optional[str]):
    return _dt.date.fromisoformat(s) if s else None


class ActionResponse(BaseModel):
    ok: bool
    row_id: Optional[str] = None
    message: str


class ApproveRequest(BaseModel):
    scope: str
    provider_pattern: str
    name: Optional[str] = None
    project_id: Optional[str] = None
    user_id: Optional[str] = None
    reason: Optional[str] = None
    valid_until: Optional[str] = None


class BlockRequest(BaseModel):
    scope: str
    domain: str
    name: Optional[str] = None
    severity: Optional[str] = None
    category: Optional[str] = None
    project_id: Optional[str] = None
    user_id: Optional[str] = None
    reason: Optional[str] = None


class MoveToAllowedRequest(BaseModel):
    block_row_id: str
    reason: Optional[str] = None


class MoveToBlockedRequest(BaseModel):
    approve_row_id: str
    severity: str = "HIGH"


class RemoveRequest(BaseModel):
    model: str  # "approved" | "blocked"
    row_id: str


@router.post("/governance/approve", response_model=ActionResponse)
def approve_provider(body: ApproveRequest, email: str = Depends(verify_ravenhub_identity)) -> ActionResponse:
    """Plain allow-list add — fully open (ADR_2026-07-31)."""
    from db.engine import get_session
    from db.governance_crud import PolicyAuthzError, add_approved
    with get_session() as s:
        actor, org_id = _resolve_actor(s, email)
        try:
            row = add_approved(
                s, actor=actor, org_id=org_id, scope=body.scope,
                name=(body.name or body.provider_pattern), provider_pattern=body.provider_pattern,
                project_id=body.project_id, user_id=body.user_id,
                reason=body.reason, valid_until=_date(body.valid_until),
            )
        except PolicyAuthzError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
    # add_approved has committed: refresh Raven's Retina allow-list now.
    _notify_governance_changed(email)
    return ActionResponse(ok=True, row_id=str(row.id), message=f"Approved `{body.provider_pattern}` at {body.scope} scope.")


@router.post("/governance/block", response_model=ActionResponse)
def block_provider(body: BlockRequest, email: str = Depends(verify_ravenhub_identity)) -> ActionResponse:
    from db.engine import get_session
    from db.governance_crud import PolicyAuthzError, add_blacklisted
    with get_session() as s:
        actor, org_id = _resolve_actor(s, email)
        try:
            row = add_blacklisted(
                s, actor=actor, org_id=org_id, scope=body.scope, domain=body.domain,
                name=body.name, severity=body.severity, category=body.category,
                project_id=body.project_id, user_id=body.user_id, reason=body.reason,
            )
        except PolicyAuthzError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
    return ActionResponse(ok=True, row_id=str(row.id), message=f"Blocked `{body.domain}` at {body.scope} scope.")


@router.post("/governance/move-to-allowed", response_model=ActionResponse)
def move_to_allowed_provider(body: MoveToAllowedRequest, email: str = Depends(verify_ravenhub_identity)) -> ActionResponse:
    """Flip a blocked entry to allowed — fully open, no reason required
    (ADR_2026-07-31)."""
    from db.engine import get_session
    from db.governance_crud import PolicyAuthzError, move_to_allowed
    with get_session() as s:
        actor, org_id = _resolve_actor(s, email)
        try:
            move_to_allowed(
                s, actor=actor, org_id=org_id, block_row_id=body.block_row_id,
                reason=body.reason,
            )
        except PolicyAuthzError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
    _notify_governance_changed(email)
    return ActionResponse(ok=True, message="Moved to allowed.")


@router.post("/governance/move-to-blocked", response_model=ActionResponse)
def move_to_blocked_provider(body: MoveToBlockedRequest, email: str = Depends(verify_ravenhub_identity)) -> ActionResponse:
    from db.engine import get_session
    from db.governance_crud import PolicyAuthzError, move_to_blocked
    with get_session() as s:
        actor, org_id = _resolve_actor(s, email)
        try:
            move_to_blocked(s, actor=actor, org_id=org_id, approve_row_id=body.approve_row_id, severity=body.severity)
        except PolicyAuthzError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
    _notify_governance_changed(email)
    return ActionResponse(ok=True, message="Moved to blocked.")


@router.post("/governance/remove", response_model=ActionResponse)
def remove_provider_entry(body: RemoveRequest, email: str = Depends(verify_ravenhub_identity)) -> ActionResponse:
    from db.engine import get_session
    from db.governance_crud import PolicyAuthzError, remove_entry
    from db.models_policy import ApprovedTool, BlacklistedTool
    if body.model not in ("approved", "blocked"):
        raise HTTPException(status_code=422, detail="model must be 'approved' or 'blocked'")
    model = ApprovedTool if body.model == "approved" else BlacklistedTool
    with get_session() as s:
        actor, _org_id = _resolve_actor(s, email)
        try:
            found = remove_entry(s, actor=actor, model=model, row_id=body.row_id)
        except PolicyAuthzError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
    if not found:
        raise HTTPException(status_code=404, detail="Entry not found")
    if body.model == "approved":
        _notify_governance_changed(email)
    return ActionResponse(ok=True, message="Removed.")


class ResolveRavenFlagRequest(BaseModel):
    project_id: str
    approve: bool
    scope: str = "project"  # "project" (default) or "org"


class ResolveRavenFlagResponse(BaseModel):
    ok: bool
    status: str
    message: str
    raven_sync_warning: Optional[str] = None


@router.post("/governance/raven-flags/{flag_id}/resolve", response_model=ResolveRavenFlagResponse)
def resolve_raven_flag_endpoint(
    flag_id: str, body: ResolveRavenFlagRequest, email: str = Depends(verify_ravenhub_identity)
) -> ResolveRavenFlagResponse:
    """Approve/deny a RavenHub-forwarded flag — the HTTP equivalent of
    dashboard/ui/tabs/provider_governance.py's _raven_flagged_tools() button
    handlers. Writes the real decision into approved_tools/blacklisted_tools
    at project scope (org-admin only, same C8 authz every governance write
    here goes through) and marks the flag resolved. Approve additionally
    notifies raven (Phase 5) so the same decision lands in raven's own
    org-wide MCP policy allow-list — best effort, never blocks or reverts
    the local approval on a raven outage."""
    from db.engine import get_session
    from db.governance_crud import PolicyAuthzError, resolve_raven_flag
    from db.models_identity import Project
    from raven_notify import notify_raven_mcp_approved

    if body.scope not in ("project", "org"):
        raise HTTPException(status_code=400, detail="scope must be 'project' or 'org'")

    with get_session() as s:
        actor, org_id = _resolve_actor(s, email)
        if not actor.is_org_admin:
            raise HTTPException(status_code=403, detail="Org-admin required to approve/deny RavenHub flags.")
        try:
            flag = resolve_raven_flag(
                s, actor=actor, org_id=org_id, project_id=body.project_id,
                flag_id=flag_id, approve=body.approve, scope=body.scope,
            )
        except PolicyAuthzError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        if flag is None:
            raise HTTPException(status_code=404, detail="No matching pending flag — already resolved, or wrong project.")

        sync_warning = None
        if body.approve:
            project = s.get(Project, body.project_id)
            if project is not None and project.external_ref:
                result = notify_raven_mcp_approved(
                    external_ref=project.external_ref, mcp_name=flag.provider_pattern, resolved_by=actor.email,
                )
                if not result["ok"]:
                    sync_warning = f"Approved locally, but raven sync failed: {result['error']}"

        verb = "Approved" if body.approve else "Denied"
        return ResolveRavenFlagResponse(
            ok=True, status=flag.status,
            message=f"{verb} `{flag.provider_pattern}` for this project (RavenHub request).",
            raven_sync_warning=sync_warning,
        )
