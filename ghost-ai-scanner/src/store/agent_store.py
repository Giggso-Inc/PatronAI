# =============================================================
# FILE: src/store/agent_store.py
# VERSION: 2.2.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc (Ravi Venugopal)
# PURPOSE: S3-backed catalog for agent delivery packages.
#          Generates tokens, bcrypt-hashes OTPs, uploads packages,
#          mints presigned URLs, tracks install status.
#          All control-plane objects under config/HOOK_AGENTS/.
#          Telemetry from agents lands under ocsf/agent/ so the
#          ingestor walks it on every cycle.
# DEPENDS: boto3, bcrypt
# AUDIT LOG:
#   v1.0.0  2026-04-19  Initial — agent delivery system.
#   v1.1.0  2026-04-19  S3 prefix: agents/ → config/HOOK_AGENTS/.
#   v1.2.0  2026-04-19  heartbeat_put_url (7-day TTL) for liveness pings.
#   v1.3.0  2026-04-20  delete_package — purge all objects under token prefix.
#   v1.4.0  2026-04-20  get_artifact_url for DMG/EXE artifacts.
#   v1.5.0  2026-04-20  scan_put_url — presigned PUT for endpoint scan results.
#   v1.6.0  2026-04-20  authorized_domains persisted; authorized_get_url.
#   v2.0.0  2026-04-25  Step 0 — heartbeat key moved into ocsf/agent/heartbeats/
#                       so ingestor sees it (was clobbering status.json outside
#                       the walked prefix). New write_url_bundle() + urls_refresh_url
#                       so the laptop refreshes presigned URLs daily — the 7-day
#                       cliff that was silently killing fleet agents is gone.
#   v2.1.0  2026-07-21  get_url_bundle() — re-mint + return the urls.json bundle
#                       directly, for the new /agent/url-refresh/{token} API
#                       fallback. RCA (2026-06-10 to 2026-06-19 fleet heartbeat
#                       outage): urls_refresh_url.txt is ITSELF a presigned URL
#                       with the same 7-day TTL, and nothing re-pushes a fresh
#                       one down to the laptop once it expires — every agent
#                       got stuck 403-ing forever with no self-recovery path.
#   v2.2.0  2026-12-29  write_url_bundle's update fields follow
#                       agent_update_relay.legacy_offer: with Raven Hub settings
#                       the old path offers only what the Hub allows (auto-update
#                       Phase 8, raven-enterprise design.md slice 5).
# =============================================================

import json
import logging
import re
import secrets
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional

import bcrypt

from .base_store import BaseStore

log = logging.getLogger("marauder-scan.agent_store")

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def _version_tuple(v: str) -> tuple:
    """(0, 0, 0) for anything unparseable — deliberately the LOWEST possible
    version rather than a sentinel that skips comparison. A device that has
    never heartbeat-ed with a valid agent_version (pre-self-update install,
    or a corrupt/missing local file) should be treated as "very out of
    date" and offered whatever is currently published, not silently left
    out of comparison."""
    m = _VERSION_RE.match((v or "").strip())
    if not m:
        return (0, 0, 0)
    return tuple(int(g) for g in m.groups())

HOOK_AGENTS_PREFIX = "config/HOOK_AGENTS"
CATALOG_KEY        = f"{HOOK_AGENTS_PREFIX}/catalog.json"
PRESIGN_TTL        = 172800   # 48 hours — installer + meta delivery
HEARTBEAT_PRESIGN_TTL = 604800  # 7 days  — max AWS IAM presigned PUT TTL
# Minimum gap between re-mints for the same token via get_url_bundle() (the
# public /agent/url-refresh/{token} fallback) — cheap abuse throttle, not a
# real rate limit. Legitimate heartbeat usage only calls this occasionally.
URL_REFRESH_COOLDOWN_SECS = 60


def _hub_base_url() -> str:
    """This customer's own Hub, for heartbeat.*'s url-refresh fallback.

    Never a Giggso-owned domain — see render_agent_package.py's identical
    helper for the same reasoning (heartbeat.sh/.ps1 stay generic and are
    shipped verbatim to every customer via the self-update bundle, so the
    value is always delivered as data — a local file / a bundle field —
    never baked into those scripts, including the request PATH, not just
    the host — see the review on PR#110). Trimmed/normalized defensively
    since CUSTOMER_DOMAIN is a bare hostname set by setup.sh, not expected
    to carry a scheme or trailing slash, but a hand-edited .env could.

    Two reverse-proxy layouts exist for this same agent-delivery API:
    - GSD/Raven-bundled installs (giggsosetup) proxy it under /patronai/
      alongside the rest of the Hub (nginx.conf: location /patronai/agent/).
    - Standalone PatronAI installs (this repo's own ghost-ai-scanner/nginx/
      nginx.conf) expose it at the bare root (location /agent/).
    RAVEN_HUB_URL is only ever set on a Raven-bundled install (set in .env
    by setup.sh, never present in this repo's own docker-compose.yml/
    docker-compose.dev.yml) — reliable signal to pick the right prefix so
    heartbeat.*'s own request path (/agent/url-refresh/{token}) stays a
    single, deployment-agnostic literal, same as every other URL it reads.
    """
    import os
    domain = (os.environ.get("CUSTOMER_DOMAIN") or "").strip().rstrip("/")
    if not domain:
        return ""
    if domain.startswith("http://") or domain.startswith("https://"):
        base = domain
    else:
        base = f"https://{domain}"
    if os.environ.get("RAVEN_HUB_URL"):
        base = f"{base}/patronai"
    return base

# Org-wide (this bucket IS the org — PatronAI is one deployment per
# customer) self-update settings blob, following the same small-JSON-under-
# config/HOOK_AGENTS/ convention as meta.json/status.json/catalog.json
# rather than a new settings layer. auto_update_enabled defaults to False
# when this key doesn't exist yet — an org must opt in, same as Raven's
# auto_update_agents default.
UPDATE_SETTINGS_KEY = f"{HOOK_AGENTS_PREFIX}/_updates/settings.json"


class AgentStore(BaseStore):
    """Manages OTP-locked agent installer packages on S3."""

    # ── OTP helpers ───────────────────────────────────────────

    def generate_otp(self) -> str:
        """Return a cryptographically secure 6-digit OTP string."""
        return str(secrets.randbelow(900000) + 100000)

    def hash_otp(self, otp: str) -> str:
        """Return bcrypt hash of otp (rounds=12). Store the hash, not the OTP."""
        return bcrypt.hashpw(otp.encode(), bcrypt.gensalt(rounds=12)).decode()

    def check_otp(self, otp: str, hashed: str) -> bool:
        """Validate OTP against stored bcrypt hash."""
        try:
            return bcrypt.checkpw(otp.encode(), hashed.encode())
        except Exception:
            return False

    # ── Object reads ──────────────────────────────────────────

    def get_object_text(self, key: str) -> str:
        """Read an S3 object as UTF-8 text. Used by /agent/provision to
        return the freshly-rendered installer script inline to Raven so
        it can be inlined into the Raven installer via a heredoc.

        Decodes with utf-8-sig, not plain utf-8 (PR#14/#15 review): .ps1
        installer scripts are written with a UTF-8 BOM (Windows PowerShell
        5.1 needs it to not misread em-dashes as the system ANSI codepage —
        see render_agent_package.py v1.6.1). Plain utf-8 doesn't strip a
        BOM on decode, so /agent/provision would return script_content with
        a leading U+FEFF for windows packages. utf-8-sig strips it when
        present and is a no-op when absent (e.g. .sh has no BOM), so this
        is safe for every key this method reads."""
        raw = self._get(key)
        return raw.decode("utf-8-sig") if raw else ""

    # ── Package lifecycle ─────────────────────────────────────

    def create_package(
        self,
        recipient_name: str,
        recipient_email: str,
        os_type: str,
        rendered_script: str,
        otp_hash: str,
        authorized_domains: list | None = None,
    ) -> Optional[str]:
        """
        Upload meta.json + status.json + installer + authorized.csv to S3.
        authorized_domains: per-user list of allowed tool domains/packages.
        Returns token string or None on failure.
        """
        token      = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=48)).isoformat()
        ext        = "ps1" if os_type == "windows" else "sh"
        script_key = f"{HOOK_AGENTS_PREFIX}/{token}/setup_agent.{ext}"
        domains    = authorized_domains or []

        meta = {
            "token":                token,
            "recipient_name":       recipient_name,
            "recipient_email":      recipient_email,
            "os_type":              os_type,
            "otp_hash":             otp_hash,
            "created_at":           created_at,
            "expires_at":           expires_at,
            "script_key":           script_key,
            "authorized_domains":   domains,
            # RavenHub Card device token — issued by Hub admin via
            # POST /api/v1/devices/token/emit and stored here to link
            # this Patron agent to the Hub Card system. Set after creation
            # via set_hub_token_id(). Empty until linked.
            "raven_hub_token_id":     "",
            "raven_hub_token_secret": "",  # paired proof secret; stored alongside token_id
        }
        status = {"token": token, "status": "pending", "updated_at": created_at}
        # authorized.csv: one domain per line, no header — agent fetches on every scan
        auth_csv = "\n".join(domains)

        try:
            self._put(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json",
                      json.dumps(meta).encode(), "application/json")
            self._put(f"{HOOK_AGENTS_PREFIX}/{token}/status.json",
                      json.dumps(status).encode(), "application/json")
            self._put(f"{HOOK_AGENTS_PREFIX}/{token}/authorized.csv",
                      auth_csv.encode(), "text/csv")
            self._put(script_key,
                      rendered_script.encode(), "text/plain")
            self._catalog_add(token, recipient_name, recipient_email, os_type, created_at)
            return token
        except Exception as e:
            log.error("create_package failed: %s", e)
            return None

    def get_presigned_urls(self, token: str, os_type: str) -> dict:
        """
        Return presigned URLs for client use. Each URL is a time-bound,
        key-locked S3 capability. Heartbeat lands inside ocsf/ so the
        ingestor walks it. urls_refresh_url points at a daily-rotated
        bundle so the agent can pull fresh URLs before the 7-day cliff.
        """
        ext = "ps1" if os_type == "windows" else "sh"
        try:
            return {
                "installer_url":       self._sign_get(f"{HOOK_AGENTS_PREFIX}/{token}/setup_agent.{ext}", PRESIGN_TTL),
                "meta_url":            self._sign_get(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json",           PRESIGN_TTL),
                "status_put_url":      self._sign_put(f"{HOOK_AGENTS_PREFIX}/{token}/status.json",         PRESIGN_TTL),
                "heartbeat_put_url":   self._sign_put(f"ocsf/agent/heartbeats/{token}/latest.json",        HEARTBEAT_PRESIGN_TTL),
                "scan_put_url":        self._sign_put(f"ocsf/agent/scans/{token}/latest.json",             HEARTBEAT_PRESIGN_TTL),
                "authorized_get_url":  self._sign_get(f"{HOOK_AGENTS_PREFIX}/{token}/authorized.csv",      HEARTBEAT_PRESIGN_TTL),
                "urls_refresh_url":    self._sign_get(f"{HOOK_AGENTS_PREFIX}/{token}/urls.json",           HEARTBEAT_PRESIGN_TTL),
            }
        except Exception as e:
            log.error("get_presigned_urls failed [%s]: %s", token, e)
            return {}

    def _sign_get(self, key: str, ttl: int) -> str:
        """Mint a presigned GET URL. Caller catches errors."""
        return self.s3.generate_presigned_url(
            "get_object", Params={"Bucket": self.bucket, "Key": key}, ExpiresIn=ttl,
        )

    def _sign_put(self, key: str, ttl: int) -> str:
        """Mint a presigned PUT URL with JSON content-type binding."""
        return self.s3.generate_presigned_url(
            "put_object",
            Params={"Bucket": self.bucket, "Key": key, "ContentType": "application/json"},
            ExpiresIn=ttl,
        )

    # ── Self-update settings (org-wide) ───────────────────────

    def get_update_settings(self) -> dict:
        """Read the org's self-update settings blob. Missing/unreadable
        returns the safe default — auto-update OFF, nothing published —
        never raises, since every heartbeat's write_url_bundle() call
        touches this indirectly and a settings read must not be able to
        break liveness reporting."""
        try:
            raw = self._get(UPDATE_SETTINGS_KEY)
            if not raw:
                return {"auto_update_enabled": False, "latest_agent_version": ""}
            settings = json.loads(raw)
            settings.setdefault("auto_update_enabled", False)
            settings.setdefault("latest_agent_version", "")
            return settings
        except Exception as e:
            log.error("get_update_settings failed: %s", e)
            return {"auto_update_enabled": False, "latest_agent_version": ""}

    def set_update_settings(self, settings: dict) -> bool:
        """Write the org's self-update settings blob (admin action, from the
        Deploy Agents tab's toggle / the publish step in
        build_agent_update_bundle.py). Replaces the whole document —
        callers should read-modify-write via get_update_settings() first."""
        try:
            self._put(UPDATE_SETTINGS_KEY, json.dumps(settings, indent=2).encode(),
                      "application/json")
            return True
        except Exception as e:
            log.error("set_update_settings failed: %s", e)
            return False

    def write_url_bundle(self, token: str, os_type: str) -> bool:
        """Re-mint heartbeat / scan / authorized URLs and write the bundle to S3.

        Called by the daily url_refresh_loop. The bundle excludes urls_refresh_url
        itself (the agent already has that one and we don't want a chicken-and-egg).

        Also folds in self-update fields (update_available / latest_agent_version /
        update_bundle_url / update_bundle_sha256) when the published version is
        strictly newer than what this token's last heartbeat reported — an
        up-to-date agent has no reason to hold a presigned download URL, used or
        not — and agent_update_relay.legacy_offer allows it: with Raven Hub
        settings only what the Hub's relay/legacy allows, with the Hub's opt-in;
        without them when the org has opted in, and never in signed mode
        (auto-update Phase 8).
        """
        urls = self.get_presigned_urls(token, os_type)
        if not urls:
            return False
        bundle = {
            "minted_at":          datetime.now(timezone.utc).isoformat(),
            "expires_at":         (datetime.now(timezone.utc) + timedelta(seconds=HEARTBEAT_PRESIGN_TTL)).isoformat(),
            "heartbeat_put_url":  urls["heartbeat_put_url"],
            "scan_put_url":       urls["scan_put_url"],
            "authorized_get_url": urls["authorized_get_url"],
            # Backfills hub_base_url onto devices installed BEFORE this field
            # existed (2026-12-18 fix) — heartbeat.*'s bundle processing
            # writes it locally whenever present, on EITHER the primary
            # presigned-GET refresh or this same dict served live via the
            # /agent/url-refresh/{token} API fallback. Any device whose
            # primary refresh still works picks this up automatically,
            # with zero reinstall, before it ever needs the fallback.
            "hub_base_url":       _hub_base_url(),
        }
        try:
            update_settings = self.get_update_settings()
            if update_settings.get("latest_agent_version"):
                # Imported here, not at the top: a src/ module, imported as the API imports it.
                import agent_update_relay
                heartbeat = self.get_heartbeat(token) or {}
                current_version = str(heartbeat.get("agent_version") or "")
                latest_version  = str(update_settings["latest_agent_version"])
                decision = agent_update_relay.legacy_offer(
                    self, token, os_type=os_type, settings=update_settings, heartbeat_version=current_version,
                    newer=_version_tuple(latest_version) > _version_tuple(current_version))
                if decision["offer"]:
                    bundle["update_available"]       = True
                    bundle["latest_agent_version"]   = decision["version"]
                    bundle["update_bundle_url"]       = self.get_artifact_url(decision["bundle_key"])
                    bundle["update_bundle_sha256"]    = decision["sha256"]
        except Exception as e:
            # Self-update is a bonus on top of the URL-refresh bundle - a
            # failure here must never stop the heartbeat/scan URLs (the
            # actual liveness-critical part of this method) from refreshing.
            log.error("write_url_bundle [%s]: update-check failed (non-fatal): %s", token, e)

        try:
            self._put(f"{HOOK_AGENTS_PREFIX}/{token}/urls.json",
                      json.dumps(bundle).encode(), "application/json")
            return True
        except Exception as e:
            log.error("write_url_bundle [%s] failed: %s", token, e)
            return False

    def get_url_bundle(self, token: str, os_type: str = "windows") -> Optional[dict]:
        """Return this agent's urls.json bundle, re-minting it first unless
        one was already minted within URL_REFRESH_COOLDOWN_SECS.

        Backs the /agent/url-refresh/{token} API fallback (RCA: the agent's
        own urls_refresh_url.txt is a presigned GET with the same 7-day TTL
        as everything else, and nothing re-pushes a fresh one to the laptop
        once it expires).

        ACCEPTED TRADE-OFF (PR#10 review): the token here is checked only
        for existence against meta.json — unlike a presigned URL, it isn't
        cryptographically bound to an expiry, so a leaked token grants
        indefinite re-mint access for as long as the agent stays installed.
        That's inherent to the feature (agents must self-heal forever, not
        just within meta.json's 48h install window). The cooldown below is
        a cheap throttle against automated abuse, not a real rate limit —
        every call is logged (truncated token) so abuse is at least
        detectable. Returns None for an unknown token or on any failure.
        os_type only affects installer_url/meta_url, neither of which this
        bundle includes, so it's safe to default."""
        short = token[:8]
        if not self._get(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json"):
            log.info("get_url_bundle [%s...]: unknown token", short)
            return None

        existing_raw = self._get(f"{HOOK_AGENTS_PREFIX}/{token}/urls.json")
        if existing_raw:
            try:
                existing = json.loads(existing_raw)
                minted_at = datetime.fromisoformat(existing["minted_at"])
                age = (datetime.now(timezone.utc) - minted_at).total_seconds()
                if age < URL_REFRESH_COOLDOWN_SECS:
                    log.info("get_url_bundle [%s...]: cooldown hit (age=%.0fs), serving cached bundle", short, age)
                    return existing
            except Exception:
                pass   # cached bundle unreadable — fall through and re-mint

        if not self.write_url_bundle(token, os_type):
            log.info("get_url_bundle [%s...]: re-mint failed", short)
            return None
        log.info("get_url_bundle [%s...]: re-minted", short)
        raw = self._get(f"{HOOK_AGENTS_PREFIX}/{token}/urls.json")
        try:
            return json.loads(raw) if raw else None
        except Exception as e:
            log.error("get_url_bundle [%s...] failed to parse bundle: %s", short, e)
            return None

    def get_artifact_url(self, key: str) -> str:
        """Return a presigned GET URL for an arbitrary S3 key (48 h TTL)."""
        try:
            return self.s3.generate_presigned_url(
                "get_object",
                Params={"Bucket": self.bucket, "Key": key},
                ExpiresIn=PRESIGN_TTL,
            )
        except Exception as e:
            log.error("get_artifact_url failed [%s]: %s", key, e)
            return ""

    def get_heartbeat(self, token: str) -> Optional[dict]:
        """Read the latest heartbeat JSON for an agent token.
        Returns None if the key does not exist or cannot be parsed."""
        raw = self._get(f"ocsf/agent/heartbeats/{token}/latest.json")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception as e:
            log.debug("Heartbeat parse failed [%s...]: %s", token[:8], e)
            return None

    def get_authorized_domains(self, token: str) -> list:
        """Read current authorized_domains for a token from meta.json."""
        try:
            raw = self._get(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json")
            if not raw:
                return []
            return json.loads(raw).get("authorized_domains", [])
        except Exception as e:
            log.error("get_authorized_domains failed [%s]: %s", token, e)
            return []

    def update_authorized_domains(self, token: str, domains: list) -> bool:
        """
        Update authorized domains for an existing agent package.
        Writes new authorized.csv to S3 (agent picks it up within 30 min).
        Also updates meta.json so the UI reflects the current state.
        """
        domains = [d.strip().lower() for d in domains if d.strip()]
        try:
            # Update authorized.csv — agent fetches this on every scan
            auth_csv = "\n".join(domains)
            self._put(f"{HOOK_AGENTS_PREFIX}/{token}/authorized.csv",
                      auth_csv.encode(), "text/csv")
            # Patch meta.json
            raw = self._get(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json")
            if raw:
                meta = json.loads(raw)
                meta["authorized_domains"] = domains
                meta["authorized_updated_at"] = datetime.now(timezone.utc).isoformat()
                self._put(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json",
                          json.dumps(meta).encode(), "application/json")
            log.info("updated authorized_domains [%s]: %s", token[:8], domains)
            return True
        except Exception as e:
            log.error("update_authorized_domains failed [%s]: %s", token, e)
            return False

    def list_catalog(self) -> list:
        """Return all catalog entries as a list of dicts."""
        try:
            raw = self._get(CATALOG_KEY)
            if not raw:
                return []
            return json.loads(raw)
        except Exception as e:
            log.error("list_catalog failed: %s", e)
            return []

    def refresh_statuses(self, catalog: list) -> list:
        """Hydrate each catalog entry with current status from S3."""
        for entry in catalog:
            try:
                raw = self._get(f"{HOOK_AGENTS_PREFIX}/{entry['token']}/status.json")
                if raw:
                    entry["status"] = json.loads(raw).get("status", "pending")
            except Exception:
                pass
        return catalog

    # ── Catalog management ────────────────────────────────────

    def _catalog_add(
        self,
        token: str,
        recipient_name: str,
        recipient_email: str,
        os_type: str,
        created_at: str,
    ) -> None:
        """Append a new entry to catalog.json on S3."""
        catalog = self.list_catalog()
        catalog.append({
            "token":           token,
            "recipient_name":  recipient_name,
            "recipient_email": recipient_email,
            "os_type":         os_type,
            "created_at":      created_at,
            "status":          "pending",
        })
        try:
            self._put(CATALOG_KEY, json.dumps(catalog, indent=2).encode(), "application/json")
        except Exception as e:
            log.error("_catalog_add write failed: %s", e)

    # ── RavenHub Card token link ──────────────────────────────
    # The raven_hub_token_id is the device token issued by the RavenHub
    # admin (POST /api/v1/devices/token/emit). Storing it here links this
    # Patron agent to the Hub Card system so the retina assembler can
    # POST fingerprints to Hub /api/v1/retina/ingest.

    @staticmethod
    def _safe_token(token: str) -> str:
        """Return token if it looks like a UUID; raise ValueError otherwise.

        Defence-in-depth guard against path traversal. The router layer
        already validates with _UUID_RE, but this guard prevents accidental
        misuse from internal callers that bypass the HTTP layer (e.g. tests,
        admin scripts).
        """
        import re as _re
        # Full UUID pattern — same as _UUID_RE in routers/ravenhub_retina.py.
        # Both guards must stay in sync; if you change one, change the other.
        if not _re.match(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            (token or ""),
            _re.IGNORECASE,
        ):
            raise ValueError(f"unsafe token value rejected: {token!r}")
        return token

    def get_hub_token_id(self, token: str) -> str:
        """Return the raven_hub_token_id for a Patron agent, or '' if not set."""
        try:
            token = self._safe_token(token)
            raw = self._get(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json")
            if not raw:
                return ""
            return json.loads(raw).get("raven_hub_token_id", "")
        except Exception as e:
            log.warning("get_hub_token_id failed [%s]: %s", token, e)
            return ""

    def get_hub_token_secret(self, token: str) -> str:
        """Return whether a hub_token_secret is stored for this agent, or '' if not."""
        try:
            token = self._safe_token(token)
            raw = self._get(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json")
            if not raw:
                return ""
            return json.loads(raw).get("raven_hub_token_secret", "")
        except Exception as e:
            log.warning("get_hub_token_secret failed [%s]: %s", token, e)
            return ""

    def set_hub_token_id(self, token: str, hub_token_id: str,
                         hub_token_secret: str = "") -> bool:
        """Write raven_hub_token_id (and optional secret) into meta.json.

        Called by the admin API after issuing a Hub device token so the
        two systems are linked. Safe to call multiple times — overwrites
        the previous value. Returns True on success.
        """
        try:
            token = self._safe_token(token)
            raw = self._get(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json")
            if not raw:
                log.warning("set_hub_token_id: no meta found for %s", token)
                return False
            meta = json.loads(raw)
            meta["raven_hub_token_id"] = hub_token_id.strip()
            if hub_token_secret:
                meta["raven_hub_token_secret"] = hub_token_secret.strip()
            self._put(f"{HOOK_AGENTS_PREFIX}/{token}/meta.json",
                      json.dumps(meta).encode(), "application/json")
            log.info("set_hub_token_id: linked patron %s to hub token %s (secret=%s)",
                     token[:8], hub_token_id[:8], "yes" if hub_token_secret else "no")
            return True
        except Exception as e:
            log.error("set_hub_token_id failed [%s]: %s", token, e)
            return False

    def delete_package(self, token: str, os_type: str = "") -> bool:
        """
        Remove package from catalog and purge ALL S3 objects under the token prefix.
        Covers sh, ps1, dmg, exe, meta.json, status.json — no hard-coded list needed.
        os_type retained for API compatibility but no longer drives key selection.
        """
        prefix = f"{HOOK_AGENTS_PREFIX}/{token}/"
        try:
            paginator = self.s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=self.bucket, Prefix=prefix):
                objects = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if objects:
                    self.s3.delete_objects(
                        Bucket=self.bucket,
                        Delete={"Objects": objects, "Quiet": True},
                    )
            catalog = [e for e in self.list_catalog() if e["token"] != token]
            self._put(CATALOG_KEY, json.dumps(catalog, indent=2).encode(),
                      "application/json")
            log.info("delete_package: purged prefix %s (%d objects)", prefix, len(objects) if 'objects' in dir() else 0)
            return True
        except Exception as e:
            log.error("delete_package failed [%s]: %s", token, e)
            return False
