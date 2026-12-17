# =============================================================
# FILE: src/bootstrap.py
# VERSION: 1.2.0
# UPDATED: 2026-04-25
# OWNER: Giggso Inc (Ravi Venugopal)
# PURPOSE: Container startup tasks — validate env, build store,
#          load settings, build identity resolver, maybe backfill.
#          Called once by main.py before threads start.
# DEPENDS: blob_index_store, identity_resolver, summarizer, matcher
# AUDIT LOG:
#   v1.0.0  2026-04-18  Initial
#   v1.1.0  2026-04-20  seed_config_files() — push bundled CSVs to S3 on startup.
#                       unauthorized.csv always overwritten (Giggso owns it).
#                       authorized.csv and settings.json seeded only if absent.
#   v1.2.0  2026-04-25  Group 6 — self_check_rules() writes load_status.json,
#                       fires self-alert when rule count below STRICT_MIN_RULES.
#                       Empty *_custom.csv seeds pushed only-if-absent.
# =============================================================

import os
import logging
from pathlib import Path

log = logging.getLogger("marauder-scan.bootstrap")

# Config files bundled inside the Docker image
_LOCAL_CONFIG = Path("/app/config")

BUCKET             = os.environ.get("MARAUDER_SCAN_BUCKET",        "")
REGION             = os.environ.get("AWS_REGION",              "us-east-1")
CLOUD_PROVIDER     = os.environ.get("CLOUD_PROVIDER",          "aws")
SCAN_INTERVAL_SECS = int(os.environ.get("SCAN_INTERVAL_SECS",  "300"))
COMPANY_SLUG       = os.environ.get("COMPANY_SLUG",            "company")
STRICT_MIN_RULES   = int(os.environ.get("STRICT_MIN_RULES",    "50"))


def validate_env() -> bool:
    """Load persisted Hub storage config; return True when a bucket is configured.

    Marketplace / AMI first boot often has no S3 credentials yet — Bootstrap UI
    collects them later. In that case we warn and return False so main.py can
    start Nginx-facing services (Streamlit/API) in bootstrap-wait mode instead
    of ``sys.exit(1)``.
    """
    # Restore storage mode/bucket from Hub provision file before bucket check.
    try:
        from store.object_store import load_persisted_storage_config, default_bucket
        load_persisted_storage_config()
        global BUCKET, REGION
        if default_bucket():
            BUCKET = default_bucket()
            os.environ.setdefault("MARAUDER_SCAN_BUCKET", BUCKET)
        # load_persisted_storage_config() -> _apply_storage_dict() force-sets
        # AWS_REGION to the bucket's REAL region once storage is configured
        # (see that function's own comment: the ambient instance region has
        # nothing to do with which region the configured bucket lives in).
        # REGION above was only ever captured once, at import time, from
        # whatever AWS_REGION held before storage was configured -- refresh
        # it here too, alongside BUCKET, so build_store(), seed_config_files()
        # and load_settings()'s own defaults all see the bucket's real region
        # instead of the stale import-time value.
        REGION = os.environ.get("AWS_REGION", REGION)
    except Exception as exc:
        log.debug("storage config load skipped: %s", exc)
    if not BUCKET:
        log.warning(
            "MARAUDER_SCAN_BUCKET not set — starting in bootstrap-wait mode "
            "(object store deferred until Hub Bootstrap saves storage credentials)"
        )
        return False
    log.info(f"Bucket: {BUCKET} | Region: {REGION} | Cloud: {CLOUD_PROVIDER}")
    return True


def build_store():
    """Initialise BlobIndexStore. Requires a non-empty BUCKET."""
    from blob_index_store import BlobIndexStore
    if not BUCKET:
        raise RuntimeError("build_store() called without MARAUDER_SCAN_BUCKET")
    store = BlobIndexStore(BUCKET, REGION)
    log.info(f"Store ready: {store}")
    return store


def load_settings(store) -> dict:
    """Load settings from S3. Falls back to env var defaults; ensures bucket present."""
    settings = store.settings.read()
    if not settings:
        log.warning("No settings.json found — using env defaults")
        settings = {
            "company": {"slug": COMPANY_SLUG},
            "cloud":   {"provider": CLOUD_PROVIDER, "region": REGION},
            "scanner": {"scan_interval_secs": SCAN_INTERVAL_SECS},
            "alerts":  {"sns_topic_arn": os.environ.get("ALERT_SNS_ARN", ""),
                        "trinity_webhook_url": os.environ.get("TRINITY_WEBHOOK_URL", ""),
                        "dedup_window_minutes": int(os.environ.get("DEDUP_WINDOW_MINUTES", "60"))},
            "storage": {"ocsf_bucket": BUCKET},
        }
    storage = settings.setdefault("storage", {})
    if not storage.get("ocsf_bucket"):
        storage["ocsf_bucket"] = BUCKET
    return settings


def build_resolver(store, settings: dict):
    """Initialise IdentityResolver with NAC DataFrame pre-loaded."""
    from identity_resolver import IdentityResolver
    nac_df   = store.identity.load_csv() if hasattr(store.identity, "load_csv") else None
    resolver = IdentityResolver(settings, nac_df=nac_df)
    log.info("IdentityResolver ready")
    return resolver


def seed_config_files(store) -> None:
    """
    Push bundled config files from Docker image to object store on every startup.

    Rules:
      unauthorized.csv — ALWAYS overwrite. Giggso maintains this list.
          Every new image deploy automatically updates object store. No manual cp needed.
      authorized.csv   — seed only if missing. Customer owns their approved list.
      settings.json    — seed only if missing. Customer configures via UI.
    """
    from store.object_store import boto3_s3_client, default_bucket

    bucket = default_bucket() or BUCKET
    if not bucket:
        log.warning("seed_config_files skipped — no object-store bucket configured yet")
        return

    s3 = boto3_s3_client()

    def _exists(key: str) -> bool:
        """Return True if key exists in the bucket."""
        try:
            s3.head_object(Bucket=bucket, Key=key)
            return True
        except Exception:
            return False

    def _push(local_path: Path, key: str) -> None:
        """Upload a local file to the object store."""
        try:
            s3.upload_file(str(local_path), bucket, key,
                           ExtraArgs={"ContentType": "text/csv"})
            log.info(f"Seeded {key} → {bucket}/{key}  ({local_path.stat().st_size} bytes)")
        except Exception as e:
            log.error(f"Failed to seed {key}: {e}")

    # unauthorized.csv — always push (Giggso owns it; Docker image is source of truth)
    unauth_local = _LOCAL_CONFIG / "unauthorized.csv"
    if unauth_local.exists():
        _push(unauth_local, "config/unauthorized.csv")
    else:
        log.warning("unauthorized.csv not found in image — skipping seed")

    # authorized.csv — seed only if absent (customer owns it)
    auth_local = _LOCAL_CONFIG / "authorized.csv"
    if auth_local.exists() and not _exists("config/authorized.csv"):
        _push(auth_local, "config/authorized.csv")

    # *_custom.csv — empty seeds for customer additions; seed only if absent
    for fname in ("unauthorized_custom.csv", "unauthorized_code_custom.csv"):
        local = _LOCAL_CONFIG / fname
        s3_key = f"config/{fname}"
        if local.exists() and not _exists(s3_key):
            _push(local, s3_key)

    # settings.json — seed only if absent (customer configures via UI)
    #
    # The bundled template ships with storage.ocsf_bucket="" and
    # cloud.region="us-east-1" as literal placeholders -- copying it
    # byte-for-byte onto a brand-new customer's bucket permanently bakes
    # those placeholders into the one config file every scan cycle (and the
    # Streamlit UI) reads from. ocsf_bucket="" happens to be masked by an
    # `or store.bucket` fallback at every read site, but cloud.region has no
    # such fallback, so a customer whose bucket isn't in us-east-1 gets a
    # silently wrong region baked in from their very first boot. Patch both
    # with this deployment's real, already-resolved bucket/REGION/
    # CLOUD_PROVIDER before writing, instead of uploading the raw template.
    # Use the local `bucket` (== default_bucket() or BUCKET, resolved above)
    # rather than the bare global BUCKET, so the seeded file can never name a
    # different bucket than the one it's actually being written into.
    settings_local = _LOCAL_CONFIG / "settings.json"
    if settings_local.exists() and not _exists("config/settings.json"):
        try:
            import json
            with open(settings_local, "r", encoding="utf-8") as f:
                default_settings = json.load(f)
            default_settings.setdefault("storage", {})["ocsf_bucket"] = bucket
            cloud_cfg = default_settings.setdefault("cloud", {})
            cloud_cfg["region"]   = REGION
            cloud_cfg["provider"] = CLOUD_PROVIDER
            s3.put_object(
                Bucket=bucket, Key="config/settings.json",
                Body=json.dumps(default_settings, indent=2).encode("utf-8"),
                ContentType="application/json",
            )
            log.info(
                "Seeded config/settings.json (first deploy) — "
                f"ocsf_bucket={bucket} region={REGION}"
            )
        except Exception as e:
            log.error(f"Failed to seed settings.json: {e}")


def maybe_backfill(store):
    """Run 7-day backfill on first deploy if no summary exists."""
    if not (getattr(store, "bucket", None) or BUCKET):
        log.info("maybe_backfill skipped — no bucket configured yet")
        return
    from summarizer import Summarizer
    if not store.summary.read():
        log.info("No summary found — running first-deploy backfill")
        results = Summarizer(store).backfill(days=7)
        log.info(f"Backfill done: {len(results)} days")
