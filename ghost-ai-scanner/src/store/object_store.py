# =============================================================
# Multi-cloud object store backends for PatronAI finds/writes.
# STORAGE_MODE=local|s3|azure|gcp|oci — Azure/GCS from bootstrap provision
# or env (AZURE_*, GCP_*). S3/MinIO via AWS_* + optional endpoint.
# OCI via OCI_* (Customer Secret Key access-key/secret, S3-Compat API).
# =============================================================

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

_log = logging.getLogger("marauder-scan.object_store")

def _config_path_candidates() -> tuple[str, ...]:
    return (
        (os.environ.get("PATRON_STORAGE_CONFIG_PATH") or "").strip(),
        "/data/patron_storage.json",
        str(Path.home() / ".patron" / "storage.json"),
        str(Path(__file__).resolve().parents[2] / ".patron_storage.json"),
    )


def _config_path() -> Optional[Path]:
    explicit = (os.environ.get("PATRON_STORAGE_CONFIG_PATH") or "").strip()
    if explicit:
        return Path(explicit)
    for p in _config_path_candidates():
        if not p:
            continue
        path = Path(p)
        if path.exists() or path.parent.exists() or path.parent == Path("."):
            return path
    last = [x for x in _config_path_candidates() if x]
    return Path(last[-1]) if last else None


def storage_mode() -> str:
    mode = (os.environ.get("STORAGE_MODE") or "").strip().lower()
    if mode in ("local", "minio", "s3", "azure", "gcp", "oci"):
        return "local" if mode == "minio" else mode
    if (os.environ.get("AWS_ENDPOINT_URL") or os.environ.get("LOCAL_STORAGE_ENDPOINT") or "").strip():
        return "local"
    if (os.environ.get("AZURE_STORAGE_CONNECTION_STRING") or os.environ.get("AZURE_STORAGE_ACCOUNT") or "").strip():
        return "azure"
    if (os.environ.get("GCP_SERVICE_ACCOUNT_JSON") or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS") or "").strip():
        if not os.environ.get("AWS_ACCESS_KEY_ID"):
            return "gcp"
    if (os.environ.get("OCI_NAMESPACE") or "").strip() and (os.environ.get("OCI_ACCESS_KEY_ID") or "").strip():
        if not os.environ.get("AWS_ACCESS_KEY_ID"):
            return "oci"
    return "s3"


def default_bucket() -> str:
    return (
        os.environ.get("MARAUDER_SCAN_BUCKET")
        or os.environ.get("OBJECT_BUCKET")
        or os.environ.get("PATRONAI_BUCKET")
        or ""
    ).strip()


def storage_config_present_on_disk() -> bool:
    """True if Hub Bootstrap has written a storage config file with a bucket/mode."""
    for p in _config_path_candidates():
        if not p:
            continue
        path = Path(p)
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        storage = data.get("storage") or {}
        if (
            storage.get("s3_bucket")
            or storage.get("azure_container_name")
            or storage.get("gcp_bucket")
            or storage.get("oci_bucket")
            or storage.get("local_path")
        ):
            return True
        mode = (data.get("storage_mode") or "").strip().lower()
        if mode == "local":
            return True
    return False


def storage_is_configured() -> bool:
    """True when env or persisted Hub Bootstrap config has an object-store target."""
    if default_bucket():
        return True
    return storage_config_present_on_disk()



def _record_put(bucket: str, key: str, body: bytes, content_type: str, mode: str) -> None:
    """Best-effort content-hash ledger write; never blocks storage."""
    try:
        from db.object_blob_ledger import record_object_put
        record_object_put(
            bucket=bucket,
            key=key,
            body=body,
            content_type=content_type,
            storage_mode=mode,
        )
    except Exception as exc:
        _log.debug("object_blob ledger unavailable: %s", exc)


class _PutRecordingClient:
    """Wrap a boto3 S3 client so put_object also lands in object_blobs."""

    def __init__(self, client: Any, mode: str = "s3"):
        self._client = client
        self._mode = mode

    def put_object(self, *args: Any, **kwargs: Any) -> Any:
        # Snapshot body before boto3 consumes file-like streams.
        # Support both keyword and positional Body (Bucket, Key, Body, ...).
        if "Body" in kwargs:
            body = kwargs.get("Body", b"")
        elif len(args) >= 3:
            body = args[2]
        else:
            body = b""
        if hasattr(body, "read"):
            try:
                body = body.read()
            except Exception:
                body = b""
        if isinstance(body, str):
            body = body.encode("utf-8")
        raw = body if isinstance(body, (bytes, bytearray)) else bytes(body or b"")
        if "Body" in kwargs:
            kwargs = {**kwargs, "Body": raw}
        elif len(args) >= 3:
            args = (args[0], args[1], raw, *args[3:])
        resp = self._client.put_object(*args, **kwargs)
        try:
            bucket = kwargs.get("Bucket") or (args[0] if args else "")
            key = kwargs.get("Key") or (args[1] if len(args) > 1 else "")
            ctype = kwargs.get("ContentType") or "application/octet-stream"
            _record_put(str(bucket or ""), str(key or ""), bytes(raw), str(ctype), self._mode)
        except Exception as exc:
            _log.debug("put_object ledger skip: %s", exc)
        return resp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


class ObjectStore:
    mode: str = "s3"

    def get(self, bucket: str, key: str) -> bytes:
        raise NotImplementedError

    def put(self, bucket: str, key: str, body: bytes, content_type: str = "application/json") -> None:
        data = body if isinstance(body, (bytes, bytearray)) else bytes(body or b"")
        self._put(bucket, key, data, content_type)
        _record_put(bucket, key, bytes(data), content_type, getattr(self, "mode", "s3"))

    def _put(self, bucket: str, key: str, body: bytes, content_type: str = "application/json") -> None:
        raise NotImplementedError

    def put_if_absent(self, bucket: str, key: str, body: bytes, content_type: str = "application/json") -> bool:
        """Create `key` only when nothing is there. True when this call created it, False when an
        object already exists; any other problem raises.

        One winner is guaranteed on S3/MinIO, Azure and GCS, which have a conditional create. A
        backend without one (OCI's S3-compatible API documents none) checks and then writes, so a
        caller that needs one winner must read the object back."""
        data = body if isinstance(body, (bytes, bytearray)) else bytes(body or b"")
        if not self._create(bucket, key, bytes(data), content_type):
            return False
        _record_put(bucket, key, bytes(data), content_type, getattr(self, "mode", "s3"))
        return True

    def _create(self, bucket: str, key: str, body: bytes, content_type: str) -> bool:
        if self.exists(bucket, key):
            return False
        self._put(bucket, key, body, content_type)
        return True

    def delete(self, bucket: str, key: str) -> None:
        raise NotImplementedError

    def exists(self, bucket: str, key: str) -> bool:
        raise NotImplementedError

    def list_keys(
        self,
        bucket: str,
        prefix: str = "",
        max_keys: int = 5000,
    ) -> list[dict[str, Any]]:
        """Return [{"Key", "LastModified", "Size"}, ...] under prefix."""
        raise NotImplementedError

    def dual_get(self, bucket: str, key: str, backup_bucket: str = "") -> bytes:
        data = self.get(bucket, key) if self.exists(bucket, key) else b""
        if data:
            return data
        backup = (backup_bucket or os.environ.get("LOCAL_BACKUP_BUCKET") or "").strip()
        if backup and backup != bucket and self.exists(backup, key):
            try:
                return self.get(backup, key)
            except Exception as e:
                _log.debug("dual_get backup miss: %s", e)
        return b""


def _env_int(name: str, default: int) -> int:
    """int(os.environ[name]) that falls back to `default` instead of raising
    on a bad value - a malformed S3_CONNECT_TIMEOUT_SECS/S3_READ_TIMEOUT_SECS
    env var must not crash store init outright."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        _log.warning("%s=%r is not a valid integer, using default %s", name, raw, default)
        return default


class S3ObjectStore(ObjectStore):
    mode = "s3"

    def __init__(self):
        import boto3
        from botocore.config import Config

        endpoint = (
            os.environ.get("AWS_ENDPOINT_URL")
            or os.environ.get("LOCAL_STORAGE_ENDPOINT")
            or ""
        ).strip()
        mode = storage_mode()
        path = bool(endpoint) or mode == "local"
        cfg = Config(
            signature_version="s3v4",
            s3={"addressing_style": "path" if path else "virtual"},
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
            retries={"max_attempts": 3, "mode": "standard"},
            # Env-tunable: large scan uploads/list pages may need more headroom
            # than the small per-agent meta/status reads this was sized for.
            connect_timeout=int(os.environ.get("S3_CONNECT_TIMEOUT_SECS", "5")),
            read_timeout=int(os.environ.get("S3_READ_TIMEOUT_SECS", "10")),
        )
        kwargs: dict[str, Any] = {
            "region_name": os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION") or "us-east-1",
            "config": cfg,
        }
        if endpoint:
            kwargs["endpoint_url"] = endpoint
        access = os.environ.get("LOCAL_STORAGE_ACCESS_KEY") or os.environ.get("AWS_ACCESS_KEY_ID")
        secret = os.environ.get("LOCAL_STORAGE_SECRET_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY")
        if access:
            kwargs["aws_access_key_id"] = access
        if secret:
            kwargs["aws_secret_access_key"] = secret
        self._client = boto3.client("s3", **kwargs)
        self.mode = "local" if path or mode == "local" else "s3"
        self.client = _PutRecordingClient(self._client, mode=self.mode)

    def get(self, bucket: str, key: str) -> bytes:
        return self._client.get_object(Bucket=bucket, Key=key)["Body"].read()

    def _put(self, bucket: str, key: str, body: bytes, content_type: str = "application/json") -> None:
        self._client.put_object(Bucket=bucket, Key=key, Body=body, ContentType=content_type)

    def _create(self, bucket: str, key: str, body: bytes, content_type: str) -> bool:
        from botocore.exceptions import ClientError
        try:
            self._client.put_object(Bucket=bucket, Key=key, Body=body, ContentType=content_type, IfNoneMatch="*")
        except ClientError as exc:
            # 412: it exists. 409: another create of the same key was still running.
            if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") in (409, 412):
                return False
            raise
        return True

    def delete(self, bucket: str, key: str) -> None:
        self.client.delete_object(Bucket=bucket, Key=key)

    def exists(self, bucket: str, key: str) -> bool:
        try:
            self.client.head_object(Bucket=bucket, Key=key)
            return True
        except Exception:
            return False

    def list_keys(
        self,
        bucket: str,
        prefix: str = "",
        max_keys: int = 5000,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        paginator = self.client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix or ""):
            for obj in page.get("Contents", []) or []:
                out.append({
                    "Key": obj["Key"],
                    "LastModified": obj.get("LastModified"),
                    "Size": obj.get("Size", 0),
                })
                if len(out) >= max_keys:
                    return out
        return out


class AzureObjectStore(ObjectStore):
    mode = "azure"

    def __init__(self):
        from azure.storage.blob import BlobServiceClient

        conn = (os.environ.get("AZURE_STORAGE_CONNECTION_STRING") or "").strip()
        account = (os.environ.get("AZURE_STORAGE_ACCOUNT") or "").strip()
        key = (os.environ.get("AZURE_STORAGE_KEY") or "").strip()
        sas = (os.environ.get("AZURE_STORAGE_SAS_TOKEN") or "").strip()
        if conn:
            self.service = BlobServiceClient.from_connection_string(conn)
        elif account and key:
            self.service = BlobServiceClient(
                account_url=f"https://{account}.blob.core.windows.net",
                credential=key,
            )
        elif account and sas:
            token = sas if sas.startswith("?") else f"?{sas}"
            self.service = BlobServiceClient(
                account_url=f"https://{account}.blob.core.windows.net{token}",
            )
        else:
            raise ValueError("Azure storage env not configured (connection string or account+key)")

    def get(self, bucket: str, key: str) -> bytes:
        return self.service.get_blob_client(container=bucket, blob=key).download_blob().readall()

    def _put(self, bucket: str, key: str, body: bytes, content_type: str = "application/json") -> None:
        self.service.get_blob_client(container=bucket, blob=key).upload_blob(body, overwrite=True)

    def _create(self, bucket: str, key: str, body: bytes, content_type: str) -> bool:
        from azure.core.exceptions import ResourceExistsError
        try:
            self.service.get_blob_client(container=bucket, blob=key).upload_blob(body, overwrite=False)
        except ResourceExistsError:
            return False
        return True

    def delete(self, bucket: str, key: str) -> None:
        self.service.get_blob_client(container=bucket, blob=key).delete_blob()

    def exists(self, bucket: str, key: str) -> bool:
        return bool(self.service.get_blob_client(container=bucket, blob=key).exists())

    def list_keys(
        self,
        bucket: str,
        prefix: str = "",
        max_keys: int = 5000,
    ) -> list[dict[str, Any]]:
        container = self.service.get_container_client(bucket)
        out: list[dict[str, Any]] = []
        for blob in container.list_blobs(name_starts_with=prefix or None):
            out.append({
                "Key": blob.name,
                "LastModified": blob.last_modified,
                "Size": getattr(blob, "size", 0) or 0,
            })
            if len(out) >= max_keys:
                break
        return out


class GcsObjectStore(ObjectStore):
    mode = "gcp"

    def __init__(self):
        from google.cloud import storage
        from google.oauth2 import service_account

        raw = (os.environ.get("GCP_SERVICE_ACCOUNT_JSON") or "").strip()
        project = (os.environ.get("GCP_PROJECT_ID") or "").strip() or None
        if raw:
            info = json.loads(raw)
            creds = service_account.Credentials.from_service_account_info(info)
            self.client = storage.Client(
                project=project or info.get("project_id"),
                credentials=creds,
            )
        else:
            self.client = storage.Client(project=project)

    def get(self, bucket: str, key: str) -> bytes:
        return self.client.bucket(bucket).blob(key).download_as_bytes()

    def _put(self, bucket: str, key: str, body: bytes, content_type: str = "application/json") -> None:
        self.client.bucket(bucket).blob(key).upload_from_string(body, content_type=content_type)

    def _create(self, bucket: str, key: str, body: bytes, content_type: str) -> bool:
        from google.api_core.exceptions import PreconditionFailed
        try:
            self.client.bucket(bucket).blob(key).upload_from_string(
                body, content_type=content_type, if_generation_match=0)  # 0: only when it doesn't exist
        except PreconditionFailed:
            return False
        return True

    def delete(self, bucket: str, key: str) -> None:
        self.client.bucket(bucket).blob(key).delete()

    def exists(self, bucket: str, key: str) -> bool:
        return self.client.bucket(bucket).blob(key).exists()

    def generate_presigned_url(self, operation_name: str, Params: dict, ExpiresIn: int = 3600) -> str:
        """boto3-shaped V4 signed URL, reached through ObjectStoreS3Facade.
        PUT signs Content-Type (as S3 does), so uploaders must send it exactly."""
        method = {"get_object": "GET", "put_object": "PUT"}.get(operation_name)
        if method is None:
            raise NotImplementedError(f"GCS presign does not support {operation_name}")
        blob = self.client.bucket(Params["Bucket"]).blob(Params["Key"])
        return blob.generate_signed_url(
            version="v4",
            expiration=timedelta(seconds=ExpiresIn),
            method=method,
            content_type=Params.get("ContentType") if method == "PUT" else None,
        )

    def list_keys(
        self,
        bucket: str,
        prefix: str = "",
        max_keys: int = 5000,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for blob in self.client.list_blobs(bucket, prefix=prefix or None, max_results=max_keys):
            out.append({
                "Key": blob.name,
                "LastModified": blob.updated,
                "Size": blob.size or 0,
            })
            if len(out) >= max_keys:
                break
        return out


class OciObjectStore(ObjectStore):
    """OCI Object Storage backend, via OCI's S3-Compatibility API + a
    Customer Secret Key (access key / secret key pair) — not the native
    `oci` SDK's API-key auth (user/tenancy OCID, fingerprint, PEM key).

    This means OciObjectStore is just a boto3 S3 client pointed at
    `https://<namespace>.compat.objectstorage.<region>.oraclecloud.com` —
    no separate `oci` SDK, no PEM parsing, no fingerprint. Unlike the old
    PAR-based approach, presigned URLs are pure local SigV4 signing (same
    mechanism S3ObjectStore already uses) — no server round-trip, nothing
    stored in the bucket to clean up afterward.

    `boto3_s3_client()` special-cases this class the same way it does
    S3ObjectStore and returns `self.client` directly — a real boto3 client
    wrapped in `_PutRecordingClient` (same as S3ObjectStore) so a direct
    `put_object()` call from another module still reaches the object_blobs
    audit ledger. Every other boto3 S3 operation, including
    `generate_presigned_url`, passes through unmodified via `__getattr__`.
    """

    mode = "oci"

    def __init__(self) -> None:
        import boto3
        from botocore.config import Config

        access_key = (os.environ.get("OCI_ACCESS_KEY_ID") or "").strip()
        secret_key = (os.environ.get("OCI_SECRET_ACCESS_KEY") or "").strip()
        region = (os.environ.get("OCI_REGION") or "").strip()
        self.namespace = (os.environ.get("OCI_NAMESPACE") or "").strip()
        if not (access_key and secret_key and region and self.namespace):
            raise ValueError(
                "OCI storage requires OCI_ACCESS_KEY_ID, OCI_SECRET_ACCESS_KEY, "
                "OCI_REGION, and OCI_NAMESPACE"
            )
        endpoint = f"https://{self.namespace}.compat.objectstorage.{region}.oraclecloud.com"
        self._client = boto3.client(
            "s3",
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name=region,
            endpoint_url=endpoint,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )
        # Wrapped the same way S3ObjectStore wraps its client: boto3_s3_client()
        # returns self.client directly for OCI (no facade), so a direct
        # put_object() call from another module (bypassing ObjectStore.put())
        # must still land in the object_blobs audit ledger.
        self.client = _PutRecordingClient(self._client, mode=self.mode)

    def get(self, bucket: str, key: str) -> bytes:
        """Download an object's full content."""
        return self.client.get_object(Bucket=bucket, Key=key)["Body"].read()

    def _put(self, bucket: str, key: str, body: bytes, content_type: str = "application/json") -> None:
        """Upload (create or overwrite) an object."""
        self._client.put_object(Bucket=bucket, Key=key, Body=body, ContentType=content_type)

    def delete(self, bucket: str, key: str) -> None:
        """Delete an object. No-op if it doesn't exist."""
        self.client.delete_object(Bucket=bucket, Key=key)

    def exists(self, bucket: str, key: str) -> bool:
        """True if the object exists. Only a 404/NoSuchKey/NotFound counts as
        "absent" — an auth/permission failure or network error is re-raised
        instead of being silently folded into "not found", which would
        otherwise hide a broken credential behind a confusing "missing
        object" symptom."""
        from botocore.exceptions import ClientError

        try:
            self.client.head_object(Bucket=bucket, Key=key)
            return True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in ("404", "NoSuchKey", "NotFound"):
                return False
            raise

    def list_keys(
        self,
        bucket: str,
        prefix: str = "",
        max_keys: int = 5000,
    ) -> list[dict[str, Any]]:
        """Return [{"Key", "LastModified", "Size"}, ...] under prefix, paginated."""
        out: list[dict[str, Any]] = []
        paginator = self.client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix or ""):
            for obj in page.get("Contents", []) or []:
                out.append({
                    "Key": obj["Key"],
                    "LastModified": obj.get("LastModified"),
                    "Size": obj.get("Size", 0),
                })
                if len(out) >= max_keys:
                    return out
        return out


# ── boto3-shaped facade (Azure/GCS + shared call sites) ──────────


class _NoSuchKey(Exception):
    """Mimics botocore NoSuchKey for call sites that catch it."""


class _Body:
    def __init__(self, data: bytes):
        self._data = data if isinstance(data, (bytes, bytearray)) else bytes(data or b"")

    def read(self, *args, **kwargs) -> bytes:
        return self._data


class _ListPaginator:
    def __init__(self, store: ObjectStore):
        self._store = store

    def paginate(self, Bucket: str, Prefix: str = "", **kwargs):
        keys = self._store.list_keys(Bucket, prefix=Prefix or "", max_keys=10_000)
        page_size = 1000
        if not keys:
            yield {"Contents": []}
            return
        for i in range(0, len(keys), page_size):
            yield {"Contents": keys[i:i + page_size]}


class ObjectStoreS3Facade:
    """Minimal boto3 S3 client surface over any ObjectStore backend."""

    def __init__(self, store: ObjectStore):
        self._store = store
        self.exceptions = type("Exc", (), {"NoSuchKey": _NoSuchKey})()

    def get_object(self, Bucket: str, Key: str, **kwargs) -> dict:
        try:
            data = self._store.get(Bucket, Key)
        except Exception as exc:
            # Map miss to NoSuchKey when possible
            msg = str(exc).lower()
            if "not found" in msg or "nosuchkey" in msg or "404" in msg or "blobnotfound" in msg:
                raise _NoSuchKey(str(exc)) from exc
            if not self._store.exists(Bucket, Key):
                raise _NoSuchKey(str(exc)) from exc
            raise
        return {"Body": _Body(data), "ContentType": "application/octet-stream"}

    def put_object(
        self,
        Bucket: str,
        Key: str,
        Body: Any = b"",
        ContentType: str = "application/octet-stream",
        **kwargs,
    ) -> dict:
        if hasattr(Body, "read"):
            Body = Body.read()
        if isinstance(Body, str):
            Body = Body.encode("utf-8")
        self._store.put(Bucket, Key, bytes(Body or b""), content_type=ContentType or "application/octet-stream")
        return {}

    def head_object(self, Bucket: str, Key: str, **kwargs) -> dict:
        if not self._store.exists(Bucket, Key):
            raise _NoSuchKey(f"Not found: {Key}")
        return {}

    def delete_object(self, Bucket: str, Key: str, **kwargs) -> dict:
        try:
            self._store.delete(Bucket, Key)
        except Exception:
            pass
        return {}

    def delete_objects(self, Bucket: str, Delete: Optional[dict] = None, **kwargs) -> dict:
        for obj in (Delete or {}).get("Objects") or []:
            key = obj.get("Key")
            if key:
                self.delete_object(Bucket=Bucket, Key=key)
        return {}

    def list_objects_v2(self, Bucket: str, Prefix: str = "", **kwargs) -> dict:
        keys = self._store.list_keys(Bucket, prefix=Prefix or "")
        return {"Contents": keys, "KeyCount": len(keys)}

    def get_paginator(self, name: str):
        if name != "list_objects_v2":
            raise NotImplementedError(f"paginator {name}")
        return _ListPaginator(self._store)

    def upload_file(self, Filename: str, Bucket: str, Key: str, ExtraArgs: Optional[dict] = None, **kwargs) -> None:
        ctype = (ExtraArgs or {}).get("ContentType", "application/octet-stream")
        with open(Filename, "rb") as fh:
            self.put_object(Bucket=Bucket, Key=Key, Body=fh.read(), ContentType=ctype)

    def generate_presigned_url(self, operation_name: str, Params: Optional[dict] = None, ExpiresIn: int = 3600, **kwargs) -> str:
        """Delegate to the backing store's own presign when it has one.
        OCI is a real boto3 client now (S3-Compat API via Customer Secret
        Key) and never reaches this facade — boto3_s3_client() returns it
        directly. GcsObjectStore implements it; AzureObjectStore does not
        yet, and callers already treat any exception as "presign
        unavailable"."""
        impl = getattr(self._store, "generate_presigned_url", None)
        if impl is None:
            raise NotImplementedError(f"presign not supported for mode={self._store.mode}")
        return impl(operation_name, Params or {}, ExpiresIn)

    def get_bucket_lifecycle_configuration(self, Bucket: str, **kwargs) -> dict:
        raise _client_error("NoSuchLifecycleConfiguration")

    def put_bucket_lifecycle_configuration(self, Bucket: str, LifecycleConfiguration=None, **kwargs) -> dict:
        _log.info("lifecycle config skipped for storage mode=%s", self._store.mode)
        return {}


def _client_error(code: str):
    try:
        from botocore.exceptions import ClientError
        return ClientError({"Error": {"Code": code, "Message": code}}, "op")
    except Exception:
        return _NoSuchKey(code)


_store: Optional[ObjectStore] = None
_persisted_loaded = False


def persist_storage_config(storage_mode_val: str, storage: dict[str, Any]) -> Optional[str]:
    """Write Hub provision storage to disk so restarts keep Azure/GCS/S3 mode."""
    path = _config_path()
    if path is None:
        return None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "storage_mode": (storage_mode_val or "s3").strip().lower(),
            "storage": dict(storage or {}),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        path.write_text(json.dumps(payload), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        _log.info("Persisted storage config → %s", path)
        return str(path)
    except Exception as exc:
        _log.warning("Could not persist storage config: %s", exc)
        return None


def load_persisted_storage_config() -> bool:
    """Load disk storage config into env if present. Returns True if applied."""
    global _persisted_loaded
    if _persisted_loaded:
        return False
    _persisted_loaded = True
    # Explicit process env wins — only fill gaps from disk
    for p in _config_path_candidates():
        if not p:
            continue
        path = Path(p)
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            _log.warning("Bad storage config %s: %s", path, exc)
            continue
        mode = (data.get("storage_mode") or "").strip()
        storage = data.get("storage") or {}
        if mode and not (os.environ.get("STORAGE_MODE") or "").strip():
            os.environ["STORAGE_MODE"] = mode
        # Apply only keys not already forced in env
        _apply_storage_dict(storage, force=False)
        _log.info("Loaded persisted storage config from %s (mode=%s)", path, mode or storage_mode())
        return True
    return False


def reload_persisted_storage_config() -> bool:
    """Force re-read of disk storage config (bootstrap-wait loop)."""
    global _persisted_loaded, _store
    _persisted_loaded = False
    _store = None
    return load_persisted_storage_config()


def _apply_storage_dict(storage: dict[str, Any], *, force: bool = True) -> None:
    """Map provision/storage secrets into env."""
    if not storage:
        return

    def _set(key: str, value: str) -> None:
        if not value:
            return
        if force or not (os.environ.get(key) or "").strip():
            os.environ[key] = value

    _set("AWS_ENDPOINT_URL", storage.get("s3_endpoint_url") or "")
    _set("AWS_ACCESS_KEY_ID", storage.get("s3_access_key_id") or "")
    _set("AWS_SECRET_ACCESS_KEY", storage.get("s3_secret_access_key") or "")
    if storage.get("s3_region"):
        # Always force these two, regardless of the caller's `force`: EC2
        # instances commonly already have AWS_REGION/AWS_DEFAULT_REGION set
        # ambiently (for IMDS/other AWS SDK calls, matching the INSTANCE's
        # own region) before Bootstrap ever runs. That value has nothing to
        # do with which region the configured bucket lives in, but with
        # force=False it silently won the gap-fill check below, so boto3
        # kept signing presigned URLs for the wrong region — S3 answers a
        # cross-region-signed request with 301 PermanentRedirect, which the
        # installer's client surfaces as "Cannot reach installation server.
        # URL may have expired." Reproduced live: bucket is us-east-1,
        # ambient AWS_REGION was ap-south-1.
        os.environ["AWS_DEFAULT_REGION"] = storage["s3_region"]
        os.environ["AWS_REGION"] = storage["s3_region"]
    if storage.get("s3_bucket"):
        _set("MARAUDER_SCAN_BUCKET", storage["s3_bucket"])
        _set("OBJECT_BUCKET", storage["s3_bucket"])
    _set("AZURE_STORAGE_CONNECTION_STRING", storage.get("azure_connection_string") or "")
    _set("AZURE_STORAGE_ACCOUNT", storage.get("azure_account_name") or "")
    _set("AZURE_STORAGE_KEY", storage.get("azure_account_key") or "")
    _set("AZURE_STORAGE_SAS_TOKEN", storage.get("azure_sas_token") or "")
    if storage.get("azure_container_name"):
        _set("MARAUDER_SCAN_BUCKET", storage["azure_container_name"])
        _set("OBJECT_BUCKET", storage["azure_container_name"])
    _set("GCP_SERVICE_ACCOUNT_JSON", storage.get("gcp_service_account_json") or "")
    _set("GCP_PROJECT_ID", storage.get("gcp_project_id") or "")
    if storage.get("gcp_bucket"):
        _set("MARAUDER_SCAN_BUCKET", storage["gcp_bucket"])
        _set("OBJECT_BUCKET", storage["gcp_bucket"])
    _set("OCI_ACCESS_KEY_ID", storage.get("oci_access_key_id") or "")
    _set("OCI_SECRET_ACCESS_KEY", storage.get("oci_secret_access_key") or "")
    _set("OCI_REGION", storage.get("oci_region") or "")
    _set("OCI_NAMESPACE", storage.get("oci_namespace") or "")
    if storage.get("oci_bucket"):
        _set("MARAUDER_SCAN_BUCKET", storage["oci_bucket"])
        _set("OBJECT_BUCKET", storage["oci_bucket"])


def get_object_store(force: bool = False) -> ObjectStore:
    global _store
    load_persisted_storage_config()
    if _store is None or force:
        mode = storage_mode()
        if mode == "azure":
            _store = AzureObjectStore()
        elif mode == "gcp":
            _store = GcsObjectStore()
        elif mode == "oci":
            _store = OciObjectStore()
        else:
            _store = S3ObjectStore()
            _store.mode = mode
            if isinstance(getattr(_store, "client", None), _PutRecordingClient):
                _store.client._mode = mode
        _log.info("Patron object store mode=%s", _store.mode)
    return _store


def boto3_s3_client(region_name: Optional[str] = None):
    """Return a boto3 S3 client (s3/local/oci) or multi-cloud facade (azure/gcp).

    Prefer this over bare ``boto3.client("s3")`` so Azure/GCS wizard choice
    reaches chat, rollups, ingestor, and seed paths. OciObjectStore is also a
    real boto3 client (OCI's S3-Compatibility API via a Customer Secret Key),
    so it gets the same direct-return treatment as S3ObjectStore - no facade
    needed.
    """
    store = get_object_store()
    if isinstance(store, (S3ObjectStore, OciObjectStore)) and getattr(store, "client", None) is not None:
        return store.client
    return ObjectStoreS3Facade(store)


def apply_storage_config_from_provision(storage_mode_val: str, storage: dict[str, Any]) -> None:
    """Apply Hub bootstrap storage payload into process env, persist, reset client."""
    global _store, _persisted_loaded
    mode = (storage_mode_val or "s3").strip().lower()
    if mode:
        os.environ["STORAGE_MODE"] = mode
    _apply_storage_dict(storage or {}, force=True)
    persist_storage_config(mode, storage or {})
    _store = None
    _persisted_loaded = True  # already applied; don't re-read partial on next get
    _log.info("Applied provision storage_mode=%s", mode)
