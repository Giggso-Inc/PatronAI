"""Patron multi-cloud object store — persist, facade list, mode."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest


def _load_mod():
    mod_path = Path(__file__).resolve().parents[2] / "src" / "store" / "object_store.py"
    spec = importlib.util.spec_from_file_location("object_store_ut", mod_path)
    m = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(m)
    return m


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch, tmp_path):
    for key in (
        "STORAGE_MODE",
        "AWS_ENDPOINT_URL",
        "AZURE_STORAGE_CONNECTION_STRING",
        "AZURE_STORAGE_ACCOUNT",
        "GCP_SERVICE_ACCOUNT_JSON",
        "PATRON_STORAGE_CONFIG_PATH",
        "MARAUDER_SCAN_BUCKET",
        "OBJECT_BUCKET",
        "OCI_NAMESPACE",
        "OCI_ACCESS_KEY_ID",
        "AWS_ACCESS_KEY_ID",
    ):
        monkeypatch.delenv(key, raising=False)
    path = tmp_path / "patron_storage.json"
    monkeypatch.setenv("PATRON_STORAGE_CONFIG_PATH", str(path))
    yield


def test_storage_mode_explicit_azure(monkeypatch):
    monkeypatch.setenv("STORAGE_MODE", "azure")
    m = _load_mod()
    assert m.storage_mode() == "azure"


def test_storage_mode_oci_requires_both_namespace_and_access_key(monkeypatch):
    """OCI_NAMESPACE alone must not auto-switch storage mode — a generic env
    var set for an unrelated reason (e.g. an OCI CLI config loaded into the
    shell) shouldn't silently flip the store to a mode missing its
    credentials, which would otherwise crash OciObjectStore.__init__."""
    m = _load_mod()
    monkeypatch.setenv("OCI_NAMESPACE", "mynamespace")
    assert m.storage_mode() == "s3"

    monkeypatch.setenv("OCI_ACCESS_KEY_ID", "AKIAEXAMPLE")
    assert m.storage_mode() == "oci"


def test_apply_and_persist_reload(monkeypatch):
    m = _load_mod()
    m._store = None
    m._persisted_loaded = False
    m.apply_storage_config_from_provision(
        "azure",
        {
            "azure_account_name": "acct",
            "azure_account_key": "key",
            "azure_container_name": "cont",
        },
    )
    path = Path(os.environ["PATRON_STORAGE_CONFIG_PATH"])
    assert path.is_file()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["storage_mode"] == "azure"
    assert data["storage"]["azure_container_name"] == "cont"
    assert os.environ.get("STORAGE_MODE") == "azure"
    assert os.environ.get("MARAUDER_SCAN_BUCKET") == "cont"

    for key in (
        "STORAGE_MODE",
        "AZURE_STORAGE_ACCOUNT",
        "AZURE_STORAGE_KEY",
        "MARAUDER_SCAN_BUCKET",
        "OBJECT_BUCKET",
    ):
        monkeypatch.delenv(key, raising=False)
    m._store = None
    m._persisted_loaded = False
    assert m.load_persisted_storage_config() is True
    assert os.environ.get("STORAGE_MODE") == "azure"
    assert os.environ.get("AZURE_STORAGE_ACCOUNT") == "acct"
    assert os.environ.get("MARAUDER_SCAN_BUCKET") == "cont"


def test_facade_put_get_list():
    m = _load_mod()

    class Mem(m.ObjectStore):
        mode = "azure"

        def __init__(self):
            self.data = {}

        def get(self, bucket, key):
            return self.data[(bucket, key)]

        def put(self, bucket, key, body, content_type="application/json"):
            self.data[(bucket, key)] = body

        def delete(self, bucket, key):
            self.data.pop((bucket, key), None)

        def exists(self, bucket, key):
            return (bucket, key) in self.data

        def list_keys(self, bucket, prefix="", max_keys=5000):
            out = []
            for (b, k), v in self.data.items():
                if b == bucket and k.startswith(prefix or ""):
                    out.append({"Key": k, "LastModified": None, "Size": len(v)})
            return out[:max_keys]

    fac = m.ObjectStoreS3Facade(Mem())
    fac.put_object(Bucket="b", Key="chat/a.json", Body=b"hi")
    assert fac.get_object(Bucket="b", Key="chat/a.json")["Body"].read() == b"hi"
    listed = fac.list_objects_v2(Bucket="b", Prefix="chat/")
    assert listed["KeyCount"] == 1
    pages = list(fac.get_paginator("list_objects_v2").paginate(Bucket="b", Prefix="chat/"))
    assert pages[0]["Contents"][0]["Key"] == "chat/a.json"


# ── create only if absent ────────────────────────────────────────────────────

def _bare(cls, **attrs):
    """A backend without its constructor (no credentials, no network)."""
    store = cls.__new__(cls)
    for name, value in attrs.items():
        setattr(store, name, value)
    return store


def _s3_error(status, code):
    from botocore.exceptions import ClientError
    return ClientError({"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status}}, "PutObject")


def test_s3_creates_with_if_none_match():
    m = _load_mod()
    client = MagicMock()
    store = _bare(m.S3ObjectStore, _client=client)
    assert store.put_if_absent("b", "k", b"{}") is True
    client.put_object.assert_called_once_with(Bucket="b", Key="k", Body=b"{}", ContentType="application/json",
                                              IfNoneMatch="*")


@pytest.mark.parametrize("status, code", [(412, "PreconditionFailed"), (409, "ConditionalRequestConflict")])
def test_s3_says_when_the_object_is_already_there(status, code):
    m = _load_mod()
    client = MagicMock()
    client.put_object.side_effect = _s3_error(status, code)
    assert _bare(m.S3ObjectStore, _client=client).put_if_absent("b", "k", b"{}") is False


def test_s3_raises_any_other_problem():
    from botocore.exceptions import ClientError
    m = _load_mod()
    client = MagicMock()
    client.put_object.side_effect = _s3_error(403, "AccessDenied")
    with pytest.raises(ClientError):
        _bare(m.S3ObjectStore, _client=client).put_if_absent("b", "k", b"{}")


def test_the_installed_botocore_accepts_if_none_match():
    import boto3
    client = boto3.client("s3", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
    assert "IfNoneMatch" in client.meta.service_model.operation_model("PutObject").input_shape.members


def test_azure_creates_without_overwrite():
    from azure.core.exceptions import ResourceExistsError
    m = _load_mod()
    service = MagicMock()
    upload = service.get_blob_client.return_value.upload_blob
    store = _bare(m.AzureObjectStore, service=service)
    assert store.put_if_absent("b", "k", b"{}") is True
    upload.assert_called_once_with(b"{}", overwrite=False)
    upload.side_effect = ResourceExistsError("exists")
    assert store.put_if_absent("b", "k", b"{}") is False


def test_gcs_creates_with_generation_zero():
    from google.api_core.exceptions import PreconditionFailed
    m = _load_mod()
    client = MagicMock()
    upload = client.bucket.return_value.blob.return_value.upload_from_string
    store = _bare(m.GcsObjectStore, client=client)
    assert store.put_if_absent("b", "k", b"{}") is True
    upload.assert_called_once_with(b"{}", content_type="application/json", if_generation_match=0)
    upload.side_effect = PreconditionFailed("exists")
    assert store.put_if_absent("b", "k", b"{}") is False


def test_a_backend_without_a_conditional_create_checks_first():
    m = _load_mod()

    class Memory(m.ObjectStore):
        def __init__(self):
            self.objects = {}

        def exists(self, bucket, key):
            return key in self.objects

        def _put(self, bucket, key, body, content_type="application/json"):
            self.objects[key] = body

    store = Memory()
    assert store.put_if_absent("b", "k", b"1") is True
    assert store.put_if_absent("b", "k", b"2") is False
    assert store.objects == {"k": b"1"}
