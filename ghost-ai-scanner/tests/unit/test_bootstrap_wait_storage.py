"""Bootstrap-wait: Patron must start without MARAUDER_SCAN_BUCKET."""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import sys
import types
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[2] / "src"
_OBJ_PATH = _SRC / "store" / "object_store.py"
_BOOT_PATH = _SRC / "bootstrap.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _install_store_stub(monkeypatch, osm):
    store_pkg = types.ModuleType("store")
    store_pkg.object_store = osm
    monkeypatch.setitem(sys.modules, "store", store_pkg)
    monkeypatch.setitem(sys.modules, "store.object_store", osm)


@pytest.fixture
def osm(monkeypatch, tmp_path):
    for key in (
        "MARAUDER_SCAN_BUCKET",
        "OBJECT_BUCKET",
        "PATRONAI_BUCKET",
        "PATRON_STORAGE_CONFIG_PATH",
        "STORAGE_MODE",
    ):
        monkeypatch.delenv(key, raising=False)
    cfg = tmp_path / "patron_storage.json"
    monkeypatch.setenv("PATRON_STORAGE_CONFIG_PATH", str(cfg))
    mod = _load("object_store_bootstrap_ut", _OBJ_PATH)
    mod._persisted_loaded = False
    mod._store = None
    yield mod
    mod._persisted_loaded = False
    mod._store = None


def test_validate_env_returns_false_without_bucket(monkeypatch, osm):
    _install_store_stub(monkeypatch, osm)
    boot = _load("bootstrap_wait_ut", _BOOT_PATH)
    monkeypatch.setattr(boot, "BUCKET", "")
    assert boot.validate_env() is False


def test_validate_env_true_when_bucket_set(monkeypatch, osm):
    _install_store_stub(monkeypatch, osm)
    boot = _load("bootstrap_wait_ut2", _BOOT_PATH)
    monkeypatch.setenv("MARAUDER_SCAN_BUCKET", "demo-bucket")
    monkeypatch.setattr(boot, "BUCKET", "demo-bucket")
    assert boot.validate_env() is True


def test_storage_is_configured_reads_disk(osm):
    cfg = Path(os.environ["PATRON_STORAGE_CONFIG_PATH"])
    assert osm.storage_is_configured() is False

    cfg.write_text(
        json.dumps({"storage_mode": "s3", "storage": {"s3_bucket": "from-hub"}}),
        encoding="utf-8",
    )
    assert osm.storage_is_configured() is True
    assert osm.reload_persisted_storage_config() is True
    assert os.environ.get("MARAUDER_SCAN_BUCKET") == "from-hub"


def test_seed_config_files_skips_without_bucket(monkeypatch, osm, caplog):
    _install_store_stub(monkeypatch, osm)
    boot = _load("bootstrap_wait_ut3", _BOOT_PATH)
    monkeypatch.setattr(boot, "BUCKET", "")
    with caplog.at_level(logging.WARNING):
        boot.seed_config_files(store=None)
    assert any("seed_config_files skipped" in r.message for r in caplog.records)


def test_validate_env_refreshes_region_from_persisted_storage(monkeypatch, osm):
    """Regression test for review finding H1 on PR #106.

    REGION is captured once at import time from the ambient AWS_REGION,
    which on EC2 reflects the INSTANCE's region, not the configured
    bucket's region -- object_store.py's own _apply_storage_dict() force-
    sets AWS_REGION to the bucket's real region once storage is loaded, but
    validate_env() used to only refresh the global BUCKET from that reload,
    never REGION. Reproduces the documented real case: bucket in
    ap-south-1, ambient instance region us-east-1.
    """
    _install_store_stub(monkeypatch, osm)
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    boot = _load("bootstrap_wait_ut4", _BOOT_PATH)
    assert boot.REGION == "us-east-1"  # stale import-time value, as expected

    cfg = Path(os.environ["PATRON_STORAGE_CONFIG_PATH"])
    cfg.write_text(
        json.dumps({
            "storage_mode": "s3",
            "storage": {"s3_bucket": "ap-south-1-bucket", "s3_region": "ap-south-1"},
        }),
        encoding="utf-8",
    )
    assert boot.validate_env() is True
    assert boot.REGION == "ap-south-1"
    assert boot.BUCKET == "ap-south-1-bucket"


def test_seed_config_files_patches_real_bucket_and_region(monkeypatch, osm):
    """Regression test for review findings H1/M1 on PR #106.

    seed_config_files() must write the ACTUAL configured bucket/region into
    the seeded settings.json, not the template's placeholder values
    (ocsf_bucket="", region="us-east-1"), and must name the same bucket
    it's actually writing the object into.
    """
    _install_store_stub(monkeypatch, osm)
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    boot = _load("bootstrap_wait_ut5", _BOOT_PATH)
    # _LOCAL_CONFIG is /app/config (the Docker image path) -- point it at
    # this repo's own bundled config/ so the test doesn't depend on running
    # inside the built image.
    monkeypatch.setattr(boot, "_LOCAL_CONFIG", Path(__file__).resolve().parents[2] / "config")

    cfg = Path(os.environ["PATRON_STORAGE_CONFIG_PATH"])
    cfg.write_text(
        json.dumps({
            "storage_mode": "s3",
            "storage": {"s3_bucket": "ap-south-1-bucket", "s3_region": "ap-south-1"},
        }),
        encoding="utf-8",
    )
    assert boot.validate_env() is True

    class _FakeS3:
        def __init__(self):
            self.existing: set[str] = set()
            self.put_calls: list[dict] = []

        def head_object(self, Bucket, Key):
            if Key not in self.existing:
                raise Exception("404 not found")

        def put_object(self, Bucket, Key, Body, ContentType=None):
            self.put_calls.append({
                "bucket": Bucket, "key": Key,
                "body": json.loads(Body), "content_type": ContentType,
            })
            self.existing.add(Key)

        def upload_file(self, local_path, bucket, key, ExtraArgs=None):
            self.existing.add(key)

    fake_s3 = _FakeS3()
    osm.boto3_s3_client = lambda *a, **k: fake_s3
    osm.default_bucket = lambda: "ap-south-1-bucket"

    class _FakeStore:
        bucket = "ap-south-1-bucket"

    boot.seed_config_files(store=_FakeStore())

    settings_calls = [c for c in fake_s3.put_calls if c["key"] == "config/settings.json"]
    assert len(settings_calls) == 1
    seeded = settings_calls[0]["body"]
    assert seeded["storage"]["ocsf_bucket"] == "ap-south-1-bucket"
    assert seeded["cloud"]["region"] == "ap-south-1"
    assert settings_calls[0]["bucket"] == "ap-south-1-bucket"
