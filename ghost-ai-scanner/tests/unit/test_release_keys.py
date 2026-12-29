# =============================================================
# FILE: tests/unit/test_release_keys.py
# VERSION: 1.0.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: No installer is rendered and no bundle built while
#          agent-trusted-keys.json has no usable release key (PR #117
#          review): a machine with such files could never update again.
# =============================================================
from __future__ import annotations

import base64
import json
import shutil
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / "agent" / "install"
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts"))

import build_agent_installer_bundle as installer_bundle  # noqa: E402 - after the sys.path setup above
import build_agent_update_bundle as update_bundle  # noqa: E402
import render_agent_package as render  # noqa: E402
from release_keys import KEYS_FILE, key_problem  # noqa: E402

PUBLIC = base64.b64encode(bytes(range(32))).decode()


def _key(key_id: str = "patronai-1", **changes) -> dict:
    return {"key_id": key_id, "algorithm": "Ed25519", "status": "active", "public_key": PUBLIC, **changes}


@pytest.fixture
def install(tmp_path):
    folder = tmp_path / "install"
    shutil.copytree(INSTALL, folder, ignore=shutil.ignore_patterns("__pycache__"))
    return folder


def _ship(folder: Path, *keys) -> None:
    (folder / KEYS_FILE).write_text(json.dumps({"version": 1, "keys": list(keys)}))


@pytest.mark.parametrize("keys", [[_key()], [_key(status="standby")], [_key("old", status="retired"), _key()],
                                  [_key(public_key="short"), _key("patronai-2")]])
def test_one_usable_key_is_enough(install, keys):
    _ship(install, *keys)
    assert key_problem(install) is None


@pytest.mark.parametrize("keys", [[], [_key(status="retired")], [_key(public_key="short")], [_key(status="next")],
                                  [_key(algorithm="RSA")]])
def test_no_usable_key_is_a_problem(install, keys):
    _ship(install, *keys)
    assert "no usable release key" in key_problem(install)


@pytest.mark.parametrize("break_it", [
    lambda folder: (folder / KEYS_FILE).unlink(), lambda folder: (folder / KEYS_FILE).write_text("{not json"),
    lambda folder: (folder / "product_update_core.py").unlink()], ids=["missing", "not_json", "no_module"])
def test_files_that_cant_be_read_are_a_problem(install, break_it):
    break_it(install)
    assert "can't be read" in key_problem(install)


def test_nothing_is_rendered_built_or_uploaded_without_a_key(install, tmp_path, monkeypatch):
    _ship(install)
    store = MagicMock()
    monkeypatch.delenv(update_bundle.SIGNED_MODE_ENV, raising=False)
    for module in (render, update_bundle, installer_bundle):
        monkeypatch.setattr(module, "TEMPLATE_DIR", install)
    results = [render.render_agent_package("A", "a@example.com", "mac", store, MagicMock()),
               update_bundle.build_and_publish(store, agent_version="9.9.9"),
               installer_bundle.build_and_publish(store, agent_version="9.9.9")]
    for result in results:
        assert result["success"] is False and "no usable release key" in result["error"]
    with pytest.raises(ValueError, match="no usable release key"):
        update_bundle.build_bundles(tmp_path / "out")
    assert store.mock_calls == [] and not (tmp_path / "out").exists()
