"""BaseStore._get_strict: a storage error raises; only a missing object reads as empty."""

from __future__ import annotations

import logging
import os
import sys
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

pytest.importorskip("polars")
from store.base_store import BaseStore  # noqa: E402


def _store(error):
    made = BaseStore.__new__(BaseStore)
    made.bucket = "b"
    made._store = MagicMock()
    made._store.get.side_effect = error
    made._store.put_if_absent.side_effect = error
    return made


def _error(code, message):
    return ClientError({"Error": {"Code": code, "Message": message}}, "GetObject")


def test_a_missing_object_reads_as_empty():
    store = _store(_error("NoSuchKey", "The specified key does not exist."))
    assert store._get_strict("k") == b"" and store._get("k") == b""


def test_a_storage_error_raises_from_the_strict_read_only(caplog):
    store = _store(_error("AccessDenied", "Access Denied"))
    with pytest.raises(ClientError):
        store._get_strict("k")
    with caplog.at_level(logging.ERROR):
        assert store._get("k") == b""
    assert "object get failed [k]" in caplog.text


def test_a_failed_create_is_logged_and_false(caplog):
    with caplog.at_level(logging.ERROR):
        assert _store(_error("AccessDenied", "Access Denied"))._put_if_absent("k", b"{}") is False
    assert "object create failed [k]" in caplog.text
