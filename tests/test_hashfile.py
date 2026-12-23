from __future__ import annotations

import hashlib

import pytest

from cipher.hashfile import hash_file


def test_hash_file_streams_and_reports_size(tmp_path) -> None:
    path = tmp_path / "sample.bin"
    content = b"cipher-evidence" * 1000
    path.write_bytes(content)

    result = hash_file(path)
    assert result["file_name"] == "sample.bin"
    assert result["size_bytes"] == len(content)
    assert result["sha256_digest"] == hashlib.sha256(content).hexdigest()


def test_hash_file_rejects_missing_path(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        hash_file(tmp_path / "missing.bin")


def test_hash_file_rejects_directory(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        hash_file(tmp_path)
