"""Test cho junk_scanner."""

import os

from scanners.junk_scanner import (
    scan_junk_files,
    scan_junk_folders,
    scan_empty_folders,
    _check_junk,
)


def test_check_junk_temp_extension():
    assert _check_junk("/x/a.tmp", "a.tmp") != ""
    assert _check_junk("/x/a.bak", "a.bak") != ""


def test_check_junk_known_filename():
    assert _check_junk("/x/thumbs.db", "thumbs.db") != ""


def test_check_junk_normal_file_empty():
    assert _check_junk(__file__, os.path.basename(__file__)) == ""


def test_scan_junk_files_finds_temp_and_empty(tmp_path):
    (tmp_path / "a.tmp").write_text("temp")
    (tmp_path / "b.bak").write_text("bak")
    (tmp_path / "empty.txt").write_text("")
    (tmp_path / "keep.txt").write_text("real content")

    results = scan_junk_files(str(tmp_path))
    names = {r["name"] for r in results}

    assert "a.tmp" in names
    assert "b.bak" in names
    assert "empty.txt" in names  # 0 bytes
    assert "keep.txt" not in names


def test_scan_junk_folders_finds_pycache(tmp_path):
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "src").mkdir()

    results = scan_junk_folders(str(tmp_path))
    names = {r["name"] for r in results}

    assert "__pycache__" in names
    assert "node_modules" in names
    assert "src" not in names


def test_scan_empty_folders(tmp_path):
    (tmp_path / "empty").mkdir()
    full = tmp_path / "full"
    full.mkdir()
    (full / "f.txt").write_text("data")

    results = scan_empty_folders(str(tmp_path))
    names = {r["name"] for r in results}

    assert "empty" in names
    assert "full" not in names


def test_scan_is_readonly(tmp_path):
    (tmp_path / "a.tmp").write_text("temp")
    before = set(os.listdir(tmp_path))
    scan_junk_files(str(tmp_path))
    scan_junk_folders(str(tmp_path))
    scan_empty_folders(str(tmp_path))
    assert set(os.listdir(tmp_path)) == before
