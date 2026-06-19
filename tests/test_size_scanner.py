"""Test cho size_scanner."""

from scanners import size_scanner
from scanners.size_scanner import scan_large_files, scan_large_folders


def test_no_large_files_for_small_dir(tmp_path):
    (tmp_path / "a.txt").write_text("small")
    assert scan_large_files(str(tmp_path)) == []


def test_large_file_detected_with_low_threshold(tmp_path, monkeypatch):
    # Hạ ngưỡng xuống ~0 MB để không phải tạo file 500MB thật
    monkeypatch.setattr(size_scanner, "LARGE_FILE_THRESHOLD_MB", 0.0001)
    (tmp_path / "big.bin").write_bytes(b"x" * 2048)
    (tmp_path / "tiny.txt").write_text("")  # 0 bytes, không vượt ngưỡng

    results = scan_large_files(str(tmp_path))
    names = {r["name"] for r in results}
    assert "big.bin" in names


def test_large_files_sorted_desc(tmp_path, monkeypatch):
    monkeypatch.setattr(size_scanner, "LARGE_FILE_THRESHOLD_MB", 0.0001)
    (tmp_path / "small.bin").write_bytes(b"x" * 1024)
    (tmp_path / "large.bin").write_bytes(b"x" * 8192)

    results = scan_large_files(str(tmp_path))
    sizes = [r["size_mb"] for r in results]
    assert sizes == sorted(sizes, reverse=True)


def test_scan_large_folders_returns_sizes(tmp_path):
    sub = tmp_path / "data"
    sub.mkdir()
    (sub / "f.bin").write_bytes(b"x" * 4096)
    (tmp_path / "empty").mkdir()

    results = scan_large_folders(str(tmp_path))
    by_name = {r["name"]: r for r in results}

    assert "data" in by_name
    assert by_name["data"]["size_mb"] >= by_name.get("empty", {"size_mb": 0})["size_mb"]


def test_scan_large_folders_respects_top_n(tmp_path):
    for i in range(5):
        d = tmp_path / f"d{i}"
        d.mkdir()
        (d / "f.bin").write_bytes(b"x" * (1024 * (i + 1)))

    results = scan_large_folders(str(tmp_path), top_n=2)
    assert len(results) == 2
