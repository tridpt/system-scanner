"""Test cho duplicate_scanner."""

from scanners.duplicate_scanner import scan_duplicates


def test_detects_identical_files(tmp_path):
    content = "duplicate content " * 100  # > 1KB để qua ngưỡng MIN_SIZE
    (tmp_path / "a.txt").write_text(content)
    (tmp_path / "b.txt").write_text(content)
    (tmp_path / "unique.txt").write_text("something else " * 100)

    results = scan_duplicates(str(tmp_path))

    assert len(results) == 1
    group = results[0]
    assert group["count"] == 2
    assert group["wasted_mb"] >= 0


def test_no_duplicates_when_all_unique(tmp_path):
    (tmp_path / "a.txt").write_text("aaa " * 300)
    (tmp_path / "b.txt").write_text("bbb " * 300)

    results = scan_duplicates(str(tmp_path))
    assert results == []


def test_small_files_below_threshold_ignored(tmp_path):
    # File < MIN_SIZE_FOR_DUPLICATE_CHECK (1024 bytes) bị bỏ qua
    (tmp_path / "a.txt").write_text("tiny")
    (tmp_path / "b.txt").write_text("tiny")

    results = scan_duplicates(str(tmp_path))
    assert results == []


def test_same_size_different_content_not_duplicate(tmp_path):
    # Cùng kích thước nhưng nội dung khác -> không phải trùng
    (tmp_path / "a.txt").write_text("A" * 2000)
    (tmp_path / "b.txt").write_text("B" * 2000)

    results = scan_duplicates(str(tmp_path))
    assert results == []


def test_three_copies_counted(tmp_path):
    content = "x" * 5000
    for name in ("a.txt", "b.txt", "c.txt"):
        (tmp_path / name).write_text(content)

    results = scan_duplicates(str(tmp_path))
    assert len(results) == 1
    assert results[0]["count"] == 3
