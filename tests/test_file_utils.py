"""Test cho file_utils: entropy, hash, walk, protected paths."""

import math

from utils.file_utils import (
    is_protected_path,
    calculate_entropy,
    calculate_hash,
    get_file_size_mb,
    walk_directory,
    name_entropy,
)


# ---------- is_protected_path ----------

def test_windows_dir_protected():
    assert is_protected_path("C:\\Windows\\System32\\x.dll") is True
    assert is_protected_path("c:\\windows\\system32\\x.dll") is True  # case-insensitive


def test_user_dir_not_protected():
    assert is_protected_path("C:\\Users\\me\\Downloads\\x.exe") is False


# ---------- calculate_entropy ----------

def test_entropy_zero_for_missing_file(tmp_path):
    assert calculate_entropy(str(tmp_path / "nope.bin")) == 0.0


def test_entropy_low_for_repetitive(tmp_path):
    f = tmp_path / "rep.bin"
    f.write_bytes(b"\x00" * 10000)
    assert calculate_entropy(str(f)) < 1.0


def test_entropy_high_for_all_byte_values(tmp_path):
    f = tmp_path / "rand.bin"
    f.write_bytes(bytes(range(256)) * 40)  # phân bố đều -> entropy ~8.0
    assert calculate_entropy(str(f)) > 7.5


# ---------- calculate_hash ----------

def test_hash_identical_content_matches(tmp_path):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text("same")
    b.write_text("same")
    assert calculate_hash(str(a)) == calculate_hash(str(b))


def test_hash_different_content_differs(tmp_path):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text("foo")
    b.write_text("bar")
    assert calculate_hash(str(a)) != calculate_hash(str(b))


def test_hash_missing_file_returns_empty(tmp_path):
    assert calculate_hash(str(tmp_path / "nope.txt")) == ""


# ---------- name_entropy ----------

def test_name_entropy_empty():
    assert name_entropy("") == 0.0


def test_name_entropy_single_repeated_char():
    assert name_entropy("aaaa") == 0.0


def test_name_entropy_random_higher_than_simple():
    assert name_entropy("a8Fk2Qz9") > name_entropy("report")


# ---------- walk_directory ----------

def test_walk_yields_files(tmp_path):
    (tmp_path / "a.txt").write_text("a")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "b.txt").write_text("bb")

    found = {name for _, name, _ in walk_directory(str(tmp_path))}
    assert found == {"a.txt", "b.txt"}


def test_walk_respects_max_depth(tmp_path):
    deep = tmp_path
    for i in range(5):
        deep = deep / f"lvl{i}"
        deep.mkdir()
    (deep / "deep.txt").write_text("x")
    (tmp_path / "top.txt").write_text("y")

    found = {name for _, name, _ in walk_directory(str(tmp_path), max_depth=1)}
    assert "top.txt" in found
    assert "deep.txt" not in found


def test_get_file_size_mb(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"x" * (1024 * 1024))  # 1 MB
    assert math.isclose(get_file_size_mb(str(f)), 1.0, abs_tol=0.01)
