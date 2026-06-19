"""Test cho CLI args, validate target, và export JSON."""

import json

import main
from utils.report import export_json


# ---------- parse_args ----------

def test_parse_args_defaults():
    args = main.parse_args([])
    assert args.path is None
    assert args.json is None
    assert args.no_ai is False
    assert args.quiet is False


def test_parse_args_all_flags():
    args = main.parse_args(["--path", "C:\\tmp", "--json", "out.json", "--no-ai", "--quiet"])
    assert args.path == "C:\\tmp"
    assert args.json == "out.json"
    assert args.no_ai is True
    assert args.quiet is True


def test_parse_args_short_flags():
    args = main.parse_args(["-p", "x", "-q"])
    assert args.path == "x"
    assert args.quiet is True


# ---------- _validate_target ----------

def test_validate_existing_dir(tmp_path):
    assert main._validate_target(str(tmp_path)) == str(tmp_path)


def test_validate_nonexistent_returns_empty(tmp_path):
    assert main._validate_target(str(tmp_path / "nope")) == ""


def test_validate_file_not_dir_returns_empty(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("x")
    assert main._validate_target(str(f)) == ""


def test_validate_relative_short_name_not_treated_as_drive(tmp_path, monkeypatch):
    """Tên thư mục ngắn ("ts") không được nhầm là ổ đĩa root -> không hỏi."""
    sub = tmp_path / "ts"
    sub.mkdir()
    monkeypatch.chdir(tmp_path)
    # Nếu bị nhầm là drive root, hàm sẽ gọi Confirm.ask và treo;
    # ở đây nó phải trả về luôn.
    assert main._validate_target("ts") == "ts"


# ---------- export_json ----------

def test_export_json_writes_valid_file(tmp_path):
    summary = {"junk_count": 2, "suspicious_count": 1}
    results = {
        "junk_files": [{"name": "a.tmp"}],
        "suspicious_files": [{"name": "x.pdf.exe", "risk_score": 0.6}],
    }
    out = tmp_path / "result.json"
    export_json(summary, results, str(out))

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["junk_count"] == 2
    assert data["suspicious_files"][0]["risk_score"] == 0.6
    # Các khóa mặc định luôn có mặt dù results thiếu
    assert data["duplicates"] == []


def test_main_end_to_end_quiet_json(tmp_path):
    (tmp_path / "a.tmp").write_text("junk")
    (tmp_path / "invoice.pdf.exe").write_text("bad")
    out = tmp_path / "scan.json"

    rc = main.main([
        "--path", str(tmp_path),
        "--json", str(out),
        "--no-ai", "--quiet",
    ])

    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["junk_count"] >= 1
    assert any(s["name"] == "invoice.pdf.exe" for s in data["suspicious_files"])
