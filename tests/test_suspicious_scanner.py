"""Test cho suspicious_scanner: risk scoring + phát hiện dấu hiệu."""

import os

import pytest

from scanners.suspicious_scanner import (
    _compute_risk_score,
    _analyze_file,
    _is_unusual_location,
    scan_suspicious_files,
    RISK_WEIGHTS,
)


# ---------- _compute_risk_score ----------

def test_empty_findings_score_zero():
    assert _compute_risk_score([]) == 0.0


def test_single_finding_equals_its_weight():
    score = _compute_risk_score([("double_extension", "x")])
    assert score == pytest.approx(RISK_WEIGHTS["double_extension"], abs=0.01)


def test_double_extension_is_warning_level():
    """pdf.exe phải đủ cao để không hiện 🟢 (>= 0.5)."""
    score = _compute_risk_score([("double_extension", "x")])
    assert score >= 0.5


def test_fake_system_process_is_high():
    score = _compute_risk_score([("fake_system_process", "x")])
    assert score >= 0.5


def test_benign_single_signal_stays_low():
    """Exe trong Downloads (rất phổ biến) không được báo động cao."""
    score = _compute_risk_score([("exe_unusual_location", "x")])
    assert score < 0.5


def test_score_never_exceeds_one():
    findings = [(kind, "x") for kind in RISK_WEIGHTS]
    score = _compute_risk_score(findings)
    assert 0.0 <= score <= 1.0


def test_more_signals_increase_score():
    one = _compute_risk_score([("double_extension", "x")])
    two = _compute_risk_score([("double_extension", "x"), ("random_name", "x")])
    assert two > one


def test_unknown_kind_uses_default_weight():
    score = _compute_risk_score([("totally_unknown_kind", "x")])
    assert score == pytest.approx(0.25, abs=0.01)


def test_noisy_or_is_order_independent():
    a = _compute_risk_score([("double_extension", "x"), ("high_entropy", "y")])
    b = _compute_risk_score([("high_entropy", "y"), ("double_extension", "x")])
    assert a == b


# ---------- _analyze_file ----------

def test_double_extension_detected():
    findings = _analyze_file("/tmp/invoice.pdf.exe", "invoice.pdf.exe", 1000)
    kinds = [k for k, _ in findings]
    assert "double_extension" in kinds


def test_safe_extension_skipped():
    """File .pyc không bao giờ bị flag dù tên trông lạ."""
    findings = _analyze_file("/proj/abc123xyz.pyc", "abc123xyz.pyc", 5000)
    assert findings == []


def test_fake_system_process_outside_system32():
    findings = _analyze_file(
        "C:\\Users\\me\\Downloads\\svchost.exe", "svchost.exe", 20000
    )
    kinds = [k for k, _ in findings]
    assert "fake_system_process" in kinds


def test_real_system32_svchost_not_flagged_as_fake():
    findings = _analyze_file(
        "C:\\Windows\\System32\\svchost.exe", "svchost.exe", 20000
    )
    kinds = [k for k, _ in findings]
    assert "fake_system_process" not in kinds


def test_exe_in_downloads_flagged_as_unusual_location():
    findings = _analyze_file(
        "C:\\Users\\me\\Downloads\\setup.exe", "setup.exe", 20000
    )
    kinds = [k for k, _ in findings]
    assert "exe_unusual_location" in kinds


def test_normal_document_no_findings():
    findings = _analyze_file("C:\\docs\\report.docx", "report.docx", 50000)
    assert findings == []


# ---------- _is_unusual_location ----------

@pytest.mark.parametrize("path,expected", [
    ("C:\\Program Files\\app\\a.exe", False),
    ("C:\\Windows\\System32\\a.exe", False),
    ("C:\\ProgramData\\x\\a.exe", False),
    ("C:\\Users\\me\\Downloads\\a.exe", True),
    ("D:\\random\\a.exe", True),
])
def test_is_unusual_location(path, expected):
    assert _is_unusual_location(path) is expected


# ---------- scan_suspicious_files (integration) ----------

def test_scan_sorts_by_risk_desc_and_is_readonly(tmp_path):
    # File nguy hiểm cao: double extension
    (tmp_path / "invoice.pdf.exe").write_text("x")
    # File rủi ro thấp hơn: tài liệu thường
    (tmp_path / "notes.txt").write_text("hello world")

    files_before = set(os.listdir(tmp_path))
    results = scan_suspicious_files(str(tmp_path))
    files_after = set(os.listdir(tmp_path))

    # Không xóa/sửa gì
    assert files_before == files_after

    # Có ít nhất file double-extension và được sắp giảm dần theo risk
    assert len(results) >= 1
    scores = [r["risk_score"] for r in results]
    assert scores == sorted(scores, reverse=True)
    assert any(r["name"] == "invoice.pdf.exe" for r in results)
