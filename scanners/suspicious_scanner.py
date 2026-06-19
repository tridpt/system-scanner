"""
Suspicious Scanner - Phát hiện file đáng ngờ.
Dùng heuristic + entropy analysis.
CHỈ ĐỌC, KHÔNG XÓA.
"""

import os
from pathlib import Path
from typing import List, Dict

from config import (
    SUSPICIOUS_EXTENSIONS,
    DOUBLE_EXTENSION_PATTERNS,
    ENTROPY_THRESHOLD,
)
from utils.file_utils import walk_directory, calculate_entropy, name_entropy


# Trọng số rủi ro cho từng loại dấu hiệu (0.0 - 1.0).
# Các chiêu giả dạng kinh điển (double extension, giả mạo system process)
# được chấm nặng vì gần như chắc chắn là độc hại.
RISK_WEIGHTS = {
    "double_extension": 0.6,
    "fake_system_process": 0.7,
    "exe_unusual_location": 0.3,
    "random_name": 0.3,
    "hidden_executable": 0.4,
    "high_entropy": 0.4,
}


def scan_suspicious_files(root_path: str) -> List[Dict]:
    """
    Quét và phát hiện file đáng ngờ dựa trên heuristic.
    Returns: danh sách file đáng ngờ với risk score.
    """
    suspicious_files = []

    for file_path, filename, file_size in walk_directory(root_path):
        findings = _analyze_file(file_path, filename, file_size)
        if findings:
            risk_score = _compute_risk_score(findings)
            suspicious_files.append({
                "path": file_path,
                "name": filename,
                "size_mb": round(file_size / (1024 * 1024), 2),
                "risk_score": risk_score,
                "issues": [msg for _, msg in findings],
                "category": "suspicious",
            })

    # Sắp xếp theo risk score giảm dần
    suspicious_files.sort(key=lambda x: x["risk_score"], reverse=True)
    return suspicious_files


def _compute_risk_score(findings: List[tuple]) -> float:
    """Gộp các dấu hiệu thành risk score [0.0, 1.0] theo trọng số.

    Dùng công thức rủi ro tích lũy (noisy-OR): mỗi dấu hiệu làm giảm
    "xác suất an toàn" còn lại, nên nhiều dấu hiệu cộng dồn tiến gần 1.0
    nhưng không bao giờ vượt quá. Một dấu hiệu nặng (vd double extension)
    đủ để đẩy điểm lên mức cảnh báo cao.
    """
    safe_prob = 1.0
    for kind, _ in findings:
        weight = RISK_WEIGHTS.get(kind, 0.25)
        safe_prob *= (1.0 - weight)
    return round(1.0 - safe_prob, 2)


def _analyze_file(file_path: str, filename: str, file_size: int) -> List[tuple]:
    """Phân tích 1 file, trả về list (kind, message) cho từng dấu hiệu."""
    findings = []
    filename_lower = filename.lower()

    # Bỏ qua compiled/cache files (không đáng ngờ)
    safe_extensions = [".pyc", ".pyo", ".pyd", ".class", ".o", ".obj", ".whl"]
    ext_check = Path(filename).suffix.lower()
    if ext_check in safe_extensions:
        return findings

    # 1. Double extension (pdf.exe, doc.scr...)
    for pattern in DOUBLE_EXTENSION_PATTERNS:
        if filename_lower.endswith(pattern):
            findings.append(
                ("double_extension", f"Double extension đáng ngờ: {pattern}")
            )
            break

    # 2. Executable ở vị trí bất thường
    ext = Path(filename).suffix.lower()
    if ext in SUSPICIOUS_EXTENSIONS:
        suspicious_locations = ["temp", "tmp", "downloads", "appdata", "desktop"]
        path_lower = file_path.lower()
        for loc in suspicious_locations:
            if loc in path_lower:
                findings.append(
                    ("exe_unusual_location",
                     f"File thực thi ({ext}) trong thư mục {loc}")
                )
                break

    # 3. Tên file có entropy cao (random string = có thể malware)
    # Chỉ flag nếu tên ngắn + entropy cao (tên dài tự nhiên có entropy cao)
    stem = Path(filename).stem
    if len(stem) > 5 and len(stem) < 30:
        n_entropy = name_entropy(stem)
        if n_entropy > 4.2:
            findings.append(
                ("random_name", f"Tên file có vẻ random (entropy: {n_entropy:.1f})")
            )

    # 4. File ẩn có extension thực thi
    if filename.startswith(".") and ext in SUSPICIOUS_EXTENSIONS:
        findings.append(("hidden_executable", "File ẩn có extension thực thi"))

    # 5. Entropy cao (file bị pack/mã hóa)
    # Chỉ check nếu đã có ít nhất 1 issue khác (tối ưu tốc độ)
    # hoặc file exe nằm ngoài Program Files
    if ext in [".exe", ".dll", ".scr"] and file_size > 10240 and file_size < 50 * 1024 * 1024:
        should_check_entropy = len(findings) > 0 or _is_unusual_location(file_path)
        if should_check_entropy:
            entropy = calculate_entropy(file_path)
            if entropy > ENTROPY_THRESHOLD:
                findings.append(
                    ("high_entropy",
                     f"Entropy rất cao ({entropy:.2f}/8.0) - "
                     f"có thể bị pack hoặc mã hóa")
                )

    # 6. File exe giả mạo tên system process
    system_names = ["svchost", "csrss", "lsass", "explorer", "winlogon"]
    stem_lower = stem.lower()
    if stem_lower in system_names:
        # Kiểm tra có nằm trong System32 không
        if "system32" not in file_path.lower():
            findings.append(
                ("fake_system_process",
                 f"Giả mạo tiến trình hệ thống '{stem}' "
                 f"nhưng không nằm trong System32")
            )

    return findings


def _is_unusual_location(file_path: str) -> bool:
    """Kiểm tra file exe có nằm ở vị trí bất thường không."""
    path_lower = file_path.lower()
    normal_locations = ["program files", "windows", "programdata"]
    return not any(loc in path_lower for loc in normal_locations)
