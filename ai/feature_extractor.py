"""
Feature Extractor - Trích xuất đặc trưng từ file để AI phân tích.
CHỈ ĐỌC file, không sửa đổi.
"""

import os
from pathlib import Path
from typing import Dict, Optional

from utils.file_utils import calculate_entropy, name_entropy


def extract_features(file_path: str) -> Optional[Dict]:
    """
    Trích xuất features từ 1 file để đưa vào model/LLM phân tích.
    Returns: dict chứa các features hoặc None nếu không đọc được.
    """
    try:
        stat = os.stat(file_path)
    except (PermissionError, OSError):
        return None

    path_obj = Path(file_path)
    filename = path_obj.name
    stem = path_obj.stem
    ext = path_obj.suffix.lower()

    features = {
        "file_path": file_path,
        "filename": filename,
        "extension": ext,
        "size_bytes": stat.st_size,
        "size_mb": round(stat.st_size / (1024 * 1024), 3),

        # Entropy analysis
        "name_entropy": round(name_entropy(stem), 2),

        # Location analysis
        "in_temp": _is_in_temp(file_path),
        "in_startup": _is_in_startup(file_path),
        "in_system32": "system32" in file_path.lower(),
        "in_appdata": "appdata" in file_path.lower(),

        # Name analysis
        "has_double_extension": _has_double_extension(filename),
        "is_hidden": filename.startswith("."),
        "mimics_system": _mimics_system_process(stem),
        "is_executable": ext in [".exe", ".dll", ".scr", ".bat", ".cmd", ".vbs", ".ps1"],

        # Depth in filesystem
        "path_depth": file_path.count(os.sep),
    }

    # Entropy chỉ tính cho file executable và > 10KB (tốn thời gian)
    if features["is_executable"] and stat.st_size > 10240:
        features["file_entropy"] = round(calculate_entropy(file_path), 2)
    else:
        features["file_entropy"] = None

    # PE analysis (nếu là file Windows executable)
    if ext in [".exe", ".dll", ".scr"]:
        pe_features = _extract_pe_features(file_path)
        if pe_features:
            features.update(pe_features)

    return features


def _is_in_temp(path: str) -> bool:
    """Kiểm tra file có nằm trong thư mục temp không."""
    path_lower = path.lower()
    temp_indicators = ["\\temp\\", "\\tmp\\", "\\cache\\"]
    return any(t in path_lower for t in temp_indicators)


def _is_in_startup(path: str) -> bool:
    """Kiểm tra file có nằm trong startup folder không."""
    path_lower = path.lower()
    startup_indicators = [
        "\\startup\\",
        "\\start menu\\programs\\startup",
    ]
    return any(s in path_lower for s in startup_indicators)


def _has_double_extension(filename: str) -> bool:
    """Kiểm tra file có double extension không (vd: report.pdf.exe)."""
    parts = filename.split(".")
    if len(parts) >= 3:
        last_ext = f".{parts[-1].lower()}"
        if last_ext in [".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1"]:
            return True
    return False


def _mimics_system_process(stem: str) -> bool:
    """Kiểm tra tên file có giả mạo tiến trình hệ thống không."""
    system_names = [
        "svchost", "csrss", "lsass", "explorer", "winlogon",
        "services", "smss", "wininit", "dwm", "taskhost",
    ]
    return stem.lower() in system_names


def _extract_pe_features(file_path: str) -> Optional[Dict]:
    """Trích xuất features từ PE header (Windows executable)."""
    try:
        import pefile
    except ImportError:
        return None

    try:
        pe = pefile.PE(file_path, fast_load=True)
        pe.parse_data_directories()

        features = {
            "pe_sections": len(pe.sections),
            "pe_has_debug": hasattr(pe, "DIRECTORY_ENTRY_DEBUG"),
            "pe_has_imports": hasattr(pe, "DIRECTORY_ENTRY_IMPORT"),
            "pe_has_signature": hasattr(pe, "DIRECTORY_ENTRY_SECURITY"),
        }

        # Đếm imports
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            import_count = 0
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                import_count += len(entry.imports)
            features["pe_import_count"] = import_count
        else:
            features["pe_import_count"] = 0

        pe.close()
        return features

    except Exception:
        return None
