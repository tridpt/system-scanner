"""
Junk Scanner - Phát hiện file rác trên hệ thống.
CHỈ ĐỌC, KHÔNG XÓA.
"""

import os
from pathlib import Path
from typing import List, Dict

from config import JUNK_EXTENSIONS, JUNK_FILENAMES, JUNK_FOLDERS
from utils.file_utils import walk_directory, get_file_size_mb, get_folder_size_mb, is_protected_path


def scan_junk_files(root_path: str) -> List[Dict]:
    """
    Quét và phát hiện file rác.
    Returns: danh sách dict chứa thông tin file rác tìm được.
    """
    junk_files = []

    for file_path, filename, file_size in walk_directory(root_path):
        reason = _check_junk(file_path, filename)
        if reason:
            junk_files.append({
                "path": file_path,
                "name": filename,
                "size_mb": round(file_size / (1024 * 1024), 2),
                "reason": reason,
                "category": "junk",
            })

    return junk_files


def scan_junk_folders(root_path: str) -> List[Dict]:
    """Phát hiện thư mục rác (cache, __pycache__, node_modules...)."""
    junk_dirs = []

    try:
        for dirpath, dirnames, _ in os.walk(root_path):
            if is_protected_path(dirpath):
                dirnames.clear()
                continue
            for dirname in dirnames:
                if dirname.lower() in [f.lower() for f in JUNK_FOLDERS]:
                    full_path = os.path.join(dirpath, dirname)
                    junk_dirs.append({
                        "path": full_path,
                        "name": dirname,
                        "size_mb": round(get_folder_size_mb(full_path), 2),
                        "reason": f"Thư mục cache/tạm: {dirname}",
                        "category": "junk_folder",
                    })
            # Không đi sâu vào junk folders hoặc thư mục hệ thống được bảo vệ
            dirnames[:] = [
                d for d in dirnames
                if d.lower() not in [f.lower() for f in JUNK_FOLDERS]
                and not is_protected_path(os.path.join(dirpath, d))
            ]
    except (PermissionError, OSError):
        pass

    return junk_dirs


def scan_empty_folders(root_path: str) -> List[Dict]:
    """Phát hiện thư mục trống."""
    empty_dirs = []

    try:
        for dirpath, dirnames, filenames in os.walk(root_path, topdown=False):
            if not dirnames and not filenames:
                empty_dirs.append({
                    "path": dirpath,
                    "name": os.path.basename(dirpath),
                    "size_mb": 0,
                    "reason": "Thư mục trống",
                    "category": "empty_folder",
                })
    except (PermissionError, OSError):
        pass

    return empty_dirs


def _check_junk(file_path: str, filename: str) -> str:
    """Kiểm tra 1 file có phải rác không. Trả về lý do hoặc empty string."""
    filename_lower = filename.lower()

    # Check tên file rác
    if filename_lower in [f.lower() for f in JUNK_FILENAMES]:
        return f"File hệ thống không cần thiết: {filename}"

    # Check extension rác
    ext = Path(filename).suffix.lower()
    if ext in JUNK_EXTENSIONS:
        return f"File tạm/backup ({ext})"

    # Check file 0 bytes
    try:
        if os.path.getsize(file_path) == 0:
            return "File rỗng (0 bytes)"
    except OSError:
        pass

    return ""
