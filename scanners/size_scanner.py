"""
Size Scanner - Phát hiện file/folder chiếm nhiều dung lượng.
CHỈ ĐỌC, KHÔNG XÓA.
"""

import os
from typing import List, Dict

from config import LARGE_FILE_THRESHOLD_MB, LARGE_FOLDER_THRESHOLD_GB
from utils.file_utils import walk_directory, get_folder_size_mb


def scan_large_files(root_path: str) -> List[Dict]:
    """Phát hiện file lớn bất thường (> threshold)."""
    large_files = []

    for file_path, filename, file_size in walk_directory(root_path):
        size_mb = file_size / (1024 * 1024)
        if size_mb >= LARGE_FILE_THRESHOLD_MB:
            large_files.append({
                "path": file_path,
                "name": filename,
                "size_mb": round(size_mb, 2),
                "size_gb": round(size_mb / 1024, 2),
                "reason": f"File lớn: {size_mb:.0f} MB",
                "category": "large_file",
            })

    large_files.sort(key=lambda x: x["size_mb"], reverse=True)
    return large_files


def scan_large_folders(root_path: str, top_n: int = 20) -> List[Dict]:
    """
    Tìm top N thư mục chiếm nhiều dung lượng nhất.
    Chỉ quét 2 level sâu để không quá chậm.
    """
    folder_sizes = []

    try:
        for entry in os.scandir(root_path):
            if entry.is_dir():
                try:
                    size_mb = get_folder_size_mb(entry.path)
                    folder_sizes.append({
                        "path": entry.path,
                        "name": entry.name,
                        "size_mb": round(size_mb, 2),
                        "size_gb": round(size_mb / 1024, 2),
                        "category": "large_folder",
                    })
                except (PermissionError, OSError):
                    continue
    except (PermissionError, OSError):
        pass

    folder_sizes.sort(key=lambda x: x["size_mb"], reverse=True)
    return folder_sizes[:top_n]
