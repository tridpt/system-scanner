"""
Utility functions cho xử lý file.
CHỈ ĐỌC - không bao giờ xóa/sửa file.
"""

import os
import math
import hashlib
from pathlib import Path
from typing import Generator

from config import PROTECTED_DIRS, MAX_SCAN_DEPTH


def is_protected_path(path: str) -> bool:
    """Kiểm tra path có nằm trong thư mục được bảo vệ không."""
    path_lower = path.lower()
    for protected in PROTECTED_DIRS:
        if path_lower.startswith(protected.lower()):
            return True
    return False


def calculate_entropy(file_path: str, block_size: int = 65536) -> float:
    """
    Tính Shannon entropy của file.
    Entropy cao (>7.0) = file có thể bị mã hóa/pack.
    Trả về giá trị từ 0.0 đến 8.0.
    """
    byte_counts = [0] * 256
    total_bytes = 0

    try:
        with open(file_path, "rb") as f:
            while True:
                block = f.read(block_size)
                if not block:
                    break
                for byte in block:
                    byte_counts[byte] += 1
                total_bytes += len(block)
    except (PermissionError, OSError):
        return 0.0

    if total_bytes == 0:
        return 0.0

    entropy = 0.0
    for count in byte_counts:
        if count > 0:
            probability = count / total_bytes
            entropy -= probability * math.log2(probability)

    return entropy


def calculate_hash(file_path: str, algorithm: str = "sha256") -> str:
    """Tính hash của file (dùng cho duplicate detection)."""
    hasher = hashlib.new(algorithm)
    try:
        with open(file_path, "rb") as f:
            while True:
                block = f.read(65536)
                if not block:
                    break
                hasher.update(block)
    except (PermissionError, OSError):
        return ""
    return hasher.hexdigest()


def get_file_size_mb(file_path: str) -> float:
    """Lấy kích thước file tính bằng MB."""
    try:
        return os.path.getsize(file_path) / (1024 * 1024)
    except OSError:
        return 0.0


def get_folder_size_mb(folder_path: str) -> float:
    """Tính tổng kích thước folder tính bằng MB."""
    total = 0
    try:
        for dirpath, dirnames, filenames in os.walk(folder_path):
            for f in filenames:
                fp = os.path.join(dirpath, f)
                try:
                    total += os.path.getsize(fp)
                except OSError:
                    continue
    except (PermissionError, OSError):
        pass
    return total / (1024 * 1024)


def walk_directory(root_path: str, max_depth: int = MAX_SCAN_DEPTH) -> Generator:
    """
    Quét thư mục với giới hạn độ sâu.
    Yields: (file_path, file_name, file_size)
    """
    root_path = os.path.abspath(root_path)
    root_depth = root_path.count(os.sep)

    for dirpath, dirnames, filenames in os.walk(root_path):
        if is_protected_path(dirpath):
            dirnames.clear()
            continue
        dirnames[:] = [
            d for d in dirnames
            if not is_protected_path(os.path.join(dirpath, d))
        ]
        current_depth = dirpath.count(os.sep) - root_depth
        if current_depth >= max_depth:
            dirnames.clear()
            continue

        for filename in filenames:
            file_path = os.path.join(dirpath, filename)
            try:
                file_size = os.path.getsize(file_path)
                yield file_path, filename, file_size
            except (PermissionError, OSError):
                continue


def name_entropy(name: str) -> float:
    """
    Tính entropy của tên file.
    Tên random (malware) thường có entropy cao.
    """
    if not name:
        return 0.0
    freq = {}
    for char in name:
        freq[char] = freq.get(char, 0) + 1

    entropy = 0.0
    length = len(name)
    for count in freq.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy
