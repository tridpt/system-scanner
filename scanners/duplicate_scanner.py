"""
Duplicate Scanner - Phát hiện file trùng lặp.
Dùng hash SHA-256 để so sánh nội dung.
CHỈ ĐỌC, KHÔNG XÓA.
"""

import os
from collections import defaultdict
from typing import List, Dict

from config import MIN_SIZE_FOR_DUPLICATE_CHECK
from utils.file_utils import walk_directory, calculate_hash


def scan_duplicates(root_path: str) -> List[Dict]:
    """
    Phát hiện file trùng lặp dựa trên hash.
    Strategy: nhóm theo size trước → chỉ hash file cùng size.
    Returns: danh sách nhóm file trùng lặp.
    """
    # Bước 1: Nhóm file theo kích thước
    size_groups = defaultdict(list)

    for file_path, filename, file_size in walk_directory(root_path):
        if file_size >= MIN_SIZE_FOR_DUPLICATE_CHECK:
            size_groups[file_size].append(file_path)

    # Bước 2: Chỉ hash file có cùng kích thước (tiết kiệm thời gian)
    duplicates = []
    hash_groups = defaultdict(list)

    for size, files in size_groups.items():
        if len(files) < 2:
            continue

        # Tính hash cho nhóm file cùng size
        for file_path in files:
            file_hash = calculate_hash(file_path)
            if file_hash:
                hash_groups[file_hash].append(file_path)

    # Bước 3: Lọc ra nhóm có > 1 file (trùng lặp thật)
    for file_hash, files in hash_groups.items():
        if len(files) > 1:
            total_size = 0
            for f in files:
                try:
                    total_size += os.path.getsize(f)
                except OSError:
                    pass

            # Dung lượng lãng phí = tổng - 1 bản gốc
            wasted_mb = (total_size - (total_size / len(files))) / (1024 * 1024)

            duplicates.append({
                "hash": file_hash[:16] + "...",
                "files": files,
                "count": len(files),
                "wasted_mb": round(wasted_mb, 2),
                "category": "duplicate",
            })

    # Sắp xếp theo dung lượng lãng phí giảm dần
    duplicates.sort(key=lambda x: x["wasted_mb"], reverse=True)
    return duplicates
