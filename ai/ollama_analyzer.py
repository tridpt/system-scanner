"""
Ollama LLM Analyzer - Dùng local LLM để giải thích kết quả scan.
Giao tiếp với Ollama qua REST API (localhost).
KHÔNG gửi nội dung file lên LLM, chỉ gửi metadata.
"""

import json
import requests
from typing import Dict, List, Optional

from config import OLLAMA_URL, OLLAMA_MODEL, OLLAMA_TIMEOUT


def check_ollama_available() -> bool:
    """Kiểm tra Ollama có đang chạy không."""
    try:
        response = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
        return response.status_code == 200
    except (requests.ConnectionError, requests.Timeout):
        return False


def get_available_models() -> List[str]:
    """Lấy danh sách model đã cài trong Ollama."""
    try:
        response = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
        if response.status_code == 200:
            data = response.json()
            return [m["name"] for m in data.get("models", [])]
    except (requests.ConnectionError, requests.Timeout):
        pass
    return []


def analyze_suspicious_file(file_info: Dict) -> Optional[str]:
    """
    Gửi thông tin file đáng ngờ cho LLM phân tích.
    Chỉ gửi metadata, KHÔNG gửi nội dung file.
    """
    prompt = f"""Bạn là chuyên gia bảo mật hệ thống Windows. Phân tích file đáng ngờ sau và giải thích cho người dùng bằng tiếng Việt.

THÔNG TIN FILE:
- Đường dẫn: {file_info.get('path', 'N/A')}
- Tên file: {file_info.get('name', 'N/A')}
- Kích thước: {file_info.get('size_mb', 0)} MB
- Risk score: {file_info.get('risk_score', 0)}/1.0
- Vấn đề phát hiện: {json.dumps(file_info.get('issues', []), ensure_ascii=False)}

HÃY TRẢ LỜI NGẮN GỌN (3-5 câu):
1. Mức độ nguy hiểm (Thấp / Trung bình / Cao / Rất cao)
2. Tại sao file này đáng ngờ
3. Khuyến nghị (nên làm gì)
"""
    return _query_ollama(prompt)


def analyze_scan_summary(summary: Dict) -> Optional[str]:
    """Tạo tóm tắt tổng quan kết quả scan bằng LLM."""
    prompt = f"""Bạn là chuyên gia bảo mật. Tóm tắt kết quả quét hệ thống sau bằng tiếng Việt, dễ hiểu cho người dùng thông thường.

KẾT QUẢ QUÉT:
- Tổng file đã quét: {summary.get('total_files', 0)}
- File rác tìm thấy: {summary.get('junk_count', 0)} ({summary.get('junk_size_mb', 0)} MB)
- File đáng ngờ: {summary.get('suspicious_count', 0)}
- File trùng lặp: {summary.get('duplicate_groups', 0)} nhóm ({summary.get('duplicate_wasted_mb', 0)} MB lãng phí)
- File lớn: {summary.get('large_files_count', 0)}
- Thư mục trống: {summary.get('empty_folders', 0)}

HÃY:
1. Đánh giá tổng quan tình trạng hệ thống (Sạch / Bình thường / Cần dọn dẹp / Đáng lo ngại)
2. Ưu tiên xử lý gì trước
3. Khuyến nghị ngắn gọn (2-3 câu)
"""
    return _query_ollama(prompt)


def explain_duplicate_files(duplicates: List[Dict]) -> Optional[str]:
    """Giải thích về file trùng lặp và gợi ý xử lý."""
    if not duplicates:
        return None

    total_wasted = sum(d.get("wasted_mb", 0) for d in duplicates)
    top_duplicates = duplicates[:5]

    dup_info = ""
    for d in top_duplicates:
        dup_info += f"- {d['count']} bản copy, lãng phí {d['wasted_mb']} MB\n"
        for f in d['files'][:3]:
            dup_info += f"  + {f}\n"

    prompt = f"""Bạn là chuyên gia quản lý hệ thống. Giải thích về file trùng lặp sau bằng tiếng Việt.

TỔNG QUAN:
- Tổng nhóm trùng lặp: {len(duplicates)}
- Dung lượng lãng phí: {total_wasted:.1f} MB

TOP FILE TRÙNG LẶP:
{dup_info}

HÃY:
1. Giải thích tại sao có file trùng lặp (nguyên nhân phổ biến)
2. Có nên xóa không, xóa bản nào
3. Lưu ý an toàn khi xóa
Trả lời ngắn gọn 3-5 câu.
"""
    return _query_ollama(prompt)


def _query_ollama(prompt: str) -> Optional[str]:
    """Gửi prompt đến Ollama và nhận response."""
    try:
        response = requests.post(
            f"{OLLAMA_URL}/api/generate",
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": 0.3,  # Ít sáng tạo, nhiều chính xác
                    "num_predict": 500,  # Giới hạn output
                }
            },
            timeout=OLLAMA_TIMEOUT,
        )

        if response.status_code == 200:
            return response.json().get("response", "").strip()
        else:
            return None

    except (requests.ConnectionError, requests.Timeout):
        return None
    except Exception:
        return None
