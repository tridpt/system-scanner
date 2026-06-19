"""
Report - Hiển thị kết quả scan đẹp trong terminal.
Dùng thư viện Rich.
"""

import sys
from typing import List, Dict, Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box


def _enable_utf8_console():
    """Ép terminal Windows dùng UTF-8 để in được emoji/box-drawing.

    Trên Windows, console mặc định dùng code page cp1252 nên emoji trong
    banner làm app crash (UnicodeEncodeError). Hàm này chuyển stdout/stderr
    sang UTF-8 và đặt code page 65001 nếu có thể.
    """
    if sys.platform == "win32":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32

            # 65001 = UTF-8 code page
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)

            # Bật Virtual Terminal Processing để Rich render bảng/màu đúng
            # thay vì dùng legacy renderer (làm vỡ ký tự box-drawing).
            ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            STD_OUTPUT_HANDLE = -11
            handle = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(
                    handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING
                )
        except Exception:
            pass

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


_enable_utf8_console()

console = Console()


def print_header():
    """In banner ứng dụng."""
    banner = """
╔══════════════════════════════════════════════════╗
║         🔍 SYSTEM SCANNER v1.0                  ║
║     Quét & Phân tích Hệ thống (AI-Powered)      ║
║                                                  ║
║  ⚠️  CHỈ ĐỌC - KHÔNG XÓA FILE TỰ ĐỘNG          ║
╚══════════════════════════════════════════════════╝
"""
    console.print(banner, style="bold cyan")


def print_junk_results(junk_files: List[Dict]):
    """Hiển thị kết quả quét file rác."""
    if not junk_files:
        console.print("✅ Không tìm thấy file rác.", style="green")
        return

    total_size = sum(f["size_mb"] for f in junk_files)

    table = Table(
        title=f"🗑️  File Rác ({len(junk_files)} file, {total_size:.1f} MB)",
        box=box.ROUNDED,
        show_lines=False,
    )
    table.add_column("File", style="white", max_width=50)
    table.add_column("Size", style="yellow", justify="right")
    table.add_column("Lý do", style="dim")

    for f in junk_files[:30]:  # Giới hạn hiển thị 30 file
        table.add_row(
            _truncate_path(f["path"], 50),
            f"{f['size_mb']:.2f} MB",
            f["reason"],
        )

    if len(junk_files) > 30:
        table.add_row(f"... và {len(junk_files) - 30} file khác", "", "")

    console.print(table)


def print_suspicious_results(suspicious_files: List[Dict]):
    """Hiển thị kết quả quét file đáng ngờ."""
    if not suspicious_files:
        console.print("✅ Không tìm thấy file đáng ngờ.", style="green")
        return

    table = Table(
        title=f"⚠️  File Đáng Ngờ ({len(suspicious_files)} file)",
        box=box.ROUNDED,
        show_lines=True,
    )
    table.add_column("Risk", style="bold", justify="center", width=6)
    table.add_column("File", style="white", max_width=45)
    table.add_column("Vấn đề", style="red")

    for f in suspicious_files[:20]:
        risk = f["risk_score"]
        if risk >= 0.75:
            risk_style = "bold red"
            risk_icon = "🔴"
        elif risk >= 0.5:
            risk_style = "yellow"
            risk_icon = "🟡"
        else:
            risk_style = "dim"
            risk_icon = "🟢"

        issues_text = "\n".join(f["issues"][:3])
        table.add_row(
            Text(f"{risk_icon} {risk}", style=risk_style),
            _truncate_path(f["path"], 45),
            issues_text,
        )

    console.print(table)


def print_duplicate_results(duplicates: List[Dict]):
    """Hiển thị kết quả quét file trùng lặp."""
    if not duplicates:
        console.print("✅ Không tìm thấy file trùng lặp.", style="green")
        return

    total_wasted = sum(d["wasted_mb"] for d in duplicates)

    table = Table(
        title=f"📋 File Trùng Lặp ({len(duplicates)} nhóm, lãng phí {total_wasted:.1f} MB)",
        box=box.ROUNDED,
        show_lines=True,
    )
    table.add_column("Nhóm", justify="center", width=5)
    table.add_column("Số bản", justify="center", width=7)
    table.add_column("Lãng phí", style="yellow", justify="right", width=10)
    table.add_column("Files", style="dim", max_width=55)

    for i, d in enumerate(duplicates[:15], 1):
        files_text = "\n".join(_truncate_path(f, 55) for f in d["files"][:3])
        if d["count"] > 3:
            files_text += f"\n... +{d['count'] - 3} file khác"

        table.add_row(
            str(i),
            str(d["count"]),
            f"{d['wasted_mb']:.1f} MB",
            files_text,
        )

    console.print(table)


def print_large_files(large_files: List[Dict]):
    """Hiển thị file lớn."""
    if not large_files:
        console.print("✅ Không có file quá lớn.", style="green")
        return

    table = Table(
        title=f"📦 File Lớn ({len(large_files)} file)",
        box=box.ROUNDED,
    )
    table.add_column("File", style="white", max_width=55)
    table.add_column("Size", style="bold yellow", justify="right")

    for f in large_files[:20]:
        size_str = f"{f['size_gb']:.2f} GB" if f["size_mb"] > 1024 else f"{f['size_mb']:.0f} MB"
        table.add_row(_truncate_path(f["path"], 55), size_str)

    console.print(table)


def print_ai_analysis(title: str, analysis: Optional[str]):
    """Hiển thị phân tích từ AI/LLM."""
    if not analysis:
        return

    panel = Panel(
        analysis,
        title=f"🤖 AI: {title}",
        border_style="blue",
        padding=(1, 2),
    )
    console.print(panel)


def print_summary(summary: Dict):
    """Hiển thị tóm tắt kết quả scan."""
    panel_content = f"""
📁 Tổng file đã quét:    {summary.get('total_files', 0):,}
🗑️  File rác:             {summary.get('junk_count', 0)} ({summary.get('junk_size_mb', 0):.1f} MB)
⚠️  File đáng ngờ:        {summary.get('suspicious_count', 0)}
📋 Nhóm trùng lặp:       {summary.get('duplicate_groups', 0)} ({summary.get('duplicate_wasted_mb', 0):.1f} MB lãng phí)
📦 File lớn:             {summary.get('large_files_count', 0)}
📂 Thư mục trống:        {summary.get('empty_folders', 0)}
⏱️  Thời gian quét:       {summary.get('scan_time', 0):.1f} giây
"""
    panel = Panel(
        panel_content,
        title="📊 TÓM TẮT KẾT QUẢ",
        border_style="green",
        padding=(0, 2),
    )
    console.print(panel)


def _truncate_path(path: str, max_len: int) -> str:
    """Rút gọn đường dẫn dài."""
    if len(path) <= max_len:
        return path
    return "..." + path[-(max_len - 3):]


def export_json(summary: Dict, results: Dict, out_path: str) -> None:
    """Xuất kết quả scan ra file JSON (cho tự động hóa / lưu trữ).

    Chỉ ghi đúng file đích do người dùng chỉ định, không đụng gì khác.
    """
    import json

    payload = {
        "summary": summary,
        "junk_files": results.get("junk_files", []),
        "junk_folders": results.get("junk_folders", []),
        "empty_folders": results.get("empty_folders", []),
        "suspicious_files": results.get("suspicious_files", []),
        "duplicates": results.get("duplicates", []),
        "large_files": results.get("large_files", []),
        "large_folders": results.get("large_folders", []),
    }

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
