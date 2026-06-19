"""
System Scanner - Main Entry Point
Quét & phân tích hệ thống, phát hiện rác và file đáng ngờ.
Tích hợp AI (Ollama LLM) để giải thích kết quả.

⚠️  AN TOÀN: Tool này CHỈ ĐỌC file, KHÔNG BAO GIỜ tự động xóa.
"""

import os
import sys
import time
import argparse

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.prompt import Prompt, Confirm

# Thêm project root vào path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanners.junk_scanner import scan_junk_files, scan_junk_folders, scan_empty_folders
from scanners.suspicious_scanner import scan_suspicious_files
from scanners.duplicate_scanner import scan_duplicates
from scanners.size_scanner import scan_large_files, scan_large_folders
from ai.ollama_analyzer import (
    check_ollama_available,
    analyze_suspicious_file,
    analyze_scan_summary,
    explain_duplicate_files,
)
from utils.report import (
    print_header,
    print_junk_results,
    print_suspicious_results,
    print_duplicate_results,
    print_large_files,
    print_ai_analysis,
    print_summary,
    export_json,
    console,
)

from config import PROTECTED_DIRS


def parse_args(argv=None):
    """Phân tích tham số dòng lệnh.

    Không có tham số nào -> chạy chế độ tương tác như cũ.
    """
    parser = argparse.ArgumentParser(
        prog="system-scanner",
        description="Quét & phân tích hệ thống file (chỉ đọc, không xóa).",
    )
    parser.add_argument(
        "-p", "--path",
        help="Thư mục cần quét. Bỏ qua thì hỏi tương tác.",
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        help="Xuất kết quả ra file JSON tại đường dẫn này.",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Bỏ qua phần phân tích bằng AI (Ollama).",
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Không in bảng kết quả ra màn hình (thường dùng kèm --json).",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    if not args.quiet:
        print_header()

    # Chọn thư mục quét: ưu tiên --path, nếu không thì hỏi tương tác
    if args.path:
        target_path = _validate_target(args.path)
    else:
        target_path = get_scan_target()
    if not target_path:
        return 1

    # Kiểm tra Ollama (trừ khi tắt bằng --no-ai)
    ollama_ready = False if args.no_ai else check_ollama_status()

    # Bắt đầu quét
    if not args.quiet:
        console.print(f"\n🔍 Bắt đầu quét: [bold]{target_path}[/bold]\n")
    start_time = time.time()

    results = run_scan(target_path)

    scan_time = time.time() - start_time
    results["scan_time"] = scan_time

    # Hiển thị kết quả
    if not args.quiet:
        display_results(results)

        # AI Analysis (nếu Ollama sẵn sàng)
        if ollama_ready:
            run_ai_analysis(results)

    # Tóm tắt
    summary = build_summary(results)
    if not args.quiet:
        print_summary(summary)

    # Xuất JSON nếu được yêu cầu
    if args.json:
        export_json(summary, results, args.json)
        console.print(f"\n💾 Đã lưu kết quả JSON: [bold]{args.json}[/bold]", style="green")

    if not args.quiet:
        console.print(
            "\n✅ Quét hoàn tất. Không có file nào bị xóa hay sửa đổi.",
            style="bold green",
        )
    return 0


def get_scan_target() -> str:
    """Hỏi user muốn quét thư mục nào."""
    console.print("📂 Chọn thư mục để quét:", style="bold")
    console.print("  1. Nhập đường dẫn thủ công")
    console.print("  2. Quét thư mục hiện tại")
    console.print("  3. Quét thư mục User (Desktop, Downloads, Documents)")
    console.print()

    choice = Prompt.ask("Chọn", choices=["1", "2", "3"], default="2")

    if choice == "1":
        path = Prompt.ask("Nhập đường dẫn thư mục")
    elif choice == "2":
        path = os.getcwd()
    else:
        path = os.path.expanduser("~")

    return _validate_target(path)


def _validate_target(path: str) -> str:
    """Kiểm tra đường dẫn quét hợp lệ. Trả về path hoặc '' nếu không hợp lệ."""
    # Validate
    if not os.path.exists(path):
        console.print(f"❌ Đường dẫn không tồn tại: {path}", style="red")
        return ""

    if not os.path.isdir(path):
        console.print(f"❌ Đây không phải thư mục: {path}", style="red")
        return ""

    # Cảnh báo nếu quét ổ đĩa root (vd C:\ hoặc /). Dùng so sánh đường dẫn
    # chuẩn hóa thay vì độ dài chuỗi để không nhầm path tương đối ngắn ("ts").
    abs_path = os.path.abspath(path)
    if os.path.dirname(abs_path) == abs_path:
        console.print(
            f"⚠️  Bạn đang quét toàn bộ ổ đĩa {abs_path}. Có thể mất nhiều thời gian.",
            style="yellow"
        )
        if not Confirm.ask("Tiếp tục?"):
            return ""

    return path


def check_ollama_status() -> bool:
    """Kiểm tra Ollama có sẵn sàng không."""
    console.print("\n🤖 Kiểm tra Ollama LLM...", style="dim")

    if check_ollama_available():
        console.print("  ✅ Ollama đang chạy - AI analysis sẵn sàng!", style="green")
        return True
    else:
        console.print(
            "  ⚠️  Ollama không khả dụng. Kết quả sẽ hiển thị không có AI giải thích.",
            style="yellow"
        )
        console.print(
            "  💡 Cài Ollama: https://ollama.com → chạy 'ollama serve'",
            style="dim"
        )
        return False


def run_scan(target_path: str) -> dict:
    """Chạy tất cả scanner."""
    results = {}

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
    ) as progress:

        # Task chính
        main_task = progress.add_task("Đang quét...", total=5)

        # 1. Junk files
        progress.update(main_task, description="🗑️  Quét file rác...")
        results["junk_files"] = scan_junk_files(target_path)
        results["junk_folders"] = scan_junk_folders(target_path)
        results["empty_folders"] = scan_empty_folders(target_path)
        progress.advance(main_task)

        # 2. Suspicious files
        progress.update(main_task, description="⚠️  Quét file đáng ngờ...")
        results["suspicious_files"] = scan_suspicious_files(target_path)
        progress.advance(main_task)

        # 3. Duplicates
        progress.update(main_task, description="📋 Quét file trùng lặp...")
        results["duplicates"] = scan_duplicates(target_path)
        progress.advance(main_task)

        # 4. Large files
        progress.update(main_task, description="📦 Quét file lớn...")
        results["large_files"] = scan_large_files(target_path)
        results["large_folders"] = scan_large_folders(target_path)
        progress.advance(main_task)

        # 5. Done
        progress.update(main_task, description="✅ Hoàn tất!")
        progress.advance(main_task)

    return results


def display_results(results: dict):
    """Hiển thị tất cả kết quả."""
    console.print("\n" + "=" * 60)
    console.print("📊 KẾT QUẢ QUÉT", style="bold white")
    console.print("=" * 60 + "\n")

    # File rác
    all_junk = results.get("junk_files", []) + results.get("junk_folders", [])
    print_junk_results(all_junk)
    console.print()

    # File đáng ngờ
    print_suspicious_results(results.get("suspicious_files", []))
    console.print()

    # File trùng lặp
    print_duplicate_results(results.get("duplicates", []))
    console.print()

    # File lớn
    print_large_files(results.get("large_files", []))
    console.print()


def run_ai_analysis(results: dict):
    """Chạy AI phân tích kết quả."""
    console.print("\n🤖 Đang phân tích bằng AI...\n", style="bold blue")

    # Phân tích file đáng ngờ nguy hiểm nhất
    suspicious = results.get("suspicious_files", [])
    if suspicious:
        top_suspicious = suspicious[0]  # File nguy hiểm nhất
        analysis = analyze_suspicious_file(top_suspicious)
        if analysis:
            print_ai_analysis(
                f"Phân tích: {top_suspicious['name']}",
                analysis
            )

    # Phân tích file trùng lặp
    duplicates = results.get("duplicates", [])
    if duplicates:
        dup_analysis = explain_duplicate_files(duplicates)
        if dup_analysis:
            print_ai_analysis("File trùng lặp", dup_analysis)

    # Tóm tắt tổng quan
    summary = build_summary(results)
    overall = analyze_scan_summary(summary)
    if overall:
        print_ai_analysis("Đánh giá tổng quan", overall)


def build_summary(results: dict) -> dict:
    """Tạo dict tóm tắt kết quả."""
    junk = results.get("junk_files", []) + results.get("junk_folders", [])
    suspicious = results.get("suspicious_files", [])
    duplicates = results.get("duplicates", [])
    large_files = results.get("large_files", [])
    empty_folders = results.get("empty_folders", [])

    total_files = (
        len(results.get("junk_files", []))
        + len(suspicious)
        + len(large_files)
    )

    return {
        "total_files": total_files,
        "junk_count": len(junk),
        "junk_size_mb": round(sum(f.get("size_mb", 0) for f in junk), 1),
        "suspicious_count": len(suspicious),
        "duplicate_groups": len(duplicates),
        "duplicate_wasted_mb": round(sum(d.get("wasted_mb", 0) for d in duplicates), 1),
        "large_files_count": len(large_files),
        "empty_folders": len(empty_folders),
        "scan_time": results.get("scan_time", 0),
    }


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        console.print("\n\n⏹️  Đã dừng quét.", style="yellow")
        sys.exit(130)
    except Exception as e:
        console.print(f"\n❌ Lỗi: {e}", style="red")
        raise
