# 🔍 System Scanner - Quét & Phân tích Hệ thống

Tool quét hệ thống file, phát hiện rác, file đáng ngờ, và tích hợp AI giải thích kết quả.

## ⚠️ AN TOÀN

- **CHỈ ĐỌC** - Tool này KHÔNG BAO GIỜ tự động xóa file
- **Không cần quyền Admin** - chỉ đọc metadata
- **Offline** - không gửi dữ liệu lên internet (Ollama chạy local)

## Tính năng

| Scanner | Chức năng |
|---------|-----------|
| 🗑️ Junk Scanner | Phát hiện file rác (.tmp, .bak, cache, thư mục trống) |
| ⚠️ Suspicious Scanner | Phát hiện file đáng ngờ (double extension, entropy cao, giả mạo system) |
| 📋 Duplicate Scanner | Phát hiện file trùng lặp (hash-based) |
| 📦 Size Scanner | Phát hiện file/folder quá lớn |
| 🤖 AI Analyzer | Ollama LLM giải thích kết quả bằng tiếng Việt |
| 💾 JSON Export | Xuất kết quả ra JSON cho tự động hóa |

## Cài đặt

```bash
# 1. Cài dependencies
pip install -r requirements.txt

# 2. (Tùy chọn) Cài Ollama cho AI analysis
# Download từ: https://ollama.com
# Sau đó:
ollama pull llama3.2
ollama serve
```

## Sử dụng

### Chế độ tương tác

```bash
python main.py
```

Chương trình sẽ hỏi bạn muốn quét thư mục nào, sau đó hiển thị kết quả.

### Chế độ dòng lệnh (non-interactive)

Tiện cho tự động hóa, hook hoặc CI:

```bash
# Quét một thư mục cụ thể
python main.py --path D:\Data

# Xuất kết quả ra JSON, không in bảng, bỏ qua AI
python main.py --path D:\Data --json report.json --no-ai --quiet
```

| Tham số | Ý nghĩa |
|---------|---------|
| `-p`, `--path PATH` | Thư mục cần quét (bỏ qua thì hỏi tương tác) |
| `--json FILE` | Xuất toàn bộ kết quả ra file JSON |
| `--no-ai` | Bỏ qua phần phân tích bằng AI (Ollama) |
| `-q`, `--quiet` | Không in bảng kết quả (thường dùng kèm `--json`) |
| `-h`, `--help` | Hiển thị trợ giúp |

Exit code: `0` thành công, `1` đường dẫn không hợp lệ, `130` khi bị ngắt (Ctrl+C).

## Đánh giá rủi ro (Suspicious Scanner)

Mỗi dấu hiệu đáng ngờ có trọng số riêng theo mức độ nguy hiểm, gộp lại bằng
công thức **noisy-OR** (nhiều dấu hiệu cộng dồn tiến gần 1.0 nhưng không vượt quá):

| Dấu hiệu | Trọng số |
|----------|----------|
| Giả mạo tiến trình hệ thống (svchost, lsass...) | 0.70 |
| Double extension (`invoice.pdf.exe`) | 0.60 |
| File ẩn có đuôi thực thi | 0.40 |
| Entropy cao (bị pack/mã hóa) | 0.40 |
| Tên file random | 0.30 |
| Exe ở vị trí bất thường (Downloads, Temp...) | 0.30 |

Hiển thị: 🔴 ≥ 0.75 · 🟡 ≥ 0.50 · 🟢 < 0.50

## Kiểm thử

```bash
python -m pytest tests/ -v
```

Bộ test (61 test) phủ toàn bộ scanner, tiện ích file, logic chấm rủi ro và CLI.
Tất cả test dùng thư mục tạm, không đụng đến hệ thống thật.

## Cấu hình

Chỉnh sửa `config.py` để thay đổi:
- Threshold file lớn (mặc định 500MB)
- Model Ollama (mặc định llama3.2)
- Patterns file rác
- Danh sách thư mục được bảo vệ

## Yêu cầu

- Python 3.10+
- (Tùy chọn) Ollama cho AI analysis
- Windows: tự động bật console UTF-8, hiển thị emoji/bảng đúng mà không cần cấu hình thêm
