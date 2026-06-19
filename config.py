"""
System Scanner - Configuration
Cấu hình cho toàn bộ ứng dụng quét hệ thống.
"""

# === SAFETY: Thư mục KHÔNG BAO GIỜ được xóa/sửa ===
PROTECTED_DIRS = [
    "C:\\Windows",
    "C:\\Program Files",
    "C:\\Program Files (x86)",
    "C:\\ProgramData",
    "C:\\Recovery",
    "C:\\$Recycle.Bin",
]

# === Junk Scanner Patterns ===
JUNK_EXTENSIONS = [
    ".tmp", ".temp", ".bak", ".old", ".log",
    ".dmp", ".crash", ".stackdump",
    ".ds_store", ".thumbs.db",
]

JUNK_FILENAMES = [
    "thumbs.db", "desktop.ini", ".ds_store",
    "ntuser.dat.log", "hiberfil.sys",
]

JUNK_FOLDERS = [
    "__pycache__", ".cache", "node_modules",
    ".tmp", "temp", "cache",
]

# === Suspicious Scanner ===
SUSPICIOUS_EXTENSIONS = [".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".msi"]
DOUBLE_EXTENSION_PATTERNS = [".pdf.exe", ".doc.exe", ".jpg.exe", ".png.scr", ".txt.vbs"]

# Các Windows API imports đáng ngờ trong PE files
SUSPICIOUS_IMPORTS = [
    "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
    "NtUnmapViewOfSection", "QueueUserAPC", "SetWindowsHookEx",
    "GetAsyncKeyState", "GetKeyState", "InternetOpen",
    "URLDownloadToFile", "WinExec", "ShellExecute",
]

# Entropy threshold (file bị pack/mã hóa thường > 7.0)
ENTROPY_THRESHOLD = 7.0

# === Size Scanner ===
LARGE_FILE_THRESHOLD_MB = 500  # File > 500MB
LARGE_FOLDER_THRESHOLD_GB = 2  # Folder > 2GB

# === Duplicate Scanner ===
# Chỉ check duplicate cho file > 1KB (bỏ qua file quá nhỏ)
MIN_SIZE_FOR_DUPLICATE_CHECK = 1024  # bytes

# === Ollama LLM ===
OLLAMA_URL = "http://localhost:11434"
OLLAMA_MODEL = "llama3.2"  # Có thể đổi thành qwen2.5:7b cho tiếng Việt tốt hơn
OLLAMA_TIMEOUT = 60  # seconds

# === Scan Settings ===
MAX_SCAN_DEPTH = 10  # Độ sâu tối đa khi quét recursive
SKIP_HIDDEN_FILES = False  # Có bỏ qua file ẩn không
