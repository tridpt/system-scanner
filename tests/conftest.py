"""Cấu hình chung cho test suite.

Thêm project root vào sys.path để import được `config`, `scanners`, `utils`
giống như cách main.py làm khi chạy thật.
"""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
