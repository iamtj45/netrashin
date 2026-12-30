"""Make every script run with this project's own Python (.venv), whichever 'python' started it.

Without this, typing 'python detector.py' in a terminal where .venv is not activated uses
the system Python, which lacks our libraries ("No module named 'lightgbm'"). Importing
this module first restarts the script with .venv/bin/python, keeping all its arguments.
"""

import os
import sys
from pathlib import Path

VENV = Path(__file__).resolve().parent / ".venv"
PYTHON = VENV / "bin" / "python"

if PYTHON.exists() and Path(sys.prefix).resolve() != VENV.resolve():
    os.execv(PYTHON, [str(PYTHON), *sys.orig_argv[1:]])
