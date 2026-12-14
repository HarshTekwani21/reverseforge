"""Thin compatibility shim — real CLI lives in reverse_forge/cli.py.
Canonical usage: `pip install -e .` then `reverseforge demo`, or `python -m reverse_forge demo`.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reverse_forge.cli import main

if __name__ == "__main__":
    main()
