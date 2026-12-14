"""Run the demo via the package CLI (equivalent to: python -m reverse_forge demo)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reverse_forge.cli import main

if __name__ == "__main__":
    sys.argv = [sys.argv[0], "demo"]
    main()
