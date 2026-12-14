"""Analyze any file: parse headers + entropy + strings."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reverse_forge.entropy_strings import shannon_entropy, strings_with_offsets
from reverse_forge.pe_elf import parse_file

target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__)
data = target.read_bytes()
print(parse_file(data))
print(f"entropy={shannon_entropy(data):.4f} bits/byte, strings={len(strings_with_offsets(data))}")
