"""Smoke tests for ReverseForge.

Runnable both ways:
    python -m pytest tests -q
    python tests/test_smoke.py
"""

from __future__ import annotations

import random
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reverse_forge.entropy_strings import extract_strings, shannon_entropy
from reverse_forge.pe_elf import (
    PE_FIXTURE_TIMESTAMP,
    make_elf_fixture,
    make_pe_fixture,
    parse_binary,
)
from reverse_forge.pyc_inspect import (
    SAMPLE_SOURCE,
    all_constants,
    disassemble_code,
    inspect_source,
    load_code_from_pyc,
    make_pyc_blob,
)
from reverse_forge.vm_crackme import (
    OP_ADD,
    OP_CHECK_EQ,
    OP_HALT_SUCCESS,
    OP_JUMP,
    OP_LOAD_CONST,
    disassemble,
    generate_crackme,
    run_vm,
    solve_vm,
)


class TestPEFixture(unittest.TestCase):
    def test_pe_fixture_parse(self):
        info = parse_binary(make_pe_fixture())
        self.assertEqual(info.fmt, "PE")
        self.assertTrue(info.is_64_bit)
        self.assertEqual(info.machine_code, 0x8664)
        self.assertIn("AMD64", info.machine)
        self.assertEqual(info.entry_point, 0x1000)
        self.assertEqual(info.image_base, 0x140000000)
        self.assertEqual(info.timestamp, PE_FIXTURE_TIMESTAMP)
        self.assertIsNotNone(info.timestamp_iso)
        self.assertEqual([s.name for s in info.sections], [".text", ".rdata"])

    def test_unknown_format_is_reported_not_raised(self):
        info = parse_binary(b"just some text, definitely not a binary")
        self.assertEqual(info.fmt, "Unknown")


class TestELFFixture(unittest.TestCase):
    def test_elf_fixture_parse(self):
        info = parse_binary(make_elf_fixture())
        self.assertEqual(info.fmt, "ELF")
        self.assertTrue(info.is_64_bit)
        self.assertEqual(info.machine_code, 0x3E)
        self.assertIn("X86_64", info.machine)
        self.assertEqual(info.entry_point, 0x401000)
        self.assertIsNone(info.timestamp)  # ELF headers carry no timestamp
        names = [s.name for s in info.sections]
        self.assertIn(".text", names)
        self.assertIn(".shstrtab", names)
        self.assertTrue(any(seg.type_name == "PT_LOAD" for seg in info.segments))


class TestEntropyAndStrings(unittest.TestCase):
    def test_entropy_random_vs_repeated(self):
        repeated = shannon_entropy(b"\x00" * 4096)
        random_bytes = random.Random(1234).randbytes(8192)
        random_entropy = shannon_entropy(random_bytes)
        self.assertEqual(repeated, 0.0)
        self.assertGreater(random_entropy, 7.0)
        self.assertGreater(random_entropy, repeated)
        self.assertEqual(shannon_entropy(b""), 0.0)

    def test_strings_extraction_ascii_and_utf16le(self):
        # Separator bytes keep the ASCII and UTF-16LE runs from merging
        # into a single (shifted) UTF-16LE match at the boundary.
        data = (
            b"\x01\x02prefix\x00HelloReverseForge\x00\xff\xff"
            + "WideSecret42".encode("utf-16le")
            + b"\x00\x00tail-between\x00"
        )
        found = extract_strings(data, min_len=4)
        self.assertIn("HelloReverseForge", found)
        self.assertIn("WideSecret42", found)


class TestCrackme(unittest.TestCase):
    def test_generate_and_solve_for_three_seeds(self):
        for seed in (1, 42, 2026):
            with self.subTest(seed=seed):
                generated = generate_crackme(seed=seed)
                self.assertTrue(generated.flag.startswith("FLAG{"))
                self.assertEqual(solve_vm(generated.data), generated.flag)

                accepted = run_vm(generated.data, generated.flag)
                self.assertTrue(accepted.success, accepted.message)

                rejected = run_vm(generated.data, "FLAG{000000000000}")
                self.assertFalse(rejected.success)

    def test_disassembly_shows_expected_opcodes(self):
        generated = generate_crackme(seed=7)
        instructions = disassemble(generated.data)
        names = [instr.name for instr in instructions]
        self.assertIn("LOAD_CONST", names)
        self.assertIn("CHECK_EQ", names)
        self.assertIn("JUMP", names)
        self.assertIn("STORE", names)
        self.assertEqual(names[0], "LOAD_CONST")

    def test_vm_add_and_jump_hand_program(self):
        # LOAD_CONST 40; LOAD_CONST 2; ADD; LOAD_CONST 42; CHECK_EQ;
        # JUMP <halt_success>; HALT_FAIL; HALT_SUCCESS
        code = b"".join(
            [
                bytes([OP_LOAD_CONST, 40]),
                bytes([OP_LOAD_CONST, 2]),
                bytes([OP_ADD]),
                bytes([OP_LOAD_CONST, 42]),
                bytes([OP_CHECK_EQ]),
                bytes([OP_JUMP]) + struct.pack("<H", 12),
                bytes([0x0B]),  # HALT_FAIL at offset 11
                bytes([OP_HALT_SUCCESS]),  # offset 12
            ]
        )
        result = run_vm(code, b"")
        self.assertTrue(result.success, result.message)


class TestPycInspect(unittest.TestCase):
    def test_pyc_disassembly_contains_expected_const(self):
        inspection = inspect_source(SAMPLE_SOURCE)
        self.assertIn("ReverseForgeSample727", inspection.disassembly)
        consts = all_constants(load_code_from_pyc(make_pyc_blob()))
        self.assertIn("ReverseForgeSample727", consts)
        self.assertIn(12648430, consts)  # 0xC0FFEE
        self.assertIn("check_marker", inspection.summary.names + [
            c.co_name for c in consts if hasattr(c, "co_name")
        ])

    def test_disassemble_code_directly(self):
        code = compile(SAMPLE_SOURCE, "<test>", "exec")
        text = disassemble_code(code)
        self.assertIn("ReverseForgeSample727", text)

    def test_bad_magic_rejected(self):
        with self.assertRaises(ValueError):
            load_code_from_pyc(b"NOPE" + b"\x00" * 32)


if __name__ == "__main__":
    unittest.main(verbosity=2)
