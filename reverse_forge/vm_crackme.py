"""A tiny stack-based bytecode VM and a flag-checking "crackme" for it.

The VM is the whole reversing target.  The generator encodes a random
flag (seedable) as a program that checks each input byte.  The solver
recovers the flag by *static* analysis alone: it disassembles the
bytecode and runs a small abstract interpretation (constant propagation)
over the instruction stream.  It never guesses candidates against the
checker -- it reads the expected values straight out of the logic.

File format (``.vm``)::

    offset  size  field
    0       4     magic b"RVVM"
    4       1     version (= 1)
    5       1     reserved (= 0)
    6       2     code length, little-endian uint16
    8       ..    code bytes (jump targets are offsets into this region)

Generated program shape::

    LOAD_CONST (key ^ mask)   ; key is stored only in encoded form
    LOAD_CONST mask
    XOR                       ; stack: key
    STORE 0                   ; slot 0 = key
    per character i of the flag:
        LOAD_INPUT i          ; candidate[i]
        LOAD_SLOT 0           ; key
        XOR
        LOAD_CONST i          ; position-dependent tweak
        XOR
        LOAD_CONST flag[i] ^ key ^ i
        CHECK_EQ              ; fail unless equal
    JUMP success
    HALT_FAIL
    success: HALT_SUCCESS
"""

from __future__ import annotations

import random
import string
import struct
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"RVVM"
VERSION = 1
_HEADER = struct.Struct("<4sBBH")
MAX_STEPS = 10_000
NUM_SLOTS = 16

# Opcodes -------------------------------------------------------------------
OP_LOAD_CONST = 0x01
OP_LOAD_INPUT = 0x02
OP_XOR = 0x03
OP_ADD = 0x04
OP_CHECK_EQ = 0x05
OP_JUMP = 0x06
OP_JUMP_IF_FALSE = 0x07
OP_STORE = 0x08
OP_LOAD_SLOT = 0x09
OP_HALT_SUCCESS = 0x0A
OP_HALT_FAIL = 0x0B

OPCODE_NAMES = {
    OP_LOAD_CONST: "LOAD_CONST",
    OP_LOAD_INPUT: "LOAD_INPUT",
    OP_XOR: "XOR",
    OP_ADD: "ADD",
    OP_CHECK_EQ: "CHECK_EQ",
    OP_JUMP: "JUMP",
    OP_JUMP_IF_FALSE: "JUMP_IF_FALSE",
    OP_STORE: "STORE",
    OP_LOAD_SLOT: "LOAD_SLOT",
    OP_HALT_SUCCESS: "HALT_SUCCESS",
    OP_HALT_FAIL: "HALT_FAIL",
}
_OPERAND_SIZES = {  # bytes after the opcode byte
    OP_LOAD_CONST: 1,
    OP_LOAD_INPUT: 1,
    OP_XOR: 0,
    OP_ADD: 0,
    OP_CHECK_EQ: 0,
    OP_JUMP: 2,
    OP_JUMP_IF_FALSE: 2,
    OP_STORE: 1,
    OP_LOAD_SLOT: 1,
    OP_HALT_SUCCESS: 0,
    OP_HALT_FAIL: 0,
}
_U16_OPERANDS = {OP_JUMP, OP_JUMP_IF_FALSE}


class VMError(ValueError):
    """Raised for malformed bytecode or a runaway program."""


@dataclass
class Instruction:
    offset: int  # offset within the code region (after the 8-byte header)
    opcode: int
    name: str
    operand: int | None
    raw: bytes

    def format(self) -> str:
        operand = "" if self.operand is None else f" {self.operand}"
        if self.name in ("JUMP", "JUMP_IF_FALSE") and self.operand is not None:
            operand = f" {self.operand:#06x}"
        return f"{self.offset:04x}:  {self.name:<14}{operand:<8} ; {self.raw.hex()}"


@dataclass
class VMResult:
    success: bool
    steps: int
    message: str


@dataclass
class GeneratedCrackme:
    flag: str
    key: int
    mask: int
    data: bytes  # complete .vm file bytes (header + code)


# ---------------------------------------------------------------------------
# Encoding / decoding helpers
# ---------------------------------------------------------------------------


def _split_header(data: bytes) -> bytes:
    """Return just the code region of a .vm blob (or raw code)."""
    if data[:4] == MAGIC:
        if len(data) < _HEADER.size:
            raise VMError("truncated RVVM header")
        magic, version, _reserved, code_len = _HEADER.unpack_from(data, 0)
        if magic != MAGIC or version != VERSION:
            raise VMError(f"unsupported RVVM header: {magic!r} v{version}")
        code = data[_HEADER.size :]
        if code_len != len(code):
            raise VMError(
                f"RVVM code length mismatch: header says {code_len}, "
                f"file holds {len(code)}"
            )
        return code
    return data  # bare code, convenient for hand-written test programs


def disassemble(data: bytes) -> list[Instruction]:
    """Decode *data* (a full .vm file or bare code) into instructions."""
    code = _split_header(data)
    instructions: list[Instruction] = []
    ip = 0
    while ip < len(code):
        opcode = code[ip]
        name = OPCODE_NAMES.get(opcode)
        if name is None:
            raise VMError(f"unknown opcode {opcode:#04x} at code offset {ip:#x}")
        size = _OPERAND_SIZES[opcode]
        if ip + 1 + size > len(code):
            raise VMError(f"truncated operand for {name} at code offset {ip:#x}")
        raw = code[ip : ip + 1 + size]
        if size == 0:
            operand = None
        elif opcode in _U16_OPERANDS:
            (operand,) = struct.unpack_from("<H", raw, 1)
        else:
            operand = raw[1]
        instructions.append(Instruction(ip, opcode, name, operand, raw))
        ip += 1 + size
    return instructions


def format_disassembly(data: bytes) -> str:
    """Disassemble *data* into aligned text lines."""
    return "\n".join(instr.format() for instr in disassemble(data))


# ---------------------------------------------------------------------------
# The VM itself (used to *verify* a recovered candidate, not to find it)
# ---------------------------------------------------------------------------


def run_vm(data: bytes, candidate: str | bytes) -> VMResult:
    """Execute a .vm program against *candidate* input bytes."""
    if isinstance(candidate, str):
        candidate = candidate.encode("ascii")
    code = _split_header(data)
    stack: list[int] = []
    slots = [0] * NUM_SLOTS
    ip = 0
    steps = 0

    def pop() -> int:
        if not stack:
            raise VMError("stack underflow")
        return stack.pop()

    while True:
        if steps > MAX_STEPS:
            raise VMError(f"step limit ({MAX_STEPS}) exceeded -- infinite loop?")
        if not 0 <= ip < len(code):
            raise VMError(f"instruction pointer out of bounds: {ip}")
        steps += 1
        opcode = code[ip]
        name = OPCODE_NAMES.get(opcode, f"OP_{opcode:#x}")
        size = _OPERAND_SIZES.get(opcode)
        if size is None:
            raise VMError(f"unknown opcode {opcode:#04x} at {ip:#x}")
        if ip + 1 + size > len(code):
            raise VMError(f"truncated operand at {ip:#x}")
        operand_bytes = code[ip + 1 : ip + 1 + size]
        next_ip = ip + 1 + size

        if opcode == OP_LOAD_CONST:
            stack.append(operand_bytes[0])
        elif opcode == OP_LOAD_INPUT:
            index = operand_bytes[0]
            stack.append(candidate[index] if index < len(candidate) else 0)
        elif opcode == OP_XOR:
            b, a = pop(), pop()
            stack.append((a ^ b) & 0xFF)
        elif opcode == OP_ADD:
            b, a = pop(), pop()
            stack.append((a + b) & 0xFF)
        elif opcode == OP_CHECK_EQ:
            b, a = pop(), pop()
            if a != b:
                return VMResult(False, steps, f"CHECK_EQ failed at {ip:#x}: {a:#x} != {b:#x}")
        elif opcode == OP_JUMP:
            (next_ip,) = struct.unpack_from("<H", operand_bytes)
        elif opcode == OP_JUMP_IF_FALSE:
            (target,) = struct.unpack_from("<H", operand_bytes)
            if pop() == 0:
                next_ip = target
        elif opcode == OP_STORE:
            slot = operand_bytes[0]
            if slot >= NUM_SLOTS:
                raise VMError(f"slot {slot} out of range (0..{NUM_SLOTS - 1})")
            slots[slot] = pop()
        elif opcode == OP_LOAD_SLOT:
            slot = operand_bytes[0]
            if slot >= NUM_SLOTS:
                raise VMError(f"slot {slot} out of range (0..{NUM_SLOTS - 1})")
            stack.append(slots[slot])
        elif opcode == OP_HALT_SUCCESS:
            return VMResult(True, steps, "HALT_SUCCESS")
        elif opcode == OP_HALT_FAIL:
            return VMResult(False, steps, "HALT_FAIL")
        else:  # pragma: no cover - guarded above
            raise VMError(f"unhandled opcode {name}")
        ip = next_ip


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------


def generate_flag(rng: random.Random) -> str:
    """Return a flag of the form ``FLAG{<12 lowercase hex chars>}``."""
    alphabet = string.digits + "abcdef"
    inner = "".join(rng.choice(alphabet) for _ in range(12))
    return f"FLAG{{{inner}}}"


def encode_flag_program(flag: str, key: int, mask: int) -> bytes:
    """Encode *flag* as a complete .vm file (see module docstring)."""
    raw = flag.encode("ascii")
    if len(raw) >= 256:
        raise ValueError("flag too long for one-byte LOAD_INPUT indices")
    for value, label in ((key, "key"), (mask, "mask")):
        if not 0 <= value <= 255:
            raise ValueError(f"{label} must be a byte (0..255)")

    code = bytearray()

    def emit(opcode: int, operand: int | None = None) -> None:
        code.append(opcode)
        if opcode in _U16_OPERANDS:
            code.extend(struct.pack("<H", operand or 0))
        elif operand is not None:
            code.append(operand)

    # Prologue: slot 0 := (key ^ mask) ^ mask = key, key never stored raw.
    emit(OP_LOAD_CONST, (key ^ mask) & 0xFF)
    emit(OP_LOAD_CONST, mask)
    emit(OP_XOR)
    emit(OP_STORE, 0)

    for i, ch in enumerate(raw):
        emit(OP_LOAD_INPUT, i)
        emit(OP_LOAD_SLOT, 0)
        emit(OP_XOR)
        emit(OP_LOAD_CONST, i)
        emit(OP_XOR)
        emit(OP_LOAD_CONST, (ch ^ key ^ i) & 0xFF)
        emit(OP_CHECK_EQ)

    # Jump over an (unreachable, but illustrative) HALT_FAIL to success.
    jump_at = len(code)
    emit(OP_JUMP, 0)  # patched below
    emit(OP_HALT_FAIL)
    success_at = len(code)
    emit(OP_HALT_SUCCESS)
    struct.pack_into("<H", code, jump_at + 1, success_at)

    return _HEADER.pack(MAGIC, VERSION, 0, len(code)) + bytes(code)


def generate_crackme(seed: int | None = None, flag: str | None = None) -> GeneratedCrackme:
    """Generate a crackme.  A fixed *seed* makes flag/key/mask reproducible."""
    rng = random.Random(seed) if seed is not None else random.Random()
    if flag is None:
        flag = generate_flag(rng)
    key = rng.randrange(256)
    mask = rng.randrange(256)
    return GeneratedCrackme(
        flag=flag, key=key, mask=mask, data=encode_flag_program(flag, key, mask)
    )


def write_crackme(path: str | Path, seed: int | None = 42) -> GeneratedCrackme:
    """Generate a crackme and write it to *path* (parent dirs created)."""
    generated = generate_crackme(seed=seed)
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(generated.data)
    return generated


# ---------------------------------------------------------------------------
# Static solver: abstract interpretation / constant propagation
# ---------------------------------------------------------------------------


@dataclass
class _AbsValue:
    """A stack value tracked without any concrete input.

    ``const``   -- a fully known byte.
    ``input``   -- ``candidate[index]`` transformed by one reversible op:
                   ``mode="xor"`` -> value is ``input ^ mask``;
                   ``mode="add"`` -> value is ``(input + mask) & 0xFF``.
    ``unknown`` -- anything else (mixed transforms we do not model).
    """

    kind: str
    value: int = 0
    index: int = -1
    mode: str = "xor"
    mask: int = 0


def _const(value: int) -> _AbsValue:
    return _AbsValue("const", value & 0xFF)


def _combine(opcode: int, a: _AbsValue, b: _AbsValue) -> _AbsValue:
    """Fold ``a OP b`` in the abstract domain."""
    if a.kind == "const" and b.kind == "const":
        if opcode == OP_XOR:
            return _const(a.value ^ b.value)
        return _const(a.value + b.value)
    # input <op> const  (either order for XOR; ADD is commutative too)
    inp, other = (a, b) if a.kind == "input" else (b, a)
    if inp.kind != "input" or other.kind != "const":
        return _AbsValue("unknown")
    if opcode == OP_XOR and inp.mode == "xor":
        return _AbsValue("input", index=inp.index, mode="xor", mask=inp.mask ^ other.value)
    if opcode == OP_ADD and inp.mode == "add":
        return _AbsValue(
            "input", index=inp.index, mode="add", mask=(inp.mask + other.value) & 0xFF
        )
    if opcode == OP_XOR and inp.mode == "add" and inp.mask == 0:
        return _AbsValue("input", index=inp.index, mode="xor", mask=other.value)
    if opcode == OP_ADD and inp.mode == "xor" and inp.mask == 0:
        return _AbsValue("input", index=inp.index, mode="add", mask=other.value)
    return _AbsValue("unknown")


def solve_vm(data: bytes) -> str:
    """Recover the flag from .vm bytes by static analysis only.

    The abstract interpreter propagates constants through ``LOAD_CONST`` /
    ``XOR`` / ``ADD`` / ``STORE`` / ``LOAD_SLOT`` (this is what unmasks the
    encoded key in slot 0).  At each ``CHECK_EQ`` one side is a known
    constant and the other is a tracked transform of a single input byte,
    so the original byte follows by inverting that transform.  The VM is
    never executed and no candidate is ever guessed.
    """
    instructions = disassemble(data)
    stack: list[_AbsValue] = []
    slots: list[_AbsValue] = [_const(0) for _ in range(NUM_SLOTS)]
    recovered: dict[int, int] = {}

    def pop() -> _AbsValue:
        if not stack:
            raise VMError("stack underflow during static analysis")
        return stack.pop()

    for instr in instructions:
        op = instr.opcode
        if op == OP_LOAD_CONST:
            stack.append(_const(instr.operand or 0))
        elif op == OP_LOAD_INPUT:
            stack.append(
                _AbsValue("input", index=instr.operand or 0, mode="xor", mask=0)
            )
        elif op in (OP_XOR, OP_ADD):
            b, a = pop(), pop()
            stack.append(_combine(op, a, b))
        elif op == OP_CHECK_EQ:
            b, a = pop(), pop()
            inp, other = (a, b) if a.kind == "input" else (b, a)
            if inp.kind != "input" or other.kind != "const":
                continue  # not an input-vs-constant check; nothing to recover
            if inp.mode == "xor":
                recovered[inp.index] = (other.value ^ inp.mask) & 0xFF
            elif inp.mode == "add":
                recovered[inp.index] = (other.value - inp.mask) & 0xFF
        elif op == OP_STORE:
            slot = instr.operand or 0
            if slot >= NUM_SLOTS:
                raise VMError(f"slot {slot} out of range during static analysis")
            slots[slot] = pop()
        elif op == OP_LOAD_SLOT:
            slot = instr.operand or 0
            if slot >= NUM_SLOTS:
                raise VMError(f"slot {slot} out of range during static analysis")
            value = slots[slot]
            stack.append(_AbsValue(value.kind, value.value, value.index, value.mode, value.mask))
        elif op == OP_JUMP_IF_FALSE:
            pop()
        elif op in (OP_JUMP, OP_HALT_SUCCESS, OP_HALT_FAIL):
            continue  # linear scan: control-flow targets do not hide checks here
        else:  # pragma: no cover - disassemble() already validates opcodes
            raise VMError(f"unhandled opcode {instr.name} in static analysis")

    if not recovered:
        raise VMError("no CHECK_EQ input patterns found; nothing to recover")
    length = max(recovered) + 1
    return bytes(recovered.get(i, ord("?")) for i in range(length)).decode(
        "ascii", errors="replace"
    )


def solve_crackme_file(path: str | Path) -> str:
    """Read a .vm file and recover its flag statically."""
    return solve_vm(Path(path).read_bytes())
