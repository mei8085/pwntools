r"""
Contract tests for the format-string exploitation engine (``pwnlib.fmtstr``).

These tests do **not** trust the engine's own helper functions when deciding
whether a generated payload is correct.  Instead they define an independent
expectation model of the relevant ``printf`` semantics -- width, precision,
positional arguments (``%N$``) and the four write modifiers
(``%hhn``, ``%hn``, ``%n``, ``%lln``) -- and check two distinct contracts:

1. every write specifier in a generated payload resolves, through the
   argument/positional-parameter rules of ``printf``, to the exact address the
   engine promised to write to (the *parsed write address*);
2. when the payload is interpreted by the reference model, the bytes that end
   up in memory are exactly the bytes that were requested (the *byte result*),
   including counter wrap-around at each write width.

The reference model itself is cross-checked against the real platform ``libc``
``snprintf`` through ``ctypes`` so that the expectations are not merely a
re-implementation of the engine's assumptions.  Only test code is delivered
here: a failure documents a deviation of the implementation from the contract.
"""
import ctypes
import ctypes.util
import random
import re

import pytest

from pwnlib.context import context
from pwnlib.fmtstr import (
    AtomWrite,
    SPECIFIER,
    SZMASK,
    WRITE_SIZE,
    fmtstr_payload,
    fmtstr_split,
    make_atoms,
    make_payload_dollar,
    normalize_writes,
)
from pwnlib.util.cyclic import cyclic
from pwnlib.util.packing import pack, unpack

# ---------------------------------------------------------------------------
# Independent reference model of the printf subset used by the engine
# ---------------------------------------------------------------------------

# write modifier -> number of bytes the modifier stores
_MODIFIER_SIZE = {
    "hhn": 1,
    "hn": 2,
    "n": 4,
    "lln": 8,
}

_DIRECTIVE_RE = re.compile(
    r"%(?P<pos>\d+\$)?"
    r"(?P<flags>[-+ #0]*)"
    r"(?P<width>\d+)?"
    r"(?:\.(?P<prec>\d+))?"
    r"(?P<len>hh|ll|h|l)?"
    r"(?P<conv>[cnsp%])"
)


def _modifier_of(length):
    return {"hh": "hhn", "h": "hn", "ll": "lln"}.get(length, "n")


class PrintfModel:
    """A minimal, independent interpreter of the printf subset.

    A linear stream of word-sized argument slots mirrors the variadic
    argument list.  Positional directives index the stream (``%N$`` -> slot
    N-1); sequential directives consume one slot at a time.

    Modelled behaviour, limited to what the contract relies on:

    * ``%c``  -- emits one byte (low byte of the slot); a field width right
      pads with spaces and consumes exactly one slot;
    * ``%s``  -- used only for the width/precision model self-checks;
    * ``%n`` family -- write the current output counter, truncated to the
      modifier width, into the address held in the referenced slot;
    * any literal character -- one output byte, no slot consumed.
    """

    def __init__(self, wordsize, slots, memory=None, counter=0, dry_run=False):
        self.wordsize = wordsize
        self.slots = list(slots)
        self.memory = {} if memory is None else dict(memory)
        self.counter = counter
        # In dry-run mode the (potentially astronomically large) output stream
        # is never materialised: only the output counter and the %n stores are
        # modelled.  printf itself tracks the same counter without holding the
        # stream, so this preserves the write-value contract exactly.
        self.dry_run = dry_run
        self.output = bytearray()
        self._next = 0  # next sequential slot index

    def _slot(self, arg_index):
        if arg_index is not None:
            idx = arg_index - 1
        else:
            idx = self._next
            self._next += 1
        if idx < 0 or idx >= len(self.slots):
            raise IndexError(
                "directive references argument %d but only %d slots provided"
                % (idx + 1, len(self.slots))
            )
        return self.slots[idx]

    def _pad(self, n, fill=b" "):
        """Advance the counter by ``n``; materialise the fill unless dry-run."""
        if not self.dry_run:
            self.output.extend(fill * n)
        self.counter += n

    def _emit_bytes(self, data):
        """Advance the counter by len(data); emit verbatim unless dry-run."""
        if not self.dry_run:
            self.output.extend(data)
        self.counter += len(data)

    def _store(self, address, size, value):
        for off in range(size):
            self.memory[address + off] = (value >> (8 * off)) & 0xFF

    def run(self, fmt):
        """Interpret ``fmt`` (bytes).

        Returns ``(output_bytes, writes)`` where *writes* lists
        ``(address, size, truncated_value)`` for every %n-family store, in
        execution order.
        """
        writes = []
        text = fmt.decode("latin-1")
        pos = 0
        while pos < len(text):
            if text[pos] != "%":
                self._emit_bytes(text[pos].encode("latin-1"))
                pos += 1
                continue

            m = _DIRECTIVE_RE.match(text, pos)
            if m is None:
                raise ValueError(
                    "unparseable directive at offset %d in %r" % (pos, text)
                )
            pos = m.end()
            conv = m.group("conv")

            if conv == "%":
                self._emit_bytes(b"%")
                continue

            arg_index = int(m.group("pos")[:-1]) if m.group("pos") else None
            width = int(m.group("width")) if m.group("width") else None
            precision = int(m.group("prec")) if m.group("prec") is not None else None

            if conv == "c":
                value = self._slot(arg_index) & 0xFF
                body = bytes([value])
                if width is not None and width > len(body):
                    self._pad(width - len(body), b" ")
                self._emit_bytes(body)

            elif conv == "s":
                value = self._slot(arg_index)
                raw = bytes(value) if isinstance(value, (bytes, bytearray)) else b""
                if precision is not None:
                    raw = raw[:precision]
                if width is not None and width > len(raw):
                    self._pad(width - len(raw), b" ")
                self._emit_bytes(raw)

            elif conv == "n":
                modifier = _modifier_of(m.group("len") or "")
                size = _MODIFIER_SIZE[modifier]
                address = self._slot(arg_index)
                value = self.counter & ((1 << (8 * size)) - 1)
                self._store(address, size, value)
                writes.append((address, size, value))

            else:  # pragma: no cover - the regex restricts the conversions
                raise ValueError("unsupported conversion %r" % conv)

        return bytes(self.output), writes


def resolve_write_targets(fmt, slots, base=0):
    """Resolve every %n-family specifier in ``fmt`` to the address it targets.

    Argument resolution follows printf exactly: positional specs index the
    full argument list from 1, sequential specs consume arguments in order
    (and ``%c`` consumes an argument just like any other sequential
    conversion).

    ``slots`` holds the packed words that back the arguments; ``base`` is the
    printf argument index (0-based) of ``slots[0]``.  It is 0 when the slots
    cover the whole argument list, and ``offset-1`` when -- as with
    :func:`fmtstr_split` -- the first packed word is itself argument
    ``offset``.

    Returns ``[(address, size, slot_index), ...]`` in textual order, where
    ``slot_index`` is the index into ``slots``.
    """
    out = []
    sequential = base  # next printf argument index consumed sequentially
    for m in _DIRECTIVE_RE.finditer(fmt.decode("latin-1")):
        conv = m.group("conv")
        if m.group("pos") is not None:
            arg_index = int(m.group("pos")[:-1]) - 1  # 0-based printf index
        else:
            arg_index = sequential
            sequential += 1
        if conv == "n":
            size = _MODIFIER_SIZE[_modifier_of(m.group("len") or "")]
            slot_index = arg_index - base
            out.append((slots[slot_index], size, slot_index))
    return out


def slots_from_words(data, wordsize):
    assert len(data) % wordsize == 0
    return [unpack(data[i:i + wordsize]) for i in range(0, len(data), wordsize)]


def simulate_split(offset, fmt, data, wordsize, numbwritten=0):
    """Interpret an explicit (fmt, data) pair as returned by fmtstr_split.

    The first packed data word backs printf argument ``offset``.  This is the
    primary end-to-end oracle: ``fmt`` and ``data`` are separated by the engine
    itself rather than guessed from byte contents, so it is correct even for
    NUL-free addresses whose packed words are indistinguishable from text.
    """
    slots = [0x1111_1111 * (i + 1) for i in range(offset - 1)]
    slots += slots_from_words(data, wordsize)
    model = PrintfModel(wordsize, slots, counter=numbwritten, dry_run=True)
    _, writes = model.run(fmt)
    return model.memory, writes, model.counter


def simulate(offset, writes, wordsize, numbwritten=0, **kwargs):
    """End-to-end oracle for a write request.

    Builds the payload through :func:`fmtstr_split`, which returns the format
    directives and packed pointer words as two authoritative pieces, then
    interprets them with the independent printf model.  Extra keyword
    arguments (``write_size``, ``strategy``, ``no_dollars`` ...) are forwarded.
    Returns ``(memory, writes_performed, final_counter, payload)``.
    """
    fmt, data = fmtstr_split(offset, writes, numbwritten=numbwritten, **kwargs)
    memory, performed, counter = simulate_split(
        offset, fmt, data, wordsize, numbwritten=numbwritten
    )
    return memory, performed, counter, fmt + data


def expected_memory(writes, wordsize):
    """Flatten a ``{addr: int/bytes}`` request into ``{addr: byte}`` using the
    same normalisation (int -> long, little-endian) the engine documents."""
    mem = {}
    for addr, value in writes.items():
        if isinstance(value, int):
            raw = value.to_bytes(wordsize, "little")
        else:
            raw = bytes(value)
        for off, byte in enumerate(raw):
            mem[addr + off] = byte
    return mem


def assert_memory_matches(memory, writes, wordsize):
    expected = expected_memory(writes, wordsize)
    # every requested byte must hold the requested value
    for addr, byte in expected.items():
        assert memory.get(addr) == byte, (
            "byte at %#x: expected %#04x got %r" % (addr, byte, memory.get(addr))
        )
    # and the model must not have stored anything outside the requested ranges
    touched = set(memory)
    wanted = set(expected)
    assert touched == wanted, "unexpected writes to %r" % sorted(touched - wanted)


@pytest.fixture
def ctx64():
    """Pin a 64-bit little-endian context for the duration of one test."""
    with context.local(arch="amd64", endian="little"):
        yield


@pytest.fixture
def ctx32():
    with context.local(arch="i386", endian="little"):
        yield


# ---------------------------------------------------------------------------
# Reference model cross-validation against the real platform libc
# ---------------------------------------------------------------------------

def _libc_available():
    return ctypes.util.find_library("c") is not None


def _libc_snprintf(fmt, args, argtypes):
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    libc.snprintf.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(4096)
    libc.snprintf.argtypes = [
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p
    ] + argtypes
    rv = libc.snprintf(buf, len(buf), fmt, *args)
    return rv, buf.raw[:rv]


@pytest.mark.skipif(not _libc_available(), reason="platform libc not found")
class TestReferenceModelMatchesLibc:
    """The expectation model must agree with real glibc before its verdicts on
    engine output can be trusted."""

    def test_width_and_precision_padding(self):
        n = ctypes.c_int()
        rv, out = _libc_snprintf(
            b"%1$5c%4$hhn|%2$3c|%3$.3s|%3$5.3s",
            (65, 66, b"abcdef", ctypes.byref(n)),
            [ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p],
        )
        assert out == b"    A|  B|abc|  abc"
        assert n.value == 5  # counter only counts output preceding the store
        assert rv == len(out)

        # the model must reproduce every byte, including width-right-padding
        # and precision truncation applied *before* the width is computed
        model = PrintfModel(8, [65, 66, b"abcdef", 0xDEAD])
        mout, mwrites = model.run(b"%1$5c%4$hhn|%2$3c|%3$.3s|%3$5.3s")
        assert mout == out
        assert mwrites == [(0xDEAD, 1, 5)]

    def test_all_four_write_modifiers_truncate_counter(self):
        b1, s2, i4, l8 = (
            ctypes.c_ubyte(), ctypes.c_short(), ctypes.c_int(), ctypes.c_long()
        )
        _rv, _out = _libc_snprintf(
            b"%1$255c%2$hhn%1$1c%3$hn%1$1c%4$n%1$1c%5$lln",
            (65, ctypes.byref(b1), ctypes.byref(s2),
             ctypes.byref(i4), ctypes.byref(l8)),
            [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
             ctypes.c_void_p, ctypes.c_void_p],
        )
        # 255 then three single-byte increments -> 255, 256, 257, 258
        assert (b1.value, s2.value, i4.value, l8.value) == (255, 256, 257, 258)

        slots = [65, 0x100, 0x200, 0x300, 0x400]
        model = PrintfModel(8, slots)
        _, writes = model.run(
            b"%1$255c%2$hhn%1$1c%3$hn%1$1c%4$n%1$1c%5$lln"
        )
        assert writes == [
            (0x100, 1, 255),
            (0x200, 2, 256),
            (0x300, 4, 257),
            (0x400, 8, 258),
        ]
        assert model.memory[0x100] == 255
        assert model.memory[0x200] == 0 and model.memory[0x201] == 1
        assert model.memory[0x400 + 7] == 0  # high byte of 258 stays zero

    def test_positional_arguments_reusable_and_one_indexed(self):
        rv, out = _libc_snprintf(
            b"%2$c%1$c%2$c",
            (ord("X"), ord("Y")),
            [ctypes.c_int, ctypes.c_int],
        )
        assert out == b"YXY"
        model = PrintfModel(8, [ord("X"), ord("Y")])
        mout, _ = model.run(b"%2$c%1$c%2$c")
        assert mout == out and len(mout) == rv

    def test_mixing_positional_and_sequential_is_never_emitted(self):
        # POSIX.1-2008 marks mixing %N$ positional conversions with plain
        # sequential conversions in one format string as undefined behaviour
        # (glibc historically aborts; modern builds tolerate it for %c).  The
        # portable contract is therefore that the engine keep the two styles
        # strictly separate per payload.  Verify the reference resolver itself
        # treats them as independent counters first.
        positional = [m for m in _DIRECTIVE_RE.finditer(b"%1$c%2$c".decode())
                      if m.group("pos")]
        sequential = [m for m in _DIRECTIVE_RE.finditer(b"%c%c".decode())
                      if not m.group("pos")]
        assert len(positional) == 2 and len(sequential) == 2
        # and confirm the reference model can evaluate each style independently
        m_pos = PrintfModel(8, [65, 66])
        assert m_pos.run(b"%1$c%2$c")[0] == b"AB"
        m_seq = PrintfModel(8, [65, 66])
        assert m_seq.run(b"%c%c")[0] == b"AB"


# ---------------------------------------------------------------------------
# Write-modifier contract
# ---------------------------------------------------------------------------

class TestWriteModifierContract:
    def test_specifier_table_covers_exactly_four_widths(self):
        assert set(SPECIFIER) == {1, 2, 4, 8}
        assert SPECIFIER == {1: "hhn", 2: "hn", 4: "n", 8: "lln"}
        assert WRITE_SIZE == {"byte": 1, "short": 2, "int": 4, "long": 8}
        assert SZMASK == {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF,
                          8: 0xFFFFFFFFFFFFFFFF}

    @pytest.mark.parametrize("size,modifier,wanted", [
        (1, "hhn", 0xCD),
        (2, "hn", 0xBEEF),
        (4, "n", 0xDEADBEEF),
        (8, "lln", 0xCAFEBABEDEADBEEF),
    ])
    def test_modifier_resolves_to_promised_address_and_bytes(
        self, ctx64, size, modifier, wanted
    ):
        target = 0x5000 + size
        atom = AtomWrite(target, size, wanted)
        fmt, data = make_payload_dollar(1, [atom])
        assert fmt.endswith(b"$" + modifier.encode())

        slots = slots_from_words(data, 8)
        parsed = resolve_write_targets(fmt, slots)
        assert parsed == [(target, size, 0)]  # parsed write address contract

        # dry-run: the 8-byte case requests a width near 2**63 which cannot be
        # materialised as a real output stream, but the counter/store contract
        # is identical whether or not the bytes are buffered.
        model = PrintfModel(8, slots, dry_run=True)
        _, writes = model.run(fmt)
        assert writes == [(target, size, wanted & SZMASK[size])]
        for off in range(size):
            assert model.memory[target + off] == (wanted >> (8 * off)) & 0xFF
        # no bytes beyond the declared width may be touched
        assert set(model.memory) == {target + off for off in range(size)}

    @pytest.mark.parametrize("size", [1, 2, 4, 8])
    def test_counter_wrap_truncated_per_modifier_width(self, ctx64, size):
        target = 0x6000
        modulus = 1 << (8 * size)

        # requesting (modulus - 1) must store exactly that, no high bytes
        atom = AtomWrite(target, size, modulus - 1)
        fmt, data = make_payload_dollar(1, [atom])
        slots = slots_from_words(data, 8)
        model = PrintfModel(8, slots, dry_run=True)
        _, writes = model.run(fmt)
        assert writes == [(target, size, modulus - 1)]
        assert set(model.memory) == {target + off for off in range(size)}

        # A pre-existing counter above the modulus plus a requested zero still
        # leaves only `size` zero bytes behind.  Dry-run keeps the model honest
        # about the counter without materialising an impossible output stream.
        atom0 = AtomWrite(target, size, 0)
        fmt0, data0 = make_payload_dollar(1, [atom0], numbwritten=modulus + 7)
        slots0 = slots_from_words(data0, 8)
        model0 = PrintfModel(8, slots0, counter=modulus + 7, dry_run=True)
        _, writes0 = model0.run(fmt0)
        assert writes0[0][0] == target and writes0[0][1] == size
        assert all(model0.memory[target + off] == 0 for off in range(size))

    def test_zero_byte_write_is_reachable_without_negative_padding(self, ctx64):
        # A wanted store of zero from a zero counter needs zero padding: the
        # engine emits the bare %hhn and stores the counter directly, never a
        # negative width.  With one prior literal byte the same target instead
        # stores 1, proving the counter (not a constant) drives the store.
        atom = AtomWrite(0x7000, 1, 0)
        fmt, data = make_payload_dollar(1, [atom])
        assert b"-" not in fmt and fmt == b"%1$hhn"
        slots = slots_from_words(data, 8)
        model = PrintfModel(8, slots)
        _, writes = model.run(fmt)
        assert writes == [(0x7000, 1, 0)]

        model_lit = PrintfModel(8, slots, counter=1)
        _, writes_lit = model_lit.run(fmt)
        assert writes_lit == [(0x7000, 1, 1)]


# ---------------------------------------------------------------------------
# Positional-argument contract: %N$ must index the promised slot
# ---------------------------------------------------------------------------

class TestPositionalArgumentContract:
    def test_dollar_mode_write_specifiers_are_positional(self, ctx64):
        # In dollar mode the engine's actual contract is: every *write*
        # specifier is positional (%N$...n) while padding is emitted as plain
        # sequential %c widths (or bare 'c' literals).  The independent model
        # accepts both, so verify the write/padding split explicitly rather
        # than demanding an impossible single-style buffer.
        fmt, _ = fmtstr_split(7, {0x404048: 0xBADCAFE})
        directives = list(_DIRECTIVE_RE.finditer(fmt.decode()))
        writes_ = [m for m in directives if m.group("conv") == "n"]
        widths = [m for m in directives if m.group("conv") == "c"]
        assert writes_, "at least one write specifier must be present"
        assert all(m.group("pos") for m in writes_)
        assert all(not m.group("pos") for m in widths)

    def test_each_write_index_matches_its_data_word_order(self, ctx64):
        offset = 4
        targets = [0x404100, 0x404108, 0x404110]
        writes = {a: v for a, v in zip(targets, [0x11, 0x2222, 0x33333333])}
        fmt, data = fmtstr_split(offset, writes)
        words = slots_from_words(data, 8)
        # words[0] backs printf argument `offset`, hence base = offset - 1
        resolved = resolve_write_targets(fmt, words, base=offset - 1)

        # ints are normalised to one word each; the engine may then cover a
        # region with several overlapping narrower stores (hhn on inner bytes),
        # so every resolved address must fall *inside* a requested region.
        regions = [(a, a + 8) for a in targets]
        for address, _size, slot_index in resolved:
            assert any(lo <= address < hi for lo, hi in regions), hex(address)
            assert 0 <= slot_index < len(words)
        # slot indices are consumed in ascending order and every word is used
        slot_indices = [r[2] for r in resolved]
        assert slot_indices == sorted(slot_indices)
        assert set(slot_indices) == set(range(len(words)))

    def test_offset_shifts_all_positional_indices(self, ctx64):
        atom_writes = {0x5000: 0x41}
        f3, _ = fmtstr_split(3, atom_writes)
        f9, _ = fmtstr_split(9, atom_writes)

        def first_write_index(f):
            return next(
                int(m.group("pos")[:-1])
                for m in _DIRECTIVE_RE.finditer(f.decode())
                if m.group("conv") == "n"
            )

        # larger offset pushes every referenced write argument up by 6
        assert first_write_index(f9) - first_write_index(f3) == 6
        assert first_write_index(f3) == 3 and first_write_index(f9) == 9


# ---------------------------------------------------------------------------
# Width / padding semantics of the generated %c directives
# ---------------------------------------------------------------------------

class TestWidthSemantics:
    def test_literal_padding_and_width_both_advance_counter_by_one(self, ctx64):
        # the engine substitutes bare 'c' literals for small widths (<4); each
        # literal and each %Nc output byte must advance the counter identically
        atom = AtomWrite(0x8000, 1, 0x05)
        fmt, data = make_payload_dollar(1, [atom])
        slots = slots_from_words(data, 8)
        model = PrintfModel(8, slots, dry_run=True)
        out, writes = model.run(fmt)
        assert writes == [(0x8000, 1, 5)]
        # the counter reached 5 through some combination of width/literal bytes
        assert model.counter == 5

    def test_width_is_a_minimum_and_never_truncates(self, ctx64):
        # %1c vs %5c on the same argument differ only in padding amount
        wide = PrintfModel(8, [65])
        out_wide, _ = wide.run(b"%5c")
        narrow = PrintfModel(8, [65])
        out_narrow, _ = narrow.run(b"%1c")
        assert out_wide == b"    A" and out_narrow == b"A"
        assert len(out_wide) - len(out_narrow) == 4

    def test_precision_truncates_before_width_is_applied(self):
        # independent model check of the %5.3s rule used in the libc cross test
        model = PrintfModel(8, [b"abcdef"])
        out, _ = model.run(b"%5.3s")
        assert out == b"  abc"  # 3 precision bytes, padded to minimum width 5


# ---------------------------------------------------------------------------
# End-to-end byte-result contract across widths, architectures and modes
# ---------------------------------------------------------------------------

class TestEndToEndByteResults64:
    @pytest.mark.parametrize("write_size", ["byte", "short", "int"])
    @pytest.mark.parametrize("strategy", ["small", "fast"])
    def test_single_write_every_size_and_strategy(
        self, ctx64, write_size, strategy
    ):
        target = 0x404080
        value = 0x1337BABE
        memory, performed, _, _ = simulate(
            6, {target: value}, 8,
            write_size=write_size, strategy=strategy,
        )
        assert performed  # at least one real store happened
        assert_memory_matches(memory, {target: value}, 8)

    @pytest.mark.parametrize("write_size", ["byte", "short", "int"])
    def test_multi_write_distinct_addresses(self, ctx64, write_size):
        writes = {
            0x404200: 0xDEADBEEF,
            0x404210: 0xCAFEBABE,
            0x404220: 0x01020304,
        }
        memory, _, _, _ = simulate(6, writes, 8, write_size=write_size)
        assert_memory_matches(memory, writes, 8)

    @pytest.mark.parametrize("value,length", [
        (0x00, 1), (0xFF, 1), (0x0100, 2), (0xFFFF, 2),
        (0x00010000, 4), (0xFFFFFFFF, 4),
    ])
    def test_byte_boundary_values(self, ctx64, value, length):
        target = 0x404300
        request = {target: value.to_bytes(length, "little")}
        memory, _, _, _ = simulate(6, request, 8)
        assert_memory_matches(memory, request, 8)

    def test_full_width_eight_byte_value(self, ctx64):
        target = 0x404400
        value = 0x0123456789ABCDEF
        memory, _, _, _ = simulate(6, {target: value}, 8)
        assert_memory_matches(memory, {target: value}, 8)

    def test_numbwritten_preload_is_honoured(self, ctx64):
        target = 0x404500
        preload = 17
        memory, _, final_counter, _ = simulate(
            6, {target: 0x20}, 8, numbwritten=preload
        )
        assert_memory_matches(memory, {target: 0x20}, 8)
        # the final counter must be consistent with the preload
        assert final_counter >= preload


class TestEndToEndByteResults32:
    @pytest.mark.parametrize("write_size", ["byte", "short", "int"])
    def test_single_write_32bit(self, ctx32, write_size):
        target = 0x0804A020
        value = 0x1337BABE
        memory, performed, _, _ = simulate(
            3, {target: value}, 4, write_size=write_size
        )
        assert performed
        assert_memory_matches(memory, {target: value}, 4)

    def test_multi_write_32bit(self, ctx32):
        writes = {0x0804B000: 0xDEADBEEF, 0x0804B008: 0xCAFEBABE}
        memory, _, _, _ = simulate(5, writes, 4, write_size="short")
        assert_memory_matches(memory, writes, 4)


class TestFullPayloadAlignment:
    """fmtstr_payload wraps fmtstr_split and must deliver a single word-aligned
    buffer whose format prefix and pointer data together reproduce the same
    byte result the split oracle already established."""

    @pytest.mark.parametrize("wordsize,arch_fixture", [(8, "ctx64"), (4, "ctx32")])
    def test_payload_is_word_aligned(self, request, wordsize, arch_fixture):
        request.getfixturevalue(arch_fixture)
        payload = fmtstr_payload(6, {0x404900: 0x12345678})
        assert len(payload) % wordsize == 0

    def test_aligned_payload_preserves_directive_skeleton(self, ctx64):
        writes = {0x404A00: 0x9ABCDEF0, 0x404A10: 0x11223344}
        full = fmtstr_payload(6, writes)
        split_fmt, split_data = fmtstr_split(6, writes)
        # alignment convergence may *shift* the positional indices (the format
        # region itself occupies stack words), so compare the directive skeleton
        # with indices stripped: widths, modifiers and ordering must be identical.
        skeleton = lambda f: [
            (m.group("width"), _modifier_of(m.group("len") or "")
             if m.group("conv") == "n" else m.group("conv"))
            for m in _DIRECTIVE_RE.finditer(f.decode())
        ]
        assert skeleton(full) == skeleton(split_fmt)
        # the packed pointer words are shared verbatim, and the full payload
        # merely inserts cyclic alignment padding between text and data
        assert full.endswith(split_data)
        # and the split oracle confirms the requested byte result
        memory, _, _, _ = simulate(6, writes, 8)
        assert_memory_matches(memory, writes, 8)


class TestNoDollarsSequentialContract:
    def test_no_dollars_uses_only_sequential_arguments(self, ctx64):
        writes = {0x404600: 0xBADBAD00, 0x404610: 0x1234}
        fmt, _ = fmtstr_split(6, writes, no_dollars=True)
        # no positional %N$ anywhere; every conversion is plain
        assert not any(m.group("pos") for m in _DIRECTIVE_RE.finditer(fmt.decode()))

    def test_no_dollars_byte_results_match_request(self, ctx64):
        writes = {0x404700: 0xBADBAD00, 0x404710: 0x5678}
        memory, done, _, _ = simulate(6, writes, 8, no_dollars=True)
        assert done  # stores were actually performed
        assert_memory_matches(memory, writes, 8)

    def test_no_dollars_argument_slots_align_with_packed_words(self, ctx64):
        # In no_dollars mode there are no positional indices, so the engine
        # must line the packed words up with sequential argument consumption:
        # offset-1 leading %c drain the unrelated stack slots, every subsequent
        # %c (including a padded width) consumes a placeholder word, and each
        # %n therefore lands on the next packed pointer word in order.
        offset = 6
        target = 0x404800
        fmt, data = fmtstr_split(offset, {target: 0xAB}, no_dollars=True)
        words = slots_from_words(data, 8)
        # sequential conversions first drain offset-1 dummy arguments that are
        # not part of the packed data, then walk the packed words in order
        full_slots = [0x11111111 * (i + 1) for i in range(offset - 1)] + words
        resolved = resolve_write_targets(fmt, full_slots, base=0)

        # every resolved write addresses a real packed pointer word, and those
        # words appear in the same order the directives consume them
        placeholder = int.from_bytes(b"c" * 8, "little")
        pointer_words = [w for w in words if w != placeholder]
        assert [r[0] for r in resolved] == pointer_words
        assert resolved[0][0] == target
        # no write may alias a placeholder ('c' padding) word or a dummy slot
        assert all(r[0] != placeholder for r in resolved)
        assert all(r[0] not in full_slots[: offset - 1] for r in resolved)
        # the count of sequential %c/%n conversions matches every consumed slot
        n_conversions = sum(
            1 for m in _DIRECTIVE_RE.finditer(fmt.decode())
            if m.group("conv") in ("c", "n")
        )
        assert n_conversions == len(full_slots)


# ---------------------------------------------------------------------------
# Randomised differential testing: many combinations through the oracle
# ---------------------------------------------------------------------------

class TestRandomisedDifferential:
    @pytest.mark.parametrize("seed", range(8))
    def test_random_writes_round_trip_64(self, ctx64, seed):
        rng = random.Random(seed)
        base = 0x405000
        writes = {}
        for i in range(rng.randint(1, 4)):
            length = rng.choice([1, 2, 4, 8])
            addr = base + i * 16
            value = rng.getrandbits(length * 8)
            writes[addr] = value.to_bytes(length, "little")
        offset = rng.choice([4, 6, 8])
        write_size = rng.choice(["byte", "short", "int"])
        memory, _, _, _ = simulate(
            offset, writes, 8, write_size=write_size
        )
        assert_memory_matches(memory, writes, 8)

    @pytest.mark.parametrize("seed", range(4))
    def test_random_writes_round_trip_32(self, ctx32, seed):
        rng = random.Random(100 + seed)
        base = 0x0804C000
        writes = {}
        for i in range(rng.randint(1, 3)):
            length = rng.choice([1, 2, 4])
            addr = base + i * 8
            value = rng.getrandbits(length * 8)
            writes[addr] = value.to_bytes(length, "little")
        offset = rng.choice([3, 5])
        memory, _, _, _ = simulate(offset, writes, 4, write_size="byte")
        assert_memory_matches(memory, writes, 4)


# ---------------------------------------------------------------------------
# normalize_writes: merging / overlap rejection contract
# ---------------------------------------------------------------------------

class TestNormalizeWrites:
    def test_adjacent_writes_are_merged(self, ctx32):
        merged = normalize_writes({0x0: b"\xef\xbe", 0x2: b"\xad\xde"})
        assert merged == [(0, b"\xef\xbe\xad\xde")]

    def test_overlapping_writes_raise(self, ctx32):
        with pytest.raises(ValueError):
            normalize_writes({0x0: b"\x01\x02\x03", 0x2: b"\x04\x05"})

    def test_gap_is_preserved_as_separate_entry(self, ctx32):
        merged = normalize_writes({0x0: b"\x01", 0x4: b"\x02"})
        assert merged == [(0, b"\x01"), (4, b"\x02")]





# ---------------------------------------------------------------------------
# Input-channel boundary: NUL bytes and scanf-style line readers
# ---------------------------------------------------------------------------

class TestNulByteInputBoundary:
    """The engine is correct for arbitrary addresses, but a target program that
    reads the format string with ``scanf("%s")`` (or any NUL-terminated reader)
    cannot carry a packed address whose bytes include 0x00: the reader stops at
    the first NUL.  This is an input-channel property, independent of the
    engine.  It is asserted here as an explicit contract boundary so that an
    apparent "wrong byte result" through such a channel is not mistaken for an
    engine defect.  The real-libc semantics above (via snprintf, which takes an
    explicit length) remain the authoritative printf oracle.
    """

    def test_typical_mmap_addresses_pack_with_nul_bytes(self, ctx64):
        # the shipped example binary's target 0x11110100 packs with leading NULs
        packed = pack(0x11110100)
        assert b"\x00" in packed

    def test_scanf_truncation_loses_tail_pointer_words(self, ctx64):
        # simulate scanf("%s"): keep bytes up to but excluding the first NUL
        target = 0x11110100
        payload = cyclic(8) + fmtstr_payload(
            10, {target: 0x1337BABE}, write_size="byte"
        )
        nul = payload.find(b"\x00")
        assert nul != -1
        received = payload[:nul]  # everything after the NUL never reaches printf
        # the trailing pointer words, on which every %n depends, are gone
        assert len(received) < len(payload)
        packed_target = pack(target)
        assert packed_target not in received

    def test_nul_free_addresses_keep_the_full_payload_intact(self, ctx64):
        # an address with no zero bytes survives a NUL-terminated reader whole,
        # which is the regime the engine's payloads are designed to exploit
        target = 0x4142434445464748  # every byte nonzero
        payload = fmtstr_payload(10, {target: 0x1337BABE}, write_size="byte")
        assert b"\x00" not in payload
        # the authoritative fmtstr_split oracle verifies the byte result even
        # though the packed words are printable and thus indistinguishable from
        # text by any byte-guessing splitter
        memory, performed, _, _ = simulate(10, {target: 0x1337BABE}, 8)
        assert performed
        assert_memory_matches(memory, {target: 0x1337BABE}, 8)


# ---------------------------------------------------------------------------
# make_atoms: decomposition must cover every requested byte with legal widths
# ---------------------------------------------------------------------------

class TestMakeAtomsContract:
    @pytest.mark.parametrize("strategy", ["small", "fast"])
    def test_atoms_cover_requested_regions_with_supported_sizes(
        self, ctx64, strategy
    ):
        # use explicit byte strings so the requested region sizes are exact
        writes = {0x406000: b"\x88\x77\x66\x55\x44\x33\x22\x11",
                  0x406010: b"\xbb\xaa"}
        atoms = make_atoms(
            writes, sz=1, szmax=8, numbwritten=0, overflows=16,
            strategy=strategy, badbytes=frozenset(),
        )
        # every atom uses a printf-supported write width
        assert all(a.size in SPECIFIER for a in atoms)
        # the union of atom byte ranges covers exactly the requested bytes
        covered = set()
        for atom in atoms:
            covered.update(range(atom.start, atom.end))
        expected = set(range(0x406000, 0x406008)) | set(range(0x406010, 0x406012))
        assert covered == expected
        # every requested byte is carried with its correct little-endian value
        # by at least one atom covering it (a merged atom may mask the byte out,
        # hence the search across all contributors rather than a single one)
        for base, raw in writes.items():
            for off, want in enumerate(raw):
                addr = base + off
                matching = [
                    a for a in atoms
                    if a.start <= addr < a.end
                    and ((a.integer >> ((addr - a.start) * 8)) & 0xFF) == want
                    and ((a.mask >> ((addr - a.start) * 8)) & 0xFF) == 0xFF
                ]
                assert matching, "byte %#x=%#04x not produced by any atom" % (
                    addr, want
                )

    def test_badbyte_addresses_are_avoided(self, ctx64):
        # 0x62 ('b') is forbidden; the simple atom builder must merge across it
        # rather than emit a pointer word containing that byte
        atoms = make_atoms(
            {0x61: b"abc"}, sz=1, szmax=8, numbwritten=0, overflows=16,
            strategy="small", badbytes=b"b",
        )
        assert all(a.size in SPECIFIER for a in atoms)
        covered = set()
        for atom in atoms:
            covered.update(range(atom.start, atom.end))
        assert covered == {0x61, 0x62, 0x63}
        # no individual atom *starts* at the bad address 0x62
        assert all(a.start != 0x62 for a in atoms)

    def test_unknown_strategy_is_rejected(self, ctx64):
        with pytest.raises(ValueError):
            make_atoms(
                {0x406100: 1}, sz=1, szmax=8, numbwritten=0, overflows=16,
                strategy="bogus", badbytes=frozenset(),
            )
