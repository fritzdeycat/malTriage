import pytest


@pytest.fixture
def plain_bytes() -> bytes:
    return b"Hello MalTriage! This is a test file with enough content to extract strings. " * 50


@pytest.fixture
def minimal_pe_bytes() -> bytes:
    """Minimal DOS stub + PE signature — not executable, but parseable by pefile."""
    dos = b"MZ" + b"\x00" * 58 + b"\x3c\x00\x00\x00"
    dos = dos.ljust(0x3c, b"\x00")
    pe_sig = b"PE\x00\x00"
    coff = (
        b"\x4c\x01"  # Machine: i386
        b"\x00\x00"  # NumberOfSections
        b"\x00\x00\x00\x00"  # TimeDateStamp
        b"\x00\x00\x00\x00"  # PointerToSymbolTable
        b"\x00\x00\x00\x00"  # NumberOfSymbols
        b"\xe0\x00"  # SizeOfOptionalHeader
        b"\x02\x01"  # Characteristics
    )
    return (dos + pe_sig + coff).ljust(0x400, b"\x00")
