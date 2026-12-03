"""Normalize addressed firmware into a bounded flash payload."""

from contextlib import contextmanager
from pathlib import Path
import tempfile

from elftools.elf.elffile import ELFFile
from intelhex import IntelHex

RELOCATABLE = (1 << 64) - 1


def elf_segments(path):
    with path.open("rb") as source:
        elf = ELFFile(source)
        if elf.header["e_type"] != "ET_EXEC":
            raise ValueError("ELF_EXEC_REQUIRED")
        for segment in elf.iter_segments(type="PT_LOAD"):
            start, length = segment["p_paddr"], segment["p_filesz"]
            if length:
                yield start, length, segment.data


def hex_segments(path):
    image = IntelHex(str(path))
    for start, end in image.segments():
        yield start, end - start, lambda a=start, b=end: image.tobinarray(start=a, end=b - 1)


@contextmanager
def payload(source: Path, address: int, capacity: int):
    """Address is the first payload byte (the envelope precedes it on flash)."""
    if not 0 < capacity <= 0xFFFFFFFF:
        raise ValueError("CAPACITY")
    suffix = source.suffix.lower()
    if suffix == ".bin":
        if not 0 < source.stat().st_size <= capacity:
            raise ValueError("CAPACITY")
        yield source
        return
    readers = {".hex": hex_segments, ".ihex": hex_segments, ".elf": elf_segments, ".axf": elf_segments}
    if suffix not in readers or address == RELOCATABLE:
        raise ValueError("ADDRESS_REQUIRED")
    # Bound parser input and the padded output separately.
    if source.stat().st_size > min(256 << 20, capacity * 16 + (4 << 20)):
        raise ValueError("CAPACITY")
    with tempfile.TemporaryDirectory() as directory:
        result = Path(directory) / "payload.bin"
        occupied = []
        with result.open("w+b") as out:
            for base, size, read in readers[suffix](source):
                end = base + size
                if not address <= base < end <= address + capacity:
                    raise ValueError("ADDRESS_RANGE")
                occupied.append((base, end))
                data = read()
                if len(data) != size:
                    raise ValueError("TRUNCATED")
                out.seek(base - address)
                out.write(data)
            occupied.sort()
            if not occupied or occupied[0][0] != address:
                raise ValueError("ADDRESS_RANGE")
            previous = address
            for base, end in occupied:
                if base < previous:
                    raise ValueError("OVERLAP")
                out.seek(previous - address)
                while previous < base:
                    count = min(65536, base - previous)
                    out.write(b"\xff" * count)
                    previous += count
                previous = end
        yield result
