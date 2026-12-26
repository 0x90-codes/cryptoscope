"""Bounded ELF metadata reader. No loader, subprocess or target execution."""
import hashlib
import struct
from pathlib import Path


def identify(data):
    if not data.startswith(b'\x7fELF'):
        for magic, name in [(b'hsqs', 'SquashFS'), (b'UBI#', 'UBI')]:
            if data.startswith(magic):
                return name + ' signature', None, None
        return 'opaque', None, None
    if len(data) < 16 or data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1:
        raise ValueError('Invalid ELF identification')
    wide = data[4] == 2
    endian = '<' if data[5] == 1 else '>'

    def read(fmt, pos):
        record = struct.Struct(endian + fmt)
        if pos + record.size > len(data):
            raise ValueError('Truncated ELF record')
        return record.unpack_from(data, pos)

    header = read('HHI' + ('QQQ' if wide else 'III') + 'I6H', 16)
    machine, offset, stride, count = header[1], header[5], header[10], header[11]
    arch = {(62, True): 'x86-64', (40, False): 'ARM32', (183, True): 'AArch64'}.get((machine, wide))
    if header[2] != 1 or header[7] != (64 if wide else 52):
        raise ValueError('Invalid ELF header')
    if not count:
        return 'ELF', arch, None
    if not offset or stride != (64 if wide else 40) or offset + stride * count > len(data):
        raise ValueError('Invalid section table')
    sections = [read('IIQQQQIIQQ' if wide else '10I', offset + i * stride)
                for i in range(count)]
    dynamic = [s for s in sections if s[1] == 6]
    if len(dynamic) != 1:
        return 'ELF', arch, None
    section = dynamic[0]
    start, size, link, width = section[4], section[5], section[6], section[9]
    if link >= count or sections[link][1] != 3 or width != (16 if wide else 8):
        raise ValueError('Invalid dynamic metadata')
    base, length = sections[link][4:6]
    if start + size > len(data) or base + length > len(data) or size % width or size > 1048576:
        raise ValueError('Invalid dynamic bounds')
    names = set()
    for pos in range(start, start + size, width):
        tag, value = read('qQ' if wide else 'iI', pos)
        if tag == 0:
            return 'ELF', arch, sorted(names)
        if tag == 1:
            first = base + value
            end = data.find(b'\0', first, min(first + 512, base + length))
            if end <= first or len(names) >= 1024:
                raise ValueError('Invalid or excessive dependency names')
            names.add(data[first:end].decode('ascii', 'backslashreplace'))
    raise ValueError('Unterminated dynamic table')


def inventory(path):
    path = Path(path)
    if not path.is_file():
        raise ValueError('Expected a regular file')
    with path.open('rb') as stream:
        data = stream.read(128 * 1024 * 1024 + 1)
    if not 0 < len(data) <= 128 * 1024 * 1024:
        raise ValueError('Expected 1 byte to 128 MiB')
    kind, arch, needed = identify(data)
    return dict(target=path.name, sha256=hashlib.sha256(data).hexdigest(),
                size=len(data), format=kind, architecture=arch, needed=needed)
