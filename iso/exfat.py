"""Reads an exFAT file system in a disk image and adds files to an empty one, without mounting it: the test container may
not mount, and mtools knows FAT only. Enough for the images of test-qemu.py: ASCII names, a root directory of one cluster
when writing."""

import struct


def _checksum(entries):
    c = 0
    for i, b in enumerate(entries):
        if i not in (2, 3):  # the checksum itself
            c = (((c & 1) << 15) + (c >> 1) + b) & 0xFFFF
    return c


def _name_hash(name):
    h = 0
    for b in name.upper().encode("utf-16-le"):
        h = (((h & 1) << 15) + (h >> 1) + b) & 0xFFFF
    return h


class ExFat:
    def __init__(self, path, offset):
        self.path, self.offset = path, offset
        b = self._read(0, 512)
        assert b[3:11] == b"EXFAT   "
        fat, _, heap, _, self.root = struct.unpack_from("<IIIII", b, 80)
        self.sector = 1 << b[108]
        self.cluster = self.sector << b[109]
        self.fat, self.heap = fat * self.sector, heap * self.sector

    def _read(self, at, n):
        with open(self.path, "rb") as f:
            f.seek(self.offset + at)
            return f.read(n)

    def _write(self, at, data):
        with open(self.path, "r+b") as f:
            f.seek(self.offset + at)
            f.write(data)

    def _at(self, cluster):
        return self.heap + (cluster - 2) * self.cluster

    def _data(self, first, size=None, contiguous=False):
        """The bytes of a file or directory; of a directory without a size, its whole chain."""
        if first == 0:
            return b""
        if contiguous:
            return self._read(self._at(first), size)
        out, c = b"", first
        while 2 <= c < 0xFFFFFFF7 and (size is None or len(out) < size):
            out += self._read(self._at(c), self.cluster)
            c = struct.unpack("<I", self._read(self.fat + 4 * c, 4))[0]
        return out if size is None else out[:size]

    def files(self, data=None, prefix=""):
        """Every file below the root directory: {path: bytes}."""
        data = self._data(self.root) if data is None else data
        out, i = {}, 0
        while i < len(data) and data[i] != 0:
            if data[i] != 0x85:
                i += 32
                continue
            n = data[i + 1]
            s = data[i + 32:i + 64]
            raw = b"".join(data[j + 2:j + 32] for j in range(i + 64, i + 32 * (n + 1), 32))
            name = prefix + raw.decode("utf-16-le")[:s[3]]
            first, size = struct.unpack_from("<IQ", s, 20)
            body = self._data(first, size, bool(s[1] & 2))
            if data[i + 4] & 0x10:
                out.update(self.files(body, name + "/"))
            else:
                out[name] = body
            i += 32 * (n + 1)
        return out

    def _allocate(self, data):
        """Puts `data` into free clusters in a row; returns the first."""
        root = self._data(self.root)
        entry = next(root[i:i + 32] for i in range(0, len(root), 32) if root[i] == 0x81)
        at, size = struct.unpack_from("<IQ", entry, 20)
        bitmap = bytearray(self._data(at, size))
        n = -(-len(data) // self.cluster)
        used = [i for i in range(8 * size) if bitmap[i // 8] >> (i % 8) & 1]
        first = used[-1] + 1
        for i in range(first, first + n):
            bitmap[i // 8] |= 1 << (i % 8)
        self._write(self._at(at), bitmap)
        self._write(self._at(first + 2), data)
        return first + 2

    def _entry(self, name, data, directory=False):
        first = self._allocate(data)
        u = name.encode("utf-16-le")
        names = [u[i:i + 30].ljust(30, b"\0") for i in range(0, len(u), 30)]
        e = bytearray(struct.pack("<BBHHH", 0x85, 1 + len(names), 0, 0x10 if directory else 0x20, 0).ljust(32, b"\0"))
        stamp = struct.pack("<I", (46 << 25) | (12 << 21) | (26 << 16))
        e[8:20] = stamp * 3
        e += struct.pack("<BBBBHHQIIQ", 0xC0, 3, 0, len(name), _name_hash(name), 0, len(data), 0, first, len(data))
        for n in names:
            e += b"\xC1\0" + n
        e[2:4] = struct.pack("<H", _checksum(e))
        return bytes(e)

    def add(self, files):
        """Adds {path: bytes} to the root directory; a path has at most one folder."""
        entries = b""
        for folder in sorted({p.split("/")[0] for p in files if "/" in p}):
            inside = b"".join(self._entry(p.split("/")[1], d) for p, d in files.items() if p.startswith(folder + "/"))
            entries += self._entry(folder, inside.ljust(self.cluster, b"\0"), directory=True)
        entries += b"".join(self._entry(p, d) for p, d in files.items() if "/" not in p)
        root = self._data(self.root)
        end = next(i for i in range(0, len(root), 32) if root[i] == 0)
        assert end + len(entries) <= self.cluster
        self._write(self._at(self.root) + end, entries)
