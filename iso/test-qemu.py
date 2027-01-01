#!/usr/bin/env python3
"""Boots the station ISO headless in QEMU and drives the station menu over the serial console. TEST MNEMONICS ONLY.

usage: test-qemu.py SCENARIO ISO WORKDIR [--firmware uefi|secboot|bios] [--medium cdrom|usb|virtio|ahci]

Scenarios:
  boot     the self-check screen: offline, no swap, lockdown, ISO hash (= sha256 of the ISO), Secure Boot as the
           firmware has it; then power off.
  new      a new mnemonic (read off the screen, retyped), 2 hoodi trial keys; the KEYSTORE and PUBLIC stick disks are
           hot-plugged when the station asks; checks the partition tables, the LUKS header and the PUBLIC files on
           the host afterwards.
  check    boots with WORKDIR's two disks plugged in and runs "check a stick" (after new or resume).
  resume   own mnemonic (the public 24-word test mnemonic), 3 hoodi trial keys of height 20, QEMU killed during
           key 2, booted again with the disks in: resume finishes the run from the KEYSTORE stick.
  cut      the same mnemonic, 2 hoodi trial keys. QEMU killed while key 1 is written to the KEYSTORE stick, and after
           a resume while it is copied to the PUBLIC stick. The writes are slowed down for that. The cut can damage the
           FAT of the PUBLIC stick: then the station has to ask for another one. Resume finishes the run, and "check a
           stick" passes.
  register the PUBLIC stick is a used FAT32 one with other files, validators.json and network.json: 2 keys with the
           indices of the file, then their registration in the same visit. The other files stay as they were.
  later    the same with a used exFAT stick and 6 keys, without registration. Booted again: "register keys" from the
           menu, QEMU killed after the first proof. Booted again: the rest signs, and "check a stick" passes.
  backup   the ISO on a USB stick, which is pulled out after the self-check. 2 keys, then a backup with one port: the
           KEYSTORE and PUBLIC sticks are out before the backup stick is in. Booted again: a registration makes the
           backup old, and it is updated the same way. "check a stick" takes it, "register keys" does not.
  restore  after backup: a KEYSTORE stick from the first backup and the PUBLIC stick, one port for the backup and the
           KEYSTORE stick. It passes "check a stick", and no key signs again.
  full     the PUBLIC stick has no room: the station says so, and formats it only when told to.
  nvshell  direct kernel boot of the ISO's kernel and initrd with rdinit=/bin/bash and the ISO's command line:
           loads the nvidia modules under module.sig_enforce=1 and prints their signer (nvidia variant).
  gpudrivers  the same shell in the vulkan, rocm and sycl variants: the AMD and Intel drivers load (there is no such
           GPU in QEMU). In the rocm variant the HIP runtime starts and says that it finds no GPU. In the sycl variant
           the same with the SYCL runtime and Intel's Level Zero driver.

secboot: OVMF with Secure Boot on and Microsoft's keys enrolled. usb/virtio/ahci: the ISO written to a 2 GiB disk
image (as dd does to a stick), booted as a USB mass-storage disk, a virtio disk or a SATA disk. Two network cards
are attached in every boot (the image has no drivers for them). WORKDIR gets serial-*.log and the disk images.
Exits non-zero if a check fails.
"""

import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid

from exfat import ExFat

MNEMONIC24 = " ".join(["abandon"] * 23 + ["art"])
KS_PASS = "test luks passphrase"
PW = "test keystore password"

scenario, iso, work = sys.argv[1], sys.argv[2], sys.argv[3]


def opt(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


firmware = opt("--firmware", "uefi")
medium = opt("--medium", "cdrom")
os.makedirs(work, exist_ok=True)
failed = []
iso_sha = hashlib.sha256(open(iso, "rb").read()).hexdigest()
SB = {"secboot": "on", "bios": "not available"}.get(firmware, "OFF")


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}{': ' + detail if detail else ''}", flush=True)
    if not ok:
        failed.append(name)


def clean(b):
    text = b.decode(errors="replace")
    text = re.sub(r"\x1b\][^\x1b\x07]*(\x1b\\|\x07)|\x1b\[[0-9;?]*[A-Za-z]|\x1b[78]", "", text)
    return text.replace("\r", "")


def hexlines(text):
    """The first 64 hex digits shown in groups of four (the station's way of showing a hash)."""
    return "".join(re.findall(r"^   ((?:[0-9a-f]{4} ?){8})$", text, re.M)).replace(" ", "")[:64]


class Qemu:
    def __init__(self, tag, disks=(), kernel=None):
        self.mon = f"{work}/mon-{tag}.sock"
        if os.path.exists(self.mon):
            os.remove(self.mon)
        cmd = ["qemu-system-x86_64", "-m", "4096", "-smp", "4", "-display", "none", "-serial", "stdio",
               "-monitor", f"unix:{self.mon},server,nowait",
               "-nic", "user,model=virtio-net-pci", "-nic", "user,model=e1000e", "-device", "qemu-xhci,id=xhci"]
        cmd += ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else ["-cpu", "max"]
        vars_fd = f"{work}/vars-{tag}.fd"
        if firmware == "uefi":
            shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", vars_fd)
            cmd += ["-machine", "q35",
                    "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                    "-drive", f"if=pflash,format=raw,file={vars_fd}"]
        elif firmware == "secboot":
            shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.ms.fd", vars_fd)
            cmd += ["-machine", "q35,smm=on", "-global", "driver=cfi.pflash01,property=secure,value=on",
                    "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
                    "-drive", f"if=pflash,format=raw,file={vars_fd}"]
        else:
            cmd += ["-machine", "pc"]
        if kernel:
            cmd += ["-kernel", kernel[0], "-initrd", kernel[1], "-append", kernel[2]]
        elif medium == "cdrom":
            cmd += ["-drive", f"file={iso},media=cdrom,if=none,id=boot,readonly=on",
                    "-device", "ide-cd,drive=boot,bootindex=0"]
        else:
            img = f"{work}/stick-{medium}.img"
            shutil.copy(iso, img)
            os.truncate(img, 2 << 30)
            cmd += ["-drive", f"file={img},format=raw,if=none,id=boot"]
            cmd += {"usb": ["-device", "usb-storage,bus=xhci.0,drive=boot,id=bootdev,bootindex=0"],
                    "virtio": ["-device", "virtio-blk-pci,drive=boot,bootindex=0"],
                    "ahci": ["-device", "ich9-ahci,id=ahci", "-device", "ide-hd,drive=boot,bus=ahci.0,bootindex=0"]}[medium]
        for name in disks:
            cmd += ["-drive", f"file={work}/{name}.img,format=raw,if=none,id={name}",
                    "-device", f"usb-storage,bus=xhci.0,drive={name},id={name}dev,removable=on"]
        self.log = open(f"{work}/serial-{tag}.log", "wb")
        self.q = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        os.set_blocking(self.q.stdout.fileno(), False)
        self.raw = b""
        self.used = 0
        self.t0 = time.time()

    def expect(self, pattern, timeout=120):
        """Reads until `pattern` (a regex over the text without terminal escapes) matches after what earlier calls
        consumed; returns the text from there to the end of the match. A question also matches with the menu key."""
        if pattern.endswith(": "):
            pattern = pattern[:-2] + r"(?:(?:   | \()\[m\] menu\)?)?: "
        end = time.time() + timeout
        while True:
            text = clean(self.raw)[self.used:]
            m = re.search(pattern, text, re.S)
            if m:
                self.used += m.end()
                return text[: m.end()]
            if time.time() > end or self.q.poll() is not None:
                break
            chunk = self.q.stdout.read(65536)
            if chunk:
                self.log.write(chunk)
                self.log.flush()
                self.raw += chunk
            else:
                time.sleep(0.05)
        raise TimeoutError(f"no {pattern!r} after {timeout}s; last: {clean(self.raw)[self.used:][-400:]!r}")

    def send(self, line):
        time.sleep(0.3)
        self.q.stdin.write(line.encode() + b"\n")
        self.q.stdin.flush()

    def ask(self, pattern, answer, timeout=120):
        out = self.expect(pattern, timeout)
        self.send(answer)
        return out

    def hmp(self, command):
        s = socket.socket(socket.AF_UNIX)
        s.connect(self.mon)
        s.settimeout(2)
        time.sleep(0.3)
        try:
            s.recv(4096)
        except socket.timeout:
            pass
        s.sendall(command.encode() + b"\n")
        time.sleep(0.5)
        try:
            out = s.recv(65536).decode(errors="replace")
        except socket.timeout:
            out = ""
        s.close()
        return out

    def slow_writes(self, name, rate):
        """From now on the disk takes `rate` bytes a second."""
        out = self.hmp(f"block_set_io_throttle {name} 0 0 {rate} 0 0 0")
        if "Error" in out:
            raise RuntimeError(out)

    def written(self, name):
        """The bytes that the disk has taken so far."""
        return int(re.search(rf"^{name}\b.*?wr_bytes=(\d+)", self.hmp("info blockstats").replace("\r", ""), re.M).group(1))

    def plug(self, name):
        self.hmp(f"drive_add 0 if=none,id={name},file={work}/{name}.img,format=raw")
        self.hmp(f"device_add usb-storage,bus=xhci.0,drive={name},id={name}dev,removable=on")
        time.sleep(3)

    def unplug(self, name):
        self.hmp(f"device_del {name}dev")
        time.sleep(3)
        if f'"{name}dev"' in self.hmp("info qtree") or f"{name}dev" in self.hmp("info usb"):
            check(f"{name} is out", False)

    def wait_exit(self, timeout=120):
        end = time.time() + timeout
        while time.time() < end and self.q.poll() is None:
            chunk = self.q.stdout.read(65536)
            if chunk:
                self.log.write(chunk)
            time.sleep(0.2)
        return self.q.poll() is not None

    def kill(self):
        if self.q.poll() is None:
            self.q.kill()
        self.q.wait()
        self.log.close()


def disk(name, size):
    p = f"{work}/{name}.img"
    if os.path.exists(p):
        os.remove(p)
    with open(p, "wb") as f:
        f.truncate(size)


FS_START = 2048  # the first sector of a used stick's partition
CHAIN = 31337
NETWORK = {"network_name": "Test Net", "genesis_fork_version": "20000910", "exit_fork_version": "40000910",
           "chain_id": CHAIN, "genesis_validator_root": "21" * 32}


def used_stick(name, size, kind, files):
    """A stick that an online computer has used: MBR, one partition of `kind` with `files`."""
    disk(name, size)
    path, sectors = f"{work}/{name}.img", size // 512 - FS_START
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0" * 3, 0x0C if kind == "FAT32" else 0x07, b"\0" * 3, FS_START, sectors)
    mbr[510:] = b"\x55\xaa"
    if kind == "FAT32":
        subprocess.run(["mformat", "-i", f"{path}@@{FS_START * 512}", "-F", "-T", str(sectors), "-v", "HOLIDAY", "::"],
                       check=True)
        for f, data in files.items():
            if "/" in f:
                subprocess.run(["mmd", "-D", "s", "-i", f"{path}@@{FS_START * 512}", "::/" + f.split("/")[0]])
            subprocess.run(["mcopy", "-i", f"{path}@@{FS_START * 512}", "-", "::/" + f], input=data, check=True)
    else:
        fs = f"{work}/{name}.fs"
        with open(fs, "wb") as f:
            f.truncate(sectors * 512)
        subprocess.run(["mkfs.exfat", "-q", fs], check=True)
        with open(fs, "rb") as src, open(path, "r+b") as dst:
            dst.seek(FS_START * 512)
            shutil.copyfileobj(src, dst)
        os.remove(fs)
        ExFat(path, FS_START * 512).add(files)
    with open(path, "r+b") as f:
        f.write(mbr)
    check(f"{kind} stick made with its files", stick_files(name) == files)


def stick_files(name):
    """Every file on a stick's first partition: {path: bytes}."""
    path = f"{work}/{name}.img"
    typ, start, _ = mbr_first(path)
    if typ == 0x07:
        return ExFat(path, start * 512).files()
    img = f"{path}@@{start * 512}"
    names = subprocess.run(["mdir", "-/", "-b", "-i", img, "::"], capture_output=True, text=True).stdout.splitlines()
    names = [n[3:] for n in names if n.startswith("::/") and not n.endswith("/")]
    return {n: subprocess.run(["mtype", "-i", img, "::/" + n], capture_output=True).stdout for n in names}


def bls(n):
    return "0x8a" + f"{n:02x}" * 47


def online_files(indices):
    """What an operator puts on the PUBLIC stick, beside files of their own."""
    data = [{"pubkey": bls(i + 1), "index": i} for i in indices]
    data[-1]["sweep_threshold"] = 64
    return {"photos/cat.jpg": os.urandom(300000), "a file with a long name.txt": b"mine\n",
            "validators.json": json.dumps({"role": "validator", "chain_id": CHAIN, "data": data}).encode(),
            "network.json": json.dumps(NETWORK).encode()}


def self_check(q):
    out = q.expect(r"\[Enter\] continue.*?: ", 300)
    boot = time.time() - q.t0
    out = out.split("==== self-check")[-1]
    h = hexlines(out)
    check("self-check: ISO hash = sha256 of the ISO file", h == iso_sha, h)
    check("self-check: offline", "Network        OK: no network interfaces" in out)
    check("self-check: no swap, in RAM", "Memory         OK: no swap" in out)
    check("self-check: lockdown, signed modules", "lockdown confidentiality, module signatures enforced" in out)
    sb = re.search(r"Secure Boot    (.*)", out).group(1)
    check(f"self-check: Secure Boot {SB}", sb.startswith(SB), sb)
    print("   | " + "\n   | ".join(out.strip().splitlines()))
    print(f"boot to self-check {boot:.0f}s")


def bring(q, stick=True):
    """The first question of a run: read the only stick that is in, or none."""
    if not stick:
        q.ask(r"\[y\] the stick is in, read it   \[Enter\] go on without: ", "")
        return
    q.ask(r"\[y\] the stick is in, read it   \[Enter\] go on without: ", "y")
    out = q.expect(r"Disk number.*?: ")
    q.send(re.search(r"^  (\d)  \S+ .*(FAT32|exFAT)", out, re.M).group(1))
    out = q.ask(r"\[Enter\] use this   \[n\] no, read a stick again: ", "")
    print("   | " + "\n   | ".join(out.split("your online computer")[-1].strip().splitlines()))


def brought_details(q, count, b):
    """Enter on every value that the stick brought, an own mnemonic, and both passwords' first one."""
    q.ask(r"made post-quantum keys before\? \[y/n\]: ", "n")
    q.ask(r"Network \[4\]: ", "")
    q.ask(r"First validator index \[\d+\]: ", "")
    q.ask(rf"Number of validators \[{count}\]: ", "")
    q.ask(r"Passes, 1 to 5.*?\[2\]: ", "")
    q.ask(r"Key height \[32\]: ", str(b))
    q.ask(r"\[Enter\] go on   \[e\] edit   \[m\] menu: ", "", 300)
    q.ask(r"Keystore password: ", PW)
    q.ask(r"Again: ", PW)
    q.ask(r"How many words.*?: ", "24")
    q.ask(r"Word +1 of 24: ", MNEMONIC24)
    q.ask(r"\[Y/n\]: ", "")
    q.ask(r"Mnemonic passphrase.*?: ", "")


def keystore_usb(q):
    q.expect(r"Insert the KEYSTORE stick.*?\[Enter\] when it is in: ", 60)
    q.plug("ks")
    q.send("")
    out = q.expect(r"Disk number.*?: ")
    q.send("")
    q.ask(r"Type ERASE to go on: ", "ERASE")
    q.ask(r"USB stick password: ", KS_PASS)
    q.ask(r"Again: ", KS_PASS)
    q.expect(r"KEYSTORE stick ready", 180)
    return out


def look_at_public(q, plug=False):
    """With an own mnemonic the station reads the PUBLIC stick before it erases the KEYSTORE stick."""
    q.expect(r"Insert the PUBLIC stick.*?\[Enter\] when it is in: ", 60)
    if plug:
        q.plug("pub")
    q.send("")
    q.ask(r"Disk number.*?: ", "")


def used_public(q):
    """The PUBLIC stick is in already and is used as it is."""
    q.ask(r"\[Enter\] when it is in: ", "", 60)
    out = q.expect(r"Disk number.*?: ")
    q.send(re.search(r"^  (\d)  \S+ .*(FAT32|exFAT)", out, re.M).group(1))
    out = q.ask(r"\[Enter\] use it   \[f\] erase.*?: ", "", 60)
    print("   | " + "\n   | ".join(out.strip().splitlines()[-4:]))


def list_and_yes(q):
    out = q.ask(r"\[Enter\] show the validators, page 1 of 1   \[m\] menu: ", "", 120)
    out += q.ask(r"Type yes to .*?: ", "yes")
    print("   | " + "\n   | ".join(out.split("==== register keys")[-1].strip().splitlines()))


def registered(q, tag, want):
    out = q.expect(r"\[Enter\] eject the USB disks: ", 600)
    out = out.split("==== registered")[-1]
    print("   | " + "\n   | ".join(out.strip().splitlines()))
    check(f"{tag}: {want}", want in out)
    h = hexlines(out)
    q.send("")
    q.ask(r"\[Enter\] power off   \[m\] menu: ", "")
    check(f"{tag}: powered off by itself", q.wait_exit())
    return h


def register_menu(q):
    """Menu 6 with both sticks in, up to the signature."""
    q.expect(r"\[Enter\] continue.*?: ", 300)
    q.send("")
    q.ask(r"Choice: ", "6")
    bring(q)
    q.ask(IN_SIGNER, "n")
    q.ask(r"\[Enter\] when it is in: ", "")
    out = q.expect(r"Disk number.*?: ")
    q.send(re.search(r"^  (\d)  \S+ .*LUKS PQKEYSTORE", out, re.M).group(1))
    q.ask(r"USB stick password: ", KS_PASS)
    q.ask(r"Number.*?\(\[m\] menu\): ", "1", 60)
    q.ask(r"Keystore password of these keys: ", PW)
    used_public(q)
    list_and_yes(q)


def public_side(before, tag, indices, reg_hash):
    """The used PUBLIC stick on the host: the old files, the station's one folder, the registrations."""
    now = stick_files("pub")
    check(f"{tag}: the other files are unchanged", all(now.get(f) == d for f, d in before.items()))
    new = [f for f in now if f not in before]
    folders = {f.split("/")[0] for f in new}
    check(f"{tag}: new files only in one folder", len(folders) == 1 and
          re.fullmatch(r"pqkeygen-test-net-\d+", min(folders)) is not None, str(folders))
    print("   new files:\n     " + "\n     ".join(sorted(new)))
    regs = sorted(f for f in new if "/pq_registrations/" in f)
    check(f"{tag}: the registration file has the sha256 on the screen",
          len(regs) > 0 and hashlib.sha256(now[regs[-1]]).hexdigest() == reg_hash)
    entries = json.loads(now[regs[-1]])
    got = [(int(e["path"].split("/")[-2]), e["bls_pubkey"], e["sweep_threshold"]) for e in entries]
    want = [(i, bls(i + 1), 64 if i == indices[-1] else 0) for i in indices]
    check(f"{tag}: one registration for each validator of the list", got == want, str([g[0] for g in got]))
    with open(f"{work}/registration-{tag}.json", "wb") as f:
        f.write(now[regs[-1]])
    with open(f"{work}/network.json", "w") as f:
        json.dump(NETWORK, f)


def details(q, count, b):
    q.ask(r"Network \[2\]: ", "2")
    q.ask(r"First validator index( \[0\])?: ", "0")
    q.ask(r"Number of validators \[1\]: ", str(count))
    q.ask(r"Passes, 1 to 5.*?\[2\]: ", "")
    q.ask(r"Key height \[32\]: ", str(b))
    out = q.ask(r"\[Enter\] go on   \[e\] edit   \[m\] menu: ", "", 300)
    keep = ("Network ", "Validators", "Key height", "Passes ", "Backend ", "Time estimate")
    print("   | " + "\n   | ".join(l for l in out.splitlines() if l.startswith(keep)))
    q.ask(r"Keystore password: ", PW)
    q.ask(r"Again: ", PW)


def usb(q, own_mnemonic=False):
    if own_mnemonic:
        look_at_public(q, plug=True)
    out = keystore_usb(q)
    print("   | " + "\n   | ".join(out.strip().splitlines()[-3:]))
    q.expect(r"\[Enter\] when it is in: ", 60)
    if not own_mnemonic:
        q.plug("pub")
    q.send("")
    out = q.expect(r"Disk number.*?: ")
    print("   | " + "\n   | ".join(out.strip().splitlines()[-3:]))
    check("PUBLIC disk offered, the KEYSTORE disk not", "LUKS" not in out and ("NEW" in out or own_mnemonic))
    q.send("")
    out = q.ask(r"\[o\] another stick   \[f\] erase and format this one   \[m\] menu: ", "f")
    check("a stick without a file system is not used as it is", "it has no FAT32 or exFAT file system" in out)
    q.ask(r"Type ERASE to go on: ", "ERASE")
    q.expect(r"PUBLIC stick ready", 60)
    start(q)


def start(q):
    out = q.ask(r"\[Enter\] start   \[m\] menu.*?: ", "", 300)
    print("   | " + "\n   | ".join(out.split("ready to build")[-1].strip().splitlines()))


def finish(q, tag):
    out = q.expect(r"\[Enter\] eject the USB disks: ", 3600)
    h = hexlines(out.split("Public bundle: ")[-1])
    print("   | " + "\n   | ".join(out.split("==== building")[-1].strip().splitlines()[-40:]))
    q.send("")
    q.ask(r"\[Enter\] power off   \[m\] menu: ", "")
    check(f"{tag}: powered off by itself", q.wait_exit())
    return out, h


LUKS_TYPE = uuid.UUID("CA7D7CCB-63ED-4C53-861C-1742536059CC")


def gpt(path):
    """The used entries of a disk image's primary GPT: (name, type, first LBA, last LBA, attributes), or None."""
    with open(path, "rb") as f:
        f.seek(512)
        h = f.read(92)
        if h[:8] != b"EFI PART":
            return None
        lba, n, size = struct.unpack_from("<QII", h, 72)
        f.seek(lba * 512)
        raw = f.read(n * size)
    out = []
    for i in range(n):
        e = raw[i * size:(i + 1) * size]
        if e[:16] == bytes(16):
            continue
        first, last, attrs = struct.unpack_from("<QQQ", e, 32)
        out.append((e[56:128].decode("utf-16-le").rstrip("\0"), uuid.UUID(bytes_le=e[:16]), first, last, attrs))
    return out


def mbr_first(path):
    """The first MBR partition of a disk image: (type, start LBA, sectors)."""
    s = open(path, "rb").read(512)
    assert s[510:] == b"\x55\xaa"
    return s[450], *struct.unpack_from("<II", s, 454)


def ks_partition(disk_name="ks", label="PQKEYSTORE"):
    """Checks of a KEYSTORE or backup image: a protective MBR, a GPT with one partition named `label`, LUKS2 at its
    start. Returns the partition's byte offset and length."""
    path = f"{work}/{disk_name}.img"
    head = open(path, "rb").read(4096)
    parts = gpt(path) or []
    print(f"   {disk_name} GPT: {[(n, str(t), a, b, hex(x)) for n, t, a, b, x in parts]}")
    check(f"{label} disk: protective MBR, GPT with one partition", head[450] == 0xEE and len(parts) == 1)
    name, typ, first, last, attrs = parts[0]
    check(f"{label} partition: its name, type Linux LUKS, attributes hidden + no drive letter",
          name == label and typ == LUKS_TYPE and attrs >> 62 == 3, f"{name} {typ} {attrs:#x}")
    with open(path, "rb") as f:
        f.seek(first * 512)
        ks = f.read(4096)
    check(f"{label} partition at LBA {first}: LUKS2 header with that label; none at the disk start",
          ks[:6] == b"LUKS\xba\xbe" and ks[6:8] == b"\0\2" and ks[24:72].rstrip(b"\0") == label.encode()
          and head[:4] != b"LUKS")
    return first * 512, (last + 1 - first) * 512


def host_side(bundle_hash, keys):
    ks_partition()
    typ, start, count = mbr_first(f"{work}/pub.img")
    print(f"   PUBLIC MBR: type {typ:#x}, start {start}, {count} sectors")
    check("PUBLIC disk: MBR with a FAT32 (LBA) partition, no GPT", typ == 0x0C and gpt(f"{work}/pub.img") is None)
    img = f"{work}/pub.img@@{start * 512}"
    label = subprocess.run(["mlabel", "-s", "-i", img, "::"], capture_output=True, text=True).stdout
    check("PUBLIC partition: FAT label PQPUBLIC", "PQPUBLIC" in label, label.strip())
    ls = subprocess.run(["mdir", "-/", "-b", "-i", img, "::"], capture_output=True, text=True).stdout.split()
    files = sorted(f[3:] if f.startswith("::/") else f for f in ls)
    print("   PUBLIC files:\n     " + "\n     ".join(files))
    folder = files[0].split("/")[0]
    check("PUBLIC: one folder pqkeygen-hoodi-<time>", re.fullmatch(r"pqkeygen-hoodi-\d+", folder) is not None
          and all(f.split("/")[0] == folder for f in files), folder)
    files = [f[len(folder) + 1:] for f in files if f.rstrip("/") != folder]
    sums = subprocess.run(["mtype", "-i", img, f"::/{folder}/SHA256SUMS"], capture_output=True).stdout
    check("PUBLIC: sha256(SHA256SUMS) = the hash on the screen", hashlib.sha256(sums).hexdigest() == bundle_hash)
    ok = len(sums) > 0
    for line in sums.decode().splitlines():
        h, name = line.split("  ", 1)
        data = subprocess.run(["mtype", "-i", img, f"::/{folder}/{name}"], capture_output=True).stdout
        ok &= hashlib.sha256(data).hexdigest() == h
    check("PUBLIC: every file matches SHA256SUMS", ok)
    manifest = json.loads(subprocess.run(["mtype", "-i", img, f"::/{folder}/manifest.json"], capture_output=True).stdout)
    want = ["SHA256SUMS", "manifest.json", "station-summary.txt"]
    for k in manifest["keys"]:
        stem = f"{k['path'].replace('/', '_')}-{k['time']}"
        want += [f"validator_keys/keystore-{stem}.{x}" for x in ("vrfcache", "xmsscache")]
    check(f"PUBLIC: one manifest with {keys} keys of one run, their caches, no keystore, no signing_protection file",
          len(manifest["keys"]) == keys and len({k["time"] for k in manifest["keys"]}) == 1
          and [f.rstrip("/") for f in files if f.rstrip("/") != "validator_keys"] == sorted(want))
    summary = subprocess.run(["mtype", "-i", img, f"::/{folder}/station-summary.txt"], capture_output=True, text=True).stdout
    print("   " + summary.replace("\n", "\n   "))
    return manifest["keys"]


def scenario_boot():
    q = Qemu(f"boot-{firmware}-{medium}")
    try:
        self_check(q)
        q.send("p")
        check("powered off from the self-check", q.wait_exit())
    finally:
        q.kill()


ALL_WORDS = r"\[a\] show all words for 5 seconds   \[Enter\].*?: "


# Whether a key is in a signer: the end of the question, which is the same in register, recover and restore.
IN_SIGNER = r"BLS keys of your validators do not count\. \[y/n\]: "


def shown_words(q):
    """The words of a new mnemonic, each read off its own screen."""
    one = r"Word +{} of 24: [a-z]+   \[Enter\] it is written down: "
    return [re.search(r"of 24: ([a-z]+)", q.ask(one.format(i), "", 60)).group(1) for i in range(1, 25)]


def scenario_new():
    disk("ks", 2 << 30)
    disk("pub", 1 << 30)
    q = Qemu("new")
    try:
        self_check(q)
        q.send("")
        q.ask(r"Choice: ", "1")
        bring(q, stick=False)
        details(q, 2, 16)
        shown = shown_words(q)
        phrase = " ".join(shown)
        q.ask(ALL_WORDS, "a")
        words = dict(re.findall(r"(\d+)\. ([a-z]+)", q.expect(r"24\. [a-z]+")))
        t = time.time()
        q.ask(ALL_WORDS, "")
        check("all words show for 5 seconds", 4 < time.time() - t < 8, f"{time.time() - t:.1f} s")
        check("they are the 24 words", [words.get(str(i)) for i in range(1, 25)] == shown)
        wrong = phrase.split(" ")
        wrong[4] = "zoo" if wrong[4] != "zoo" else "abandon"
        for i, w in enumerate(wrong[:5]):
            q.ask(rf"Word +{i + 1} of 24: ", w)
        out = q.expect(r"Word +5 of 24: ")
        check("a wrong word in the retyped mnemonic is caught", "Word 5 does not match" in out)
        q.send(phrase.split(" ")[4])
        for i, w in enumerate(phrase.split(" ")[5:], 6):
            q.ask(rf"Word +{i} of 24: ", w[:4])
        check("the rest of a word shows", shown[-1][:4] + shown[-1][4:] in q.expect(r"The mnemonic matches"))
        usb(q)
        out, h = finish(q, "new")
        check("new: 2 keys built", "DONE: 2 validator keys on hoodi (2 built in this run" in out)
        open(f"{work}/bundle.sha256", "w").write(h + "\n")
    finally:
        q.kill()
    host_side(h, 2)


def scenario_check(ks="ks"):
    h = open(f"{work}/bundle.sha256").read().strip()
    q = Qemu("check" if ks == "ks" else f"check-{ks}", disks=(ks, "pub"))
    try:
        q.expect(r"\[Enter\] continue.*?: ", 300)
        q.send("")
        q.ask(r"Choice: ", "4")
        q.ask(r"\[Enter\] when it is in: ", "")
        out = q.expect(r"Disk number.*?: ")
        q.send(re.search(r"^  (\d)  \S+ .*LUKS PQKEYSTORE", out, re.M).group(1))
        q.ask(r"USB stick password: ", KS_PASS)
        q.ask(r"Keystore password: ", PW, 120)
        out = q.ask(r"Compare with the PUBLIC stick too\? .*?: ", "", 300)
        keep = ("  OK", "  FAIL", "KEYSTORE stick", "Run record")
        print("   | " + "\n   | ".join(l for l in out.splitlines() if l.startswith(keep)))
        q.ask(r"\[Enter\] when it is in: ", "")
        q.ask(r"Disk number.*?: ", "")
        out = q.expect(r"\[Enter\] back to the menu: ", 300)
        print("   | " + "\n   | ".join(out.strip().splitlines()[-8:]))
        check("check: PASSED", "Check PASSED" in out and "FAIL" not in out)
        check("check: bundle hash as written down", hexlines(out) == h)
        q.send("")
        q.ask(r"Choice: ", "p")
        check("check: powered off", q.wait_exit())
    finally:
        q.kill()


def scenario_resume():
    disk("ks", 2 << 30)
    disk("pub", 1 << 30)
    q = Qemu("resume-1")
    try:
        self_check(q)
        q.send("")
        q.ask(r"Choice: ", "2")
        bring(q, stick=False)
        q.ask(r"made post-quantum keys before\? \[y/n\]: ", "n")
        details(q, 3, 20)
        q.ask(r"How many words.*?: ", "24")
        q.ask(r"Word +1 of 24: ", MNEMONIC24)
        out = q.ask(r"Mnemonic accepted: .*?\[Y/n\]: ", "")
        check("mnemonic language detected", "language english" in out)
        q.ask(r"Mnemonic passphrase.*?: ", "")
        usb(q, own_mnemonic=True)
        q.expect(r"key 2 of 3", 1800)
        # A unit is stored when all its nodes are built, which is an eighth of this key.
        q.expect(r"This key +\[[#-]+\] +[3-7]\d%", 900)
    finally:
        q.kill()
    print("QEMU killed during key 2 (power cut)")
    q = Qemu("resume-2", disks=("ks", "pub"))
    try:
        q.expect(r"\[Enter\] continue.*?: ", 300)
        q.send("")
        q.ask(r"Choice: ", "5")
        q.ask(r"\[Enter\] when it is in: ", "")
        out = q.expect(r"Disk number.*?: ")
        q.send(re.search(r"^  (\d)  \S+ .*LUKS PQKEYSTORE", out, re.M).group(1))
        q.ask(r"USB stick password: ", KS_PASS)
        out = q.expect(r"How many words.*?: ", 60)
        check("resume: run found, 1 of 3 done", "1 of 3 validators done" in out, out.split("Run found:")[-1][:160])
        q.send("12")
        q.ask(r"Word +1 of 12: ", " ".join(["abandon"] * 11 + ["about"]))
        q.ask(r"\[Y/n\]: ", "")
        out = q.ask(r"How many words.*?: ", "")
        q.ask(r"Word +1 of 24: ", MNEMONIC24)
        check("resume: another mnemonic is refused", "not the one this run started with" in out)
        q.ask(r"\[Y/n\]: ", "")
        q.ask(r"Keystore password of these keys: ", PW)
        used_public(q)
        start(q)
        out, h = finish(q, "resume")
        check("resume: 3 keys, 2 built after the cut", "DONE: 3 validator keys on hoodi (2 built in this run" in out)
        open(f"{work}/bundle.sha256", "w").write(h + "\n")
    finally:
        q.kill()
    keys = host_side(h, 3)
    check("resume: key 2 reused checkpoint units", keys[1]["report"]["xmss_units_reused"] > 0)


def resume_run(q, done, empty=False):
    """Menu 5 up to the build, with both sticks in. `done`: what the station says about the run. `empty`: the PUBLIC stick
    has no file system."""
    q.expect(r"\[Enter\] continue.*?: ", 300)
    q.send("")
    q.ask(r"Choice: ", "5")
    q.ask(r"\[Enter\] when it is in: ", "")
    out = q.expect(r"Disk number.*?: ")
    q.send(re.search(r"^  (\d)  \S+ .*LUKS PQKEYSTORE", out, re.M).group(1))
    q.ask(r"USB stick password: ", KS_PASS)
    out = q.ask(r"How many words.*?: ", "24", 60)
    check(f"resume: {done}", done in out, out.split("Run found:")[-1][:160])
    q.ask(r"Word +1 of 24: ", MNEMONIC24)
    q.ask(r"\[Y/n\]: ", "")
    # Without a finished key there is no keystore to check the password with, and it is asked for twice.
    out = q.ask(r"Keystore password(?: of these keys)?: ", PW)
    if "of these keys" not in out:
        q.ask(r"Again: ", PW)
    if empty:
        q.ask(r"\[Enter\] when it is in: ", "", 60)
        q.ask(r"Disk number.*?: ", "")
        q.ask(r"\[o\] another stick   \[f\] erase and format this one   \[m\] menu: ", "f")
        q.ask(r"Type ERASE to go on: ", "ERASE")
        q.expect(r"PUBLIC stick ready", 60)
    else:
        used_public(q)
    start(q)


def scenario_cut():
    disk("ks", 2 << 30)
    disk("pub", 1 << 30)
    stored = r"This key +\[[#-]+\] +99%"
    q = Qemu("cut-1")
    try:
        self_check(q)
        q.send("")
        q.ask(r"Choice: ", "2")
        bring(q, stick=False)
        q.ask(r"made post-quantum keys before\? \[y/n\]: ", "n")
        details(q, 2, 20)
        q.ask(r"How many words.*?: ", "24")
        q.ask(r"Word +1 of 24: ", MNEMONIC24)
        q.ask(r"\[Y/n\]: ", "")
        q.ask(r"Mnemonic passphrase.*?: ", "")
        usb(q, own_mnemonic=True)
        q.expect(stored, 1800)
        q.slow_writes("ks", 8192)
        before = q.written("ks")
        end = time.time() + 120
        while q.written("ks") < before + (24 << 10) and time.time() < end:
            time.sleep(0.2)
        check("cut: the KEYSTORE stick was taking the key", q.written("ks") >= before + (24 << 10))
        check("cut: nothing of it is on the PUBLIC stick", not any(f.endswith("cache") for f in stick_files("pub")))
    finally:
        q.kill()
    print("QEMU killed while key 1 was written (power cut)")
    q = Qemu("cut-2", disks=("ks", "pub"))
    try:
        resume_run(q, "0 of 2 validators done")
        q.expect(stored, 1800)
        q.slow_writes("pub", 4096)
        end = time.time() + 120
        while not any(f.endswith("cache") for f in stick_files("pub")) and time.time() < end:
            time.sleep(0.2)
    finally:
        q.kill()
    now = stick_files("pub")
    check("cut: the PUBLIC stick has a part of key 1", any(f.endswith("cache") for f in now)
          and not any(f.endswith("manifest.json") for f in now), str(sorted(now)))
    print("QEMU killed while key 1 was copied to the PUBLIC stick (power cut)")
    q = Qemu("cut-3", disks=("ks", "pub"))
    try:
        resume_run(q, "1 of 2 validators done")
        out = q.expect(r"\[Enter\] (?:eject the USB disks|back to the menu): ", 1800)
        damaged = "STOPPED: " in out
        print("   the PUBLIC stick after the cut: " + ("damaged" if damaged else "good"))
        if damaged:
            check("cut: the station asks for another PUBLIC stick", "Take another PUBLIC stick" in out,
                  out.split("STOPPED: ")[-1][:250])
        else:
            check("cut: 2 keys, 1 built after the second cut", "DONE: 2 validator keys on hoodi (1 built in this" in out)
            h = hexlines(out.split("Public bundle: ")[-1])
            q.send("")
            q.ask(r"\[Enter\] power off   \[m\] menu: ", "")
            check("cut: powered off by itself", q.wait_exit())
    finally:
        q.kill()
    if damaged:
        disk("pub", 1 << 30)
        q = Qemu("cut-4", disks=("ks", "pub"))
        try:
            resume_run(q, "1 of 2 validators done", empty=True)
            out, h = finish(q, "cut")
            check("cut: 2 keys, 1 built after the second cut", "DONE: 2 validator keys on hoodi (1 built in this" in out)
        finally:
            q.kill()
    open(f"{work}/bundle.sha256", "w").write(h + "\n")
    host_side(h, 2)
    scenario_check()


def scenario_register():
    disk("ks", 2 << 30)
    before = online_files([3, 9])
    used_stick("pub", 1 << 30, "FAT32", before)
    q = Qemu("register", disks=("pub",))
    try:
        self_check(q)
        q.send("")
        q.ask(r"Choice: ", "2")
        bring(q)
        brought_details(q, 2, 16)
        look_at_public(q)
        out = keystore_usb(q)
        check("register: the stick with the list is not offered for the keystores", "Not offered: " in out
              and "FAT32" not in out)
        used_public(q)
        start(q)
        out = q.ask(r"\[r\] register these keys now   \[b\] make a backup   \[Enter\] eject the USB disks: ", "r", 600)
        check("register: 2 keys built", "DONE: 2 validator keys on Test Net (2 built in this run" in out)
        open(f"{work}/bundle.sha256", "w").write(hexlines(out.split("Public bundle: ")[-1]) + "\n")
        q.ask(IN_SIGNER, "n")
        out = q.ask(r"Number \(\[m\] menu\): ", "1")
        print("   | " + "\n   | ".join(out.split("==== register keys")[-1].strip().splitlines()))
        list_and_yes(q)
        h = registered(q, "register", "REGISTERED: 2 validators on Test Net (2 signed now, 0 signed before)")
    finally:
        q.kill()
    public_side(before, "register", [3, 9], h)
    scenario_check()


def scenario_later():
    disk("ks", 2 << 30)
    indices = [0, 1, 2, 3, 4, 5]
    before = online_files(indices)
    used_stick("pub", 1 << 30, "exFAT", before)
    q = Qemu("later-1", disks=("pub",))
    try:
        self_check(q)
        q.send("")
        q.ask(r"Choice: ", "2")
        bring(q)
        brought_details(q, 6, 16)
        look_at_public(q)
        keystore_usb(q)
        used_public(q)
        start(q)
        out, h = finish(q, "later")
        open(f"{work}/bundle.sha256", "w").write(h + "\n")
    finally:
        q.kill()
    q = Qemu("later-2", disks=("ks", "pub"))
    try:
        register_menu(q)
        q.expect(r"proof of possession at leaf", 300)
    finally:
        q.kill()
    print("QEMU killed after the first proof (power cut)")
    # The KEYSTORE stick was not closed, so its journal has the newest leaf. "Check" opens the stick read-only.
    q = Qemu("later-check", disks=("ks",))
    try:
        q.expect(r"\[Enter\] continue.*?: ", 300)
        q.send("")
        q.ask(r"Choice: ", "4")
        q.ask(r"\[Enter\] when it is in: ", "")
        q.ask(r"Disk number.*?: ", "")
        q.ask(r"USB stick password: ", KS_PASS)
        q.ask(r"Keystore password: ", PW, 120)
        q.ask(r"Compare with the PUBLIC stick too\? .*?: ", "s", 300)
        out = q.expect(r"\[Enter\] back to the menu: ", 60)
        check("later: a stick that was cut passes the check", "Check PASSED" in out and "FAIL" not in out)
    finally:
        q.kill()
    check("later: nothing on the PUBLIC stick yet", not any("pq_registrations/pq" in f for f in stick_files("pub")))
    q = Qemu("later-3", disks=("ks", "pub"))
    try:
        register_menu(q)
        out = q.expect(r"\[Enter\] eject the USB disks: ", 600)
        out = out.split("==== registered")[-1]
        print("   | " + "\n   | ".join(out.strip().splitlines()))
        m = re.search(r"REGISTERED: 6 validators on Test Net \((\d) signed now, (\d) signed before\)", out)
        check("later: every validator is registered after the cut", m is not None, m.group(0) if m else "")
        h = hexlines(out)
        q.send("")
        q.ask(r"\[Enter\] power off   \[m\] menu: ", "")
        check("later: powered off by itself", q.wait_exit())
    finally:
        q.kill()
    public_side(before, "later", indices, h)
    scenario_check()


def screen(out, title):
    print("   | " + "\n   | ".join(out.split(f"==== {title}")[-1].strip().splitlines()))


def backup_in_one_port(q):
    """The station asks for the backup stick: first the other sticks come out."""
    q.expect(r"insert the backup stick\..*?\[Enter\] when it is in: ", 60)
    q.unplug("ks")
    q.unplug("pub")
    q.plug("bk")
    q.send("")
    out = q.ask(r"Disk number.*?: ", "")
    offered = re.findall(r"^  \d  .*", out, re.M)
    check("backup: the backup stick is the only one in", len(offered) == 1, str(offered))


def scenario_backup():
    global medium
    medium = "usb"
    disk("ks", 2 << 30)
    disk("bk", 1 << 30)
    before = online_files([0, 1])
    used_stick("pub", 1 << 30, "FAT32", before)
    q = Qemu("backup-1", disks=("pub",))
    try:
        self_check(q)
        q.unplug("boot")
        q.send("r")
        out = q.expect(r"\[Enter\] continue.*?: ", 120).split("==== self-check")[-1]
        print("   | " + "\n   | ".join(out.strip().splitlines()[:8]))
        check("backup: check again says that the ISO stick is out, and keeps the hash",
              "The ISO stick is out" in out and "you can remove" not in out and hexlines(out) == iso_sha)
        q.send("")
        q.ask(r"Choice: ", "2")
        bring(q)
        brought_details(q, 2, 16)
        look_at_public(q)
        keystore_usb(q)
        used_public(q)
        start(q)
        out = q.ask(r"\[r\] register these keys now   \[b\] make a backup   \[Enter\] eject the USB disks: ", "b", 600)
        screen(out, "done")
        open(f"{work}/bundle.sha256", "w").write(hexlines(out.split("Public bundle: ")[-1]) + "\n")
        q.ask(r"How many backup sticks.*?: ", "")
        backup_in_one_port(q)
        q.ask(r"Type ERASE to go on: ", "ERASE")
        q.ask(r"USB stick password, \[Enter\] for that of the KEYSTORE stick: ", "")
        out = q.ask(r"A backup never signs\..*?\[Enter\] go on: ", "", 180)
        screen(out, "backup done")
        check("backup: written", "BACKUP WRITTEN: backup 1 of its run, made 20" in out)
        q.ask(r"\[Enter\] power off   \[m\] menu: ", "")
        check("backup: powered off by itself", q.wait_exit())
    finally:
        q.kill()
    ks_partition("bk", "PQBACKUP")
    subprocess.run(["cp", "--sparse=always", f"{work}/bk.img", f"{work}/bkold.img"], check=True)
    q = Qemu("backup-2", disks=("ks", "pub"))
    try:
        register_menu(q)
        out = q.ask(r"\[b\] update the backups   \[Enter\] eject the USB disks: ", "b", 600)
        screen(out, "registered")
        check("backup: the registration makes it old", "WARNING: 1 backup of these keys is now out of date." in out)
        q.ask(r"\[u\] update a backup stick   \[n\] make a new one   \[m\] menu: ", "u")
        backup_in_one_port(q)
        out = q.ask(r"\[b\] update one more backup   \[Enter\] go on: ", "", 180)
        check("backup: updated", "BACKUP UPDATED: backup 1 of its run" in out)
        q.ask(r"\[Enter\] power off   \[m\] menu: ", "m")
        q.ask(r"Choice: ", "4")
        q.ask(r"\[Enter\] when it is in: ", "")
        q.ask(r"Disk number.*?: ", "")
        q.ask(r"USB stick password: ", KS_PASS)
        q.ask(r"Keystore password: ", PW)
        out = q.ask(r"\[Enter\] back to the menu: ", "", 300)
        check("backup: check a stick passes", "Backup stick: 2 keys, 0 with problems" in out and "Check PASSED" in out)
        q.ask(r"Choice: ", "6")
        bring(q, stick=False)
        q.ask(IN_SIGNER, "n")
        q.ask(r"\[Enter\] when it is in: ", "")
        out = q.ask(r"No disk found.*?: ", "m")
        check("backup: register keys does not take it", "it is a backup stick. It never signs" in out)
        q.ask(r"\[Enter\] back to the menu: ", "")
        q.ask(r"Choice: ", "p")
        check("backup: powered off", q.wait_exit())
    finally:
        q.kill()
    check("backup: the other files of the PUBLIC stick are unchanged",
          all(stick_files("pub").get(f) == d for f, d in before.items()))


def scenario_restore():
    disk("ks2", 2 << 30)
    q = Qemu("restore", disks=("bkold",))
    try:
        q.expect(r"\[Enter\] continue.*?: ", 300)
        q.send("")
        q.ask(r"Choice: ", "8")
        q.ask(r"\[Enter\] when it is in: ", "")
        q.ask(r"Disk number.*?: ", "")
        q.ask(r"USB stick password: ", KS_PASS)
        q.ask(r"Keystore password of these keys: ", PW)
        screen(q.ask(IN_SIGNER, "n"), "restore")
        q.ask(r"of a signer that had them\? \[y/n\]: ", "n")
        q.expect(r"\[Enter\] when it is in   \[n\] I do not have it: ")
        q.unplug("bkold")
        q.plug("pub")
        q.send("")
        q.ask(r"Disk number.*?: ", "")
        out = q.expect(r"\[Enter\] when it is in: ", 60)
        screen(out, "restore")
        check("restore: the registration after the backup is found", "1 registration files are newer" in out)
        q.plug("ks2")
        q.send("")
        q.ask(r"Disk number.*?: ", "")
        q.ask(r"Type ERASE to go on: ", "ERASE")
        q.ask(r"USB stick password, \[Enter\] for that of the backup stick: ", "")
        out = q.ask(r"\[Enter\] eject the USB disks: ", "", 300)
        screen(out, "restored")
        check("restore: 2 keys", "RESTORED: 2 keys on a new KEYSTORE stick" in out)
        q.ask(r"\[Enter\] power off   \[m\] menu: ", "")
        check("restore: powered off by itself", q.wait_exit())
    finally:
        q.kill()
    ks_partition("ks2")
    scenario_check("ks2")
    q = Qemu("restore-register", disks=("ks2", "pub"))
    try:
        register_menu(q)
        registered(q, "restore", "REGISTERED: 2 validators on Test Net (0 signed now, 2 signed before)")
    finally:
        q.kill()


def scenario_full():
    disk("ks", 2 << 30)
    size = 48 << 20
    # Leaves less than 1 MiB.
    big = {"film.bin": os.urandom(1 << 20) * 46}
    used_stick("pub", size, "FAT32", big)
    q = Qemu("full", disks=("pub",))
    try:
        self_check(q)
        q.send("")
        q.ask(r"Choice: ", "1")
        bring(q, stick=False)
        details(q, 2, 16)
        phrase = " ".join(shown_words(q))
        q.ask(ALL_WORDS, "")
        q.ask(r"Word +1 of 24: ", phrase)
        keystore_usb(q)
        q.ask(r"\[Enter\] when it is in: ", "", 60)
        q.ask(r"Disk number.*?: ", "")
        out = q.expect(r"\[o\] another stick   \[f\] erase and format this one   \[m\] menu: ")
        why = re.search(r"cannot be used as it is: .*", out)
        check("full: the station says why the stick cannot be used", why is not None and "are needed" in why.group(0),
              why.group(0) if why else "")
        check("full: nothing written so far", stick_files("pub") == big)
        q.send("f")
        q.ask(r"Type ERASE to go on: ", "ERASE")
        q.expect(r"PUBLIC stick ready", 60)
        start(q)
        out, h = finish(q, "full")
        check("full: 2 keys built", "DONE: 2 validator keys on hoodi (2 built in this run" in out)
    finally:
        q.kill()
    host_side(h, 2)


def shell(name):
    """The ISO's kernel and initrd with a shell as init and the ISO's command line."""
    t = f"{work}/{name}-boot"
    os.makedirs(t, exist_ok=True)
    for f in ["/live/vmlinuz", "/live/initrd.zst", "/boot/grub/grub.cfg"]:
        subprocess.run(["osirrox", "-indev", iso, "-extract", f, f"{t}/{os.path.basename(f)}"], check=True,
                       capture_output=True)
    cmdline = re.search(r"linux /live/vmlinuz (.*)", open(f"{t}/grub.cfg").read()).group(1)
    cmdline = cmdline.replace("console=ttyS0,115200 console=tty0", "console=tty0 console=ttyS0,115200")
    return Qemu(name, kernel=(f"{t}/vmlinuz", f"{t}/initrd.zst", cmdline + " rdinit=/bin/bash"))


def scenario_nvshell():
    q = shell("nvshell")
    try:
        q.expect(r"(bash-[\d.]+#|# )\s*$", 300)
        for n, c in enumerate([
                "mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev; mount -t securityfs s /sys/kernel/security",
                "cat /proc/cmdline", "cat /sys/kernel/security/lockdown /sys/module/module/parameters/sig_enforce",
                "find /usr/lib/modules -name 'nvidia*.ko*'",
                "for m in nvidia nvidia_uvm nvidia_modeset; do echo $m: $(modinfo -F signer $m) $(modinfo -F sig_hashalgo $m) $(modinfo -F version $m); done",
                "modprobe nvidia; echo modprobe-nvidia-rc=$?; modprobe nvidia_uvm; echo modprobe-uvm-rc=$?",
                "dmesg | grep -iE 'nvidia|NVRM|verification|Loading of|signature|Lockdown' | tail -20",
                "cat /proc/sys/kernel/tainted; grep nvidia /proc/modules",
                "ls /usr/lib/x86_64-linux-gnu/ | grep -E 'libcuda|libnvidia-ml'; ls /usr/lib/firmware/nvidia 2>/dev/null | head",
                "/usr/local/bin/pqkeygen list-backends 2>&1"]):
            q.send(f"{c}; echo __DONE{n}__")
            out = q.expect(rf"\n__DONE{n}__\n", 180)
            print(f"$ {c}\n" + out.split("\n", 1)[-1].replace(f"__DONE{n}__", "").strip(), flush=True)
    finally:
        q.kill()



def scenario_gpudrivers():
    q = shell("gpudrivers")
    try:
        q.expect(r"(bash-[\d.]+#|# )\s*$", 300)
        q.send("mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev; mount -t securityfs s /sys/kernel/security; echo __READY__")
        q.expect(r"\n__READY__\n", 60)
        for m in ["i915", "xe", "amdgpu"]:
            q.send(f"modprobe {m}; echo rc=$? $(grep -c '^{m} ' /proc/modules) signer=$(modinfo -F signer {m}); echo __{m}__")
            out = q.expect(rf"\n__{m}__\n", 180)
            check(f"{m} loads with its dependencies", re.search(r"rc=0 1 signer=\S", out) is not None, out.strip().splitlines()[-2])
        q.send("cat /sys/kernel/security/lockdown /sys/module/module/parameters/sig_enforce; ls /sys/bus/pci/drivers | tr '\\n' ' '; echo; echo __END__")
        out = q.expect(r"\n__END__\n", 60)
        print(out.strip())
        check("lockdown and signed modules", "[confidentiality]" in out and "\nY\n" in out)
        if "rocm" in os.path.basename(iso):
            q.send("ls -l /dev/kfd; /usr/local/bin/pqkeygen list-backends 2>&1; /usr/local/bin/pqkeygen speed --backend hip; echo __HIP__")
            out = q.expect(r"\n__HIP__\n", 120)
            print(out.strip())
            check("the kernel has the ROCm device", re.search(r"\nc\S+ .* /dev/kfd", out) is not None)
            check("the HIP runtime starts", re.search(r"\nhip +built: .*no ROCm-capable device", out) is not None)
            check("the speed test of hip gives an error", re.search(r"\nerror: .*no ROCm-capable device", out) is not None)
        if "sycl" in os.path.basename(iso):
            # Without its libraries SYCL lists no device either, and gives no error. So the loader has to say what it
            # loads. The driver loads the compiler only for a GPU.
            q.send("ZE_ENABLE_LOADER_DEBUG_TRACE=1 /usr/local/bin/pqkeygen list-backends 2>&1 | grep -aE '^(sycl|vulkan) |Loading Driver'; "
                   "/usr/local/bin/pqkeygen speed --backend sycl; "
                   "ldd /usr/local/lib/*.so* /usr/lib/x86_64-linux-gnu/{libze_intel_gpu.so.1,libigc.so.2} | grep -c '=> /'; "
                   "ldd /usr/local/lib/*.so* /usr/lib/x86_64-linux-gnu/{libze_intel_gpu.so.1,libigc.so.2} 2>&1 | grep -iE 'not found|no such'; echo __SYCL__")
            out = q.expect(r"\n__SYCL__\n", 120)
            print(out.strip())
            check("the Level Zero driver loads", "Loading Driver libze_intel_gpu.so.1 succeeded" in out)
            check("SYCL starts and finds no device", re.search(r"\nsycl +built: no device", out) is not None)
            check("the speed test of sycl gives an error", "\nerror: no GPU found" in out)
            check("no library is missing", re.search(r"\n[1-9]\d+\n", out) is not None and "=> not found" not in out and "No such" not in out)
    finally:
        q.kill()


{"boot": scenario_boot, "new": scenario_new, "check": scenario_check,
 "resume": scenario_resume, "cut": scenario_cut, "register": scenario_register, "later": scenario_later, "full": scenario_full,
 "backup": scenario_backup, "restore": scenario_restore,
 "nvshell": scenario_nvshell, "gpudrivers": scenario_gpudrivers}[scenario]()
print("RESULT:", "FAIL " + ", ".join(failed) if failed else "PASS")
sys.exit(1 if failed else 0)
