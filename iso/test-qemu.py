#!/usr/bin/env python3
"""Boots the station ISO headless in QEMU and drives the station menu over the serial console. TEST MNEMONICS ONLY.

usage: test-qemu.py SCENARIO ISO WORKDIR [--firmware uefi|secboot|bios] [--medium cdrom|usb|virtio|ahci]

Scenarios:
  boot     the self-check screen: offline, no swap, lockdown, ISO hash (= sha256 of the ISO), Secure Boot as the
           firmware has it; then power off.
  new      a new mnemonic (read off the screen, retyped), 2 hoodi trial keys; the KEYSTORE and PUBLIC USB disks are
           hot-plugged when the station asks; checks the partition tables, the LUKS header and the PUBLIC files on
           the host afterwards.
  check    boots with WORKDIR's two disks plugged in and runs "check a key USB" (after new or resume).
  oldcheck check with the KEYSTORE disk moved to the layout before the station wrote a partition table (LUKS on
           the whole disk), made on the host from WORKDIR's ks.img.
  resume   own mnemonic (the public 24-word test mnemonic), 3 hoodi trial keys of height 20, QEMU killed during
           key 2, booted again with the disks in: resume finishes the run from the KEYSTORE USB.
  nvshell  direct kernel boot of the ISO's kernel and initrd with rdinit=/bin/bash and the ISO's command line:
           loads the nvidia modules under module.sig_enforce=1 and prints their signer (nvidia variant).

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
    text = re.sub(r"\x1b\][^\x1b\x07]*(\x1b\\|\x07)|\x1b\[[0-9;?]*[A-Za-z]", "", text)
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
            cmd += {"usb": ["-device", "usb-storage,bus=xhci.0,drive=boot,bootindex=0"],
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
        consumed; returns the text from there to the end of the match."""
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

    def plug(self, name):
        self.hmp(f"drive_add 0 if=none,id={name},file={work}/{name}.img,format=raw")
        self.hmp(f"device_add usb-storage,bus=xhci.0,drive={name},id={name}dev,removable=on")
        time.sleep(3)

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


def details(q, count, b):
    q.ask(r"Network \[2\]: ", "2")
    q.ask(r"First validator index \[0\]: ", "0")
    q.ask(r"Number of validators \[1\]: ", str(count))
    q.ask(r"Passes, 1 to 5.*?\[2\]: ", "")
    q.ask(r"Key height \[32\]: ", str(b))
    out = q.ask(r"\[Enter\] go on   \[e\] edit   \[m\] menu: ", "", 300)
    keep = ("Network ", "Validators", "Key height", "Passes ", "Backend ", "Time estimate")
    print("   | " + "\n   | ".join(l for l in out.splitlines() if l.startswith(keep)))
    q.ask(r"Keystore password: ", PW)
    q.ask(r"Again: ", PW)


def usb(q):
    q.expect(r"Insert the KEYSTORE USB stick.*?\[Enter\] when it is in: ", 60)
    q.plug("ks")
    q.send("")
    out = q.expect(r"Disk number.*?: ")
    print("   | " + "\n   | ".join(out.strip().splitlines()[-3:]))
    q.send("")
    q.ask(r"Type ERASE to go on: ", "ERASE")
    q.ask(r"USB stick password: ", KS_PASS)
    q.ask(r"Again: ", KS_PASS)
    q.expect(r"KEYSTORE USB ready", 180)
    q.expect(r"\[Enter\] when it is in: ", 60)
    q.plug("pub")
    q.send("")
    out = q.expect(r"Disk number.*?: ")
    print("   | " + "\n   | ".join(out.strip().splitlines()[-3:]))
    check("PUBLIC disk offered as NEW, the KEYSTORE disk not offered", "NEW" in out and "LUKS" not in out)
    q.send("")
    q.ask(r"Type ERASE to go on: ", "ERASE")
    q.expect(r"PUBLIC USB ready", 60)


def finish(q, tag):
    out = q.expect(r"\[Enter\] eject the USB disks: ", 3600)
    h = hexlines(out.split("Public bundle sha256")[-1])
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


def ks_partition():
    """KEYSTORE image checks: a protective MBR, a GPT with one PQKEYSTORE partition, LUKS2 at its start. Returns the
    partition's byte offset and length."""
    path = f"{work}/ks.img"
    head = open(path, "rb").read(4096)
    parts = gpt(path) or []
    print(f"   KEYSTORE GPT: {[(n, str(t), a, b, hex(x)) for n, t, a, b, x in parts]}")
    check("KEYSTORE disk: protective MBR, GPT with one partition", head[450] == 0xEE and len(parts) == 1)
    name, typ, first, last, attrs = parts[0]
    check("KEYSTORE partition: name PQKEYSTORE, type Linux LUKS, attributes hidden + no drive letter",
          name == "PQKEYSTORE" and typ == LUKS_TYPE and attrs >> 62 == 3, f"{name} {typ} {attrs:#x}")
    with open(path, "rb") as f:
        f.seek(first * 512)
        ks = f.read(4096)
    check(f"KEYSTORE partition at LBA {first}: LUKS2 header, label PQKEYSTORE; none at the disk start",
          ks[:6] == b"LUKS\xba\xbe" and ks[6:8] == b"\0\2" and ks[24:34] == b"PQKEYSTORE" and head[:4] != b"LUKS")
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
    sums = subprocess.run(["mtype", "-i", img, "::/SHA256SUMS"], capture_output=True).stdout
    check("PUBLIC: sha256(SHA256SUMS) = the hash on the screen", hashlib.sha256(sums).hexdigest() == bundle_hash)
    ok = len(sums) > 0
    for line in sums.decode().splitlines():
        h, name = line.split("  ", 1)
        data = subprocess.run(["mtype", "-i", img, "::/" + name], capture_output=True).stdout
        ok &= hashlib.sha256(data).hexdigest() == h
    check("PUBLIC: every file matches SHA256SUMS", ok)
    manifest = json.loads(subprocess.run(["mtype", "-i", img, "::/manifest.json"], capture_output=True).stdout)
    want = ["SHA256SUMS", "manifest.json", "station-summary.txt"]
    for k in manifest["keys"]:
        stem = f"{k['path'].replace('/', '_')}-{k['time']}"
        want += [f"validator_keys/keystore-{stem}.{x}" for x in ("vrfcache", "xmsscache")]
    check(f"PUBLIC: one manifest with {keys} keys of one run, their caches, no keystore, no signing_protection file",
          len(manifest["keys"]) == keys and len({k["time"] for k in manifest["keys"]}) == 1
          and [f.rstrip("/") for f in files if f.rstrip("/") != "validator_keys"] == sorted(want))
    summary = subprocess.run(["mtype", "-i", img, "::/station-summary.txt"], capture_output=True, text=True).stdout
    print("   " + summary.replace("\n", "\n   "))


def scenario_boot():
    q = Qemu(f"boot-{firmware}-{medium}")
    try:
        self_check(q)
        q.send("p")
        check("powered off from the self-check", q.wait_exit())
    finally:
        q.kill()


def scenario_new():
    disk("ks", 2 << 30)
    disk("pub", 1 << 30)
    q = Qemu("new")
    try:
        self_check(q)
        q.send("")
        q.ask(r"Choice: ", "1")
        details(q, 2, 16)
        out = q.expect(r"\[Enter\] when the words are written down: ", 60)
        words = dict(re.findall(r"(\d+)\. ([a-z]+)", out.split("Nobody else may see this screen.")[-1]))
        phrase = " ".join(words.get(str(i), "?") for i in range(1, 25))
        check("24 English words shown", len(words) == 24)
        q.send("")
        wrong = phrase.split(" ")
        wrong[4] = "zoo" if wrong[4] != "zoo" else "abandon"
        for i, w in enumerate(wrong[:5]):
            q.ask(rf"Word +{i + 1} of 24: ", w)
        out = q.expect(r"Word +5 of 24: ")
        check("a wrong word in the retyped mnemonic is caught", "Word 5 does not match" in out)
        q.send(phrase.split(" ")[4])
        for i, w in enumerate(phrase.split(" ")[5:], 6):
            q.ask(rf"Word +{i} of 24: ", w[:4])
        q.expect(r"The mnemonic matches")
        usb(q)
        out, h = finish(q, "new")
        check("new: 2 keys built", "DONE: 2 validator keys on hoodi (2 built in this run" in out)
        open(f"{work}/bundle.sha256", "w").write(h + "\n")
    finally:
        q.kill()
    host_side(h, 2)


def scenario_check(ks="ks"):
    h = open(f"{work}/bundle.sha256").read().strip()
    q = Qemu("check" if ks == "ks" else "oldcheck", disks=(ks, "pub"))
    try:
        q.expect(r"\[Enter\] continue.*?: ", 300)
        q.send("")
        q.ask(r"Choice: ", "4")
        q.ask(r"\[Enter\] when it is in: ", "")
        out = q.expect(r"Disk number.*?: ")
        q.send(re.search(r"^  (\d)  \S+ .*LUKS PQKEYSTORE", out, re.M).group(1))
        q.ask(r"USB stick password: ", KS_PASS)
        q.ask(r"Keystore password: ", PW, 120)
        out = q.ask(r"Compare with the PUBLIC USB too\? .*?: ", "", 300)
        keep = ("  OK", "  FAIL", "KEYSTORE USB", "Run record")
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


def scenario_oldcheck():
    off, length = ks_partition()
    with open(f"{work}/ks.img", "rb") as src, open(f"{work}/ksold.img", "wb") as dst:
        src.seek(off)
        while length:
            b = src.read(min(length, 1 << 24))
            dst.write(b)
            length -= len(b)
    check("ksold.img: LUKS2 at offset 0 (whole-disk layout)", open(f"{work}/ksold.img", "rb").read(6) == b"LUKS\xba\xbe")
    try:
        scenario_check("ksold")
    finally:
        os.remove(f"{work}/ksold.img")


def scenario_resume():
    disk("ks", 2 << 30)
    disk("pub", 1 << 30)
    q = Qemu("resume-1")
    try:
        self_check(q)
        q.send("")
        q.ask(r"Choice: ", "2")
        details(q, 3, 20)
        q.ask(r"How many words.*?: ", "24")
        q.ask(r"Word +1 of 24: ", MNEMONIC24)
        out = q.ask(r"Mnemonic accepted: .*?\[Y/n\]: ", "")
        check("mnemonic language detected", "language english" in out)
        q.ask(r"Mnemonic passphrase.*?: ", "")
        usb(q)
        q.expect(r"-- key 2/3", 1800)
        q.expect(r"key 2/3 \| xmss units", 900)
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
        q.ask(r"Keystore password of this run: ", PW)
        q.ask(r"\[Enter\] when it is in: ", "")
        q.ask(r"Disk number.*?: ", "")
        out, h = finish(q, "resume")
        check("resume: key 1 skipped", "done in an earlier run, skipped" in out)
        check("resume: key 2 reused checkpoint units", re.search(r"xmss: [1-9]\d* of \d+ units reused", out) is not None)
        check("resume: 3 keys, 2 built after the cut", "DONE: 3 validator keys on hoodi (2 built in this run" in out)
        open(f"{work}/bundle.sha256", "w").write(h + "\n")
    finally:
        q.kill()
    host_side(h, 3)


def scenario_nvshell():
    t = tempfile.mkdtemp()
    for f in ["/live/vmlinuz", "/live/initrd.zst", "/boot/grub/grub.cfg"]:
        subprocess.run(["osirrox", "-indev", iso, "-extract", f, f"{t}/{os.path.basename(f)}"], check=True,
                       capture_output=True)
    cmdline = re.search(r"linux /live/vmlinuz (.*)", open(f"{t}/grub.cfg").read()).group(1)
    cmdline = cmdline.replace("console=ttyS0,115200 console=tty0", "console=tty0 console=ttyS0,115200")
    q = Qemu("nvshell", kernel=(f"{t}/vmlinuz", f"{t}/initrd.zst", cmdline + " rdinit=/bin/bash"))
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
        shutil.rmtree(t)


{"boot": scenario_boot, "new": scenario_new, "check": scenario_check, "oldcheck": scenario_oldcheck,
 "resume": scenario_resume,
 "nvshell": scenario_nvshell}[scenario]()
print("RESULT:", "FAIL " + ", ".join(failed) if failed else "PASS")
sys.exit(1 if failed else 0)
