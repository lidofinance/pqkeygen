//! Process setup and host checks (Linux and macOS).

use std::alloc::{GlobalAlloc, Layout};
use std::io::{BufRead, Write};
use std::os::fd::AsRawFd;

use zeroize::Zeroizing;

/// An allocator that wipes every block of up to [`MAX_WIPED`] bytes before it frees it. Text helpers, the standard library
/// and other crates make copies of a mnemonic or a password that nobody else wipes. Memory that a GPU library allocates
/// itself is not covered, nor is the stack.
pub struct Wiping<A>(pub A);

/// The largest blocks with secrets are those of a leanVRF subtree of a full key, 3,670,016 bytes, which leanVM does not
/// wipe. Text, seeds and passwords are far smaller. Larger blocks are tree nodes, which are public. A CPU build takes less
/// than 1% longer than with a limit of 64 KiB.
const MAX_WIPED: usize = 4 << 20;

// SAFETY: every call goes to `A` with the caller's own arguments. The default `realloc` allocates, copies and frees, so
// the old block of a buffer that grows is wiped too.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Wiping<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe {
            if layout.size() <= MAX_WIPED {
                p.write_bytes(0, layout.size());
                // The compiler may drop writes to memory that is freed next. It has to assume that this reads them.
                std::arch::asm!("/* {0} */", in(reg) p, options(nostack, preserves_flags, readonly));
            }
            self.0.dealloc(p, layout)
        }
    }
}

/// No core dumps, files private by default, and on Linux not ptrace-able by other users' processes. macOS has no
/// PR_SET_DUMPABLE; there only the first two apply.
pub fn harden() {
    unsafe {
        libc::umask(0o077);
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &none) != 0 {
            eprintln!("warning: could not disable core dumps");
        }
        #[cfg(target_os = "linux")]
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            eprintln!("warning: could not mark the process non-dumpable");
        }
    }
}

/// Network interfaces other than loopback whose state is up. An unreadable /sys/class/net is an error, not "none".
#[cfg(target_os = "linux")]
pub fn interfaces_up() -> Result<Vec<String>, String> {
    interfaces_up_in(std::path::Path::new("/sys/class/net"))
}

/// Network interfaces that are up and have an address that can reach a network, from getifaddrs. Systems without
/// /sys/class/net (macOS) use this.
#[cfg(not(target_os = "linux"))]
pub fn interfaces_up() -> Result<Vec<String>, String> {
    interfaces_up_getifaddrs()
}

/// One getifaddrs entry: an interface name, its flags, and one of its addresses (if it is IPv4 or IPv6).
#[cfg_attr(target_os = "linux", allow(dead_code))]
#[derive(Clone, Debug)]
pub struct IfAddr {
    pub name: String,
    pub flags: u32,
    pub ip: Option<std::net::IpAddr>,
}

/// The rule over getifaddrs entries: an interface counts if it is not loopback, has IFF_UP and IFF_RUNNING, and has
/// an IPv4 address (link-local 169.254/16 included) or an IPv6 address outside fe80::/10. macOS keeps utun, awdl
/// and llw interfaces up with only fe80:: addresses while it is offline; they do not count.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn interfaces_up_from(entries: &[IfAddr]) -> Vec<String> {
    let (up, running, loopback) = (libc::IFF_UP as u32, libc::IFF_RUNNING as u32, libc::IFF_LOOPBACK as u32);
    let mut out: Vec<String> = entries
        .iter()
        .filter(|e| e.flags & loopback == 0 && e.flags & up != 0 && e.flags & running != 0)
        .filter(|e| match e.ip {
            Some(std::net::IpAddr::V4(_)) => true,
            Some(std::net::IpAddr::V6(a)) => a.segments()[0] & 0xffc0 != 0xfe80,
            None => false,
        })
        .map(|e| e.name.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Every interface address getifaddrs reports.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn getifaddrs_entries() -> Result<Vec<IfAddr>, String> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(format!("cannot list network interfaces (getifaddrs): {}", std::io::Error::last_os_error()));
    }
    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
        let ip = if ifa.ifa_addr.is_null() {
            None
        } else {
            match i32::from(unsafe { (*ifa.ifa_addr).sa_family }) {
                libc::AF_INET => {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    Some(std::net::IpAddr::V4(u32::from_be(sin.sin_addr.s_addr).into()))
                }
                libc::AF_INET6 => {
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    Some(std::net::IpAddr::V6(sin6.sin6_addr.s6_addr.into()))
                }
                _ => None,
            }
        };
        out.push(IfAddr { name, flags: ifa.ifa_flags as u32, ip });
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

/// [`interfaces_up_from`] over this host's getifaddrs.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn interfaces_up_getifaddrs() -> Result<Vec<String>, String> {
    Ok(interfaces_up_from(&getifaddrs_entries()?))
}

/// [`interfaces_up`] over a sysfs-style directory: one subdirectory per interface with `operstate` and `flags`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn interfaces_up_in(root: &std::path::Path) -> Result<Vec<String>, String> {
    let dir =
        std::fs::read_dir(root).map_err(|e| format!("cannot list network interfaces ({}): {e}", root.display()))?;
    let mut up: Vec<String> = dir
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let state = std::fs::read_to_string(e.path().join("operstate")).unwrap_or_default();
            let flags = std::fs::read_to_string(e.path().join("flags")).unwrap_or_default();
            // IFF_UP is bit 0 of flags; operstate "unknown" is common for virtual links that do carry traffic.
            let flag_up = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).is_ok_and(|f| f & 1 == 1);
            (name != "lo" && (state.trim() == "up" || (state.trim() == "unknown" && flag_up))).then_some(name)
        })
        .collect();
    up.sort();
    Ok(up)
}

/// The offline rule: refuse while any interface is up, unless `allow_network`; then only warn.
pub fn check_offline(up: Result<Vec<String>, String>, allow_network: bool) -> Result<(), String> {
    match up {
        Ok(up) if up.is_empty() => Ok(()),
        Ok(up) if allow_network => {
            eprintln!(
                "WARNING: network interfaces up: {} (--allow-network). Keygen should run offline.",
                up.join(", ")
            );
            Ok(())
        }
        Ok(up) => Err(format!(
            "network interfaces up: {}. Take them down, or pass --allow-network to run anyway",
            up.join(", ")
        )),
        Err(why) if allow_network => {
            eprintln!("WARNING: {why} (--allow-network)");
            Ok(())
        }
        Err(why) => Err(format!("{why}; pass --allow-network to run anyway")),
    }
}

pub fn is_tty(fd: i32) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

pub fn stdin_is_tty() -> bool {
    is_tty(0)
}

/// Rows and columns of the terminal on `fd`, 0 if it does not say.
pub fn terminal_size(fd: i32) -> (u16, u16) {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) } != 0 {
        return (0, 0);
    }
    (size.ws_row, size.ws_col)
}

/// Reads one line from the controlling terminal with echo off. The trailing newline is removed.
pub fn prompt_hidden(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let fd = tty.as_raw_fd();
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut quiet = old;
    quiet.c_lflag &= !libc::ECHO;
    quiet.c_lflag |= libc::ECHONL;
    (&tty).write_all(prompt.as_bytes())?;
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut line = Zeroizing::new(String::new());
    let read = std::io::BufReader::new(&tty).read_line(&mut line);
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &old) };
    read?;
    strip_newline(&mut line);
    Ok(line)
}

/// Reads one line from the controlling terminal, echoed, without the trailing newline. EOF gives "".
pub fn prompt_line(prompt: &str) -> std::io::Result<String> {
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    (&tty).write_all(prompt.as_bytes())?;
    let mut line = String::new();
    std::io::BufReader::new(&tty).read_line(&mut line)?;
    strip_newline(&mut line);
    Ok(line)
}

/// Removes one trailing "\n" or "\r\n".
pub fn strip_newline(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
}

/// Warns if others than the owner can read or change a file with a secret.
pub fn warn_if_shared(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path)
        && meta.is_file()
        && meta.permissions().mode() & 0o077 != 0
    {
        eprintln!("warning: {} is open to group or others. Use chmod 600", path.display());
    }
}

/// A secret from a file (or /dev/fd/N): its contents without one trailing newline. Warns if others can read it.
pub fn read_secret_file(path: &std::path::Path) -> Result<Zeroizing<String>, String> {
    warn_if_shared(path);
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
    let mut s =
        Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_| format!("{}: not UTF-8", path.display()))?);
    strip_newline(&mut s);
    Ok(s)
}

#[cfg(test)]
mod tests {
    use std::alloc::System;
    use std::cell::Cell;

    use super::*;

    const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

    thread_local! {
        /// Blocks of this thread that were freed with one of the longer words of [`PHRASE`] in them.
        static LEFT: Cell<usize> = const { Cell::new(0) };
        /// Bytes to look for in the blocks of any size that this thread frees, if they are not zero, and how many had them.
        static BYTES: Cell<([u8; 32], usize)> = const { Cell::new(([0; 32], 0)) };
    }

    /// Looks at every block that is freed.
    struct Watch;

    unsafe impl GlobalAlloc for Watch {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            unsafe { System.alloc_zeroed(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if l.size() <= MAX_WIPED {
                let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
                if block.windows(7).any(|w| w == b"sausage" || w == b"SAUSAGE") {
                    let _ = LEFT.try_with(|c| c.set(c.get() + 1));
                }
            }
            let (bytes, n) = BYTES.try_with(Cell::get).unwrap_or_default();
            if bytes != [0; 32] {
                let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
                if block.windows(32).any(|w| w == bytes) {
                    let _ = BYTES.try_with(|c| c.set((bytes, n + 1)));
                }
            }
            unsafe { System.dealloc(p, l) }
        }
    }

    /// The tests run on the allocator of the program, with the watch below it.
    #[global_allocator]
    static ALLOC: Wiping<Watch> = Wiping(Watch);

    #[test]
    fn freed_memory_has_no_secret() {
        // The watch sees a block that is not wiped.
        let l = Layout::array::<u8>(PHRASE.len()).unwrap();
        unsafe {
            let p = Watch.alloc(l);
            p.copy_from(PHRASE.as_ptr(), PHRASE.len());
            Watch.dealloc(p, l);
        }
        assert_eq!(LEFT.take(), 1);

        let file = std::env::temp_dir().join(format!("pqkeygen-secret-{}", std::process::id()));
        std::fs::write(&file, PHRASE).unwrap();
        assert_eq!(read_secret_file(&file).unwrap().len(), PHRASE.len());
        std::fs::write(&file, [PHRASE.as_bytes(), b"\xff"].concat()).unwrap();
        assert!(read_secret_file(&file).is_err());
        std::fs::remove_file(&file).unwrap();
        // Copies that nothing wipes on its own.
        let mut line = String::new();
        std::io::BufReader::new(PHRASE.as_bytes()).read_line(&mut line).unwrap();
        for _ in 0..9 {
            line.push_str(&format!(" {}", PHRASE.to_uppercase()));
        }
        drop(line);
        let m = pqkeygen_core::derive::Mnemonic::parse(PHRASE, None).unwrap();
        assert_eq!(m.to_seed(PHRASE).len(), 64);
        drop(m);
        drop(pqkeygen_core::keystore::encode_password(PHRASE));
        #[cfg(target_os = "linux")]
        {
            drop(crate::station::words::parse_typed(&PHRASE.to_uppercase()).unwrap());
            drop(crate::station::words::grid(PHRASE));
        }
        assert_eq!(LEFT.take(), 0);
    }

    /// The blocks with the leanVRF secrets of a full key are the largest ones that the allocator has to wipe.
    #[test]
    fn freed_memory_has_no_vrf_secret() {
        use pqkeygen_backend::tree::VrfKeyContext;
        let (seed, node) = ([0x5a; 32], 3u64);
        let ctx = VrfKeyContext::pruned(seed, 0..=u32::MAX).unwrap();
        let slots = node << ctx.level()..(node + 1) << ctx.level();
        let secrets = lean_vrf::internals::subtrees(&seed, &(0..1 << 32), slots, ctx.level()).0;
        for bytes in [secrets[5000][..32].try_into().unwrap(), seed] {
            BYTES.set((bytes, 0));
            drop(vec![bytes; MAX_WIPED / 32 + 1]);
            assert_eq!(BYTES.get().1, 1, "the watch sees a block that is not wiped");
            BYTES.set((bytes, 0));
            ctx.subtree_root(node);
            assert_eq!(BYTES.replace(([0; 32], 0)).1, 0);
        }
        // A proof has the secret of its own slot only, so look for the one beside it.
        let key = lean_vrf::VrfKey::pruned(seed, 0..=(1 << 22) - 1).unwrap();
        let other = lean_vrf::internals::subtrees(&seed, &(0..1 << 22), 0..1 << 10, 10).0[7];
        BYTES.set((other[..32].try_into().unwrap(), 0));
        key.proof(6).unwrap();
        assert_eq!(BYTES.replace(([0; 32], 0)).1, 0);
    }

    fn iface(root: &std::path::Path, name: &str, state: &str, flags: &str) {
        let d = root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("operstate"), format!("{state}\n")).unwrap();
        std::fs::write(d.join("flags"), format!("{flags}\n")).unwrap();
    }

    #[test]
    fn offline_rule() {
        let root = std::env::temp_dir().join(format!("pqkeygen-net-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        iface(&root, "lo", "unknown", "0x9");
        iface(&root, "eth0", "down", "0x1002");
        assert_eq!(interfaces_up_in(&root).unwrap(), Vec::<String>::new());
        assert!(check_offline(interfaces_up_in(&root), false).is_ok(), "only loopback");

        iface(&root, "wg0", "unknown", "0x91"); // a tunnel: state unknown, IFF_UP set
        iface(&root, "eth1", "up", "0x1003");
        assert_eq!(interfaces_up_in(&root).unwrap(), ["eth1", "wg0"]);
        let refused = check_offline(interfaces_up_in(&root), false).unwrap_err();
        assert!(refused.contains("eth1, wg0") && refused.contains("--allow-network"), "{refused}");
        assert!(check_offline(interfaces_up_in(&root), true).is_ok(), "the override only warns");

        let missing = root.join("nope");
        assert!(check_offline(interfaces_up_in(&missing), false).is_err(), "unreadable sysfs fails closed");
        assert!(check_offline(interfaces_up_in(&missing), true).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn entry(name: &str, flags: libc::c_int, ip: Option<&str>) -> IfAddr {
        IfAddr { name: name.into(), flags: flags as u32, ip: ip.map(|s| s.parse().unwrap()) }
    }

    /// The macOS rule, on entries shaped like an offline and then an online Mac.
    #[test]
    fn offline_rule_getifaddrs() {
        let (up, run, lo) = (libc::IFF_UP, libc::IFF_RUNNING, libc::IFF_LOOPBACK);
        let mut offline = vec![
            entry("lo0", up | run | lo, Some("127.0.0.1")),
            entry("lo0", up | run | lo, Some("::1")),
            entry("lo0", up | run | lo, None),
            entry("en0", up, None), // Wi-Fi on, not joined
            entry("utun0", up | run, Some("fe80::1234:5678:9abc:def0")),
            entry("awdl0", up | run, Some("fe80::ab:cdff:fe01:2345")),
            entry("llw0", up | run, None),
            entry("bridge0", up, None),
            entry("en5", 0, Some("192.168.1.20")), // down, stale address
        ];
        assert_eq!(interfaces_up_from(&offline), Vec::<String>::new());
        assert!(check_offline(Ok(interfaces_up_from(&offline)), false).is_ok());

        offline.push(entry("en0", up | run, Some("192.168.1.10")));
        offline.push(entry("en0", up | run, Some("fe80::1")));
        offline.push(entry("utun3", up | run, Some("fd00:abcd::2"))); // a VPN with a routable address
        offline.push(entry("en7", up | run, Some("169.254.3.4"))); // self-assigned: still a link
        let online = offline;
        assert_eq!(interfaces_up_from(&online), ["en0", "en7", "utun3"]);
        let refused = check_offline(Ok(interfaces_up_from(&online)), false).unwrap_err();
        assert!(refused.contains("en0, en7, utun3") && refused.contains("--allow-network"), "{refused}");
        assert!(check_offline(Ok(interfaces_up_from(&online)), true).is_ok());
    }

    /// getifaddrs itself, here on Linux: it lists loopback and never reports it as up.
    #[test]
    fn getifaddrs_lists_loopback_but_never_counts_it() {
        let entries = getifaddrs_entries().unwrap();
        assert!(entries.iter().any(|e| e.name == "lo" || e.name == "lo0"), "{entries:?}");
        let up = interfaces_up_getifaddrs().unwrap();
        assert!(!up.iter().any(|n| n == "lo" || n == "lo0"), "{up:?}");
        eprintln!("getifaddrs: up {up:?}");
    }
}
