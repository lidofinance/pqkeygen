//! pqkeygen in a network namespace of its own, which has no interface that is up.

use std::os::unix::process::CommandExt;
use std::process::Command;

/// Seconds for one key. A full key with 2 passes took 13 minutes, and one with 5 passes takes under an hour. A card that
/// hangs would cost money for 3 days.
const LIMIT: u32 = 3 * 3600;

/// Writes a small file. Only calls that are allowed between fork and exec.
fn put(path: &std::ffi::CStr, text: &[u8]) -> std::io::Result<()> {
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = libc::write(fd, text.as_ptr().cast(), text.len());
        let e = std::io::Error::last_os_error();
        libc::close(fd);
        if n == text.len() as isize { Ok(()) } else { Err(e) }
    }
}

/// Takes the network away from `c`, like `unshare -rn`. A plain network namespace is refused in Confidential Space, and one
/// with a user namespace works. It also gives the child [`LIMIT`] and an environment with the driver's folder only.
pub fn no_network(c: &mut Command) {
    isolate(c, LIMIT)
}

fn isolate(c: &mut Command, limit: u32) {
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let (uids, gids) = (format!("0 {uid} 1\n"), format!("0 {gid} 1\n"));
    c.env_clear().env("LD_LIBRARY_PATH", "/usr/local/nvidia/lib64").env("PATH", "/usr/bin:/bin");
    // SAFETY: the closure makes system calls only, with memory that is there before the fork.
    unsafe {
        c.pre_exec(move || {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The files below belong to somebody else while the process is not dumpable. The new program sets this again.
            libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
            put(c"/proc/self/setgroups", b"deny")?;
            put(c"/proc/self/uid_map", uids.as_bytes())?;
            put(c"/proc/self/gid_map", gids.as_bytes())?;
            // The timer stays through exec, and its signal ends the child.
            libc::alarm(limit);
            Ok(())
        })
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_without_a_network() {
        let mut c = Command::new("/bin/sh");
        c.env("SECRET", "x").args(["-c", "tail -n +3 /proc/self/net/dev | cut -d: -f1; id -u; echo \"[$SECRET]\""]);
        no_network(&mut c);
        let o = c.output().unwrap();
        let text = String::from_utf8_lossy(&o.stdout);
        assert_eq!(text.split_whitespace().collect::<Vec<_>>(), ["lo", "0", "[]"], "{o:?}");
        // A child that hangs ends.
        let mut c = Command::new("/bin/sleep");
        c.arg("60");
        isolate(&mut c, 1);
        assert_eq!(std::os::unix::process::ExitStatusExt::signal(&c.status().unwrap()), Some(libc::SIGALRM));
        // Nothing leaves it.
        let mut c = Command::new("/usr/bin/curl");
        c.args(["-q", "--silent", "--max-time", "5", "http://127.0.0.1:1/"]);
        no_network(&mut c);
        assert_eq!(c.status().unwrap().code(), Some(7), "curl: could not connect");
    }
}
