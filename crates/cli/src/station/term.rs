//! The station's terminal: plain lines on stdin and stdout, no full-screen library. The same code runs on the VGA
//! console and on a serial line.

use std::io::{self, Write};

use zeroize::{Zeroize, Zeroizing};

pub trait Term: Sync {
    /// Prints `text` as it is.
    fn out(&self, text: &str);
    /// Clears the screen and, where the terminal keeps one, its scrollback.
    fn clear(&self);
    /// One echoed line, without the newline.
    fn line(&self, prompt: &str) -> io::Result<String>;
    /// One echoed line that may be secret (a mnemonic word), without the newline.
    fn shown(&self, prompt: &str) -> io::Result<Zeroizing<String>>;
    /// One line with echo off, without the newline.
    fn hidden(&self, prompt: &str) -> io::Result<Zeroizing<String>>;
}

/// The process's own terminal on fd 0 and fd 1 (systemd hands the station its tty there).
pub struct Tty;

/// Reads one line from fd 0 a byte at a time, so nothing is left in a buffer between an echoed and a hidden read.
/// EOF before any byte is an error: a station without a terminal must stop, not loop.
fn read_line_fd0() -> io::Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(256));
    loop {
        let mut b = 0u8;
        let n = unsafe { libc::read(0, (&raw mut b).cast(), 1) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            if line.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of input"));
            }
            break;
        }
        if b == b'\n' {
            break;
        }
        line.push(b);
        b.zeroize();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

fn into_string(mut bytes: Zeroizing<Vec<u8>>) -> io::Result<Zeroizing<String>> {
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            e.into_bytes().zeroize();
            Err(io::Error::new(io::ErrorKind::InvalidData, "input is not UTF-8"))
        }
    }
}

impl Term for Tty {
    fn out(&self, text: &str) {
        let mut o = io::stdout().lock();
        let _ = o.write_all(text.as_bytes());
        let _ = o.flush();
    }

    fn clear(&self) {
        self.out("\x1b[H\x1b[2J\x1b[3J");
    }

    fn line(&self, prompt: &str) -> io::Result<String> {
        self.out(prompt);
        Ok(into_string(read_line_fd0()?)?.to_string())
    }

    fn shown(&self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.out(prompt);
        into_string(read_line_fd0()?)
    }

    fn hidden(&self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.out(prompt);
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        let tty = unsafe { libc::tcgetattr(0, &mut old) } == 0;
        if tty {
            let mut quiet = old;
            quiet.c_lflag &= !libc::ECHO;
            quiet.c_lflag |= libc::ECHONL;
            if unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &quiet) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let r = read_line_fd0();
        if tty {
            unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &old) };
        }
        into_string(r?)
    }
}

/// A scripted terminal for tests: input lines in order, output collected.
#[cfg(test)]
pub struct Script {
    input: std::sync::Mutex<std::collections::VecDeque<String>>,
    pub output: std::sync::Mutex<String>,
}

#[cfg(test)]
impl Script {
    pub fn new(lines: &[&str]) -> Self {
        Self {
            input: std::sync::Mutex::new(lines.iter().map(|s| s.to_string()).collect()),
            output: std::sync::Mutex::new(String::new()),
        }
    }

    pub fn text(&self) -> String {
        self.output.lock().unwrap().clone()
    }

    fn next(&self, prompt: &str) -> io::Result<String> {
        self.out(prompt);
        let l = self.input.lock().unwrap().pop_front();
        let l = l.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, format!("script ended at {prompt:?}")))?;
        self.out(&format!("<{l}>\n"));
        Ok(l)
    }
}

#[cfg(test)]
impl Term for Script {
    fn out(&self, text: &str) {
        self.output.lock().unwrap().push_str(text);
    }

    fn clear(&self) {
        self.out("\n[clear]\n");
    }

    fn line(&self, prompt: &str) -> io::Result<String> {
        self.next(prompt)
    }

    fn shown(&self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.next(prompt).map(Zeroizing::new)
    }

    fn hidden(&self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.next(prompt).map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    use super::*;

    /// Runs only inside [`tty_on_a_pseudo_terminal`].
    #[test]
    #[ignore = "needs the pseudo-terminal of tty_on_a_pseudo_terminal"]
    fn tty_child() {
        let long = Tty.line("LINE? ").unwrap();
        let secret = Tty.hidden("HIDDEN? ").unwrap();
        let after = Tty.line("AFTER? ").unwrap();
        println!("lengths {} {} {}", long.len(), secret.len(), after.len());
    }

    /// Echoed and hidden lines on a real terminal, from util-linux `script`: the hidden one never shows.
    #[test]
    fn tty_on_a_pseudo_terminal() {
        let exe = std::env::current_exe().unwrap();
        let child = format!("'{}' --ignored --exact --nocapture station::term::tests::tty_child", exe.display());
        let spawned = Command::new("script")
            .args(["-qec", &child, "/dev/null"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        let Ok(mut script) = spawned else {
            eprintln!("SKIP: no util-linux script here");
            return;
        };
        let (mut to, mut from) = (script.stdin.take().unwrap(), script.stdout.take().unwrap());
        let mut seen = Vec::new();
        // Past the 256 bytes the line buffer starts with.
        for (prompt, line) in [("LINE? ", "x".repeat(300)), ("HIDDEN? ", "s3cret".into()), ("AFTER? ", "ok".into())] {
            while !String::from_utf8_lossy(&seen).contains(prompt) {
                let mut b = [0u8; 256];
                let n = from.read(&mut b).unwrap();
                assert!(n > 0, "the child ended before {prompt:?}: {}", String::from_utf8_lossy(&seen));
                seen.extend(&b[..n]);
            }
            // The prompt shows just before the echo goes off, and going off drops what was typed before.
            std::thread::sleep(std::time::Duration::from_millis(500));
            writeln!(to, "{line}").unwrap();
        }
        from.read_to_end(&mut seen).unwrap();
        let text = String::from_utf8_lossy(&seen);
        assert!(script.wait().unwrap().success(), "{text}");
        assert!(text.contains("lengths 300 6 2"), "{text}");
        assert!(!text.contains("s3cret") && text.contains("ok"), "{text}");
    }
}
