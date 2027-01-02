//! The station's terminal: plain lines on stdin and stdout, no full-screen library. The same code runs on the VGA
//! console and on a serial line.

use std::io::{self, Write};

use zeroize::{Zeroize, Zeroizing};

/// What completes the letters typed so far, if they name one word.
pub type Rest<'a> = dyn Fn(&str) -> Option<Zeroizing<String>> + 'a;

pub trait Term: Sync {
    /// Prints `text` as it is.
    fn out(&self, text: &str);
    /// Clears the screen and, where the terminal keeps one, its scrollback.
    fn clear(&self);
    /// One echoed line, without the newline.
    fn line(&self, prompt: &str) -> io::Result<String>;
    /// The same, but it ends with `None` as soon as `ready` is true. It asks `ready` once a second.
    fn line_or(&self, prompt: &str, ready: &mut dyn FnMut() -> bool) -> io::Result<Option<String>>;
    /// One echoed line that may be secret (a mnemonic word), without the newline.
    fn shown(&self, prompt: &str) -> io::Result<Zeroizing<String>>;
    /// [`Term::shown`], with `rest` of the word in grey behind the cursor while a single word is typed.
    fn word(&self, prompt: &str, rest: &Rest) -> io::Result<Zeroizing<String>>;
    /// One line with echo off, without the newline.
    fn hidden(&self, prompt: &str) -> io::Result<Zeroizing<String>>;
    /// The terminal is the screen of this computer. Another one, such as a serial line, can keep a log of what it shows.
    fn is_own_screen(&self) -> bool;
    /// Waits, and drops what was typed meanwhile.
    fn pause(&self, time: std::time::Duration);
    /// Rows and columns, 0 if the terminal does not say.
    fn size(&self) -> (u16, u16);
}

/// `/dev/tty1` and the like are the virtual consoles of the kernel. `/dev/ttyS0` is a serial line, `/dev/pts/0` anything.
fn is_virtual_console(name: &[u8]) -> bool {
    name.strip_prefix(b"/dev/tty").is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit))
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

/// One byte from fd 0, `None` at the end of the input.
fn read_byte() -> io::Result<Option<u8>> {
    let mut b = 0u8;
    loop {
        match unsafe { libc::read(0, (&raw mut b).cast(), 1) } {
            1 => return Ok(Some(b)),
            0 => return Ok(None),
            _ => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}

/// Reads a line key by key, echoes it and shows `rest` behind the cursor. Backspace and Ctrl-U work; other control keys
/// and escape sequences (arrows) do nothing.
fn edit_word(
    next: &mut dyn FnMut() -> io::Result<Option<u8>>,
    out: &dyn Fn(&str),
    rest: &Rest,
) -> io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::with_capacity(256));
    // The bytes of a character that is not complete yet.
    let mut part = Zeroizing::new(Vec::with_capacity(4));
    loop {
        let Some(b) = next()? else {
            if line.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of input"));
            }
            break;
        };
        match b {
            b'\r' | b'\n' => break,
            0x7f | 0x08 => {
                if let Some(c) = line.pop() {
                    // Characters outside Latin take two columns on a terminal.
                    out(if c < '\u{1100}' { "\x08 \x08" } else { "\x08\x08  \x08\x08" });
                }
            }
            0x15 => {
                for c in line.drain(..).rev() {
                    out(if c < '\u{1100}' { "\x08 \x08" } else { "\x08\x08  \x08\x08" });
                }
            }
            0x1b => {
                if next()? == Some(b'[') {
                    while next()?.is_some_and(|b| !(0x40..=0x7e).contains(&b)) {}
                }
            }
            0..0x20 => {}
            b => {
                part.push(b);
                match std::str::from_utf8(&part) {
                    Ok(c) => {
                        line.push_str(c);
                        out(c);
                        part.zeroize();
                    }
                    Err(e) if e.error_len().is_none() => continue,
                    Err(_) => part.zeroize(),
                }
            }
        }
        // Clears the old rest, and puts the cursor back behind the letters typed.
        out("\x1b[K");
        if let Some(r) = rest(&line).filter(|r| !r.is_empty()) {
            out(&Zeroizing::new(format!("\x1b7\x1b[90m{}\x1b[0m\x1b8", r.as_str())));
        }
    }
    out("\x1b[K\n");
    Ok(line)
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

    fn line_or(&self, prompt: &str, ready: &mut dyn FnMut() -> bool) -> io::Result<Option<String>> {
        self.out(prompt);
        loop {
            if ready() {
                self.out("\n");
                return Ok(None);
            }
            let mut fd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
            // A terminal in line mode is readable when a whole line is there.
            match unsafe { libc::poll(&mut fd, 1, 1000) } {
                0 => {}
                n if n > 0 => return Ok(Some(into_string(read_line_fd0()?)?.to_string())),
                _ => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
            }
        }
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

    fn word(&self, prompt: &str, rest: &Rest) -> io::Result<Zeroizing<String>> {
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(0, &mut old) } != 0 {
            return self.shown(prompt);
        }
        self.out(prompt);
        let mut raw = old;
        raw.c_lflag &= !(libc::ECHO | libc::ICANON);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let r = edit_word(&mut read_byte, &|s| self.out(s), rest);
        unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &old) };
        r
    }

    fn is_own_screen(&self) -> bool {
        let mut name: [libc::c_char; 64] = [0; 64];
        [0, 1].iter().all(|&fd| {
            let found = unsafe { libc::ttyname_r(fd, name.as_mut_ptr(), name.len()) } == 0;
            found && is_virtual_console(unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_bytes())
        })
    }

    fn pause(&self, time: std::time::Duration) {
        std::thread::sleep(time);
        unsafe { libc::tcflush(0, libc::TCIFLUSH) };
    }

    fn size(&self) -> (u16, u16) {
        crate::sys::terminal_size(1)
    }
}

/// A scripted terminal for tests: input lines in order, output collected.
#[cfg(test)]
pub struct Script {
    input: std::sync::Mutex<std::collections::VecDeque<String>>,
    pub output: std::sync::Mutex<String>,
    pub own_screen: bool,
}

#[cfg(test)]
impl Script {
    pub fn new(lines: &[&str]) -> Self {
        Self {
            input: std::sync::Mutex::new(lines.iter().map(|s| s.to_string()).collect()),
            output: std::sync::Mutex::new(String::new()),
            own_screen: true,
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

    /// An answer `+FILE` or `-FILE` makes or removes a file while the question is open: a stick goes in or comes out.
    fn line_or(&self, prompt: &str, ready: &mut dyn FnMut() -> bool) -> io::Result<Option<String>> {
        if ready() {
            return Ok(None);
        }
        let l = self.next(prompt)?;
        match (l.strip_prefix('+'), l.strip_prefix('-')) {
            (Some(file), _) => std::fs::write(file, "")?,
            (_, Some(file)) => std::fs::remove_file(file)?,
            _ => return Ok(Some(l)),
        }
        assert!(ready(), "nothing changed after {l}");
        Ok(None)
    }

    fn shown(&self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.next(prompt).map(Zeroizing::new)
    }

    fn hidden(&self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.next(prompt).map(Zeroizing::new)
    }

    fn word(&self, prompt: &str, _rest: &Rest) -> io::Result<Zeroizing<String>> {
        self.shown(prompt)
    }

    fn is_own_screen(&self) -> bool {
        self.own_screen
    }

    fn pause(&self, time: std::time::Duration) {
        self.out(&format!("[{} s]\n", time.as_secs()));
    }

    fn size(&self) -> (u16, u16) {
        (0, 0)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn a_serial_line_is_not_the_own_screen() {
        for name in ["/dev/tty1", "/dev/tty12"] {
            assert!(is_virtual_console(name.as_bytes()), "{name}");
        }
        for name in ["/dev/ttyS0", "/dev/ttyUSB0", "/dev/tty", "/dev/pts/1", "/dev/console", ""] {
            assert!(!is_virtual_console(name.as_bytes()), "{name}");
        }
    }

    /// Types `keys`; returns the line and what a screen shows, with the rest of the word in brackets.
    fn typed(keys: &[u8]) -> (String, String) {
        let mut keys = keys.iter().copied();
        let screen = std::cell::RefCell::new(String::new());
        let rest =
            |s: &str| (s.len() >= 4).then(|| "sausage".strip_prefix(s)).flatten().map(|r| Zeroizing::new(r.into()));
        let line = edit_word(&mut || Ok(keys.next()), &|s| screen.borrow_mut().push_str(s), &rest).unwrap();
        let shown =
            screen.into_inner().replace("\x1b7\x1b[90m", "[").replace("\x1b[0m\x1b8", "]").replace("\x1b[K", "");
        (line.to_string(), shown)
    }

    #[test]
    fn the_rest_of_a_word_shows_and_is_not_typed() {
        assert_eq!(typed(b"saus\n"), ("saus".into(), "saus[age]\n".into()));
        assert_eq!(typed(b"sausa\r"), ("sausa".into(), "saus[age]a[ge]\n".into()));
        // Another letter, backspace, Ctrl-U, an arrow key, Tab.
        assert_eq!(typed(b"sausx\x7f\n").0, "saus");
        assert_eq!(typed(b"zoo\x15act\x1b[A\t\n").0, "act");
        assert_eq!(typed("\u{e1}baco\n".as_bytes()).0, "\u{e1}baco");
        assert_eq!(typed(b"\xff\xffok\n").0, "ok");
        assert_eq!(typed(b"\x7f\n").0, "");
        assert!(edit_word(&mut || Ok(None), &|_| (), &|_| None).is_err());
    }

    /// Runs only inside [`tty_on_a_pseudo_terminal`].
    #[test]
    #[ignore = "needs the pseudo-terminal of tty_on_a_pseudo_terminal"]
    fn tty_child() {
        let long = Tty.line("LINE? ").unwrap();
        let secret = Tty.hidden("HIDDEN? ").unwrap();
        let word = Tty.word("WORD? ", &|s| (s == "saus").then(|| Zeroizing::new("age".into()))).unwrap();
        let after = Tty.line("AFTER? ").unwrap();
        let mut asked = 0;
        let mut third = || {
            asked += 1;
            asked == 3
        };
        assert_eq!(Tty.line_or("NOBODY? ", &mut third).unwrap(), None);
        assert_eq!(Tty.line_or("OR? ", &mut || false).unwrap().as_deref(), Some("typed"));
        assert!(!Tty.is_own_screen(), "a pseudo-terminal");
        println!("lengths {} {} {} {}", long.len(), secret.len(), word.len(), after.len());
    }

    /// Runs only inside [`the_progress_view_on_a_pseudo_terminal`].
    #[test]
    #[ignore = "needs the pseudo-terminal of the_progress_view_on_a_pseudo_terminal"]
    fn view_child() {
        use crate::progress::{Screen, View};
        let screen = Screen {
            out: Box::new(|s| Tty.out(s)),
            size: Box::new(|| Tty.size()),
            gpu_temp: Box::new(|| Some("71 C".into())),
            head: vec!["HEAD".into(), String::new()],
        };
        let counters = std::sync::Arc::<pqkeygen_core::keygen::Progress>::default();
        let view = View::new(screen, counters.clone(), 2, Some(7200.0), vec![true, false, false]);
        Tty.clear();
        view.watch(|| {
            view.start_key(1);
            counters.xmss.start(1000, 0);
            for _ in 0..4 {
                counters.xmss.add(100);
                std::thread::sleep(std::time::Duration::from_millis(600));
            }
            view.line("xmss: rejected checkpoint: the test", "");
        });
        println!("STOPPED: the test");
    }

    #[test]
    fn the_progress_view_on_a_pseudo_terminal() {
        let exe = std::env::current_exe().unwrap();
        let child = format!("'{}' --ignored --exact --nocapture station::term::tests::view_child", exe.display());
        let Ok(out) = Command::new("script").args(["-qec", &child, "/dev/null"]).stdin(Stdio::null()).output() else {
            eprintln!("SKIP: no util-linux script here");
            return;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(text.contains("key 2 of 3") && text.contains(" 39%") && text.contains("71 C"), "{text}");
        let end = text.rsplit_once("\x1b[H").unwrap().1;
        assert!(end.contains("rejected checkpoint: the test\x1b[K\r\n\x1b[JSTOPPED: the test"), "{text}");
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
        for (prompt, line) in [
            ("LINE? ", "x".repeat(300)),
            ("HIDDEN? ", "s3cret".into()),
            ("WORD? ", "saus".into()),
            ("AFTER? ", "ok".into()),
            ("OR? ", "typed".into()),
        ] {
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
        assert!(text.contains("lengths 300 6 4 2"), "{text}");
        assert!(!text.contains("s3cret") && text.contains("ok"), "{text}");
    }
}
