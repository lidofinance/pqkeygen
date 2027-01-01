//! HTTP with `curl`, for the two things that gcloud cannot do: get a file of the release, and give an image to a registry.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

use pqkeygen_core::json::printable;

use crate::gcloud::{Fail, reader};
use crate::ui::{CHILD, Ui};

/// The most bytes of an answer that is not written to a file.
const MAX: usize = 4 << 20;

pub struct Answer {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// A setting of curl with its value, which is empty for a switch.
pub type Setting<'a> = (&'a str, &'a str);

pub struct Web<'a> {
    pub ui: &'a Ui,
}

/// Whether there is a curl on this computer.
pub fn is_there() -> bool {
    let c =
        Command::new("curl").arg("--version").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    c.is_ok_and(|s| s.success())
}

/// Exit codes of curl for a connection that did not work or was cut.
fn is_offline(code: Option<i32>) -> bool {
    matches!(code, Some(5 | 6 | 7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92))
}

/// The answer behind the headers. Before it there can be those of a proxy, and `100 Continue`.
fn parse(mut out: &[u8]) -> Option<Answer> {
    let (mut status, mut location) = (None, None);
    while out.starts_with(b"HTTP/") {
        let end = out.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&out[..end]).into_owned();
        out = &out[end + 4..];
        let mut lines = head.lines();
        status = Some(lines.next()?.split(' ').nth(1)?.parse().ok()?);
        let value =
            |l: &str| l.split_once(':').filter(|l| l.0.eq_ignore_ascii_case("location")).map(|l| l.1.trim().into());
        location = lines.find_map(value);
    }
    Some(Answer { status: status?, location, body: out.to_vec() })
}

/// What curl says about an error. It can stand right behind the progress bar.
fn reason(text: &str) -> String {
    let line = text.rfind("curl: (").and_then(|at| text[at..].lines().next());
    printable(line.unwrap_or("curl failed and gave no reason"), 300)
}

/// The last `45.3%` of curl's progress bar, as a part of 1.
fn part(text: &[u8]) -> Option<f64> {
    let text = String::from_utf8_lossy(text);
    let (before, _) = text.rsplit_once('%')?;
    let number = before.rsplit(|c: char| !c.is_ascii_digit() && c != '.').next()?;
    number.parse::<f64>().ok().map(|p| (p / 100.0).clamp(0.0, 1.0))
}

impl Web<'_> {
    /// Runs curl with `settings`. They go through a pipe: everybody on this computer can see the arguments of a program, and
    /// one setting has the access token. `on` hears how far a transfer is, as a part of 1. If it returns `false` the transfer
    /// ends with [`Fail::Stopped`].
    pub fn run(&self, settings: &[Setting], on: &dyn Fn(f64) -> bool) -> Result<Vec<u8>, Fail> {
        let mut config = String::new();
        // A connection that does nothing for 5 minutes is no connection. A registry can be silent while it hashes a large file.
        let always = [("connect-timeout", "30"), ("speed-limit", "1"), ("speed-time", "300")];
        for (name, value) in settings.iter().chain(&always) {
            if value.contains(|c: char| c.is_control() || c == '"' || c == '\\') {
                return Err(Fail::Other(format!("curl: {name} has a strange character")));
            }
            config += &match (*name, *value) {
                (name, "") if name != "data" => format!("{name}\n"),
                (name, value) => format!("{name} = \"{value}\"\n"),
            };
        }
        // -q: no settings of the user, who can have one that writes everything to a file.
        let mut c = Command::new("curl");
        c.args(["-q", "--progress-bar", "-K", "-"]).env("LC_ALL", "C");
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().map_err(|e| Fail::Other(format!("curl: {e}")))?;
        CHILD.store(child.id() as i32, Ordering::Relaxed);
        let written = child.stdin.take().expect("piped").write_all(config.as_bytes());
        let out = reader(child.stdout.take().expect("piped"), MAX);
        let mut err = child.stderr.take().expect("piped");
        let (send, bar) = std::sync::mpsc::channel::<Vec<u8>>();
        let listen = std::thread::spawn(move || {
            let mut b = [0; 4096];
            while let Ok(n @ 1..) = err.read(&mut b) {
                let _ = send.send(b[..n].to_vec());
            }
        });
        let mut said: Vec<u8> = vec![];
        let status = loop {
            bar.try_iter().for_each(|b| said.extend(b));
            said.drain(..said.len().saturating_sub(4096));
            if !on(part(&said).unwrap_or(0.0)) {
                let _ = child.kill().and_then(|_| child.wait());
                CHILD.store(0, Ordering::Relaxed);
                return Err(Fail::Stopped);
            }
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => self.ui.tick(),
                Err(e) => return Err(Fail::Other(format!("curl: {e}"))),
            }
        };
        CHILD.store(0, Ordering::Relaxed);
        let (out, _) = (out.join().unwrap_or_default(), listen.join());
        bar.try_iter().for_each(|b| said.extend(b));
        // Also after an error: a server can answer before it has the whole file, and then hang up.
        let answered = parse(&out).is_some_and(|a| a.status >= 400);
        if status.success() && written.is_ok() || answered {
            return Ok(out);
        }
        if is_offline(status.code()) {
            return Err(Fail::Offline);
        }
        let text = String::from_utf8_lossy(&said);
        Err(Fail::Other(reason(&text)))
    }

    /// A request and its answer.
    pub fn call(&self, settings: &[Setting], on: &dyn Fn(f64) -> bool) -> Result<Answer, Fail> {
        // HTTP/1.1, so that the answer begins as `parse` expects.
        let out = self.run(&[settings, &[("include", ""), ("http1.1", "")]].concat(), on)?;
        let a = parse(&out).ok_or(Fail::Other("the server gave a strange answer".into()))?;
        // The server is busy. This passes.
        if a.status == 429 || a.status >= 500 { Err(Fail::Offline) } else { Ok(a) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_and_progress() {
        let a =
            parse(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 202 Accepted\r\nlocation: /x/y\r\nA: b\r\n\r\nbody").unwrap();
        assert_eq!((a.status, a.location.as_deref(), &a.body[..]), (202, Some("/x/y"), &b"body"[..]));
        // Only the headers of the last answer count.
        let a = parse(b"HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\nHTTP/1.1 200 OK\r\n\r\n").unwrap();
        assert_eq!((a.status, a.location), (200, None));
        for bad in [&b""[..], b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1\r\n\r\n", b"SSH-2.0"] {
            assert!(parse(bad).is_none());
        }
        assert!(part(b"\r#### 5.0%\r######## 45.3%").is_some_and(|p| (p - 0.453).abs() < 1e-9));
        assert_eq!(part(b"\r#=#=#"), None);
        assert_eq!(reason("\r##### 100.0%curl: (33) no ranges\n"), "curl: (33) no ranges");
        assert_eq!(reason("\r#####\ncurl: (22) error: 416\n"), "curl: (22) error: 416");
        assert_eq!(reason(""), "curl failed and gave no reason");
        assert_eq!(part(b"999.0%"), Some(1.0));
    }
}
