//! Runs Google's command line tool. The window stays alive meanwhile, and a call that hangs ends.

use std::cell::RefCell;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use pqkeygen_core::json::printable;
use serde_json::Value;

use crate::ui::{CHILD, Ui};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fail {
    /// There is no gcloud on this computer.
    Missing,
    /// Google cannot be reached now.
    Offline,
    /// The sign-in ended.
    SignIn,
    /// A quota is used up, or there is none: Google's line about it.
    Quota(String),
    /// The storage has no such object.
    NoObject,
    /// The operator ended a transfer.
    Stopped,
    /// Everything else, with the text of gcloud, cleaned for the screen.
    Other(String),
}

/// The most bytes of an answer that is a list.
pub const TEXT: usize = 16 << 20;
/// Seconds for a call, and for one that carries a key.
const CALL: u64 = 180;
pub const TRANSFER: u64 = 1800;

pub struct Gcloud<'a> {
    pub ui: &'a Ui,
    account: RefCell<Option<String>>,
    project: RefCell<Option<String>>,
}

/// What a message of gcloud means. A message can have parts of several kinds. No connection comes first: gcloud then also
/// says that the sign-in did not work.
fn meaning(text: &str) -> Fail {
    let low = text.to_ascii_lowercase();
    let has = |any: &[&str]| any.iter().any(|a| low.contains(a));
    if has(&[
        "failed to establish a new connection",
        "failed to resolve",
        "name resolution",
        "unable to find the server",
        "network is unreachable",
        "no route to host",
        "connection reset",
        "connection aborted",
        "connection refused",
        "remote end closed",
        "max retries exceeded",
        "timed out",
        "service unavailable",
        "error 503",
    ]) {
        return Fail::Offline;
    }
    if has(&["gcloud auth login", "reauthentication", "invalid_grant", "active account selected"]) {
        return Fail::SignIn;
    }
    if has(&["matched no objects"]) {
        return Fail::NoObject;
    }
    // `- Quota 'PREEMPTIBLE_NVIDIA_H100_GPUS' exceeded.  Limit: 0.0 in region europe-west4.`, below the line with "ERROR:".
    if let Some(l) = text.lines().find(|l| l.contains("Quota '") && l.contains("exceeded")) {
        return Fail::Quota(printable(l.trim().trim_start_matches("- "), 300));
    }
    // The first line with "ERROR:" says what is wrong. The lines after it are links and details.
    let line = text.lines().find(|l| l.contains("ERROR:")).or(text.lines().rfind(|l| !l.trim().is_empty()));
    let line = line.unwrap_or("gcloud failed and gave no reason");
    Fail::Other(printable(line.trim_start_matches("ERROR:").trim(), 300))
}

/// Reads all of `r`, and keeps at most `max` bytes and one.
pub fn reader(mut r: impl Read + Send + 'static, max: usize) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut v = vec![];
        let _ = (&mut r).take(max as u64 + 1).read_to_end(&mut v);
        let _ = std::io::copy(&mut r, &mut std::io::sink());
        v
    })
}

impl<'a> Gcloud<'a> {
    pub fn new(ui: &'a Ui) -> Self {
        Self { ui, account: RefCell::default(), project: RefCell::default() }
    }

    /// Every later call names both, so that a change of gcloud's settings in another window does not count.
    pub fn use_account(&self, account: Option<&str>, project: Option<&str>) {
        self.account.replace(account.map(Into::into));
        self.project.replace(project.map(Into::into));
    }

    pub fn run(&self, args: &[&str]) -> Result<Vec<u8>, Fail> {
        self.run_for(args, TEXT, CALL)
    }

    /// A new access token. gcloud writes what it prints into a log file that other users can often read, but not this.
    pub fn token(&self) -> Result<String, Fail> {
        let mut c = Command::new("gcloud");
        c.env("CLOUDSDK_CORE_DISABLE_FILE_LOGGING", "1");
        let token = self.run_as(c, &["auth", "print-access-token"], TEXT, CALL)?;
        Ok(String::from_utf8_lossy(&token).trim().into())
    }

    pub fn run_for(&self, args: &[&str], max: usize, secs: u64) -> Result<Vec<u8>, Fail> {
        self.run_as(Command::new("gcloud"), args, max, secs)
    }

    fn run_as(&self, mut c: Command, args: &[&str], max: usize, secs: u64) -> Result<Vec<u8>, Fail> {
        c.args(args);
        for (name, value) in [("--account", &self.account), ("--project", &self.project)] {
            c.args(value.borrow().iter().map(|v| format!("{name}={v}")));
        }
        // No question from gcloud: nobody would see it.
        c.env("CLOUDSDK_CORE_DISABLE_PROMPTS", "1").env("LC_ALL", "C");
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Fail::Missing,
            _ => Fail::Other(format!("gcloud: {e}")),
        })?;
        CHILD.store(child.id() as i32, Ordering::Relaxed);
        let (o, e) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
        let (o, e) = (reader(o, max), reader(e, 64 << 10));
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) if start.elapsed() < Duration::from_secs(secs) => self.ui.tick(),
                _ => {
                    let _ = child.kill().and_then(|_| child.wait());
                    break None;
                }
            }
        };
        CHILD.store(0, Ordering::Relaxed);
        // A process that gcloud left behind can hold the pipes, so nothing waits for them after a kill.
        let Some(status) = status else { return Err(Fail::Offline) };
        let (o, e) = (o.join().unwrap_or_default(), e.join().unwrap_or_default());
        let text = String::from_utf8_lossy(&e);
        if !status.success() {
            return Err(meaning(&text));
        }
        // A list of which a part did not come. gcloud calls this a success.
        if text.contains("did not succeed") || text.contains("unreachable") {
            return Err(Fail::Offline);
        }
        if o.len() > max {
            return Err(Fail::Other(format!("Google sent more than {max} bytes")));
        }
        Ok(o)
    }

    /// The lines of an answer, without empty ones.
    pub fn text(&self, args: &[&str]) -> Result<Vec<String>, Fail> {
        let o = self.run(args)?;
        let lines = String::from_utf8_lossy(&o);
        Ok(lines.lines().map(|l| printable(l.trim(), 300)).filter(|l| !l.is_empty()).collect())
    }

    pub fn json(&self, args: &[&str]) -> Result<Value, Fail> {
        let o = self.run(&[args, &["--format=json"]].concat())?;
        serde_json::from_slice(&o).map_err(|_| Fail::Other("gcloud gave an answer that is no JSON".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        let offline = "ERROR: (gcloud.compute.instances.list) There was a problem refreshing your current auth tokens: \
                       Failed to resolve 'oauth2.googleapis.com'\nPlease run:\n\n  $ gcloud auth login";
        assert_eq!(meaning(offline), Fail::Offline);
        let sign_in = "ERROR: Reauthentication failed. cannot prompt during non-interactive execution.";
        assert_eq!(meaning(sign_in), Fail::SignIn);
        let none = "ERROR: (gcloud.storage.cat) The following URLs matched no objects or files:\ngs://b/status.json";
        assert_eq!(meaning(none), Fail::NoObject);
        let other = "WARNING: x\nERROR: (gcloud.x) Name\x1b[2J 'A' is wrong.\nsee https://example.org";
        assert_eq!(meaning(other), Fail::Other("(gcloud.x) Name?[2J 'A' is wrong.".into()));
        let quota = "ERROR: (gcloud.compute.instances.create) Could not fetch resource:\n - Quota 'X_GPUS' exceeded.  Limit: 0.0 in \
                     region europe-west4.\n";
        assert_eq!(meaning(quota), Fail::Quota("Quota 'X_GPUS' exceeded.  Limit: 0.0 in region europe-west4.".into()));
        assert_eq!(meaning(""), Fail::Other("gcloud failed and gave no reason".into()));
    }
}
