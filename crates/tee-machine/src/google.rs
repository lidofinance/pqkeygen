//! Google's metadata server, the storage and the launcher's token socket, with curl. A program of its own reads what comes from
//! the network, and it never has a secret of a key: `sealed.json` is locked and the results are public.

use std::cell::{OnceCell, RefCell};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pqkeygen_core::ckpt::write_private;
use pqkeygen_core::json::{printable, strict};
use pqkeygen_tee::machine::Tokens;
use pqkeygen_tee::store::Store;
use serde_json::json;

/// The metadata key with the name of the bucket.
const BUCKET: &str = "pqkeygen-tee-bucket";
/// The most bytes of an answer that is not a file.
const TEXT: usize = 256 << 10;

pub struct Curl(PathBuf);

impl Curl {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self(program.into())
    }

    /// The HTTP status and at most `max` bytes. A larger answer is an error.
    fn call(&self, args: &[&str], body: Option<&[u8]>, max: usize) -> Result<(u16, Vec<u8>), String> {
        let text = |e: std::io::Error| format!("curl: {e}");
        let mut c = Command::new(&self.0);
        c.args([
            "-q",
            "--proto",
            "=http,https",
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--connect-timeout",
            "20",
            "--max-time",
            "600",
        ]);
        c.args(["--write-out", "%{stderr}\nhttp %{http_code}\n"]).args(args).env_clear();
        c.stdin(if body.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(text)?;
        let (stdin, stdout, mut stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (mut answer, mut log) = (Vec::new(), String::new());
        let read = std::thread::scope(|s| {
            s.spawn(|| {
                if let (Some(mut i), Some(b)) = (stdin, body) {
                    // curl says itself what went wrong.
                    let _ = i.write_all(b);
                }
            });
            s.spawn(|| stderr.as_mut().map(|e| e.read_to_string(&mut log)));
            let r = stdout.expect("piped").take(max as u64 + 1).read_to_end(&mut answer);
            if answer.len() > max {
                let _ = child.kill();
            }
            r
        });
        let done = child.wait().map_err(text)?;
        read.map_err(text)?;
        if answer.len() > max {
            return Err(format!("the answer has more than {max} bytes"));
        }
        let (message, code) = log.rsplit_once("\nhttp ").ok_or("curl stopped")?;
        if !done.success() {
            return Err(printable(message.trim(), 300));
        }
        Ok((code.trim().parse().map_err(|_| "curl gave no status")?, answer))
    }
}

pub struct Google {
    curl: Curl,
    metadata: String,
    storage: String,
    socket: PathBuf,
    /// A file in memory with the header that has the access token: an argument would show it to every program.
    header: PathBuf,
    /// Until when the header is good.
    good: RefCell<Option<Instant>>,
    bucket: OnceCell<String>,
}

impl Google {
    pub fn new(curl: Curl, metadata: &str, storage: &str, socket: PathBuf, header: PathBuf) -> Self {
        let (metadata, storage) = (metadata.into(), storage.into());
        Self { curl, metadata, storage, socket, header, good: RefCell::default(), bucket: OnceCell::new() }
    }

    fn metadata(&self, name: &str) -> Result<Vec<u8>, String> {
        let url = format!("{}/computeMetadata/v1/instance/{name}", self.metadata);
        match self.curl.call(&["--header", "Metadata-Flavor: Google", &url], None, TEXT)? {
            (200, b) => Ok(b),
            (code, _) => Err(format!("the metadata server says {code} for {name}")),
        }
    }

    fn bucket(&self) -> Result<&str, String> {
        if let Some(b) = self.bucket.get() {
            return Ok(b);
        }
        let name = String::from_utf8(self.metadata(&format!("attributes/{BUCKET}"))?).unwrap_or_default();
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b);
        if !(3..=222).contains(&name.len()) || !name.bytes().all(plain) {
            return Err(format!("{BUCKET} is not the name of a bucket"));
        }
        Ok(self.bucket.get_or_init(|| name))
    }

    /// Writes the header with the access token of the machine's account, if the last one ends soon or `again` is true.
    fn sign_in(&self, again: bool) -> Result<(), String> {
        if !again && self.good.borrow().is_some_and(|t| Instant::now() < t) {
            return Ok(());
        }
        let asked = Instant::now();
        let v = strict(&self.metadata("service-accounts/default/token")?)?;
        let token = v["access_token"].as_str().filter(|t| t.bytes().all(|b| b.is_ascii_graphic()));
        let token = token.ok_or("the metadata server gave no access token")?;
        let secs = v["expires_in"].as_u64().unwrap_or(0);
        write_private(&self.header, format!("Authorization: Bearer {token}\n").as_bytes())
            .map_err(|e| e.to_string())?;
        self.good.replace(Some(asked + Duration::from_secs(secs.saturating_sub(300))));
        Ok(())
    }

    /// A call to the storage. It signs in again if the storage refuses the access token.
    fn storage(&self, args: &[&str], body: Option<&[u8]>, max: usize) -> Result<(u16, Vec<u8>), String> {
        for again in [false, true] {
            self.sign_in(again)?;
            let header = format!("@{}", self.header.display());
            let r = self.curl.call(&[&["--header", &header][..], args].concat(), body, max)?;
            if r.0 != 401 || again {
                return Ok(r);
            }
        }
        unreachable!("the second round returns")
    }
}

/// The names of this protocol have letters, digits, a dot and a slash.
fn in_url(name: &str) -> String {
    name.replace('/', "%2F")
}

impl Store for Google {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let url =
            format!("{}/upload/storage/v1/b/{}/o?uploadType=media&name={}", self.storage, self.bucket()?, in_url(name));
        let args = ["--header", "Content-Type: application/octet-stream", "--data-binary", "@-", &url];
        let (code, answer) = self.storage(&args, Some(bytes), TEXT)?;
        if code != 200 {
            return Err(format!("{name}: the storage says {code}"));
        }
        // The storage says what it has now.
        let size = strict(&answer)?["size"].as_str().and_then(|s| s.parse::<usize>().ok());
        if size == Some(bytes.len()) { Ok(()) } else { Err(format!("{name}: the storage has another size")) }
    }

    fn get(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
        let url = format!("{}/storage/v1/b/{}/o/{}?alt=media", self.storage, self.bucket()?, in_url(name));
        match self.storage(&[&url], None, max).map_err(|e| format!("{name}: {e}"))? {
            (200, b) => Ok(Some(b)),
            (404, _) => Ok(None),
            (code, _) => Err(format!("{name}: the storage says {code}")),
        }
    }
}

impl Tokens for Google {
    fn token(&self, audience: &str, nonce: &str) -> Result<String, String> {
        let socket = self.socket.to_str().ok_or("the token socket")?;
        let ask = json!({"audience": audience, "nonces": [nonce], "token_type": "PKI"}).to_string();
        let args = ["--unix-socket", socket, "--header", "Content-Type: application/json", "--data-binary", "@-"];
        let args = [&args[..], &["http://localhost/v1/token"]].concat();
        let (code, answer) = self.curl.call(&args, Some(ask.as_bytes()), TEXT).map_err(|e| format!("token: {e}"))?;
        let token = String::from_utf8(answer).unwrap_or_default().trim().to_string();
        // An error of Google is text. It names no secret.
        match code {
            200 if token.split('.').count() == 3 => Ok(token),
            _ => Err(format!("Google gave no token ({code}): {}", printable(&token, 200))),
        }
    }
}
