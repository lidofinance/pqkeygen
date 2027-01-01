//! The program on the machine as Google starts it, with a metadata server, a storage and a token socket of the test, and the
//! real `pqkeygen-tee` on the other side. No test calls Google. Public test values only.

// A release build has no test root.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "../../tee/tests/common/mod.rs"]
mod common;
#[path = "../../tee-online/tests/world/mod.rs"]
mod world;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pqkeygen_core::hex;
use pqkeygen_tee::machine::Tokens;
use pqkeygen_tee::store::{self, Phase, Status, Store};
use pqkeygen_tee::ticket::Ticket;
use serde_json::{Value, json};

use world::{Launcher, World, program};

/// What the test can make Google do.
#[derive(Default)]
struct Orders {
    /// The storage refuses that many calls with this code.
    refuse: (u32, u16),
    /// The access token that counts now.
    token: u32,
    /// Every call: method and path. For the socket the body too.
    seen: Vec<String>,
}

/// One HTTP request, and `answer`'s reply to it.
fn serve(stream: impl Read + Write, answer: impl FnOnce(&str, &str, &[u8]) -> (u16, Vec<u8>)) {
    let mut r = BufReader::new(stream);
    let (mut head, mut length) = (String::new(), 0);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = n.trim().parse().unwrap();
        }
        if line.to_ascii_lowercase().starts_with("expect:") {
            r.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        }
        if line == "\r\n" {
            break;
        }
        head.push_str(&line);
    }
    let mut body = vec![0; length];
    r.read_exact(&mut body).unwrap();
    let (code, reply) = answer(head.lines().next().unwrap(), &head, &body);
    let w = r.get_mut();
    let _ = write!(w, "HTTP/1.1 {code} x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
    let _ = w.write_all(&reply);
}

/// The machine in the project of a [`World`].
struct Google {
    dir: PathBuf,
    orders: Arc<Mutex<Orders>>,
}

impl Google {
    fn new(w: &World) -> Self {
        let dir = w.dir.join("machine");
        std::fs::create_dir_all(dir.join("work")).unwrap();
        std::os::unix::fs::symlink(program("pqkeygen", "pqkeygen"), dir.join("pqkeygen")).unwrap();
        let g = Self { dir, orders: Arc::default() };
        let web = TcpListener::bind("127.0.0.1:0").unwrap();
        std::fs::write(g.dir.join("google"), format!("http://{}", web.local_addr().unwrap())).unwrap();
        let (orders, bucket, res) = (g.orders.clone(), w.dir.join("fake/bucket"), w.dir.join("fake/res/bucket"));
        std::thread::spawn(move || {
            for s in web.incoming() {
                serve(s.unwrap(), |line, head, body| web_answer(&orders, &bucket, &res, line, head, body));
            }
        });
        let socket = UnixListener::bind(g.dir.join("socket")).unwrap();
        let orders = g.orders.clone();
        std::thread::spawn(move || {
            for s in socket.incoming() {
                serve(s.unwrap(), |line, _, body| {
                    let v: Value = serde_json::from_slice(body).unwrap();
                    orders.lock().unwrap().seen.push(format!("{line} {v}"));
                    assert!(line.starts_with("POST /v1/token ") && v["token_type"] == "PKI", "{line} {v}");
                    assert!(v["nonces"].as_array().unwrap().len() == 1, "{v}");
                    let nonce = v["nonces"][0].as_str().unwrap();
                    (200, Launcher(|_| ()).token(v["audience"].as_str().unwrap(), nonce).unwrap().into_bytes())
                });
            }
        });
        g
    }

    /// Google starts the program when the tool has made the machine, and switches the machine off when it ends.
    fn start(&self, w: &World) -> Machine {
        let start = Instant::now();
        while !w.dir.join("fake/res/machine").exists() {
            assert!(start.elapsed() < Duration::from_secs(60), "no machine");
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut c = Command::new(env!("CARGO_BIN_EXE_pqkeygen-tee-machine"));
        c.env("PQKEYGEN_TEE_TEST_MACHINE", &self.dir).stdin(Stdio::null());
        let log = std::fs::File::create(self.dir.join("log")).unwrap();
        let child = c.stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap();
        Machine { child, status: w.dir.join("fake/status"), log: self.dir.join("log") }
    }

    fn seen(&self, part: &str) -> usize {
        self.orders.lock().unwrap().seen.iter().filter(|s| s.contains(part)).count()
    }
}

fn web_answer(
    orders: &Mutex<Orders>,
    bucket: &Path,
    res: &Path,
    line: &str,
    head: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut o = orders.lock().unwrap();
    o.seen.push(line.into());
    let words: Vec<&str> = line.split(' ').collect();
    let name = std::fs::read_to_string(res).unwrap_or_default().lines().next().unwrap_or("").to_string();
    if let Some(path) = words[1].strip_prefix("/computeMetadata/v1/instance/") {
        assert!(head.contains("Metadata-Flavor: Google"), "{head}");
        return match path {
            "attributes/pqkeygen-tee-bucket" => (200, name.into_bytes()),
            "service-accounts/default/token" => {
                o.token += 1;
                let t =
                    json!({"access_token": format!("ya29.{}", o.token), "expires_in": 3599, "token_type": "Bearer"});
                (200, t.to_string().into_bytes())
            }
            p => panic!("{p}"),
        };
    }
    if !head.contains(&format!("Authorization: Bearer ya29.{}\r\n", o.token)) {
        return (401, b"old token".to_vec());
    }
    if o.refuse.0 > 0 {
        o.refuse.0 -= 1;
        return (o.refuse.1, b"not now".to_vec());
    }
    let file = |n: &str| bucket.join(n.replace("%2F", "/"));
    let (read, write) =
        (format!("/storage/v1/b/{name}/o/"), format!("/upload/storage/v1/b/{name}/o?uploadType=media&name="));
    match words[0] {
        "GET" => match std::fs::read(file(words[1].strip_prefix(&read).unwrap().strip_suffix("?alt=media").unwrap())) {
            Ok(b) => (200, b),
            Err(_) => (404, b"No such object".to_vec()),
        },
        "POST" => {
            let to = file(words[1].strip_prefix(&write).unwrap_or_else(|| panic!("{line}")));
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            let tmp = to.with_extension("upload");
            std::fs::write(&tmp, body).and_then(|_| std::fs::rename(tmp, to)).unwrap();
            (200, json!({"size": body.len().to_string()}).to_string().into_bytes())
        }
        m => panic!("{m}"),
    }
}

struct Machine {
    child: Child,
    status: PathBuf,
    log: PathBuf,
}

impl Machine {
    /// Waits until the program ends, and switches the machine off. Returns whether it went well, and what it printed.
    #[track_caller]
    fn off(mut self) -> (bool, String) {
        let start = Instant::now();
        let ok = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s.success();
            }
            assert!(start.elapsed() < Duration::from_secs(120), "still on");
            std::thread::sleep(Duration::from_millis(20));
        };
        let tmp = self.status.with_extension("new");
        std::fs::write(&tmp, "TERMINATED").and_then(|_| std::fs::rename(tmp, &self.status)).unwrap();
        (ok, std::fs::read_to_string(&self.log).unwrap())
    }
}

/// A failed test leaves no program behind.
impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn world(name: &str) -> World {
    World::with(program("pqkeygen-tee", "pqkeygen-tee-online"), &format!("machine-{name}"))
}

/// Whether a file under `dir` has these bytes.
fn has_bytes(dir: &Path, bytes: &[u8]) -> bool {
    std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).any(|p| match p.symlink_metadata().unwrap() {
        m if m.is_dir() => has_bytes(&p, bytes),
        m if m.is_file() => std::fs::read(&p).unwrap().windows(bytes.len()).any(|w| w == bytes),
        _ => false,
    })
}

#[test]
fn a_run_with_the_real_tool() {
    let w = world("run");
    let g = Google::new(&w);
    // The rights of a new account do not work at once.
    g.orders.lock().unwrap().refuse = (3, 403);
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    let machine = g.start(&w);
    t.expect("go to the station").expect("Be back here before");
    // An access token that ends early.
    g.orders.lock().unwrap().token += 1;
    let (_, secrets) = w.station(&[0, 7]);
    t.expect("The machine has your secrets.");
    // The storage has a bad moment while the keys come.
    g.orders.lock().unwrap().refuse = (4, 503);
    let (ok, log) = machine.off();
    assert!(ok, "{log}");
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    w.nothing_left();
    // The keys are real, of the seeds that the station gave.
    w.check_keys(&w.stick(), &[0, 7], &secrets);
    for i in [0, 7] {
        let record = w.stick().get(&store::record(i), 1 << 22).unwrap().unwrap();
        let e = pqkeygen_tee::result::decode(&secrets.result_key, &record, i).unwrap();
        let param = pqkeygen_tee::finish::public_param(&secrets.seeds[0], 16).unwrap();
        assert!(e.pubkey.starts_with(&hex::encode(&param)) && e.chain_id == 560048, "{}", e.pubkey);
    }
    // No secret is in a file, in what the machine printed or in what it asked for.
    assert_eq!(log, format!("pqkeygen-tee-machine {}\nfinished\n", env!("CARGO_PKG_VERSION")));
    for s in [&secrets.seeds[0][..], &secrets.result_key[..]] {
        assert!(!has_bytes(&w.dir, s) && !has_bytes(&w.dir, hex::encode(s).as_bytes()));
        assert!(g.seen(&hex::encode(s)) == 0);
    }
    assert_eq!(g.seen("/v1/token"), 1, "one ticket was enough");
    let left: Vec<_> = std::fs::read_dir(g.dir.join("work/keys")).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
    w.end();
}

/// Nobody comes back from the station. The machine renews its token meanwhile, gives up after 6 hours and is off.
#[test]
fn a_machine_that_gets_nothing_switches_itself_off() {
    let w = world("nothing");
    let g = Google::new(&w);
    // 6 hours in 43 seconds. The program ends an hour later in any case, 7 seconds here, and the self-test has to fit in.
    std::fs::write(g.dir.join("speed"), "500").unwrap();
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    let machine = g.start(&w);
    t.expect("Be back here before");
    let ticket = |w: &World| Ticket::parse(&std::fs::read(w.dir.join("fake/bucket/ticket.json")).unwrap()).unwrap();
    let first = ticket(&w);
    // A file that is not for it does not end the wait.
    w.write("fake/bucket/sealed.json", "{}");
    let start = Instant::now();
    while g.seen("/v1/token") < 2 {
        assert!(start.elapsed() < Duration::from_secs(90), "no new token");
        std::thread::sleep(Duration::from_millis(50));
    }
    let start = Instant::now();
    while ticket(&w).token == first.token {
        assert!(start.elapsed() < Duration::from_secs(20), "the new token is not in the ticket");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(ticket(&w).machine_id(), first.machine_id(), "the same key");
    let (ok, log) = machine.off();
    assert!(!ok && log.contains("no secrets came in time"), "{log}");
    let s = Status::parse(&std::fs::read(w.dir.join("fake/bucket/status.json")).unwrap()).unwrap();
    assert_eq!((s.phase, s.error.as_deref()), (Phase::Failed, Some("no secrets came in time")));
    t.expect("The machine waited 6 hours for your secrets").send("q");
    t.done();
    w.nothing_left();
    w.end();
}

/// A machine that cannot make keys says so before anybody walks to the station.
#[test]
fn a_machine_that_fails_its_self_test_gives_no_ticket() {
    let w = world("broken");
    let g = Google::new(&w);
    let fake = g.dir.join("pqkeygen");
    std::fs::remove_file(&fake).unwrap();
    std::fs::write(&fake, "#!/bin/sh\necho 'error: cuda:0: no device' >&2\nexit 1\n").unwrap();
    std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    // The rights of the new account do not work yet. The reason must not get lost by that.
    g.orders.lock().unwrap().refuse = (3, 403);
    let (ok, log) = g.start(&w).off();
    assert!(!ok && log.contains("the self-test failed: error: cuda:0: no device"), "{log}");
    assert_eq!(g.seen("/v1/token"), 0);
    t.expect("The machine stopped.").expect("self-test failed").expect("No key was made.").send("q");
    t.done();
    w.nothing_left();
    w.end();
}

#[test]
fn an_argument_is_refused() {
    let o = Command::new(env!("CARGO_BIN_EXE_pqkeygen-tee-machine")).arg("--help").output().unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("takes no arguments"));
}
