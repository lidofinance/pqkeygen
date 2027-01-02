//! The online computer and Google for a test: the `pqkeygen-tee` command with typed keys, folders for the sticks, and a gcloud
//! of the test (`gcloud.sh`). The tests of the station use it too.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pqkeygen_core::output::unix_now;
use pqkeygen_core::seeds::AccountSeed;
use pqkeygen_tee::attest::Attestation;
use pqkeygen_tee::machine::{Agent, Builder, Built, Clock, NoKey, Tokens};
use pqkeygen_tee::result;
use pqkeygen_tee::seal::{self, Job, Secrets};
use pqkeygen_tee::store::{self, Hints, Store};
use pqkeygen_tee::ticket::{Ticket, short_id};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub mod web;

use super::common::{Folder, authority, claims, made_up, tmp};

/// The program `bin` of this build, from another package. A run of all tests builds it before. A run of one package may not,
/// or an old one is there.
pub fn program(bin: &str, package: &str) -> PathBuf {
    static ONE_BUILD: Mutex<()> = Mutex::new(());
    let _one = ONE_BUILD.lock().unwrap_or_else(|e| e.into_inner());
    let here = std::env::current_exe().unwrap();
    let profile = here.ancestors().nth(2).unwrap();
    let (mut target, mut program) = (profile.parent().unwrap().to_path_buf(), profile.join(bin));
    // Flags for a sanitizer are for the program under test. Without --target, cargo would use them for its own helpers too,
    // which then do not load. So this program is built without them, in a folder of its own.
    if ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"].iter().any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty())) {
        target.push("without-flags");
        program = target.join("debug").join(bin);
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let time = |p: &Path| p.metadata().and_then(|m| m.modified()).ok();
    let built = time(&program);
    let sources = ["core/src", "backend/src", "tee/src", "tee-online/src", "cli/src"].map(|d| crates.join(d));
    let newer = |f: std::fs::DirEntry| time(&f.path()) > built;
    if sources.iter().flat_map(|d| std::fs::read_dir(d).unwrap()).any(|f| newer(f.unwrap())) {
        let mut c = Command::new(std::env::var_os("CARGO").unwrap_or("cargo".into()));
        c.args(["build", "--locked", "--offline", "-p", package, "--bin", bin, "--target-dir"]);
        c.arg(&target).current_dir(crates).env_remove("RUSTFLAGS").env_remove("CARGO_ENCODED_RUSTFLAGS");
        assert!(c.status().unwrap().success());
    }
    program
}

/// The launcher of a machine that starts now.
pub struct Launcher(pub fn(&mut Value));

impl Tokens for Launcher {
    fn token(&self, audience: &str, nonce: &str) -> Result<String, String> {
        let mut c = claims(audience, nonce);
        let now = unix_now();
        (c["iat"], c["nbf"], c["exp"]) = (json!(now), json!(now), json!(now + 3600));
        (self.0)(&mut c);
        Ok(authority().sign(&c.to_string()))
    }
}

/// A hundred times as fast as the real one.
pub struct Fast(Instant);

impl Clock for Fast {
    fn now(&self) -> u64 {
        unix_now() + self.0.elapsed().as_secs() * 99
    }
    fn sleep(&self, secs: u64) {
        std::thread::sleep(Duration::from_millis(secs * 10));
    }
}

/// Makes a key in a folder.
pub type Make = fn(&Path, &Job, u32, &AccountSeed) -> Built;

/// Makes the keys below `stop`. At that index it waits for the file `go`, fails if there is a file `fail`, or has a wrong
/// node if there is a file `wrong`.
pub struct Maker {
    pub dir: PathBuf,
    pub stop: u32,
    pub make: Make,
}

impl Builder for Maker {
    fn build(&self, job: &Job, index: u32, seed: &AccountSeed) -> Result<Built, NoKey> {
        while index >= self.stop && !self.dir.join("go").exists() {
            if self.dir.join("fail").exists() {
                return Err(NoKey::Other("error: the card does not answer".into()));
            }
            if self.dir.join("wrong").exists() {
                return Err(NoKey::WrongNode("error: VERIFICATION FAILED: a node".into()));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok((self.make)(&self.dir, job, index, seed))
    }
}

/// For a slow computer with other tests at the same time.
const PATIENCE: Duration = Duration::from_secs(120);

pub struct World {
    pub dir: PathBuf,
    /// The program `pqkeygen-tee`.
    exe: PathBuf,
    /// The address of GitHub and of the registry.
    web: String,
    /// The hash of the image of the release.
    pub image: String,
}

pub struct Tool {
    pub child: Child,
    pub text: Arc<Mutex<String>>,
    pub seen: usize,
}

/// A failed test leaves no program behind.
impl Drop for Tool {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Tool {
    /// Waits until the tool has shown `want` after what an earlier call found.
    #[track_caller]
    pub fn expect(&mut self, want: &str) -> &mut Self {
        let start = Instant::now();
        loop {
            let text = self.text.lock().unwrap().clone();
            if let Some(at) = text[self.seen..].find(want) {
                self.seen += at + want.len();
                return self;
            }
            assert!(start.elapsed() < PATIENCE, "no {want:?} in:\n{}", &text[self.seen..]);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The question that rents a machine takes no answer in its first second.
    pub fn read_it(&mut self) -> &mut Self {
        std::thread::sleep(Duration::from_millis(1200));
        self
    }

    pub fn send(&mut self, line: &str) -> &mut Self {
        writeln!(self.child.stdin.as_ref().unwrap(), "{line}").unwrap();
        self
    }

    /// Waits for the end of the program and returns all of its text.
    #[track_caller]
    pub fn done(mut self) -> String {
        let start = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < PATIENCE, "still open:\n{}", self.text.lock().unwrap());
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(50));
        self.text.lock().unwrap().clone()
    }

    /// A power cut.
    pub fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

/// Google's answer about the quota for the card, with 1 in `region` and nothing in the others.
pub fn quota(region: &str) -> String {
    let others: Vec<_> = ["europe-west4", "us-central1", "us-east5"].into_iter().filter(|r| *r != region).collect();
    let mut all = vec![json!({"applicableLocations": others, "details": {}})];
    if !region.is_empty() {
        let own = json!({"applicableLocations": [region], "details": {"value": "1"}, "dimensions": {"region": region}});
        all.insert(0, own);
    }
    json!({"containerType": "PROJECT", "dimensions": ["region"], "dimensionsInfos": all, "isPrecise": true}).to_string()
}

impl World {
    /// A project that can rent the machine, and an empty PUBLIC stick that is in.
    pub fn with(exe: PathBuf, name: &str) -> Self {
        let dir = tmp(&format!("online-{name}"));
        let folders = ["bin", "home", "sticks/PUBLIC", "fake/rules", "fake/res", "fake/bucket"];
        for d in folders.into_iter().chain(["fake/release", "fake/registry", "fake/web"]) {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(
            concat!(env!("CARGO_MANIFEST_DIR"), "/../tee-online/tests/gcloud.sh"),
            dir.join("bin/gcloud"),
        )
        .unwrap();
        let (archive, image) = web::archive();
        let w = Self { web: web::start(&dir), dir, exe, image };
        w.write(&format!("fake/release/pqkeygen-{}-tee-image.oci.tar", env!("CARGO_PKG_VERSION")), archive);
        // The real curl, and a list of its arguments, which everybody on a computer can see.
        w.write("bin/curl", "#!/bin/sh\nprintf 'curl %s\\n' \"$*\" >>\"$FAKE/log\"\nexec /usr/bin/curl \"$@\"\n");
        let run = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755);
        std::fs::set_permissions(w.dir.join("bin/curl"), run).unwrap();
        w.write("root.der", authority().root());
        w.write("home/pqkeygen-tee.free", "50000000000");
        w.write("sticks/PUBLIC.free", "50000000000");
        w.write("fake/account", "you@example.org\n");
        w.write("fake/project", "my-validators\n");
        w.write("fake/projects.json", r#"[{"projectId": "my-validators"}, {"projectId": "my-website"}]"#);
        w.write("fake/billing.json", r#"{"billingAccountName": "billingAccounts/X", "billingEnabled": true}"#);
        let services =
            ["compute", "confidentialcomputing", "iam", "cloudresourcemanager", "storage", "artifactregistry"];
        w.write("fake/services", services.map(|s| format!("{s}.googleapis.com\n")).concat());
        w.write("fake/all.json", r#"{"quotas": [{"metric": "GPUS_ALL_REGIONS", "limit": 1.0, "usage": 0.0}]}"#);
        w.write("fake/quota.json", quota("europe-west4"));
        w.write("fake/region", "europe-west4");
        w.write("fake/others.json", "[]");
        w.write("fake/operations.json", "[]");
        w.write("fake/status", "RUNNING");
        let o = Command::new("date").args(["-u", "+%Y-%m-%dT%H:%M:%S.123+00:00"]).output().unwrap();
        w.write("fake/started", String::from_utf8(o.stdout).unwrap().trim());
        w
    }

    pub fn write(&self, name: &str, text: impl AsRef<[u8]>) {
        // The fake gcloud can read the file at any time.
        let to = self.dir.join(name);
        let tmp = to.with_extension("new-file");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(tmp, to).unwrap();
    }

    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }

    /// The next `times` calls with `part` in them fail.
    pub fn fail(&self, part: &str, times: u32, text: &str) {
        self.write(&format!("fake/rules/{}", part.replace(' ', "-")), format!("{part}\n{times}\n{text}\n"));
    }

    pub fn command(&self) -> Command {
        let mut c = Command::new(&self.exe);
        let path = format!("{}:{}", self.dir.join("bin").display(), std::env::var("PATH").unwrap());
        c.env("PATH", path).env("HOME", self.dir.join("home")).env("FAKE", self.dir.join("fake")).env("TZ", "UTC");
        c.env("PQKEYGEN_TEE_TEST_STICKS", self.dir.join("sticks"));
        c.env("PQKEYGEN_TEE_TEST_ROOT", self.dir.join("root.der")).env("PQKEYGEN_TEE_TEST_FAST", "1");
        c.env("PQKEYGEN_TEE_TEST_WEB", &self.web).env("PQKEYGEN_TEE_TEST_IMAGE", &self.image);
        c
    }

    pub fn open(&self) -> Tool {
        self.open_as(self.command())
    }

    /// A program without a machine image.
    pub fn open_without_image(&self) -> Tool {
        let mut c = self.command();
        c.env_remove("PQKEYGEN_TEE_TEST_ROOT");
        self.open_as(c)
    }

    pub fn open_as(&self, mut command: Command) -> Tool {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
        let (text, mut out) = (Arc::new(Mutex::new(String::new())), child.stdout.take().unwrap());
        let to = text.clone();
        std::thread::spawn(move || {
            let mut b = [0; 4096];
            while let Ok(n @ 1..) = out.read(&mut b) {
                to.lock().unwrap().push_str(&String::from_utf8_lossy(&b[..n]));
            }
        });
        Tool { child, text, seen: 0 }
    }

    /// Up to the machine that runs, and its ticket on the stick.
    #[track_caller]
    pub fn to_ticket(&self) -> Tool {
        let mut t = self.open();
        t.expect("[Enter] start the machine").read_it().send("");
        t.expect("go to the station").expect("Be back here before");
        t
    }

    /// The machine, as long as the test wants it. It gets power when the tool has made it.
    pub fn machine(&self, stop: u32, change: fn(&mut Value)) -> JoinHandle<Result<(), String>> {
        self.machine_of(stop, change, |_, _, index, _| made_up(index, 7))
    }

    /// The same with keys of `make`.
    pub fn machine_of(&self, stop: u32, change: fn(&mut Value), make: Make) -> JoinHandle<Result<(), String>> {
        let dir = self.dir.join("fake");
        for f in ["go", "fail", "wrong"] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        std::thread::spawn(move || {
            let start = Instant::now();
            while !dir.join("res/machine").exists() || std::fs::read(dir.join("status")).unwrap() != b"RUNNING" {
                assert!(start.elapsed() < Duration::from_secs(60), "no machine");
                std::thread::sleep(Duration::from_millis(20));
            }
            let store = Folder(dir.join("bucket"));
            let maker = Maker { dir: dir.clone(), stop, make };
            Agent {
                store: &store,
                tokens: &Launcher(change),
                builder: &maker,
                clock: &Fast(start),
                self_test: &|| Ok(()),
            }
            .run()
        })
    }

    pub fn stick(&self) -> Folder {
        Folder(self.dir.join("sticks/PUBLIC/pqkeygen-tee"))
    }
    pub fn stick_out(&self) {
        std::fs::rename(self.dir.join("sticks/PUBLIC"), self.dir.join("pocket")).unwrap();
        std::thread::sleep(Duration::from_millis(300));
    }
    pub fn stick_in(&self) {
        std::fs::rename(self.dir.join("pocket"), self.dir.join("sticks/PUBLIC")).unwrap();
    }
    /// Takes another stick out for good. It goes at once, as a real one does: the tool takes a stick with half of its files
    /// for an empty one and writes on it.
    pub fn pull(&self, name: &str) {
        std::fs::rename(self.dir.join("sticks").join(name), self.dir.join(format!("pulled-{name}"))).unwrap();
    }

    /// What the station does with the stick at the first visit.
    pub fn station(&self, indices: &[u32]) -> (Job, Secrets) {
        self.stick_out();
        let stick = Folder(self.dir.join("pocket/pqkeygen-tee"));
        let ticket = Ticket::parse(&stick.get(store::TICKET, 1 << 20).unwrap().unwrap()).unwrap();
        let machine = authority().check().check(&ticket, unix_now()).unwrap();
        let hints = Hints::read(&stick);
        assert!(hints.wait_until.unwrap().abs_diff(unix_now() + 6 * 3600) < 120, "{hints:?}");
        let job = Job { chain_id: 560048, b: 16, passes: 2, time: unix_now(), indices: indices.to_vec() };
        let secrets = Secrets::new(vec![Zeroizing::new([5; 32]); indices.len()]).unwrap();
        stick.put(store::SEALED, seal::seal(&machine, &job, &secrets).unwrap().as_bytes()).unwrap();
        self.stick_in();
        (job, secrets)
    }

    /// The folder of a machine on this computer.
    pub fn here(&self) -> Folder {
        let r: Value = serde_json::from_str(&self.read("home/pqkeygen-tee/run.json")).unwrap();
        Folder(self.dir.join("home/pqkeygen-tee").join(short_id(r["machine"].as_str().unwrap())))
    }

    /// Fails unless `at` has the keys, whole and of this run.
    #[track_caller]
    pub fn check_keys(&self, at: &Folder, indices: &[u32], secrets: &Secrets) {
        for &i in indices {
            let record = at.get(&store::record(i), result::MAX_FILE).unwrap().unwrap_or_else(|| panic!("no index {i}"));
            let e = result::decode(&secrets.result_key, &record, i).unwrap();
            result::caches(at, &e).unwrap();
        }
    }

    #[track_caller]
    pub fn nothing_left(&self) {
        let left: Vec<_> =
            std::fs::read_dir(self.dir.join("fake/res")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(left.is_empty(), "{left:?} is left at Google");
    }

    /// The files in the registry, the manifest too.
    pub fn registry(&self) -> usize {
        std::fs::read_dir(self.dir.join("fake/registry")).unwrap().count()
    }

    pub fn log(&self) -> String {
        self.read("fake/log")
    }

    pub fn end(self) {
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}
