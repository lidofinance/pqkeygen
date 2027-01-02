//! What a run makes at Google, and how it is deleted.
//!
//! A run makes a network with one subnet, an account for the machine with one role, a registry for the image, a bucket and
//! the machine. Each has the
//! random run id in its name and a mark: a label, or a description where Google has no labels. Only something with both is
//! ever deleted. Whether it is gone is a list that works and does not have it. An error message proves nothing.

use std::cell::RefCell;
use std::path::Path;

use pqkeygen_core::json::printable;
use pqkeygen_tee::store::Store;
use serde_json::Value;

use crate::gcloud::{Fail, Gcloud, TEXT, TRANSFER};
use crate::state::Run;

pub const LABEL: &str = "pqkeygen-tee-run";
pub const MACHINE_TYPE: &str = "a3-highgpu-1g";
/// Where Google has this machine in confidential mode ("supported configurations", read on 2026-12-30). The first one is
/// where the test of 2026-12-29 ran.
pub const ZONES: [&str; 3] = ["europe-west4-c", "us-central1-a", "us-east5-a"];
pub const SERVICES: [&str; 6] = [
    "compute.googleapis.com",
    "confidentialcomputing.googleapis.com",
    "iam.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "storage.googleapis.com",
    "artifactregistry.googleapis.com",
];
const TOKEN_ROLE: &str = "roles/confidentialcomputing.workloadUser";
/// Google deletes the machine after this time, whatever happens to this computer.
pub const DAYS: u64 = 3;
/// Google deletes forgotten files in the bucket after 30 days.
const LIFECYCLE: &str = r#"{"rule": [{"action": {"type": "Delete"}, "condition": {"age": 30}}]}"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece {
    Machine,
    Disk,
    Registry,
    Bucket,
    Role,
    Account,
    Subnet,
    Network,
}

impl Piece {
    pub fn name(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Disk => "disk",
            Self::Registry => "registry with the image",
            Self::Bucket => "storage",
            Self::Role => "right of the account",
            Self::Account => "account of the machine",
            Self::Subnet => "subnet",
            Self::Network => "network",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    /// Not in Google's list.
    None,
    Queue,
    Starting,
    /// Since this time.
    Running(u64),
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Google knows of none.
    None,
    /// Google took it, and has not said that it failed.
    Made,
    Failed {
        code: String,
        text: String,
    },
}

pub struct Cloud<'a> {
    pub g: &'a Gcloud<'a>,
    run: Run,
    /// The name of everything that this run makes.
    pub name: String,
    /// The hash of the image.
    image: String,
}

/// `2026-12-29T09:57:58.197-08:00` as unix time.
fn unix(s: &str) -> Option<u64> {
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    // Days since 1970-01-01, with years that begin in March.
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + d - 1 - 719_468;
    let zone = s.get(19..)?.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let offset = match zone.as_bytes() {
        [b'Z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let secs = zone.get(1..3)?.parse::<i64>().ok()? * 3600 + zone.get(4..6)?.parse::<i64>().ok()? * 60;
            if *sign == b'-' { -secs } else { secs }
        }
        _ => return None,
    };
    u64::try_from(days * 86400 + n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)? - offset).ok()
}

impl<'a> Cloud<'a> {
    pub fn new(g: &'a Gcloud<'a>, run: &Run, image: String) -> Self {
        Self { g, run: run.clone(), name: format!("pqkeygen-tee-{}", run.id), image }
    }

    fn email(&self) -> String {
        format!("{}@{}.iam.gserviceaccount.com", self.name, self.run.project)
    }
    fn mark(&self) -> String {
        format!("pqkeygen-tee run {}", self.run.id)
    }

    /// The piece as Google lists it.
    fn find(&self, p: Piece) -> Result<Option<Value>, Fail> {
        let (zone, region) = (format!("--zones={}", self.run.zone), format!("--regions={}", self.run.region()));
        let by_name = format!("--filter=name={}", self.name);
        let list = match p {
            Piece::Machine => self.g.json(&["compute", "instances", "list", &zone, &by_name])?,
            Piece::Disk => self.g.json(&["compute", "disks", "list", &zone, &by_name])?,
            Piece::Registry => {
                let location = format!("--location={}", self.run.region());
                let list = self.g.json(&["artifacts", "repositories", "list", &location])?;
                let list = list.as_array().ok_or(Fail::Other("gcloud gave no list".into()))?;
                // `projects/p/locations/l/repositories/name`.
                let ours = |v: &&Value| v["name"].as_str().and_then(|n| n.rsplit('/').next()) == Some(&self.name);
                return Ok(list.iter().find(ours).cloned());
            }
            Piece::Bucket => self.g.json(&["storage", "buckets", "list", &by_name])?,
            Piece::Role => {
                let policy = self.g.json(&["projects", "get-iam-policy", &self.run.project])?;
                let role = Value::from(TOKEN_ROLE);
                let bindings = policy["bindings"].as_array().cloned().unwrap_or_default();
                let email = self.email();
                let has = |m: &Value| m.as_str().is_some_and(|m| m.contains(&email));
                let ours = |b: &Value| b["role"] == role && b["members"].as_array().is_some_and(|m| m.iter().any(has));
                return Ok(bindings.into_iter().find(ours));
            }
            Piece::Account => {
                self.g.json(&["iam", "service-accounts", "list", &format!("--filter=email={}", self.email())])?
            }
            Piece::Subnet => self.g.json(&["compute", "networks", "subnets", "list", &region, &by_name])?,
            Piece::Network => self.g.json(&["compute", "networks", "list", &by_name])?,
        };
        let list = list.as_array().ok_or(Fail::Other("gcloud gave no list".into()))?;
        let (key, want) = if p == Piece::Account { ("email", self.email()) } else { ("name", self.name.clone()) };
        Ok(list.iter().find(|v| v[key] == want.as_str()).cloned())
    }

    /// Whether this run made it. Google gives a disk no mark of its own: its name has the random id.
    fn is_ours(&self, p: Piece, v: &Value) -> bool {
        match p {
            Piece::Machine | Piece::Bucket | Piece::Registry => v["labels"][LABEL] == self.run.id.as_str(),
            Piece::Account | Piece::Subnet | Piece::Network => v["description"] == self.mark().as_str(),
            Piece::Disk | Piece::Role => true,
        }
    }

    fn not_ours(&self, p: Piece) -> Fail {
        Fail::Other(format!("the {} {} does not have the mark of this run. It stays", p.name(), self.name))
    }

    /// The server of the registry. The machine reaches it without a public address.
    pub fn registry_host(&self) -> String {
        format!("{}-docker.pkg.dev", self.run.region())
    }

    /// The image there. A project of an old kind, `example.org:name`, is two folders.
    pub fn registry_path(&self) -> String {
        format!("{}/{}/{}", self.run.project.replace(':', "/"), self.name, crate::image::REPOSITORY)
    }

    /// Makes everything that the machine needs, and nothing twice: a run that stopped in the middle goes on here.
    pub fn prepare(&self, scratch: &Path) -> Result<(), Fail> {
        let (n, mark) = (&self.name[..], self.mark());
        let (description, region) = (format!("--description={mark}"), format!("--region={}", self.run.region()));
        let member = format!("--member=serviceAccount:{}", self.email());
        if self.find(Piece::Network)?.is_none() {
            self.g.run(&["compute", "networks", "create", n, "--subnet-mode=custom", &description])?;
        }
        if self.find(Piece::Subnet)?.is_none() {
            let network = format!("--network={n}");
            let range = "--range=10.0.0.0/28";
            // The machine has no public address and still reaches Google's storage.
            let private = "--enable-private-ip-google-access";
            self.g.run(&[
                "compute",
                "networks",
                "subnets",
                "create",
                n,
                &network,
                &region,
                range,
                private,
                &description,
            ])?;
        }
        if self.find(Piece::Account)?.is_none() {
            self.g.run(&["iam", "service-accounts", "create", n, &format!("--display-name={mark}"), &description])?;
        }
        if self.find(Piece::Role)?.is_none() {
            let role = format!("--role={TOKEN_ROLE}");
            let project = &self.run.project;
            self.patient(&["projects", "add-iam-policy-binding", project, &member, &role, "--condition=None"])?;
        }
        let (location, label) =
            (format!("--location={}", self.run.region()), format!("--labels={LABEL}={}", self.run.id));
        match self.find(Piece::Registry)? {
            // Google asks for money for each image that it scans.
            None => {
                let kind = ["--repository-format=docker", "--disable-vulnerability-scanning"];
                let own = [&location[..], &description, &label];
                self.g.run_for(&[&["artifacts", "repositories", "create", n][..], &kind, &own].concat(), TEXT, 600)?;
            }
            Some(v) if !self.is_ours(Piece::Registry, &v) => return Err(self.not_ours(Piece::Registry)),
            Some(_) => {}
        }
        // For this registry only, and to read.
        let reader = "--role=roles/artifactregistry.reader";
        self.patient(&["artifacts", "repositories", "add-iam-policy-binding", n, &location, &member, reader])?;
        let url = format!("gs://{n}");
        if self.find(Piece::Bucket)?.is_none() {
            let file = scratch.join("lifecycle.json");
            crate::state::write_file(&file, LIFECYCLE.as_bytes()).map_err(Fail::Other)?;
            let lifecycle = format!("--lifecycle-file={}", file.display());
            let closed = ["--uniform-bucket-level-access", "--public-access-prevention", "--soft-delete-duration=0"];
            self.g
                .run(&[&["storage", "buckets", "create", &url, &location, &label, &lifecycle][..], &closed].concat())?;
        }
        // Google lets this be said twice.
        self.patient(&[
            "storage",
            "buckets",
            "add-iam-policy-binding",
            &url,
            &member,
            "--role=roles/storage.objectUser",
        ])
    }

    /// Google knows a new account everywhere only after some seconds.
    fn patient(&self, args: &[&str]) -> Result<(), Fail> {
        for _ in 0..5 {
            match self.g.run(args) {
                Err(Fail::Other(e)) if e.contains("does not exist") => _ = self.g.ui.wait(crate::flow::pace(10)),
                r => return r.map(|_| ()),
            }
        }
        self.g.run(args).map(|_| ())
    }

    /// Asks for the machine and does not wait for it. The request ends after two hours, the longest time that Google takes.
    pub fn ask(&self) -> Result<(), Fail> {
        let n = &self.name[..];
        let metadata = [
            format!("tee-image-reference={}/{}@{}", self.registry_host(), self.registry_path(), self.image),
            "tee-install-gpu-driver=true".into(),
            "tee-restart-policy=Never".into(),
            "tee-container-log-redirect=false".into(),
            "tee-dev-shm-size-kb=4194304".into(),
            // The only thing that the machine has to know. Google logs this, so nothing secret may be in it.
            format!("pqkeygen-tee-bucket={n}"),
        ];
        let own = [
            format!("--zone={}", self.run.zone),
            format!("--machine-type={MACHINE_TYPE}"),
            format!("--max-run-duration={DAYS}d"),
            format!("--labels={LABEL}={}", self.run.id),
            format!("--network={n}"),
            format!("--subnet={n}"),
            format!("--service-account={}", self.email()),
            format!("--metadata=^~^{}", metadata.join("~")),
        ];
        let fixed = [
            "--provisioning-model=FLEX_START",
            "--request-valid-for-duration=2h",
            "--reservation-affinity=none",
            "--instance-termination-action=DELETE",
            "--confidential-compute-type=TDX",
            "--maintenance-policy=TERMINATE",
            "--no-restart-on-failure",
            "--shielded-secure-boot",
            "--image-project=confidential-space-images",
            "--image-family=confidential-space",
            "--boot-disk-size=30GB",
            "--boot-disk-type=pd-balanced",
            "--boot-disk-auto-delete",
            "--no-address",
            "--scopes=cloud-platform",
            "--async",
        ];
        let mut args = vec!["compute", "instances", "create", n];
        args.extend(own.iter().map(|s| &s[..]));
        args.extend(fixed);
        self.g.run(&args).map(|_| ())
    }

    pub fn machine(&self) -> Result<Machine, Fail> {
        let Some(v) = self.find(Piece::Machine)? else { return Ok(Machine::None) };
        Ok(match v["status"].as_str().unwrap_or("") {
            "PENDING" => Machine::Queue,
            "PROVISIONING" | "STAGING" => Machine::Starting,
            "RUNNING" => {
                let since = v["lastStartTimestamp"].as_str().or(v["creationTimestamp"].as_str());
                Machine::Running(since.and_then(unix).unwrap_or_else(crate::state::now))
            }
            _ => Machine::Stopped,
        })
    }

    /// What became of the last request for the machine.
    pub fn request(&self) -> Result<Request, Fail> {
        let filter = format!("--filter=operationType=insert AND targetLink~/{}$", self.name);
        let v = self.g.json(&["compute", "operations", "list", &format!("--zones={}", self.run.zone), &filter])?;
        let all = v.as_array().map_or(&[][..], |a| a);
        let time = |o: &Value| o["insertTime"].as_str().and_then(unix).unwrap_or(0);
        let Some(last) = all.iter().max_by_key(|o| time(o)) else { return Ok(Request::None) };
        let error = &last["error"]["errors"][0];
        if !error.is_object() {
            return Ok(Request::Made);
        }
        let text = |v: &Value| printable(v.as_str().unwrap_or("?"), 300);
        Ok(Request::Failed { code: text(&error["code"]), text: text(&error["message"]) })
    }

    /// Deletes one piece and has Google confirm it. Returns whether it was there.
    pub fn delete(&self, p: Piece) -> Result<bool, Fail> {
        let Some(v) = self.find(p)? else { return Ok(false) };
        if !self.is_ours(p, &v) {
            return Err(self.not_ours(p));
        }
        let (n, zone) = (&self.name[..], format!("--zone={}", self.run.zone));
        let (email, url) = (self.email(), format!("gs://{n}"));
        let r = match p {
            Piece::Machine => self.g.run_for(&["compute", "instances", "delete", n, &zone], TEXT, 600),
            Piece::Disk => self.g.run(&["compute", "disks", "delete", n, &zone]),
            Piece::Registry => {
                let location = format!("--location={}", self.run.region());
                self.g.run_for(&["artifacts", "repositories", "delete", n, &location], TEXT, 600)
            }
            Piece::Bucket => self.g.run_for(&["storage", "rm", "--recursive", &url], TEXT, TRANSFER),
            Piece::Role => {
                let (member, role) = (format!("--member=serviceAccount:{email}"), format!("--role={TOKEN_ROLE}"));
                let project = &self.run.project;
                self.g.run(&["projects", "remove-iam-policy-binding", project, &member, &role, "--condition=None"])
            }
            Piece::Account => self.g.run(&["iam", "service-accounts", "delete", &email]),
            Piece::Subnet => {
                let region = format!("--region={}", self.run.region());
                self.g.run(&["compute", "networks", "subnets", "delete", n, &region])
            }
            Piece::Network => self.g.run(&["compute", "networks", "delete", n]),
        };
        // What gcloud says counts less than what Google lists.
        match (self.find(p)?, r) {
            (None, _) => Ok(true),
            (Some(_), Err(e)) => Err(e),
            (Some(_), Ok(_)) => Err(Fail::Other(format!("Google still lists the {}", p.name()))),
        }
    }

    /// Whether the bucket of the run is there.
    pub fn machine_bucket(&self) -> Result<bool, Fail> {
        Ok(self.find(Piece::Bucket)?.is_some())
    }

    pub fn bucket(&self) -> Bucket<'_> {
        Bucket { g: self.g, url: format!("gs://{}", self.name), fail: RefCell::default() }
    }
}

/// The bucket of a run.
pub struct Bucket<'a> {
    g: &'a Gcloud<'a>,
    url: String,
    /// Why the last call failed. [`Store`] has only texts.
    pub fail: RefCell<Option<Fail>>,
}

impl Bucket<'_> {
    pub fn read(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, Fail> {
        match self.g.run_for(&["storage", "cat", &format!("{}/{name}", self.url)], max, TRANSFER) {
            Err(Fail::NoObject) => Ok(None),
            r => r.map(Some),
        }
    }

    pub fn send(&self, file: &Path, name: &str) -> Result<(), Fail> {
        let from = file.to_str().ok_or(Fail::Other("a folder name is not UTF-8".into()))?;
        self.g.run(&["storage", "cp", from, &format!("{}/{name}", self.url)]).map(|_| ())
    }

    /// The indices with a record.
    pub fn finished(&self) -> Result<Vec<u32>, Fail> {
        let names = match self.g.text(&["storage", "ls", &format!("{}/results/*.json", self.url)]) {
            Err(Fail::NoObject) => vec![],
            r => r?,
        };
        let index = |n: &String| n.rsplit_once('/')?.1.strip_suffix(".json")?.parse().ok();
        Ok(names.iter().filter_map(index).collect())
    }

    /// Copies all records into a folder, with one call.
    pub fn records(&self, to: &Path) -> Result<(), Fail> {
        std::fs::create_dir_all(to).map_err(|e| Fail::Other(format!("{}: {e}", to.display())))?;
        let to = format!("{}/", to.to_str().ok_or(Fail::Other("a folder name is not UTF-8".into()))?);
        match self.g.run_for(&["storage", "cp", &format!("{}/results/*.json", self.url), &to], TEXT, TRANSFER) {
            Err(Fail::NoObject) => Ok(()),
            r => r.map(|_| ()),
        }
    }
}

impl Store for Bucket<'_> {
    fn put(&self, name: &str, _: &[u8]) -> Result<(), String> {
        Err(format!("{name}: this computer only reads results"))
    }

    fn get(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
        self.read(name, max).map_err(|e| {
            let text = format!("{name}: {e:?}");
            self.fail.replace(Some(e));
            text
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_of_google() {
        assert_eq!(unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix("2026-12-29T09:57:58.197-08:00"), Some(1_798_567_078));
        assert_eq!(unix("2026-12-29T17:57:58Z"), Some(1_798_567_078));
        assert_eq!(unix("2028-02-29T00:00:00+01:00"), Some(1_835_391_600));
        for bad in ["", "2026", "2026-12-29", "2026-12-29T17:57:58", "x026-12-29T17:57:58Z"] {
            assert_eq!(unix(bad), None, "{bad}");
        }
    }
}
