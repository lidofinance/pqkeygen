//! `pqkeygen-tee` as an operator uses it: typed keys, sticks that go in and out, and a gcloud of the test (`gcloud.sh`). No
//! test reaches a network. The machine is the real loop of `crates/tee` with made-up keys.

// A release build has no test root.
#![cfg(debug_assertions)]

#[path = "../../tee/tests/common/mod.rs"]
mod common;
mod world;

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{Folder, authority, made_up};
use pqkeygen_core::output::unix_now;
use pqkeygen_tee::attest::Attestation;
use pqkeygen_tee::machine::Tokens;
use pqkeygen_tee::result;
use pqkeygen_tee::seal::{self, Job, MachineKey, Secrets};
use pqkeygen_tee::store::{self, Hints, KeystoreStick, Store};
use pqkeygen_tee::ticket::{AUDIENCE, Ticket, machine_id};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use world::{Launcher, World, quota};

impl World {
    fn new(name: &str) -> Self {
        Self::with(env!("CARGO_BIN_EXE_pqkeygen-tee").into(), name)
    }
}

#[test]
fn from_the_start_to_the_last_key() {
    let w = World::new("whole");
    let bls = "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a";
    let list = json!({"role": "validator", "chain_id": 560048, "data": [{"pubkey": bls, "index": 0}]});
    w.write("sticks/PUBLIC/validators.json", list.to_string());
    let machine = w.machine(1, |_| ());
    let mut t = w.open();
    t.expect("you@example.org, project my-validators").expect("PUBLIC, 50 GB free, 13 MB needed");
    t.expect("1, hoodi, from validators.json").expect("[Enter] start the machine").read_it().send("");
    t.expect("network, account and storage").expect("the machine proves what it is");
    t.expect("the empty KEYSTORE stick");
    let (_, secrets) = w.station(&[0, 1, 2]);
    t.expect("The machine has your secrets. You can take the PUBLIC stick out").expect("key 2 of 3");
    t.expect("1 key on this computer, 1 on the PUBLIC stick");
    // The stick can go out and in again.
    w.stick_out();
    t.expect("The PUBLIC stick is out");
    w.write("fake/go", "");
    t.expect("All 3 keys are on this computer. The machine and its storage are deleted.");
    w.nothing_left();
    t.expect("Put the PUBLIC stick in");
    w.stick_in();
    t.expect("All 3 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    w.check_keys(&w.here(), &[0, 1, 2], &secrets);
    w.check_keys(&w.stick(), &[0, 1, 2], &secrets);
    assert!(!w.dir.join("home/pqkeygen-tee/.records").exists());

    // What the tool asked Google for.
    let log = w.log();
    let line = |part: &str| log.lines().find(|l| l.contains(part)).unwrap_or_else(|| panic!("no {part}")).to_string();
    let create = line("compute instances create");
    for flag in [
        "--max-run-duration=3d",
        "--instance-termination-action=DELETE",
        "--provisioning-model=FLEX_START",
        "--confidential-compute-type=TDX",
        "--image-family=confidential-space ",
        "--no-address",
        "tee-container-log-redirect=false",
        "--zone=europe-west4-c",
        "--labels=pqkeygen-tee-run=",
        "--boot-disk-auto-delete",
    ] {
        assert!(create.contains(flag), "{flag} in {create}");
    }
    assert!(!create.contains("tee-env") && !create.contains("tee-cmd"), "{create}");
    // The image of the release, from the registry of this run, which only the account of the machine may read.
    let name = create.split(' ').nth(3).unwrap();
    let reference = format!("europe-west4-docker.pkg.dev/my-validators/{name}/pqkeygen-tee@{}", w.image);
    assert!(create.contains(&format!("--metadata=^~^tee-image-reference={reference}~")), "{create}");
    let reader = line("artifacts repositories add-iam-policy-binding");
    let member = format!("--member=serviceAccount:{name}@my-validators.iam.gserviceaccount.com");
    assert!(reader.contains(&member) && reader.contains("--role=roles/artifactregistry.reader"), "{reader}");
    assert!(line("artifacts repositories create").contains("--disable-vulnerability-scanning"));
    // Nobody can read the access token in the list of programs.
    assert!(log.contains("curl -q") && !log.contains(world::web::TOKEN), "{log}");
    assert!(line("storage buckets create").contains("--public-access-prevention --soft-delete-duration=0"));
    // Google keeps its lists of calls. No secret may be in one.
    for secret in secrets.seeds.iter().chain([&secrets.result_key]) {
        assert!(!log.contains(&pqkeygen_core::hex::encode(&secret[..])));
    }
    // Only the names of this run are deleted.
    let name = create.split(' ').nth(3).unwrap().to_string();
    let deletes = log.lines().filter(|l| l.contains(" delete ") || l.contains(" rm ") || l.contains("remove-iam"));
    let deletes: Vec<_> = deletes.collect();
    assert!(deletes.len() == 7 && deletes.iter().all(|l| l.contains(&name)), "{deletes:?}");
    // The results were checked before the storage went.
    let at = |part: &str| log.find(part).unwrap_or_else(|| panic!("no {part}"));
    assert!(at("instances delete") < at("storage cp gs://") && at("storage cp gs://") < at("storage rm"));

    // The station finished index 0 and 1 and found index 2 damaged.
    for i in [0, 1] {
        for n in [store::record(i), store::nodes(i), store::vrf(i)] {
            std::fs::remove_file(w.stick().0.join(n)).unwrap();
        }
    }
    w.stick().put(&store::vrf(2), &[0; 300]).unwrap();
    Hints { damaged: vec![2, 77], ..Hints::read(&w.stick()) }.write(&w.stick()).unwrap();
    let mut t = w.open();
    t.expect("All 3 keys were copied")
        .expect("These damaged keys are on the PUBLIC stick again")
        .expect("  2\n")
        .send("");
    t.done();
    w.check_keys(&w.stick(), &[2], &secrets);
    assert_eq!(Hints::read(&w.stick()).damaged, Vec::<u32>::new());
    assert!(!w.stick().0.join(store::record(0)).exists(), "a finished key is not copied again");

    // New keys with a stick that still has one of this run.
    let mut t = w.open();
    t.expect("[n] start a new machine").send("n");
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("The PUBLIC stick has 1 key of your last run").send("o");
    t.expect("network, account and storage");
    t.kill();
    assert!(!w.stick().0.exists());
    assert!(w.dir.join("sticks/PUBLIC/older-pqkeygen-tee-1/results/2.json").exists());
    w.end();
}

/// The image goes from the release to the registry of the run, once, and the program that is cut in the middle goes on.
#[test]
fn the_image_of_the_machine() {
    let w = World::new("image");
    let web = || w.read("fake/web.log");
    // The connection to GitHub breaks, and then two uploads.
    w.write("fake/web/cut", "1");
    std::fs::create_dir(w.dir.join("home/pqkeygen-tee")).unwrap();
    w.write("home/pqkeygen-tee/pqkeygen-0.0.1-tee-image.oci.tar", "old");
    w.fail("artifacts repositories create", 1, "ERROR: (gcloud.artifacts) Connection reset by peer");
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("image of the program, from the release").expect("No connection to Google");
    t.expect("OK   image of the program, from the release").expect("No connection to Google");
    t.expect("image to your registry");
    t.expect("the machine proves what it is");
    assert!(web().contains("206"), "the download goes on where it stopped:\n{}", web());
    assert_eq!((w.registry(), web().matches("PUT /uploads/1").count()), (4, 3));
    assert!(w.dir.join("fake/res/machine").exists());
    t.send("d")
        .expect("Type STOP")
        .send("STOP")
        .expect("No key was made.")
        .send("")
        .expect("[Enter] start the machine");
    w.nothing_left();
    assert_eq!(w.registry(), 0);
    // The next run has the archive already. Each of these uploads breaks once.
    let before = web().matches("GET /release/").count();
    w.write("fake/web/cut", "2");
    t.read_it().send("").expect("the machine proves what it is");
    assert_eq!(web().matches("GET /release/").count(), before, "it is not downloaded again");
    assert!(!w.dir.join("home/pqkeygen-tee/pqkeygen-0.0.1-tee-image.oci.tar").exists(), "an older one is gone");
    assert_eq!(web().matches(" cut").count(), 2, "{}", web());
    assert_eq!(w.registry(), 4);
    t.kill();
    w.end();
}

/// The download stops in the middle, and then a proxy cannot give the rest. The tool begins again and takes the good file. It
/// does the same with a part that is of another file.
#[test]
fn a_download_that_cannot_go_on() {
    let w = World::new("image-proxy");
    w.write("fake/web/cut", "1");
    w.write("fake/web/no-ranges", "");
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("No connection to Google").expect("OK   image of the program, from the release");
    t.expect("the machine proves what it is");
    t.send("d").expect("Type STOP").send("STOP").expect("No key was made.").send("q");
    t.done();
    let name = format!("home/pqkeygen-tee/pqkeygen-{}-tee-image.oci.tar", env!("CARGO_PKG_VERSION"));
    std::fs::remove_file(w.dir.join(&name)).unwrap();
    std::fs::remove_file(w.dir.join("fake/web/no-ranges")).unwrap();
    w.write(&format!("{name}.part"), vec![1; 5000]);
    let mut t = w.open();
    t.expect("[Enter] start a new machine").send("").expect("[Enter] start the machine").read_it().send("");
    t.expect("the machine proves what it is");
    t.kill();
    w.end();
}

/// The power goes at each step up to the machine. The next start goes on there, with one machine and nothing twice.
#[test]
fn a_cut_at_each_step_of_the_image() {
    for (n, step) in [
        "artifacts repositories create",
        "artifacts repositories add-iam",
        "auth print-access-token",
        "instances create",
    ]
    .into_iter()
    .enumerate()
    {
        let w = World::new(&format!("image-cut-{n}"));
        w.fail(step, 1000, "ERROR: a step that hangs");
        let mut t = w.open();
        t.expect("[Enter] start the machine").read_it().send("");
        t.expect("a step that hangs");
        t.kill();
        std::fs::remove_file(w.dir.join("fake/rules").join(step.replace(' ', "-"))).unwrap();
        let mut t = w.open();
        t.expect("the machine proves what it is");
        assert_eq!(w.registry(), 4, "{step}");
        // The same way back: what was made goes, also if the registry does not go at once.
        w.fail("artifacts repositories delete", 2, "ERROR: (gcloud.artifacts.repositories.delete) Internal error");
        t.send("d").expect("Type STOP").send("STOP");
        t.expect("The machine is deleted. Not everything else is.").expect("registry with the image");
        t.expect("The machine and its storage are deleted.").send("q");
        t.done();
        w.nothing_left();
        w.end();
    }
}

/// An image that is not the one of this release, on either side. Nothing is rented.
#[test]
fn another_image_is_not_used() {
    let w = World::new("image-wrong");
    let name = format!("fake/release/pqkeygen-{}-tee-image.oci.tar", env!("CARGO_PKG_VERSION"));
    let good = std::fs::read(w.dir.join(&name)).unwrap();
    let mut bad = good.clone();
    bad[200_000] ^= 1;
    w.write(&name, &bad);
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("The image from the release is not the one that this program knows.").expect("No machine was started.");
    assert!(!w.log().contains(" create "), "nothing was made");
    assert_eq!(w.registry(), 0);
    // A file of somebody else with the right name on this computer is not taken either.
    w.write(&format!("home/pqkeygen-tee/{}", name.rsplit('/').next().unwrap()), &bad);
    w.write(&name, &good);
    w.write("fake/web/other-image", "");
    t.send("").expect("[Enter] start the machine").read_it().send("");
    t.expect("Your registry shows another image than the one that was sent.")
        .expect("No machine was started.")
        .send("q");
    t.done();
    assert!(!w.log().contains("instances create"));
    w.nothing_left();
    w.end();
}

/// A registry with the name of the run that is not of this run. Its name is random, so somebody made it on purpose.
#[test]
fn a_registry_of_somebody_else() {
    let w = World::new("image-theirs");
    w.fail("artifacts repositories create", 1000, "ERROR: a step that hangs");
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("a step that hangs");
    t.kill();
    let network = w.read("fake/res/network");
    w.write("fake/res/registry", format!("{}\nanother-run\n", network.lines().next().unwrap()));
    let mut t = w.open();
    t.expect("the registry with the image").expect("does not have").expect("trying again");
    assert!(w.registry() == 0 && !w.log().contains("instances create"));
    t.send("d").expect("Type STOP").send("STOP").expect("does not have");
    assert!(!w.log().contains("repositories delete"), "it is not ours to delete");
    std::fs::remove_file(w.dir.join("fake/res/registry")).unwrap();
    t.expect("No key was made.").send("q");
    t.done();
    w.nothing_left();
    w.end();
}

/// Windows with WSL: PowerShell says which drives are sticks, and the operator mounts the stick.
#[test]
fn a_stick_in_wsl() {
    let w = World::new("wsl");
    std::fs::create_dir(w.dir.join("windows")).unwrap();
    let says = |drives: &str| {
        w.write("bin/powershell.exe", format!("#!/bin/sh\nprintf '{drives}end\\r\\n'\n"));
        let run = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755);
        std::fs::set_permissions(w.dir.join("bin/powershell.exe"), run).unwrap();
    };
    says("");
    w.write("windows/mounts", "C:\\134 /mnt/c 9p rw 0 0\n");
    let mut c = w.command();
    c.env_remove("PQKEYGEN_TEE_TEST_STICKS").env("PQKEYGEN_TEE_TEST_WSL", w.dir.join("windows"));
    let mut t = w.open_as(c);
    t.expect("NO   PUBLIC stick   Put it in");
    says("drive Z: NTFS\\r\\n");
    t.expect("The stick Z: has the format NTFS.");
    says("drive Z: \\r\\n");
    t.expect("Windows cannot read the stick Z:.").expect("Do not");
    // An empty card reader comes first in the list.
    says("drive D: \\r\\ndrive Z: exFAT\\r\\n");
    t.expect("sudo mkdir -p /mnt/z; sudo mount -t drvfs Z: /mnt/z\n");
    let stick = w.dir.join("sticks/PUBLIC");
    w.write("windows/mounts", format!("C:\\134 /mnt/c 9p rw 0 0\nZ:\\134 {} 9p rw 0 0\n", stick.display()));
    t.expect("OK   PUBLIC stick   Z:, 50 GB free").expect("[Enter] start the machine");
    // Another stick, which is not mounted: the tool does not guess.
    says("drive Y: FAT32\\r\\ndrive Z: exFAT\\r\\n");
    t.expect("sudo mount -t drvfs Y: /mnt/y\n").expect("[Enter] look again");
    says("drive Z: exFAT\\r\\n");
    t.expect("OK   PUBLIC stick   Z:, 50 GB free");
    // The first half of taking it out.
    w.write("windows/mounts", "C:\\134 /mnt/c 9p rw 0 0\n");
    t.expect("WSL has let go of Z:.").expect("Eject").expect("[Enter] look again").read_it().send("q");
    t.done();
    w.end();
}

/// Enter before a question is no answer to it. The one on the first screen would rent the machine.
#[test]
fn enter_that_comes_early_rents_nothing() {
    let w = World::new("early");
    w.write("fake/others.json", r#"[{"name": "pqkeygen-tee-old", "zone": "https://x/zones/us-east5-a"}]"#);
    let mut t = w.open();
    t.expect("Looking at your Google project").send("").send("");
    t.expect("pqkeygen-tee-old in us-east5-a");
    std::thread::sleep(Duration::from_millis(500));
    assert!(!t.text.lock().unwrap().contains("[Enter] start the machine"), "the old Enter passed a question");
    // Several at once: the first one is the answer, and the others are not for the next screen.
    t.send("\n\n");
    t.expect("[Enter] start the machine");
    // Somebody who presses Enter twice.
    t.send("");
    std::thread::sleep(Duration::from_secs(1));
    assert!(!w.log().contains(" create "), "the old Enter rented a machine");
    // The text changes under the same keys: another stick is in.
    w.write("sticks/PUBLIC.free", "40000000000");
    t.expect("PUBLIC, 40 GB free").read_it().send("q");
    t.done();
    assert!(!w.log().contains(" create "));
    w.end();
}

/// The folder of the run is gone before the last check of the keys. The storage stays until they are here again.
#[test]
fn the_storage_stays_until_every_key_is_here() {
    let w = World::new("folder-gone");
    let machine = w.machine(9, |_| ());
    let mut t = w.to_ticket();
    w.fail("storage cp gs", 1_000, "ERROR: a step that hangs");
    let (_, secrets) = w.station(&[0, 1]);
    // The machine does not wait for that. The screen says what Google confirmed, and what must stay.
    t.expect("The machine is deleted. Not everything else is.").expect("a step that hangs");
    t.expect("DO NOT DELETE THE STORAGE.").expect("trying again");
    assert!(!w.dir.join("fake/res/machine").exists() && !w.dir.join("fake/res/disk").exists());
    assert!(!t.text.lock().unwrap().contains("yourself on this page"), "no advice to delete the only copy");
    t.kill();
    machine.join().unwrap().unwrap();
    let here = w.here();
    std::fs::remove_dir_all(&here.0).unwrap();
    std::fs::remove_file(w.dir.join("fake/rules/storage-cp-gs")).unwrap();
    // The list of the keys is damaged there too. The tool still ends: run.json has the list.
    w.write("fake/bucket/sealed.json", "{");
    let mut t = w.open();
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    w.nothing_left();
    w.check_keys(&here, &[0, 1], &secrets);
    w.check_keys(&w.stick(), &[0, 1], &secrets);
    w.end();
}

/// The machine cannot be deleted, and the keys cannot be saved. No list of the keys is left anywhere but in the storage.
#[test]
fn nothing_is_called_deleted_before_google_confirms_it() {
    let w = World::new("both-fail");
    let machine = w.machine(9, |_| ());
    let mut t = w.to_ticket();
    w.fail("storage cp gs", 1_000, "ERROR: a step that hangs");
    w.fail("instances delete", 1_000, "ERROR: (gcloud.compute.instances.delete) Internal error");
    let (_, secrets) = w.station(&[0, 1]);
    t.expect("THE MACHINE CAN STILL RUN AND COST MONEY.").expect("DO NOT DELETE THE STORAGE.");
    assert!(!t.text.lock().unwrap().contains("The machine is deleted"));
    t.kill();
    machine.join().unwrap().unwrap();
    let here = w.here();
    std::fs::remove_dir_all(&here.0).unwrap();
    let mut r: Value = serde_json::from_str(&w.read("home/pqkeygen-tee/run.json")).unwrap();
    r["keys"] = json!([]);
    w.write("home/pqkeygen-tee/run.json", r.to_string());
    w.write("fake/bucket/sealed.json", "{");
    for rule in ["storage-cp-gs", "instances-delete"] {
        std::fs::remove_file(w.dir.join("fake/rules").join(rule)).unwrap();
    }
    let mut t = w.open();
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    w.nothing_left();
    w.check_keys(&here, &[0, 1], &secrets);
    w.end();
}

/// The PUBLIC stick of another run is in when the keys are finished. Nothing of this run goes on it.
#[test]
fn the_stick_of_another_run_gets_no_keys() {
    let w = World::new("two-runs");
    let machine = w.machine(1, |_| ());
    let mut t = w.to_ticket();
    let (_, secrets) = w.station(&[0, 1]);
    t.expect("1 on the PUBLIC stick");
    w.stick_out();
    // An unfinished run with the same indices, with a key.
    let other = Folder(w.dir.join("other/pqkeygen-tee"));
    let key = MachineKey::generate();
    let token = Launcher(|_| ()).token(AUDIENCE, &machine_id(key.public())).unwrap();
    let ticket = Ticket { token, public_key: *key.public() };
    let another = authority().check().check(&ticket, unix_now()).unwrap();
    let job = Job { chain_id: 560048, b: 16, passes: 2, time: 1, indices: vec![0, 1] };
    let others = Secrets::new(vec![Zeroizing::new([6; 32]); 2]).unwrap();
    other.put(store::TICKET, ticket.to_json().as_bytes()).unwrap();
    other.put(store::SEALED, seal::seal(&another, &job, &others).unwrap().as_bytes()).unwrap();
    let b = made_up(0, 9);
    result::store(&other, &result::encode(&others.result_key, &b.entry), 0, [&b.nodes, &b.vrf]).unwrap();
    let before = other.get(store::SEALED, 1 << 20).unwrap();
    w.write("sticks/OTHER.free", "50000000000");
    std::fs::rename(w.dir.join("other"), w.dir.join("sticks/OTHER")).unwrap();
    let other = Folder(w.dir.join("sticks/OTHER/pqkeygen-tee"));
    w.write("fake/go", "");
    t.expect("All 2 keys are on this computer.").expect("This stick is of another run.");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(other.get(store::SEALED, 1 << 20).unwrap(), before);
    w.check_keys(&other, &[0], &others);
    assert!(!other.0.join(store::record(1)).exists() && !w.dir.join("sticks/OTHER/older-pqkeygen-tee-1").exists());
    w.pull("OTHER");
    w.stick_in();
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    w.check_keys(&w.stick(), &[0, 1], &secrets);
    w.end();
}

#[test]
fn a_restart_goes_on_where_it_was() {
    let w = World::new("restart");
    let machine = w.machine(5, |_| ());
    // It stops after every step of the start, and nothing is made twice.
    w.write("fake/status", "PENDING");
    for step in ["networks subnets create", "service-accounts create", "buckets create", "instances create"] {
        w.fail(step, 1_000, "ERROR: a step that hangs");
        let mut t = w.open();
        if step.starts_with("networks") {
            t.expect("[Enter] start the machine").read_it().send("");
        }
        t.expect("a step that hangs");
        t.kill();
        std::fs::remove_file(w.dir.join("fake/rules").join(step.replace(' ', "-"))).unwrap();
    }
    let mut t = w.open();
    t.expect("You are in the queue");
    t.kill();
    w.write("fake/status", "RUNNING");
    let mut t = w.open();
    t.expect("Be back here before");
    t.kill();
    let mut t = w.open();
    t.expect("Be back here before");
    let (_, secrets) = w.station(&[4, 5]);
    t.expect("key 2 of 2");
    // The same program a second time.
    let o = w.command().stdin(Stdio::null()).output().unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("open in another window"));
    t.kill();
    let mut t = w.open();
    t.expect("key 2 of 2").send("c");
    assert!(t.done().contains("The machine still runs and costs money."));
    w.write("fake/go", "");
    machine.join().unwrap().unwrap();
    w.write("fake/status", "TERMINATED");
    // It stops while it deletes.
    w.fail("storage rm", 1_000, "ERROR: a step that hangs");
    let mut t = w.open();
    t.expect("not deleted yet").expect("The machine is deleted. Not everything else is.").expect("a step that hangs");
    t.kill();
    std::fs::remove_file(w.dir.join("fake/rules/storage-rm")).unwrap();
    let mut t = w.open();
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    w.nothing_left();
    w.check_keys(&w.stick(), &[4, 5], &secrets);
    let creates = |what: &str| w.log().lines().filter(|l| l.contains(what)).count();
    assert_eq!((creates("compute networks create"), creates("storage buckets create")), (1, 2));
    w.end();
}

#[test]
fn the_queue() {
    let w = World::new("queue");
    w.write("fake/status", "PENDING");
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("You are in the queue").expect("Waiting").send("c");
    assert!(t.done().contains("You are still in the queue. The machine can start at any time."));
    // Google ended the request meanwhile, and the tool asks again.
    std::fs::remove_file(w.dir.join("fake/res/machine")).unwrap();
    let error = |code: &str, text: &str| {
        let e = json!([{"insertTime": "2026-12-30T01:00:00Z", "error": {"errors": [{"code": code, "message": text}]}}]);
        w.write("fake/operations.json", e.to_string());
    };
    error("ZONE_RESOURCE_POOL_EXHAUSTED_WITH_DETAILS", "no machine");
    let mut t = w.open();
    t.expect("You are in the queue");
    assert_eq!(w.log().matches("compute instances create").count(), 2);
    t.send("d");
    t.expect("You left the queue. No machine was started.");
    w.nothing_left();
    // Another reason ends the run, with Google's text.
    w.fail("instances create", 0, "");
    t.send("").expect("[Enter] start the machine").read_it().send("");
    t.expect("You are in the queue");
    error("RESOURCE_NOT_FOUND", "The resource 'X\u{1b}[2J' was not found.");
    std::fs::remove_file(w.dir.join("fake/res/machine")).unwrap();
    t.expect("Google did not start the machine")
        .expect("The resource 'X?[2J' was not found. (RESOURCE_NOT_FOUND)")
        .send("q");
    t.done();
    w.nothing_left();
    w.end();
}

#[test]
fn what_a_new_project_lacks() {
    let w = World::new("project");
    w.write("fake/account", "");
    w.write("fake/project", "");
    w.write("fake/projects.json", "[]");
    w.write("fake/billing.json", r#"{"billingEnabled": false}"#);
    w.write("fake/services", "storage.googleapis.com\n");
    w.write("fake/quota.json", quota(""));
    // One program for all of them.
    let mut t = w.open();
    t.expect("not signed in").expect("gcloud auth login");
    w.write("fake/account", "you@example.org");
    t.send("").expect("you have none").expect("projectcreate");
    w.write("fake/projects.json", r#"[{"projectId": "my-validators"}, {"projectId": "--evil"}, {"projectId": "x"}]"#);
    t.send("").expect("1  my-validators").expect("2  x").expect("Number of the project").send("7");
    t.expect("2  x").expect("Number of the project").send("1");
    t.expect("no billing account").expect("linkedaccount?project=my-validators");
    w.write("fake/billing.json", r#"{"billingEnabled": true}"#);
    t.send("").expect("5 are off").expect("confidentialcomputing.googleapis.com");
    assert!(!w.log().contains("services enable"), "not before the operator says so");
    t.send("").expect("Google does not let this project rent the machine yet");
    t.expect("Preemptible NVIDIA H100 GPUs, region europe-west4");
    assert!(w.log().contains("services enable compute.googleapis.com confidentialcomputing.googleapis.com iam"));
    w.write("fake/region", "us-east5");
    w.write("fake/quota.json", quota("us-east5"));
    t.send("").expect("[Enter] start the machine").read_it().send("q");
    t.done();
    w.nothing_left();
    assert!(!w.log().contains(" create "), "nothing was made");

    // The zone is the one with quota. Another machine of the project shows up.
    w.write("fake/project", "my-validators");
    w.write("fake/others.json", r#"[{"name": "pqkeygen-tee-old", "zone": "https://x/zones/us-east5-a"}]"#);
    w.write("fake/status", "PENDING");
    let mut t = w.open();
    t.expect("pqkeygen-tee-old in us-east5-a").send("").expect("[Enter] start the machine").read_it().send("");
    t.expect("You are in the queue").send("d").expect("You left the queue").send("q");
    t.done();
    assert!(w.log().contains("--zone=us-east5-a") && !w.log().contains("delete pqkeygen-tee-old"));

    std::fs::remove_file(w.dir.join("bin/gcloud")).unwrap();
    std::fs::remove_file(w.dir.join("home/pqkeygen-tee/run.json")).unwrap();
    // The PATH of the test only, because a real gcloud can be on this computer.
    let o = w.command().env("PATH", w.dir.join("bin")).stdin(Stdio::null()).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("https://cloud.google.com/sdk/docs/install"));
    w.end();
}

/// Google's quota API is off in the project, or gcloud is too old for it. The tool says so and goes on. Then Google refuses
/// the machine: nothing runs, all is deleted, and the screen leads to the page for the quota.
#[test]
fn a_quota_that_is_not_known() {
    let w = World::new("quota");
    w.fail("quotas info describe", 100, "ERROR: (gcloud) Invalid choice: 'quotas'.");
    let no = "ERROR: (gcloud.compute.instances.create) Could not fetch resource:\n - Quota 'PREEMPTIBLE_NVIDIA_H100_GPUS' \
              exceeded.  Limit: 0.0 in region europe-west4.";
    w.fail("instances create", 1, no);
    let mut t = w.open();
    t.expect("quota          not known.").expect("[Enter] start the machine").read_it().send("");
    t.expect("Your project has no quota for it").expect("Limit: 0.0").expect("No machine runs.");
    t.expect("iam-admin/quotas?project=my-validators").expect("Preemptible NVIDIA H100 GPUs, region europe-west4");
    w.nothing_left();
    // Without quota in all regions it is known again, and the screen has both names and the page.
    w.write("fake/all.json", r#"{"quotas": [{"metric": "GPUS_ALL_REGIONS", "limit": 0.0, "usage": 0.0}]}"#);
    t.send("")
        .expect("Google does not let this project rent the machine yet")
        .expect("iam-admin/quotas?project=my-validators");
    t.expect("GPUs (all regions)").send("q");
    t.done();

    // The same as the error of a request that Google took first.
    let w = World::new("quota-late");
    w.write(
        "fake/operations.json",
        r#"[{"insertTime": "2099-01-01T00:00:00.000-08:00", "operationType": "insert", "status": "DONE",
            "error": {"errors": [{"code": "QUOTA_EXCEEDED", "message": "Quota 'GPUS_ALL_REGIONS' exceeded.  Limit: 0.0 globally."}]}}]"#,
    );
    w.fail("instances create", 1, "ERROR: (gcloud.compute.instances.create) x already exists");
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("Your project has no quota for it").expect("GPUS_ALL_REGIONS").send("q");
    t.done();
    w.nothing_left();
    w.end();
}

#[test]
fn lists_and_sticks_that_cannot_work() {
    let w = World::new("lists");
    let mut t = w.open();
    t.expect("no validators.json on the stick").expect("[Enter] start the machine");
    let list = |chain: u64| json!({"role": "validator", "chain_id": chain, "data": [{"pubkey": format!("0x{}", "00".repeat(48))}]});
    w.write("sticks/PUBLIC/validators.json", list(1).to_string());
    t.expect("NO   validators").expect("[Enter] look again").read_it().send("");
    std::fs::remove_file(w.dir.join("sticks/PUBLIC/validators.json")).unwrap();
    std::fs::create_dir(w.dir.join("sticks/BACKUP")).unwrap();
    w.write("sticks/BACKUP.free", "1000000");
    t.expect("Which is the PUBLIC stick?  [1] BACKUP  [2] PUBLIC").read_it().send("1").expect("BACKUP, 1 MB free");
    w.write("sticks/keystore.in", "");
    for s in ["BACKUP", "PUBLIC"] {
        std::fs::remove_dir(w.dir.join("sticks").join(s)).unwrap();
    }
    t.expect("This is the KEYSTORE stick. Take it out.");
    std::fs::remove_file(w.dir.join("sticks/keystore.in")).unwrap();
    t.expect("NO   PUBLIC stick").read_it().send("q");
    t.done();
    assert!(!w.log().contains(" create "));
    w.end();
}

#[test]
fn no_network_and_an_old_sign_in() {
    let w = World::new("offline");
    const DOWN: &str = "ERROR: gcloud crashed (ConnectionError): Failed to establish a new connection: [Errno 101]\nPlease run:\n  $ gcloud auth login";
    w.fail("auth list", 1, DOWN);
    let machine = w.machine(1, |_| ());
    w.fail("subnets create", 2, DOWN);
    let mut t = w.open();
    t.expect("No connection to Google since").expect("[Enter] start the machine").read_it().send("");
    t.expect("No connection to Google since").expect("Be back here before");
    w.fail("storage cp", 2, DOWN);
    let (_, secrets) = w.station(&[0, 1]);
    t.expect("No connection to Google since").expect("key 2 of 2");
    w.fail("storage cat", 2, DOWN);
    t.expect("No connection to Google since").expect("key 2 of 2").expect("==== building");
    w.fail("instances list", 2, "ERROR: Reauthentication failed. cannot prompt during non-interactive execution.");
    t.expect("Google wants you to sign in again").expect("==== building");
    // A list of which a part is missing is no list.
    w.fail("storage rm", 1, DOWN);
    w.write("fake/go", "");
    t.expect("not deleted yet").expect("storage").expect("no connection to Google");
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    w.nothing_left();
    w.check_keys(&w.stick(), &[0, 1], &secrets);
    w.end();
}

#[test]
fn a_machine_that_stops_and_the_next_one() {
    let w = World::new("lost");
    let machine = w.machine(2, |_| ());
    let mut t = w.to_ticket();
    let (_, first) = w.station(&[0, 1, 2, 3]);
    t.expect("key 3 of 4");
    // Index 2 fails twice.
    w.write("fake/fail", "");
    assert!(machine.join().unwrap().unwrap_err().contains("index 2"));
    w.write("fake/status", "TERMINATED");
    t.expect("It could not make the key with index 2, in two tries.");
    t.expect("The machine and its storage are deleted.")
        .expect("2 of 4 keys are finished. They are on the PUBLIC stick.");
    w.nothing_left();
    let old = w.here();
    w.check_keys(&old, &[0, 1], &first);
    // The station finished index 0 and found index 1 damaged.
    std::fs::remove_file(w.stick().0.join(store::record(0))).unwrap();
    w.stick().put(&store::vrf(1), &[0; 300]).unwrap();
    let keystore = Some(KeystoreStick { uuid: "1-2".into(), made: 5 });
    Hints { damaged: vec![1], keystore: keystore.clone(), ..Hints::read(&w.stick()) }.write(&w.stick()).unwrap();
    let start = Instant::now();
    while !Hints::read(&w.stick()).damaged.is_empty() {
        assert!(start.elapsed() < Duration::from_secs(20), "the damaged key is not copied again");
        std::thread::sleep(Duration::from_millis(20));
    }
    w.check_keys(&w.stick(), &[1], &first);
    assert!(!w.stick().0.join(store::record(0)).exists(), "a finished key is not copied again");

    w.write("fake/status", "RUNNING");
    let machine = w.machine(3, |_| ());
    t.send("")
        .expect("the KEYSTORE stick of this run, and both passwords")
        .expect("[Enter] start the machine")
        .read_it()
        .send("");
    t.expect("the PUBLIC stick and the KEYSTORE stick of").expect("You need both passwords.");
    assert_eq!(Hints::read(&w.stick()).keystore, keystore, "what the station wrote stays");
    let (_, second) = w.station(&[1, 3]);
    t.expect("key 2 of 2");
    // Google takes this one back.
    w.write("fake/status", "TERMINATED");
    t.expect("The machine stopped. It did not say why. Google can have taken it back.")
        .expect("1 of 2 keys are finished")
        .send("q");
    t.done();
    w.write("fake/fail", "");
    let _ = machine.join().unwrap();
    w.nothing_left();
    w.check_keys(&w.here(), &[1], &second);
    // The station asked for index 1 again, so the old one is out of the way.
    w.check_keys(&old, &[0], &first);
    assert!(!old.0.join(store::record(1)).exists());
    w.check_keys(&w.stick(), &[1], &second);
    w.end();
}

/// The machine finds a wrong node in its third key. No key of the run is good for anything then.
#[test]
fn a_wrong_node_ends_the_run() {
    let w = World::new("wrong");
    let machine = w.machine(2, |_| ());
    let mut t = w.to_ticket();
    let (_, secrets) = w.station(&[0, 1, 2, 3]);
    t.expect("key 3 of 4").expect("2 on the PUBLIC stick");
    w.stick_out();
    w.write("fake/wrong", "");
    assert!(machine.join().unwrap().unwrap_err().contains("wrong node in index 2"));
    w.write("fake/status", "TERMINATED");
    t.expect("The key with index 2 is wrong. THE OTHER KEYS OF THIS RUN CAN BE WRONG TOO.");
    t.expect("Put the PUBLIC stick in. It gets a note about this.");
    w.nothing_left();
    // Another stick gets nothing.
    let other = w.dir.join("sticks/OTHER");
    std::fs::create_dir_all(&other).unwrap();
    w.write("sticks/OTHER.free", "50000000000");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
    w.pull("OTHER");
    w.stick_in();
    t.expect("The PUBLIC stick has a note about this.");
    let note = w.stick().get(store::WRONG_NODE, 1 << 12).unwrap().unwrap();
    assert_eq!(result::check_wrong_node(&secrets.result_key, &note).unwrap(), 2);
    // It stays so after a restart, and a damaged note is replaced.
    t.kill();
    w.stick().put(store::WRONG_NODE, b"{").unwrap();
    let mut t = w.open();
    t.expect("The PUBLIC stick has a note about this.");
    assert_eq!(w.stick().get(store::WRONG_NODE, 1 << 12).unwrap().unwrap(), note);
    t.send("q");
    t.done();
    w.end();
}

/// The stick of a run with a wrong key is out, and the operator goes on to a new machine without the note on it. That stick
/// gets no second machine, at any point, and it gets the note. Also not after another run in between.
#[test]
fn the_stick_of_a_wrong_run_gets_no_new_machine() {
    let w = World::new("wrong-again");
    let machine = w.machine(1, |_| ());
    let mut t = w.to_ticket();
    let (_, secrets) = w.station(&[0, 1, 2]);
    t.expect("key 2 of 3").expect("1 on the PUBLIC stick");
    w.stick_out();
    w.write("fake/wrong", "");
    machine.join().unwrap().unwrap_err();
    w.write("fake/status", "TERMINATED");
    t.expect("The key with index 1 is wrong.");
    let ticket = w.dir.join("pocket/pqkeygen-tee/ticket.json");
    let old = std::fs::read(&ticket).unwrap();
    let noted = || {
        let note = w.stick().get(store::WRONG_NODE, 1 << 12).unwrap().expect("the note is on the stick");
        assert_eq!(result::check_wrong_node(&secrets.result_key, &note).unwrap(), 1);
        assert_eq!(w.stick().get(store::TICKET, 1 << 20).unwrap().unwrap(), old, "no new ticket");
    };
    // Enter on the last screen, then the same stick.
    t.send("").expect("NO   PUBLIC stick   Put it in");
    w.stick_in();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("This stick has a note that a key of its run is wrong.");
    noted();
    assert_eq!(w.log().matches("instances create").count(), 1);

    // A new run with another stick. The old one comes in while that machine waits.
    w.stick_out();
    std::fs::remove_file(w.dir.join("pocket/pqkeygen-tee").join(store::WRONG_NODE)).unwrap();
    let other = w.dir.join("sticks/OTHER");
    std::fs::create_dir_all(&other).unwrap();
    w.write("sticks/OTHER.free", "50000000000");
    w.write("fake/status", "RUNNING");
    let machine = w.machine(9, |_| ());
    t.send("").expect("OTHER, 50 GB free").expect("[Enter] start the machine").read_it().send("");
    t.expect("go to the station").expect("Be back here before");
    w.pull("OTHER");
    w.stick_in();
    t.expect("This stick has a note that a key of its run is wrong.");
    noted();
    t.send("d").expect("Type STOP").send("STOP").expect("No key was made.").send("q");
    t.done();
    drop(machine);
    w.nothing_left();
    w.end();
}

/// The tired operator: the stick of the wrong run goes in while the machine of the next run builds. The tool names it and
/// marks it, and the run goes on with its own stick.
#[test]
fn an_old_stick_while_the_next_run_builds() {
    let w = World::new("wrong-tired");
    let machine = w.machine(1, |_| ());
    let mut t = w.to_ticket();
    let (_, secrets) = w.station(&[0, 1]);
    t.expect("key 2 of 2").expect("1 on the PUBLIC stick");
    // The old stick goes into a drawer, without the note.
    w.stick_out();
    let drawer = w.dir.join("drawer");
    std::fs::rename(w.dir.join("pocket"), &drawer).unwrap();
    w.write("fake/wrong", "");
    machine.join().unwrap().unwrap_err();
    w.write("fake/status", "TERMINATED");
    t.expect("The key with index 1 is wrong.");

    std::fs::create_dir_all(w.dir.join("sticks/PUBLIC")).unwrap();
    w.write("fake/status", "RUNNING");
    let machine = w.machine(1, |_| ());
    t.send("").expect("PUBLIC, 50 GB free").expect("[Enter] start the machine").read_it().send("");
    t.expect("go to the station").expect("Be back here before");
    let (_, second) = w.station(&[0, 1]);
    t.expect("key 2 of 2").expect("1 on the PUBLIC stick");
    let old = w.dir.join("sticks/OLD");
    w.write("sticks/OLD.free", "50000000000");
    std::fs::rename(&drawer, &old).unwrap();
    t.expect("This stick has a note that a key of its run is wrong.");
    let note = Folder(old.join("pqkeygen-tee")).get(store::WRONG_NODE, 1 << 12).unwrap().unwrap();
    assert_eq!(result::check_wrong_node(&secrets.result_key, &note).unwrap(), 1);
    assert!(w.stick().get(store::WRONG_NODE, 1 << 12).unwrap().is_none(), "not on the stick of this run");
    w.pull("OLD");
    w.write("fake/go", "");
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    w.check_keys(&w.stick(), &[0, 1], &second);
    w.end();
}

/// The operator deletes the folder of the run while the last screen is there. run.json still knows of the wrong key.
#[test]
fn the_folder_of_a_wrong_run_is_deleted() {
    let w = World::new("wrong-folder");
    let machine = w.machine(1, |_| ());
    let mut t = w.to_ticket();
    w.station(&[0, 1]);
    t.expect("key 2 of 2").expect("1 on the PUBLIC stick");
    w.stick_out();
    w.write("fake/wrong", "");
    machine.join().unwrap().unwrap_err();
    w.write("fake/status", "TERMINATED");
    t.expect("The key with index 1 is wrong.").expect("Put the PUBLIC stick in.");
    std::fs::remove_dir_all(w.here().0).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    w.stick_in();
    t.expect("The PUBLIC stick has a note about this.");
    let note = w.stick().get(store::WRONG_NODE, 1 << 12).unwrap().unwrap();
    assert!(result::is_unsigned(&note) && result::wrong_node_index(&note).unwrap() == 1);
    t.send("").expect("[Enter] start the machine").read_it().send("");
    t.expect("This stick has a note that a key of its run is wrong.");
    t.kill();
    w.end();
}

/// The storage did not take the note of the machine, or somebody deleted it there. The stick gets one all the same, which
/// the station asks about.
#[test]
fn a_wrong_node_whose_note_is_lost() {
    let w = World::new("wrong-lost");
    let machine = w.machine(1, |_| ());
    let mut t = w.to_ticket();
    let (_, secrets) = w.station(&[0, 1]);
    t.expect("key 2 of 2").expect("1 on the PUBLIC stick");
    w.write("fake/wrong", "");
    machine.join().unwrap().unwrap_err();
    std::fs::remove_file(w.dir.join("fake/bucket").join(store::WRONG_NODE)).unwrap();
    w.write("fake/status", "TERMINATED");
    t.expect("The key with index 1 is wrong.").expect("The PUBLIC stick has a note about this.");
    t.expect("The station ends the run. If it asks, type END.").send("q");
    t.done();
    let note = w.stick().get(store::WRONG_NODE, 1 << 12).unwrap().unwrap();
    assert_eq!(result::wrong_node_index(&note).unwrap(), 1);
    assert!(
        result::check_wrong_node(&secrets.result_key, &note).is_err(),
        "nobody but the machine has the key of the MAC"
    );
    w.end();
}

/// The operator deletes the machine in the moment in which it finds the wrong node.
#[test]
fn a_wrong_node_is_found_before_the_storage_goes() {
    let w = World::new("wrong-late");
    let machine = w.machine(1, |_| ());
    let mut t = w.to_ticket();
    w.station(&[0, 1]);
    t.expect("key 2 of 2").send("d").expect("Type STOP");
    w.write("fake/wrong", "");
    machine.join().unwrap().unwrap_err();
    t.send("STOP").expect("The key with index 1 is wrong.").send("q");
    t.done();
    w.nothing_left();
    w.end();
}

/// Everybody can write a file with the name of the note, on the stick and in the storage. The machine works on and the run
/// ends well. The screen says what it can mean, and the stick is not taken for a new run.
#[test]
fn a_note_of_somebody_else_ends_nothing() {
    for (n, note) in [b"{".to_vec(), result::wrong_node(&[1; 32], 1).into_bytes()].into_iter().enumerate() {
        let w = World::new(&format!("wrong-forged-{n}"));
        let machine = w.machine(1, |_| ());
        let mut t = w.to_ticket();
        let (_, secrets) = w.station(&[0, 1, 2]);
        t.expect("key 2 of 3").expect("1 on the PUBLIC stick");
        w.stick().put(store::WRONG_NODE, &note).unwrap();
        w.write(&format!("fake/bucket/{}", store::WRONG_NODE), &note);
        t.expect("The PUBLIC stick has a note that a key of this run is wrong.").expect("press d");
        std::thread::sleep(Duration::from_secs(1));
        assert!(!w.log().contains("instances delete"), "the machine works on");
        w.write("fake/go", "");
        t.expect("All 3 keys are on the PUBLIC stick").send("");
        t.done();
        machine.join().unwrap().unwrap();
        w.nothing_left();
        w.check_keys(&w.stick(), &[0, 1, 2], &secrets);
        let mut t = w.open();
        t.expect("All 3 keys were copied").expect("Only the station can check the note.");
        t.send("n").expect("[Enter] start the machine").read_it().send("");
        t.expect("This stick has a note")
            .expect("pick 9")
            .send("")
            .expect("[Enter] start the machine")
            .read_it()
            .send("q");
        t.done();
        // The station looked, and deleted the note.
        std::fs::remove_file(w.stick().0.join(store::WRONG_NODE)).unwrap();
        let mut t = w.open();
        t.expect("All 3 keys were copied");
        std::thread::sleep(Duration::from_millis(300));
        assert!(!t.text.lock().unwrap().contains("has a note"));
        t.send("");
        t.done();
        w.end();
    }
}

/// The station finds a wrong key at the visit for a new machine. That one waits for nothing, and only the operator can say so.
#[test]
fn a_note_of_the_station_while_a_machine_waits() {
    let w = World::new("wrong-station");
    let machine = w.machine(9, |_| ());
    let mut t = w.to_ticket();
    w.stick_out();
    let note = result::wrong_node(&[5; 32], 1);
    Folder(w.dir.join("pocket/pqkeygen-tee")).put(store::WRONG_NODE, note.as_bytes()).unwrap();
    w.stick_in();
    t.expect("The PUBLIC stick has a note that a key of this run is wrong.").expect("press d");
    assert!(w.dir.join("fake/res/machine").exists());
    t.send("d")
        .expect("Type STOP")
        .send("STOP")
        .expect("No key was made.")
        .expect("Only the station can check the note.");
    t.send("q");
    t.done();
    drop(machine);
    w.nothing_left();
    w.end();
}

/// Another stick is in after all keys were copied. They can be those of a run that the station has ended, so only the
/// operator copies them once more.
#[test]
fn another_stick_gets_the_keys_only_on_request() {
    let w = World::new("second-stick");
    let machine = w.machine(9, |_| ());
    let mut t = w.to_ticket();
    let (_, secrets) = w.station(&[0, 1]);
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    w.stick_out();
    let other = w.dir.join("sticks/OTHER");
    std::fs::create_dir_all(&other).unwrap();
    w.write("sticks/OTHER.free", "50000000000");
    let mut t = w.open();
    t.expect("Do not do it if the station has ended the run.").expect("[s] copy the keys");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
    t.send("s").expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    w.check_keys(&Folder(other.join("pqkeygen-tee")), &[0, 1], &secrets);
    w.end();
}

#[test]
fn stop_deletes_and_closing_does_not() {
    let w = World::new("stop");
    let machine = w.machine(1, |_| ());
    let mut t = w.to_ticket();
    w.station(&[0, 1]);
    t.expect("key 2 of 2").send("d");
    t.expect("1 of your 2 keys are not made").send("").expect("==== building").send("d");
    t.expect("Type STOP to delete it").send("yes").expect("Type STOP to delete it").send("c");
    assert!(t.done().contains("The machine still runs and costs money."));
    assert!(w.dir.join("fake/res/machine").exists() && !w.log().contains("instances delete"));

    // Ctrl-C, as a terminal sends it.
    let mut t = w.open();
    t.expect("key 2 of 2");
    Command::new("kill").args(["-INT", &t.child.id().to_string()]).status().unwrap();
    assert!(t.done().contains("The machine still runs and costs money."));
    assert!(w.dir.join("fake/res/machine").exists());

    let mut t = w.open();
    t.expect("key 2 of 2").send("d").expect("Type STOP").send("STOP");
    t.expect("The machine and its storage are deleted.").expect("1 of 2 keys are finished").send("q");
    t.done();
    w.nothing_left();
    w.write("fake/fail", "");
    let _ = machine.join().unwrap();
    w.end();
}

#[test]
fn a_deletion_that_fails_and_things_of_others() {
    let w = World::new("delete");
    let machine = w.machine(9, |_| ());
    let mut t = w.to_ticket();
    w.fail("instances delete", 3, "ERROR: (gcloud.compute.instances.delete) Internal error");
    // Somebody else has something with the same name.
    let bucket = w.read("fake/res/bucket");
    w.write("fake/res/bucket", bucket.lines().next().unwrap().to_string() + "\nanother-run\n");
    t.send("d").expect("no key is made").send("STOP");
    t.expect("THE MACHINE CAN STILL RUN AND COST MONEY.").expect("Internal error");
    t.expect("https://console.cloud.google.com/compute/instances?project=my-validators");
    // Closing the window is no end: the next one goes on with it.
    t.send("c");
    let text = t.done();
    assert!(text.contains("Google has not confirmed yet that the machine is deleted."));
    assert!(!text.contains("are deleted.\n"), "{text}");
    let mut t = w.open();
    t.expect("The machine is deleted. Not everything else is.").expect("does not have the mark of this");
    assert!(w.dir.join("fake/res/bucket").exists() && !w.log().contains("storage rm"));
    // Without it the run ends.
    std::fs::remove_file(w.dir.join("fake/res/bucket")).unwrap();
    t.expect("The machine and its storage are deleted. No key was made.").send("q");
    t.done();
    w.nothing_left();
    drop(machine);
    w.end();
}

#[test]
fn a_stick_that_is_full_wrong_or_from_an_older_run() {
    let w = World::new("sticks");
    // An older run left its keys on the stick, with the same indices.
    let b = made_up(0, 7);
    result::store(&w.stick(), &result::encode(&[1; 32], &b.entry), 0, [&b.nodes, &b.vrf]).unwrap();
    let machine = w.machine(1, |_| ());
    // The stick is out when the ticket comes.
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("network, account and storage");
    w.stick_out();
    t.expect("Put the PUBLIC stick in. The ticket for the station goes on it.");
    w.stick_in();
    t.expect("Be back here before");
    // Out and in again without a visit.
    w.stick_out();
    w.stick_in();
    t.expect("This stick has no secrets for the machine yet.");
    // Another stick, with the secrets of another machine.
    let ticket = w.stick().get(store::TICKET, 1 << 20).unwrap().unwrap();
    w.stick_out();
    let other = Folder(w.dir.join("other/pqkeygen-tee"));
    let key = MachineKey::generate();
    let token = Launcher(|_| ()).token(AUDIENCE, &machine_id(key.public())).unwrap();
    let another = Ticket { token, public_key: *key.public() };
    let another = authority().check().check(&another, unix_now()).unwrap();
    let job = Job { chain_id: 560048, b: 16, passes: 2, time: 1, indices: vec![0] };
    let sealed = seal::seal(&another, &job, &Secrets::new(vec![Zeroizing::new([6; 32])]).unwrap()).unwrap();
    other.put(store::SEALED, sealed.as_bytes()).unwrap();
    w.write("sticks/OTHER.free", "50000000000");
    std::fs::rename(w.dir.join("other"), w.dir.join("sticks/OTHER")).unwrap();
    let other = Folder(w.dir.join("sticks/OTHER/pqkeygen-tee"));
    t.expect("The secrets on this stick are locked for another machine.")
        .expect("The new\nticket is on this stick now.");
    assert_eq!(other.get(store::TICKET, 1 << 20).unwrap().unwrap(), ticket);
    w.pull("OTHER");
    w.stick_in();
    t.expect("Be back here before");
    let (_, secrets) = w.station(&[0, 1]);
    t.expect("key 2 of 2").expect("1 on the PUBLIC stick");
    w.check_keys(&w.stick(), &[0], &secrets);
    let older = Folder(w.dir.join("sticks/PUBLIC/older-pqkeygen-tee-1"));
    result::decode(&[1; 32], &older.get(&store::record(0), 1 << 20).unwrap().unwrap(), 0).unwrap();

    w.write("sticks/PUBLIC.free", "1000");
    w.write("fake/go", "");
    t.expect("The stick PUBLIC has 0 MB free.").expect("Do not format the stick.");
    w.nothing_left();
    w.write("sticks/PUBLIC.free", "50000000000");
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    w.check_keys(&w.stick(), &[0, 1], &secrets);
    w.end();
}

#[test]
fn a_file_that_is_damaged_on_this_computer_is_fetched_again() {
    let w = World::new("damaged");
    let machine = w.machine(1, |_| ());
    let mut t = w.to_ticket();
    let (_, secrets) = w.station(&[0, 1]);
    t.expect("1 key on this computer");
    // Under the right record. Only a look at every byte before the deletion finds it.
    w.here().put(&store::nodes(0), &[1; 1000]).unwrap();
    // And the storage has a last key that is not what its record says.
    w.write("fake/go", "");
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    w.check_keys(&w.here(), &[0, 1], &secrets);
    w.nothing_left();
    w.end();
}

#[test]
fn a_machine_that_is_not_genuine() {
    let w = World::new("debug");
    let machine = w.machine(0, |c| c["dbgstat"] = json!("enabled"));
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("its proof is not right").expect("Somebody can log in to it.").expect("It got none of your secrets.");
    w.nothing_left();
    assert!(!w.stick().0.join(store::TICKET).exists(), "no ticket to walk with");
    t.send("q");
    t.done();
    drop(machine);
    w.end();
}

#[test]
fn a_machine_that_waited_too_long() {
    let w = World::new("late");
    let machine = w.machine(0, |_| ());
    let t = w.to_ticket();
    t.kill();
    // Seven hours later.
    w.write("fake/status", "TERMINATED");
    let run = w.read("home/pqkeygen-tee/run.json");
    let mut r: Value = serde_json::from_str(&run).unwrap();
    for name in ["started", "asked", "queued"] {
        r[name] = json!(r[name].as_u64().unwrap() - 7 * 3600);
    }
    w.write("home/pqkeygen-tee/run.json", r.to_string());
    // Its last note says why.
    let mut s: Value = serde_json::from_str(&w.read("fake/bucket/status.json")).unwrap();
    (s["phase"], s["error"]) = (json!("failed"), json!("no secrets came in time"));
    w.write("fake/bucket/status.json", s.to_string());
    let mut t = w.open();
    t.expect("The machine waited 6 hours for your secrets").expect("time take BOTH sticks").send("q");
    t.done();
    w.nothing_left();
    drop(machine);
    w.end();
}

/// A machine that is gone without a word: the tool does not make up a reason, whatever the time.
#[test]
fn a_machine_that_left_no_reason() {
    for (hours, seen) in [(0, true), (7, true), (7, false)] {
        let w = World::new(&format!("silent-{hours}-{seen}"));
        let machine = w.machine(0, |_| ());
        w.to_ticket().kill();
        let run = w.read("home/pqkeygen-tee/run.json");
        let mut r: Value = serde_json::from_str(&run).unwrap();
        for name in ["started", "asked", "queued"] {
            r[name] = json!(r[name].as_u64().unwrap() - hours * 3600);
        }
        if !seen {
            // The window was closed since the request, and Google's list has no machine any more.
            (r["started"], r["stage"], r["machine"]) = (json!(0), json!("Rent"), Value::Null);
            std::fs::remove_file(w.dir.join("fake/res/machine")).unwrap();
            w.write("fake/operations.json", r#"[{"insertTime": "2026-12-30T01:00:00Z", "status": "DONE"}]"#);
        }
        w.write("home/pqkeygen-tee/run.json", r.to_string());
        w.write("fake/status", "TERMINATED");
        std::fs::remove_file(w.dir.join("fake/bucket/status.json")).unwrap();
        let mut t = w.open();
        t.expect("The machine stopped. It did not say why.").expect("No key was made.").send("q");
        let text = t.done();
        assert!(!text.contains("waited 6 hours") && !text.contains("Google took it back"), "{text}");
        w.nothing_left();
        drop(machine);
        w.end();
    }
}

/// A run of a build with an image, and then a build without one: it asks for no machine and cleans up.
#[test]
fn an_older_run_without_an_image_asks_for_no_machine() {
    // Before the first request.
    let w = World::new("no-image-1");
    w.fail("buckets create", 1_000, "ERROR: a step that hangs");
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("a step that hangs");
    t.kill();
    std::fs::remove_file(w.dir.join("fake/rules/buckets-create")).unwrap();
    let made = w.log().matches(" create ").count();
    let mut t = w.open_without_image();
    t.expect("No key was made.").send("").expect("No machine image is published.");
    t.done();
    assert!(!w.log().contains("instances create"));
    assert_eq!(w.log().matches(" create ").count(), made, "nothing more is made");
    w.nothing_left();
    w.end();

    // In the queue: Google ended the request, and the tool would ask again.
    let w = World::new("no-image-2");
    w.write("fake/status", "PENDING");
    let mut t = w.open();
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("You are in the queue");
    t.kill();
    std::fs::remove_file(w.dir.join("fake/res/machine")).unwrap();
    let e = json!({"errors": [{"code": "ZONE_RESOURCE_POOL_EXHAUSTED", "message": "no machine"}]});
    w.write("fake/operations.json", json!([{"insertTime": "2026-12-30T01:00:00Z", "error": e}]).to_string());
    let mut t = w.open_without_image();
    t.expect("No key was made.").send("q");
    t.done();
    assert_eq!(w.log().matches("compute instances create").count(), 1);
    w.nothing_left();
    w.end();
}

/// A build without an image of the machine rents nothing.
#[test]
fn a_program_that_is_no_release() {
    let w = World::new("release");
    let o = w.command().env_remove("PQKEYGEN_TEE_TEST_ROOT").stdin(Stdio::null()).output().unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stdout).contains("No machine image is published."));
    assert_eq!(w.log(), "");
    let o = w.command().env_remove("PQKEYGEN_TEE_TEST_ROOT").arg("--help").output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("No machine image is published."));
    let o = w.command().arg("--version").output().unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout), format!("pqkeygen-tee {}\n", env!("CARGO_PKG_VERSION")));
    assert_eq!(w.command().arg("stop").output().unwrap().status.code(), Some(2));
    w.end();
}

/// On a terminal: keys that are typed while a screen changes, and nothing outside of 80 x 25.
#[test]
fn on_a_terminal() {
    let w = World::new("terminal");
    w.write("fake/status", "PENDING");
    let exe = env!("CARGO_BIN_EXE_pqkeygen-tee");
    let env = w.command();
    let mut c = Command::new("script");
    c.args(["-qec", &format!("stty rows 25 cols 80; exec '{exe}'"), "/dev/null"]);
    c.envs(env.get_envs().filter_map(|(k, v)| Some((k, v?))));
    let Ok(mut child) = c.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() else {
        eprintln!("SKIP: no util-linux script here");
        return;
    };
    let (mut to, mut from) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let mut seen = vec![];
    let start = Instant::now();
    // Returns the text up to `want` and keeps the rest.
    let mut until = |want: &str| {
        let mut b = [0u8; 4096];
        loop {
            let text = String::from_utf8_lossy(&seen).into_owned();
            if let Some(at) = text.find(want) {
                let (now, rest) = text.split_at(at + want.len());
                seen = rest.as_bytes().to_vec();
                return now.to_string();
            }
            let n = from.read(&mut b).unwrap();
            assert!(n > 0 && start.elapsed() < Duration::from_secs(60), "the end before {want:?}: {text}");
            seen.extend(&b[..n]);
        }
    };
    until("[Enter] start the machine");
    std::thread::sleep(Duration::from_millis(1200));
    to.write_all(b"\n").unwrap();
    until("[c] close the window   [d] leave the queue: ");
    // The clock of the queue moves in its own row, and the cursor comes back to the answer.
    let text = until("\x1b[5;1HWaiting");
    assert!(text.contains("\x1b7") && !text.contains("\x1b[2J"), "{text:?}");
    to.write_all(b"d").unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    to.write_all(b"\n").unwrap();
    until("You left the queue");
    until("[q] quit: ");
    to.write_all(b"q\n").unwrap();
    assert!(child.wait().unwrap().success());
    w.end();
}
