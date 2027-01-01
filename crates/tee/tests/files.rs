//! The files between the parties: what goes in comes out, and no changed, cut or oversized file does.

// A release build has no test root.
#![cfg(debug_assertions)]

mod common;

use common::{Folder, GoodMachine, MADE, authority, made_up, tmp};
use pqkeygen_core::keygen::{KeySpec, Options};
use pqkeygen_core::keystore::{self, Kdf, Public};
use pqkeygen_core::output::{self, KEYS_DIR};
use pqkeygen_core::seeds::{AccountSeed, MAX_KEYS};
use pqkeygen_core::{cache, hex};
use pqkeygen_tee::attest::{Attestation, Machine};
use pqkeygen_tee::finish::{Finish, Finished};
use pqkeygen_tee::machine::{Agent, Builder, Built, Clock, NoKey, Tokens, WAIT};
use pqkeygen_tee::seal::{self, Job, MachineKey, Secrets};
use pqkeygen_tee::store::{self, Hints, KeystoreStick, Phase, Status, Store};
use pqkeygen_tee::ticket::{AUDIENCE, Ticket, machine_id};
use pqkeygen_tee::{Error, result, vault};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn genuine(key: &MachineKey) -> Machine {
    let token = GoodMachine.token(AUDIENCE, &machine_id(key.public())).unwrap();
    authority().check().check(&Ticket { token, public_key: *key.public() }, MADE).unwrap()
}

fn job(indices: Vec<u32>) -> Job {
    Job { chain_id: 560048, b: 16, passes: 2, time: MADE, indices }
}

fn secrets(n: usize) -> Secrets {
    Secrets::new((0..n).map(|i| Zeroizing::new([(i % 255) as u8 + 1; 32])).collect::<Vec<AccountSeed>>()).unwrap()
}

/// The file with one field changed.
fn changed(file: &str, field: &str, f: impl Fn(&str) -> String) -> Vec<u8> {
    let mut v: Value = serde_json::from_str(file).unwrap();
    let old = v[field].as_str().unwrap().to_string();
    v[field] = f(&old).into();
    assert_ne!(v[field].as_str().unwrap(), old);
    v.to_string().into_bytes()
}

fn flip_first(s: &str) -> String {
    format!("{}{}", if s.starts_with('0') { '1' } else { '0' }, &s[1..])
}

#[test]
fn only_the_machine_opens_the_sealed_file() {
    let key = MachineKey::generate();
    let (job, secrets) = (job(vec![3, 4, 9]), secrets(3));
    let file = seal::seal(&genuine(&key), &job, &secrets).unwrap();
    let (j, s) = key.open(file.as_bytes()).unwrap();
    assert_eq!((&j, &s.result_key, &s.seeds), (&job, &secrets.result_key, &secrets.seeds));
    assert_eq!(seal::header(file.as_bytes()).unwrap(), (machine_id(key.public()), job.clone()));
    for secret in secrets.seeds.iter().chain([&secrets.result_key]) {
        assert!(!file.contains(&hex::encode(&secret[..])));
    }
    // Two seals of the same secrets have nothing in common.
    assert_ne!(seal::seal(&genuine(&key), &job, &secrets).unwrap(), file);

    assert!(matches!(MachineKey::generate().open(file.as_bytes()), Err(Error::Changed(_))));
    for field in ["encapsulated", "ciphertext"] {
        assert!(matches!(key.open(&changed(&file, field, flip_first)), Err(Error::Changed(_))), "{field}");
        assert!(key.open(&changed(&file, field, |s| s[2..].into())).is_err(), "{field}");
    }
    // The header is authenticated: other indices, another height, even another space.
    for (from, to) in [("[3,4,9]", "[3,4,8]"), ("\"b\":16", "\"b\":32"), ("\"job\":", "\"job\": ")] {
        let bad = changed(&file, "header", |h| h.replace(from, to));
        assert!(matches!(key.open(&bad), Err(Error::Changed(_))), "{from}");
    }
    assert!(seal::seal(&genuine(&key), &job, &self::secrets(2)).is_err());
}

/// A file sealed by Go's crypto/hpke (tests/vectors/seal.go) opens here. So the suite is the standard one.
#[test]
fn a_file_that_another_implementation_sealed() {
    let v: Value = serde_json::from_str(include_str!("vectors/seal.json")).unwrap();
    let bytes = |name: &str| hex::decode(v[name].as_str().unwrap()).unwrap();
    let key = MachineKey::test(&bytes("private_key"), bytes("public_key").try_into().unwrap());
    let (job, secrets) = key.open(v["sealed"].to_string().as_bytes()).unwrap();
    assert_eq!(job.indices, [7, 8]);
    assert_eq!(secrets.result_key[..], [0x11; 32]);
    assert_eq!((secrets.seeds[0][..].to_vec(), secrets.seeds[1][..].to_vec()), (vec![0x22; 32], vec![0x33; 32]));
}

#[test]
fn limits_of_a_job() {
    let m = genuine(&MachineKey::generate());
    let sealed = |j: &Job| seal::seal(&m, j, &secrets(j.indices.len()));
    let largest = sealed(&job((0..MAX_KEYS as u32).map(|i| i + (1 << 31) - MAX_KEYS as u32).collect())).unwrap();
    assert!(largest.len() < seal::MAX_FILE / 2, "{}", largest.len());
    assert!(seal::header(largest.as_bytes()).is_ok());
    for bad in [
        job(vec![]),
        job((0..=MAX_KEYS as u32).collect()),
        job(vec![2, 1]),
        job(vec![1, 1]),
        job(vec![1 << 31]),
        Job { chain_id: 0, ..job(vec![1]) },
        Job { chain_id: 1, ..job(vec![1]) },
        Job { chain_id: 1 << 31, ..job(vec![1]) },
        Job { b: 15, ..job(vec![1]) },
        Job { b: 33, ..job(vec![1]) },
        Job { passes: 0, ..job(vec![1]) },
        Job { passes: 6, ..job(vec![1]) },
    ] {
        assert!(matches!(sealed(&bad), Err(Error::Format(..))), "{:?}", (bad.chain_id, bad.b, bad.passes));
    }
}

#[test]
fn files_that_are_none() {
    let key = MachineKey::generate();
    let ticket = Ticket { token: "a.b.c".into(), public_key: *key.public() }.to_json();
    let sealed = seal::seal(&genuine(&key), &job(vec![1]), &secrets(1)).unwrap();
    type Parse = fn(&[u8]) -> bool;
    let parsers: [(&str, Parse, &str); 3] = [
        ("pqkeygen_tee_ticket", |b| Ticket::parse(b).is_ok(), &ticket),
        ("pqkeygen_tee_sealed", |b| seal::header(b).is_ok(), &sealed),
        (
            "pqkeygen_tee_status",
            |b| Status::parse(b).is_ok(),
            r#"{"pqkeygen_tee_status":1,"phase":"waiting","done":0,"total":0,"now":1,"key_started":0,"key_secs":0,"error":null}"#,
        ),
    ];
    for (name, parses, good) in parsers {
        assert!(parses(good.as_bytes()), "{name}");
        for cut in (0..good.len()).step_by(7) {
            assert!(!parses(&good.as_bytes()[..cut]), "{name} cut at {cut}");
        }
        let v: Value = serde_json::from_str(good).unwrap();
        let mut other = v.clone();
        other[name] = json!(2);
        assert!(!parses(other.to_string().as_bytes()), "{name} of version 2");
        let mut more = v.clone();
        more["more"] = json!(1);
        assert!(!parses(more.to_string().as_bytes()), "{name} with an unknown key");
        let twice = good.replacen('{', &format!("{{\"{name}\":1,"), 1);
        assert!(!parses(twice.as_bytes()), "{name} twice");
        assert!(!parses(&[good.as_bytes(), &b" ".repeat(1 << 20)].concat()), "{name} too large");
        assert!(!parses(&b"[".repeat(100_000)), "{name} nested");
    }
}

#[test]
fn the_vault_opens_with_the_password_only() {
    let (job, secrets) = (job(vec![5, 6]), secrets(2));
    let file = vault::lock("correct horse battery", &job, &secrets).unwrap();
    let (j, s) = vault::open("correct horse battery", file.as_bytes()).unwrap();
    assert_eq!((&j, &s.result_key, &s.seeds), (&job, &secrets.result_key, &secrets.seeds));
    assert_eq!(vault::job(file.as_bytes()).unwrap(), job);
    assert!(!file.contains(&hex::encode(&secrets.seeds[0][..])));
    assert!(matches!(vault::open("correct horse batterz", file.as_bytes()), Err(Error::Password)));
    let bad = changed(&file, "job", |j| j.replace("[5,6]", "[5,7]"));
    assert!(matches!(vault::open("correct horse battery", &bad), Err(Error::Password)));

    // A part of the run for a second machine has the same result key.
    let (part, some) = secrets.for_indices(&job, &[6]).unwrap();
    assert_eq!((part.indices, &some.seeds[0], &some.result_key), (vec![6], &secrets.seeds[1], &secrets.result_key));
    assert!(secrets.for_indices(&job, &[7]).is_none());
}

#[test]
fn hints_that_cannot_be_read_are_none() {
    let stick = Folder(tmp("hints"));
    assert_eq!(Hints::read(&stick), Hints::default());
    let keystore = Some(KeystoreStick { uuid: "1-2".into(), made: MADE });
    let h = Hints { wait_until: Some(MADE + WAIT), keystore, damaged: vec![3, 9], ..Hints::default() };
    h.write(&stick).unwrap();
    assert_eq!(Hints::read(&stick), h);
    let text = String::from_utf8(stick.get(store::HINTS, 1 << 20).unwrap().unwrap()).unwrap();
    let too_large = " ".repeat(store::MAX_HINTS);
    let version = text.replace("_hints\": 1", "_hints\": 2");
    for bad in ["", "{", &text[1..], &version, &text.replace("made", "more"), &format!("{text}{too_large}")] {
        assert_ne!(bad, text);
        stick.put(store::HINTS, bad.as_bytes()).unwrap();
        assert_eq!(Hints::read(&stick), Hints::default(), "{bad:.40}");
    }
    std::fs::remove_dir_all(&stick.0).unwrap();
}

/// A clock that only sleeping moves.
struct Fast(std::cell::Cell<u64>);

impl Clock for Fast {
    fn now(&self) -> u64 {
        self.0.get()
    }
    fn sleep(&self, secs: u64) {
        self.0.set(self.0.get() + secs);
    }
}

struct Broken(std::cell::Cell<u32>);

impl Builder for Broken {
    fn build(&self, _: &Job, _: u32, _: &AccountSeed) -> Result<Built, NoKey> {
        self.0.set(self.0.get() + 1);
        Err(NoKey::Other("error: the card does not answer".into()))
    }
}

/// A launcher that counts, and does not answer for a while.
struct Launcher(std::cell::RefCell<Vec<String>>);

impl Tokens for Launcher {
    fn token(&self, audience: &str, nonce: &str) -> Result<String, String> {
        self.0.borrow_mut().push(nonce.into());
        if (3..100).contains(&self.0.borrow().len()) {
            return Err("no answer".into());
        }
        GoodMachine.token(audience, nonce)
    }
}

#[test]
fn a_machine_that_waits_renews_its_token() {
    let store = Folder(tmp("renew"));
    let (clock, builder, tokens) = (Fast(MADE.into()), Broken(0.into()), Launcher(Default::default()));
    let agent = Agent { store: &store, tokens: &tokens, builder: &builder, clock: &clock, self_test: &|| Ok(()) };
    assert!(agent.run().unwrap_err().contains("in time"));
    let nonces = tokens.0.borrow();
    assert!((103..=106).contains(&nonces.len()), "{} tokens", nonces.len());
    assert!(nonces.iter().all(|n| *n == nonces[0]), "always the same key");
    let t = Ticket::parse(&store.get(store::TICKET, 1 << 20).unwrap().unwrap()).unwrap();
    assert_eq!(t.machine_id(), nonces[0]);
    std::fs::remove_dir_all(&store.0).unwrap();
}

#[test]
fn a_machine_that_gets_nothing_or_fails_stops() {
    let store = Folder(tmp("agent"));
    let clock = Fast(MADE.into());
    let builder = Broken(0.into());
    let agent = Agent { store: &store, tokens: &GoodMachine, builder: &builder, clock: &clock, self_test: &|| Ok(()) };
    let status = || Status::parse(&store.get(store::STATUS, store::MAX_STATUS).unwrap().unwrap()).unwrap();

    // A file that does not open does not end the wait. The time does.
    store.put(store::SEALED, b"{}").unwrap();
    assert!(agent.run().unwrap_err().contains("in time"));
    assert!((WAIT..WAIT + 60).contains(&(clock.now() - MADE)));
    assert_eq!((status().phase, builder.0.get()), (Phase::Failed, 0));

    // The secrets come while the machine waits. A key that fails is tried twice, then the machine stops.
    struct Operator<'a>(&'a Folder, Fast);
    impl Clock for Operator<'_> {
        fn now(&self) -> u64 {
            self.1.now()
        }
        fn sleep(&self, secs: u64) {
            self.1.sleep(secs);
            let t = Ticket::parse(&self.0.get(store::TICKET, 1 << 20).unwrap().unwrap()).unwrap();
            let m = authority().check().check(&t, MADE).unwrap();
            self.0.put(store::SEALED, seal::seal(&m, &job(vec![8]), &secrets(1)).unwrap().as_bytes()).unwrap();
        }
    }
    let clock = Operator(&store, Fast(MADE.into()));
    let agent = Agent { clock: &clock, ..agent };
    assert_eq!(agent.run().unwrap_err(), "index 8: error: the card does not answer");
    assert_eq!((status().phase, status().total, builder.0.get()), (Phase::Failed, 1, 2));
    std::fs::remove_dir_all(&store.0).unwrap();
}

/// Makes index 7 and has a wrong node in every other key.
struct Wrong(std::cell::Cell<u32>);

impl Builder for Wrong {
    fn build(&self, _: &Job, index: u32, _: &AccountSeed) -> Result<Built, NoKey> {
        self.0.set(self.0.get() + 1);
        if index == 7 { Ok(made_up(7, 1)) } else { Err(NoKey::WrongNode("error: VERIFICATION FAILED: a node".into())) }
    }
}

/// A wrong node ends the work at once: no second try, no further key, and a note under the key of the MACs.
#[test]
fn a_wrong_node_ends_the_work_of_the_machine() {
    let store = Folder(tmp("wrong"));
    struct Operator<'a>(&'a Folder, Fast, Secrets);
    impl Clock for Operator<'_> {
        fn now(&self) -> u64 {
            self.1.now()
        }
        fn sleep(&self, secs: u64) {
            self.1.sleep(secs);
            let t = Ticket::parse(&self.0.get(store::TICKET, 1 << 20).unwrap().unwrap()).unwrap();
            let m = authority().check().check(&t, MADE).unwrap();
            self.0.put(store::SEALED, seal::seal(&m, &job(vec![7, 8, 9]), &self.2).unwrap().as_bytes()).unwrap();
        }
    }
    let (clock, builder) = (Operator(&store, Fast(MADE.into()), secrets(3)), Wrong(0.into()));
    let agent = Agent { store: &store, tokens: &GoodMachine, builder: &builder, clock: &clock, self_test: &|| Ok(()) };
    let why = agent.run().unwrap_err();
    assert_eq!(why, "wrong node in index 8: error: VERIFICATION FAILED: a node");
    assert!(why.starts_with(pqkeygen_tee::machine::WRONG_NODE));
    assert_eq!(builder.0.get(), 2, "one try for each of two keys");
    let status = Status::parse(&store.get(store::STATUS, store::MAX_STATUS).unwrap().unwrap()).unwrap();
    assert_eq!((status.phase, status.done, status.error), (Phase::Failed, 1, Some(why)));

    let note = store.get(store::WRONG_NODE, result::MAX_WRONG_NODE).unwrap().unwrap();
    let key = &clock.2.result_key;
    assert_eq!(result::wrong_node_index(&note).unwrap(), 8);
    assert_eq!(result::check_wrong_node(key, &note).unwrap(), 8);
    // Of another run, changed, and no note at all.
    let text = String::from_utf8(note).unwrap();
    for (key, text) in [
        ([1; 32], text.clone()),
        (**key, text.replace(":8,", ":9,")),
        (**key, changed(&text, "hmac", flip_first).into_iter().map(char::from).collect()),
        (**key, text.replace("wrong_node\":1", "wrong_node\":2")),
        (**key, "{}".into()),
    ] {
        assert!(result::check_wrong_node(&key, text.as_bytes()).is_err(), "{text}");
    }
    std::fs::remove_dir_all(&store.0).unwrap();
}

fn put_key(to: &Folder, result_key: &[u8; 32], index: u32, salt: u8) {
    let b = made_up(index, salt);
    result::store(to, &result::encode(result_key, &b.entry), index, [&b.nodes, &b.vrf]).unwrap();
}

/// The operator lost the KEYSTORE stick and starts again. The PUBLIC stick still has the keys of the first run.
#[test]
fn keys_of_another_run_are_not_taken_for_this_one() {
    let dir = tmp("runs");
    let [old, new, stick] = ["old", "new", "stick"].map(|n| Folder(dir.join(n)));
    for i in [0, 1] {
        put_key(&old, &[1; 32], i, 1);
        // The second machine makes the same key, and only the MAC differs.
        put_key(&new, &[2; 32], i, 1);
    }
    let bytes = |f: &Folder, name: &str| f.get(name, 1 << 20).unwrap();
    assert_eq!(result::copy_new(&old, &stick, &[0, 1, 2]).unwrap(), 2);
    assert!(result::has_key(&old, &stick, 0).unwrap() && !result::has_key(&old, &stick, 2).unwrap());
    assert!(!result::has_key(&new, &stick, 0).unwrap(), "a record of another run");

    assert_eq!(result::copy_new(&new, &stick, &[0, 1, 2]).unwrap(), 2);
    for i in [0, 1] {
        assert!(bytes(&stick, &store::record(i)) == bytes(&new, &store::record(i)), "index {i}");
        assert!(result::has_key(&new, &stick, i).unwrap());
        // The first run is not destroyed.
        for name in [store::record(i), store::nodes(i), store::vrf(i)] {
            assert!(bytes(&stick, &format!("aside/{name}")) == bytes(&old, &name), "{name}");
        }
    }

    // A damaged cache under the right record: `has_key` sees it, and a copy with `again` repairs it.
    stick.put(&store::vrf(1), &[0; 300]).unwrap();
    assert!(result::copy_key(&new, &stick, 1, false).unwrap());
    assert!(!result::has_key(&new, &stick, 1).unwrap());
    assert!(result::copy_key(&new, &stick, 1, true).unwrap());
    assert!(result::has_key(&new, &stick, 1).unwrap());
    // One that is gone.
    std::fs::remove_file(stick.0.join(store::nodes(0))).unwrap();
    assert!(!result::has_key(&new, &stick, 0).unwrap());

    // A store that cannot set aside refuses, and keeps what it has.
    struct Plain<'a>(&'a Folder);
    impl Store for Plain<'_> {
        fn put(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
            self.0.put(name, bytes)
        }
        fn get(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
            self.0.get(name, max)
        }
    }
    assert!(result::copy_new(&old, &Plain(&stick), &[1]).unwrap_err().to_string().contains("from another run"));
    assert!(result::has_key(&new, &stick, 1).unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Whoever writes to the bucket chooses the text in a record.
#[test]
fn text_of_a_record_cannot_control_the_terminal() {
    let dir = tmp("escape");
    let [bucket, here] = ["bucket", "here"].map(|n| Folder(dir.join(n)));
    let b = made_up(3, 1);
    for (path, index) in [("m/\u{1b}[2J\u{1b}]0;x\u{7}", 3), ("m/5326'/\u{1b}[31m", 3)] {
        let mut e = b.entry.clone();
        e.path = path.into();
        result::store(&bucket, &result::encode(&[1; 32], &e), index, [&b.nodes, &b.vrf]).unwrap();
        for e in [
            result::copy_new(&bucket, &here, &[index]).unwrap_err().to_string(),
            result::decode(&[1; 32], &bucket.get(&store::record(index), 1 << 20).unwrap().unwrap(), index)
                .unwrap_err()
                .to_string(),
        ] {
            assert!(e.contains("m/") && !e.chars().any(char::is_control), "{e:?}");
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A storage where every call takes long and fails.
struct Slow<'a>(&'a Fast, std::cell::Cell<u32>);

impl Store for Slow<'_> {
    fn put(&self, _: &str, _: &[u8]) -> Result<(), String> {
        self.0.sleep(600);
        self.1.set(self.1.get() + 1);
        Err("no answer".into())
    }
    fn get(&self, _: &str, _: usize) -> Result<Option<Vec<u8>>, String> {
        unreachable!("no ticket is out")
    }
}

/// The machine costs money while it tries again, so half an hour is half an hour.
#[test]
fn trying_again_has_an_end_in_time() {
    let clock = Fast(MADE.into());
    let store = Slow(&clock, 0.into());
    let agent = Agent {
        store: &store,
        tokens: &GoodMachine,
        builder: &Broken(0.into()),
        clock: &clock,
        self_test: &|| Err("the self-test failed".into()),
    };
    assert_eq!(agent.run().unwrap_err(), "the self-test failed");
    let took = clock.now() - MADE;
    assert!((1800..=2500).contains(&took) && store.1.get() > 1, "{took} s, {} tries", store.1.get());
}

/// A full key, whose ERC-8519 caches come from the machine as they are: the station checks them and stores the same bytes.
/// The key of ERC-8517 test case 0, as for `crates/core/tests/erc8519_full.rs`, under a path of hoodi:
///
///   PQKEYGEN_TC0_OUT=OUT cargo test -p pqkeygen-tee --test files -- --ignored
#[test]
#[ignore = "needs a full key for ERC-8517 test case 0 (PQKEYGEN_TC0_OUT)"]
fn a_full_key_from_the_machine() {
    let from = std::path::PathBuf::from(std::env::var("PQKEYGEN_TC0_OUT").expect("PQKEYGEN_TC0_OUT"));
    let seed = "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee";
    let seed: AccountSeed = Zeroizing::new(hex::decode_array(seed).unwrap());
    let mut built = made_up(0, 1).entry;
    let full = output::read_manifest(&from).unwrap().keys.remove(0);
    let [nodes, vrf] = full.caches().map(|f| std::fs::read(from.join(KEYS_DIR).join(&f.file)).unwrap());
    assert_eq!((nodes.len(), vrf.len()), (10_485_770, 2_621_450));
    let names = built.names().caches();
    (built.b, built.pruned) = (32, false);
    (built.pubkey, built.vrf_root) = (full.pubkey.clone(), full.vrf_root.clone());
    built.xmss_cache = output::FileInfo { file: names[0].clone(), ..full.xmss_cache.clone() };
    built.vrf_cache = output::FileInfo { file: names[1].clone(), ..full.vrf_cache.clone() };

    let job = Job { b: 32, ..job(vec![0]) };
    let secrets = Secrets::new(vec![seed]).unwrap();
    let dir = tmp("full");
    let finish = |out: &str, nodes: &[u8], vrf: &[u8]| {
        let mut e = built.clone();
        (e.xmss_cache.bytes, e.xmss_cache.sha256) = (nodes.len() as u64, output::sha256_hex(nodes));
        (e.vrf_cache.bytes, e.vrf_cache.sha256) = (vrf.len() as u64, output::sha256_hex(vrf));
        let stick = Folder(dir.join(format!("{out}-stick")));
        result::store(&stick, &result::encode(&secrets.result_key, &e), 0, [nodes, vrf]).unwrap();
        let f = Finish {
            out: &dir.join(out),
            job: &job,
            secrets: &secrets,
            gvr: &[7; 32],
            languages: &[],
            keystore: &|seed, key, KeySpec { path, b }| {
                let public = Public { pubkey: &key.pubkey, xmss_b: b, vrf: Some((&key.vrf_root, b)) };
                let ks = keystore::encrypt(seed, "a password", &public, &path, Kdf::SCRYPT);
                ks.map(Some).map_err(|e| e.to_string())
            },
            second_copies: &[],
            opts: &Options::default(),
            step: &|_| {},
        };
        f.key(&stick, 0)
    };
    let start = std::time::Instant::now();
    let Finished::New(e) = finish("good", &nodes, &vrf).unwrap() else { panic!("not new") };
    println!("checked and stored in {:.1} s", start.elapsed().as_secs_f64());
    assert_eq!(e.caches().map(|f| (f.bytes, &f.sha256)), full.caches().map(|f| (f.bytes, &f.sha256)));
    assert_eq!((e.path.as_str(), &e.pubkey, e.pruned), ("m/5326/3600/560048/0/0/0", &full.pubkey, false));
    // The first, the last and 256 random nodes of level 13.
    assert_eq!((e.verification.xmss_sampled_nodes, e.verification.xmss_auth_paths), (258, 18));

    // The machine lies, with fitting hashes: another node, level or range, the header from before ethereum/ERCs PR 2458,
    // leanVM's own form.
    let flip = |b: &[u8], at: usize| {
        let mut b = b.to_vec();
        b[at] ^= 1;
        b
    };
    let bare = cache::vrf_leanvm(&vrf, 32).unwrap().to_vec();
    let old = [&nodes[..2], &nodes[10..]].concat();
    for (what, nodes, vrf) in [
        ("node", &flip(&nodes, 5_000_000), &vrf),
        ("vrf-node", &nodes, &flip(&vrf, 1_000_000)),
        ("level", &flip(&nodes, 1), &vrf),
        ("range", &flip(&nodes, 9), &vrf),
        ("vrf-range", &nodes, &flip(&vrf, 9)),
        ("old-header", &old, &vrf),
        ("vrf-form", &nodes, &bare),
    ] {
        let why = finish(what, nodes, vrf).unwrap_err().to_string();
        assert!(why.contains("VERIFICATION FAILED"), "{what}: {why}");
        assert!(!dir.join(what).join(KEYS_DIR).exists(), "{what}: something was written");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
