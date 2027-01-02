//! `pqkeygen-tee` from end to end with a fake cloud: a folder for the bucket, a test authority for Google, and the cpu
//! backend with small trial keys. It gives the keys and caches of a normal run, byte for byte. TEST MNEMONIC ONLY.

// A release build has no test root.
#![cfg(debug_assertions)]

#[path = "../../tee/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{Folder, GoodMachine, MADE, authority, tmp};
use pqkeygen_core::derive::{self, MnemonicLanguage, Path as KeyPath, Role};
use pqkeygen_core::keygen::{KeyOutput, KeySpec, Options};
use pqkeygen_core::keystore::{self, Kdf, Keystore, Public};
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry};
use pqkeygen_core::{network, protection};
use pqkeygen_tee::attest::Attestation;
use pqkeygen_tee::finish::{Finish, Finished};
use pqkeygen_tee::machine::{Agent, Pqkeygen, SystemClock};
use pqkeygen_tee::seal::{Job, Secrets, seal};
use pqkeygen_tee::store::{self, Phase, Status, Store};
use pqkeygen_tee::ticket::{self, Ticket};
use pqkeygen_tee::{Error, result, vault};

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSWORD: &str = "test password 1234";
const HOODI: u32 = 560048;
/// A gap: the validators of a list need not follow each other.
const INDICES: [u32; 3] = [0, 1, 5];
const B: u32 = 16;

fn normal_run(dir: &Path) -> PathBuf {
    let mnemonic = dir.join("mnemonic");
    std::fs::write(&mnemonic, MNEMONIC).unwrap();
    let out = dir.join("normal");
    for validators in ["0..2", "5"] {
        let r = Command::new(env!("CARGO_BIN_EXE_pqkeygen"))
            .args(["generate", "--network", "hoodi", "--validators", validators, "--b", "16", "--pruned"])
            .args(["--no-keystore", "--passes", "2", "--allow-network", "--no-passphrase", "--plain-progress"])
            .arg("--mnemonic-file")
            .args([&mnemonic, Path::new("--out"), &out])
            .output()
            .unwrap();
        assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    }
    out
}

/// An entry without what differs between two runs of the same key: times, and what only the operator's side adds.
fn same_part(e: &KeyEntry) -> serde_json::Value {
    let mut v = serde_json::to_value(e).unwrap();
    for name in ["time", "created_unix", "report", "keystore", "signing_protection", "ecc_warning"] {
        v.as_object_mut().unwrap().remove(name);
    }
    for f in ["xmss_cache", "vrf_cache"] {
        v[f].as_object_mut().unwrap().remove("file");
    }
    v
}

fn caches(out: &Path, e: &KeyEntry) -> Vec<Vec<u8>> {
    e.caches().iter().map(|f| std::fs::read(out.join(KEYS_DIR).join(&f.file)).unwrap()).collect()
}

fn make_keystore(seed: &[u8; 32], key: &KeyOutput, spec: KeySpec) -> Result<Option<Keystore>, String> {
    let kdf = Kdf::Pbkdf2 { c: 1000 };
    let public = Public { pubkey: &key.pubkey, xmss_b: spec.b, vrf: Some((&key.vrf_root, spec.b)) };
    keystore::encrypt(seed, PASSWORD, &public, &spec.path, kdf).map(Some).map_err(|e| e.to_string())
}

#[test]
fn a_rented_machine_gives_the_keys_of_a_normal_run() {
    let dir = tmp("e2e");
    let bucket = Folder(dir.join("bucket"));
    let stick = Folder(dir.join("stick"));
    let seed = derive::mnemonic_to_seed(MNEMONIC, "").unwrap();

    // Step 1: the machine starts and shows its ticket. The online computer copies it to the stick.
    let work = dir.join("work");
    let builder = Pqkeygen {
        program: env!("CARGO_BIN_EXE_pqkeygen").into(),
        work: work.clone(),
        backend: "cpu".into(),
        offline: None,
    };
    let (job, vault) = std::thread::scope(|s| {
        let agent_bucket = Folder(bucket.0.clone());
        let machine = s.spawn(move || {
            Agent {
                store: &agent_bucket,
                tokens: &GoodMachine,
                builder: &builder,
                clock: &SystemClock,
                self_test: &|| Ok(()),
            }
            .run()
        });
        let ticket = loop {
            if let Some(t) = bucket.get(store::TICKET, ticket::MAX_FILE).unwrap() {
                break t;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        stick.put(store::TICKET, &ticket).unwrap();

        // Step 2, offline: check, derive, seal, and keep the secrets on the KEYSTORE stick.
        let ticket = Ticket::parse(&stick.get(store::TICKET, ticket::MAX_FILE).unwrap().unwrap()).unwrap();
        let genuine = authority().check().check(&ticket, MADE + 600).unwrap();
        let job = Job { chain_id: HOODI, b: B, passes: 2, time: MADE, indices: INDICES.to_vec() };
        let seeds = INDICES.map(|i| derive::account_seed(&seed[..], &KeyPath::validator(HOODI, i).unwrap()).unwrap());
        let secrets = Secrets::new(seeds.to_vec()).unwrap();
        let vault = vault::lock(PASSWORD, &job, &secrets).unwrap();
        stick.put(store::SEALED, seal(&genuine, &job, &secrets).unwrap().as_bytes()).unwrap();

        // Step 3: the online computer sends the file and waits.
        bucket.put(store::SEALED, &stick.get(store::SEALED, 1 << 20).unwrap().unwrap()).unwrap();
        machine.join().unwrap().unwrap();
        (job, vault)
    });
    let status = Status::parse(&bucket.get(store::STATUS, store::MAX_STATUS).unwrap().unwrap()).unwrap();
    assert_eq!((status.phase, status.done, status.total), (Phase::Finished, 3, 3));
    assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0, "nothing stays on the machine");
    assert_eq!(result::copy_new(&bucket, &stick, &job.indices).unwrap(), 3);
    assert_eq!(result::copy_new(&bucket, &stick, &job.indices).unwrap(), 3);

    // Step 4, offline: the password alone brings the secrets back.
    let (job, secrets) = vault::open(PASSWORD, vault.as_bytes()).unwrap();
    let gvr = network::by_chain_id(HOODI).unwrap().genesis_validators_root;
    let out = dir.join("keystore-stick");
    let opts = Options::default();
    let finish = |out: &Path, from: &Folder, index: u32| {
        let languages = [MnemonicLanguage::English];
        let f = Finish {
            out,
            job: &job,
            secrets: &secrets,
            gvr: &gvr,
            languages: &languages,
            keystore: &|seed, key, spec| make_keystore(seed, key, spec),
            second_copies: &[],
            opts: &opts,
            step: &|_| {},
        };
        f.key(from, index)
    };
    for i in INDICES {
        assert!(matches!(finish(&out, &stick, i).unwrap(), Finished::New(_)));
        assert!(matches!(finish(&out, &stick, i).unwrap(), Finished::Already(_)));
    }
    assert!(finish(&out, &stick, 2).is_err(), "not in this run");

    // The same keys as a normal run, byte for byte.
    let normal = normal_run(&dir);
    let (tee, own) = (output::read_manifest(&out).unwrap(), output::read_manifest(&normal).unwrap());
    assert_eq!((tee.keys.len(), own.keys.len()), (3, 3));
    for (t, n) in tee.keys.iter().zip(&own.keys) {
        assert_eq!((&t.pubkey, &t.vrf_root), (&n.pubkey, &n.vrf_root));
        assert_eq!(caches(&out, t), caches(&normal, n));
        let (mut t_part, mut n_part) = (same_part(t), same_part(n));
        // The station and the machine draw their own samples, so only that both did is the same.
        // A build looks at nodes of level 10, and the station at those of level 13 in the cache. Here both look at all.
        for (v, nodes) in [(&mut t_part, 8), (&mut n_part, 64)] {
            let checks = v.as_object_mut().unwrap().remove("verification").unwrap();
            assert!(checks["cache_loaded"] == true && checks["vrf_cache_loaded"] == true, "{checks}");
            assert!(checks["xmss_sampled_nodes"] == nodes && checks["xmss_auth_paths"].as_u64() > Some(2), "{checks}");
        }
        assert_eq!(t_part, n_part);
        assert_eq!(t.time, MADE, "the time of the run is the station's");

        // What `register`, the backup and the check of a stick read.
        let keys = out.join(KEYS_DIR);
        let ks = std::fs::read_to_string(keys.join(t.keystore.as_ref().unwrap())).unwrap();
        let ks = Keystore::from_json(&ks).unwrap();
        let want = derive::account_seed(&seed[..], &t.key_path().unwrap()).unwrap();
        assert_eq!(ks.decrypt(PASSWORD, HOODI, Role::Validator).unwrap()[..], want[..]);
        assert_eq!((&ks.pubkey, ks.vrf_root.as_ref()), (&t.pubkey, Some(&t.vrf_root)));
        assert_eq!((ks.chain_id, ks.role, &ks.path), (HOODI, 0, &t.path));
        assert_eq!(ks.heights(), (B, Some(B)));
        ks.seeds(PASSWORD, HOODI, Role::Validator).unwrap();
        assert_eq!(t.path, format!("m/5326/3600/{HOODI}/0/{}/0", t.account));
        let used = protection::read(&keys.join(t.signing_protection.as_ref().unwrap()), &gvr).unwrap().unwrap();
        assert!(used.is_unused() && used.pubkeys().len() == 1);
        output::check_history(&out, t).unwrap();
        output::check_caches(&out, t).unwrap();
        output::load_key(
            &out,
            t,
            &derive::KeySeeds::from_account_seed(&want),
            &pqkeygen_core::hex::decode_array(&t.pubkey).unwrap(),
            &pqkeygen_core::hex::decode_array(&t.vrf_root).unwrap(),
        )
        .unwrap();
    }
    assert!(output::unlisted(&out, &tee).unwrap().is_empty());
    output::check_mnemonic(&out, &seed[..]).unwrap();

    // Whoever writes to the bucket or the stick gets nothing into a key.
    let refused = |name: &str, bytes: &[u8]| {
        let bad = Folder(dir.join("bad"));
        for n in [store::record(1), store::nodes(1), store::vrf(1)] {
            bad.put(&n, &stick.get(&n, 1 << 28).unwrap().unwrap()).unwrap();
        }
        bad.put(name, bytes).unwrap();
        let fresh = dir.join("fresh");
        let r = finish(&fresh, &bad, 1);
        assert!(!fresh.join(KEYS_DIR).exists(), "{name}: something was written");
        std::fs::remove_dir_all(&bad.0).unwrap();
        match r {
            Err(e @ (Error::Changed(_) | Error::Format(..))) => e.to_string(),
            // The storage refuses to read more than the record says.
            Err(Error::Other(e)) if e.contains("more than") => e,
            r => panic!("{name}: {r:?}"),
        }
    };
    let get = |name: String| stick.get(&name, 1 << 28).unwrap().unwrap();
    for name in [store::nodes(1), store::vrf(1)] {
        let mut b = get(name.clone());
        *b.last_mut().unwrap() ^= 1;
        assert!(refused(&name, &b).contains("not as the machine wrote it"));
        assert!(!refused(&name, &b[1..]).is_empty());
        assert!(!refused(&name, &[&b[..], b"x"].concat()).is_empty());
    }
    // The good record of another key, and one that fits a changed file but has no good MAC.
    assert!(refused(&store::record(1), &get(store::record(0))).contains("is of index 0"));
    let own_key = [9u8; 32];
    let good = result::decode(&secrets.result_key, &get(store::record(1)), 1).unwrap();
    assert!(
        refused(&store::record(1), result::encode(&own_key, &good).as_bytes()).contains("not as the machine wrote")
    );

    // A machine with the result key that lies: one wrong node, with fitting hashes. The fold gives another public key.
    let mut nodes = get(store::nodes(1));
    nodes[10 + 20 * 5] ^= 1;
    let mut lie = good.clone();
    lie.xmss_cache.sha256 = output::sha256_hex(&nodes);
    let bad = Folder(dir.join("lie"));
    result::store(&bad, &result::encode(&secrets.result_key, &lie), 1, [&nodes, &get(store::vrf(1))]).unwrap();
    let Err(Error::WrongNode(e)) = finish(&dir.join("fresh"), &bad, 1) else { panic!("it must end the run") };
    assert!(e.contains("VERIFICATION FAILED") && !dir.join("fresh").join(KEYS_DIR).exists(), "{e}");

    // The manifest has every backend that the machine names, and no text that is none.
    let named = |text: String| {
        let (from, out) = (Folder(dir.join("backend")), dir.join("backend-stick"));
        let e = KeyEntry { backend: text, ..good.clone() };
        let caches = [&get(store::nodes(1))[..], &get(store::vrf(1))];
        result::store(&from, &result::encode(&secrets.result_key, &e), 1, caches).unwrap();
        let r = finish(&out, &from, 1);
        let _ = std::fs::remove_dir_all(&out);
        r
    };
    let gpu = "cuda: NVIDIA H100 80GB HBM3 [xmss+vrf]";
    for text in [gpu.to_string(), format!("{gpu} + cuda: another card [xmss (vrf on cpu)]")] {
        let Ok(Finished::New(e)) = named(text.clone()) else { panic!("{text}") };
        assert_eq!(e.backend, text);
        assert!(!e.cpu_only());
    }
    for text in ["", " + ", &format!("{gpu} + "), &format!("{gpu} + card"), "gpu: a card [xmss]"] {
        assert!(matches!(named(text.into()), Err(Error::Changed(_))), "{text:?}");
    }

    // It says that it made the key in another way than the job asks, or with another leanVM.
    let made_with = |change: &dyn Fn(&mut KeyEntry)| {
        let mut e = good.clone();
        change(&mut e);
        refused(&store::record(1), result::encode(&secrets.result_key, &e).as_bytes())
    };
    assert_eq!(good.passes.passes, 2);
    for passes in [1, 3] {
        let e = made_with(&|e| e.passes.passes = passes);
        assert!(e.contains("another path, height or number of passes"), "{passes} passes: {e}");
    }
    let e = made_with(&|e| e.leanvm_commit = "0".repeat(40));
    assert!(e.contains("another version of leanVM"), "{e}");

    // What is on the KEYSTORE stick already counts only if it is the key of this run, with its used-leaf file.
    let fresh = |name: &str| {
        let d = dir.join(name);
        std::fs::create_dir_all(d.join(KEYS_DIR)).unwrap();
        for f in std::fs::read_dir(out.join(KEYS_DIR)).unwrap() {
            let f = f.unwrap();
            std::fs::copy(f.path(), d.join(KEYS_DIR).join(f.file_name())).unwrap();
        }
        std::fs::copy(out.join(output::MANIFEST), d.join(output::MANIFEST)).unwrap();
        d
    };
    let edit = |d: &Path, f: &dyn Fn(&mut KeyEntry)| {
        let mut m = output::read_manifest(d).unwrap();
        f(&mut m.keys[1]);
        std::fs::write(d.join(output::MANIFEST), m.to_json()).unwrap();
    };
    let good = fresh("good");
    assert!(matches!(finish(&good, &stick, 1).unwrap(), Finished::Already(_)));
    let used = output::read_manifest(&good).unwrap().keys[1].signing_protection.clone().unwrap();
    std::fs::remove_file(good.join(KEYS_DIR).join(used)).unwrap();
    assert!(finish(&good, &stick, 1).unwrap_err().to_string().contains("is missing"), "no used-leaf file");
    let height = fresh("height");
    edit(&height, &|e| e.b = 17);
    assert!(finish(&height, &stick, 1).unwrap_err().to_string().contains("not of this run"), "another height");
    let mnemonic = fresh("mnemonic-2");
    edit(&mnemonic, &|e| e.pubkey = format!("{}{}", "ab".repeat(20), &e.pubkey[40..]));
    for i in [0, 1] {
        assert!(finish(&mnemonic, &stick, i).unwrap_err().to_string().contains("not of this run"), "index {i}");
    }

    // A key that is a second copy gets the note with its files.
    let older = output::OlderKey { folder: "pqkeygen-hoodi-1".into(), time: 1 };
    let copies = [(1, older.clone())];
    let f = Finish {
        out: &dir.join("copy"),
        job: &job,
        secrets: &secrets,
        gvr: &gvr,
        languages: &[MnemonicLanguage::English],
        keystore: &|seed, key, spec| make_keystore(seed, key, spec),
        second_copies: &copies,
        opts: &opts,
        step: &|_| {},
    };
    for (i, note) in [(0, None), (1, Some(older))] {
        let Finished::New(e) = f.key(&stick, i).unwrap() else { panic!("index {i}") };
        assert_eq!(e.second_copy_of, note);
    }

    // A key that did not come.
    assert!(matches!(finish(&dir.join("fresh"), &Folder(dir.join("empty")), 1).unwrap(), Finished::Missing));
    std::fs::remove_dir_all(&dir).unwrap();
}
