//! Menu 9 with a fake cloud: the check of a test authority, and a machine that builds small trial keys in this process.
//! sdy is the PUBLIC stick, sdx the KEYSTORE stick. TEST MNEMONICS ONLY.

use pqkeygen_core::output::RunNotes;
use pqkeygen_core::seeds::AccountSeed;
use pqkeygen_tee::attest::{Machine, Refused};
use pqkeygen_tee::machine::{Built, WAIT};
use pqkeygen_tee::seal::MachineKey;
use pqkeygen_tee::store::{self, Hints, Store as _};
use pqkeygen_tee::ticket::{AUDIENCE, Ticket, machine_id, short_id};
use pqkeygen_tee::{result, vault};

use super::*;

#[path = "../../../../tee/tests/common/mod.rs"]
mod cloud;
mod joint;

use cloud::{Folder, MADE, authority};

/// The authority makes RSA keys, so only at the first check.
struct Checker;

impl Attestation for Checker {
    fn check(&self, ticket: &Ticket, now: u64) -> Result<Machine, Refused> {
        authority().check().check(ticket, now)
    }
}

pub fn checker() -> &'static dyn Attestation {
    &Checker
}

/// The folder on the PUBLIC stick.
fn tee_dir(host: &Fake) -> Folder {
    Folder(host.public_dir().join(store::STICK_FOLDER))
}

/// The online computer puts the ticket of a new machine on the stick. `change` changes the claims.
fn new_machine_with(host: &Fake, change: impl Fn(&mut serde_json::Value)) -> MachineKey {
    let key = MachineKey::generate();
    let mut claims = cloud::claims(AUDIENCE, &machine_id(key.public()));
    change(&mut claims);
    let ticket = Ticket { token: authority().sign(&claims.to_string()), public_key: *key.public() };
    tee_dir(host).put(store::TICKET, ticket.to_json().as_bytes()).unwrap();
    key
}

fn new_machine(host: &Fake) -> MachineKey {
    new_machine_with(host, |_| {})
}

/// What `pqkeygen generate --account-seeds-file` gives. It works in `dir`.
fn build(dir: &FsPath, job: &pqkeygen_tee::seal::Job, index: u32, seed: &AccountSeed) -> Built {
    let out = dir.join("machine");
    let _ = std::fs::remove_dir_all(&out);
    let ckpt = dir.join("machine-ckpt");
    std::fs::create_dir_all(&out).unwrap();
    let key_file = dir.join("machine-ckpt.key");
    let _ = std::fs::remove_file(&key_file);
    let mut c = crate::Common {
        backend: pqkeygen_backend::open(CPU, 0).unwrap(),
        opts: Options { passes: Some(job.passes), ..Options::default() },
        out: out.clone(),
        ckpt_dir: ckpt,
        ckpt_key: CkptKey::create_file(&key_file).unwrap(),
        ckpt_key_file: None,
        run: RunNotes { time: 1, ecc: ecc::read(), single_pass_accepted_by: None, mnemonic_languages: vec![] },
        warning: None,
    };
    let path = Path::validator(job.chain_id, index).unwrap();
    let store = crate::Store { keystore: &|_| Ok(None), gvr: None, force: false, seed: None, second_copy_of: None };
    let spec = KeySpec { path, b: job.b };
    crate::build_one(&mut c, &KeySeeds::from_account_seed(seed), &spec, &store, &|_| {}).map_err(|e| e.why).unwrap();
    let entry = read_manifest(&out).unwrap().keys[0].clone();
    let file = |n: &str| std::fs::read(out.join(KEYS_DIR).join(n)).unwrap();
    Built { nodes: file(&entry.xmss_cache.file), vrf: file(&entry.vrf_cache.file), entry }
}

/// The machine opens `sealed.json` and makes its keys, the first `most` of them. They go to the stick.
fn work(host: &Fake, key: &MachineKey, most: usize) {
    let stick = tee_dir(host);
    let (job, secrets) = key.open(&stick.get(store::SEALED, 1 << 20).unwrap().unwrap()).unwrap();
    for (&i, seed) in job.indices.iter().zip(&secrets.seeds).take(most) {
        let b = build(&host.root, &job, i, seed);
        result::store(&stick, &result::encode(&secrets.result_key, &b.entry), i, [&b.nodes, &b.vrf]).unwrap();
    }
}

/// A run of the station `secs` after the ticket was made, from the self-check on.
fn go_at(host: &Fake, secs: i64, input: &[&str]) -> String {
    let term = Script::new(input);
    let mut st = station(&term, host);
    st.clock_shift.set(MADE as i64 + secs - super::now() as i64);
    if let Err(e) = st.main() {
        panic!("{e}\n{}", term.text());
    }
    fits(&term.text());
    term.text()
}

fn go9(host: &Fake, input: &[&str]) -> String {
    let mut all = vec!["", "9"];
    all.extend(input);
    go_at(host, 35 * 60, &all)
}

/// Every screen of menu 9 fits on 80 x 25. The other screens are those of the station.
pub(super) fn fits(text: &str) {
    let titles = [
        "keys from a rented machine",
        "the keys",
        "finish the keys",
        "go to your online computer",
        "what the machine proved",
        "some keys are missing",
        "the KEYSTORE stick is lost",
        "KEYSTORE stick",
        "files on the PUBLIC stick",
        "a key that was made twice",
        "is a key wrong?",
    ];
    for s in text.split("\n[clear]\n") {
        let Some(title) = s.lines().next().and_then(|l| l.strip_prefix("==== pqkeygen offline keygen station ==== "))
        else {
            continue;
        };
        if !titles.contains(&title) {
            continue;
        }
        // Without the answers.
        let lines: Vec<&str> = s.trim_end().lines().map(|l| l.split(": <").next().unwrap()).collect();
        assert!(lines.len() <= 25, "{} rows:\n{s}", lines.len());
        // The questions of the station itself about a network and an index can be longer.
        for l in lines.iter().filter(|l| !["Key height", "rehearse", "STOPPED: "].iter().any(|s| l.starts_with(s))) {
            assert!(l.len() <= 80, "{} columns: {l}", l.len());
        }
    }
}

/// A PUBLIC stick with the photos of somebody and a machine that waits. The KEYSTORE stick is out.
fn begin(name: &str) -> (Fake, MachineKey) {
    let host = Fake::new(&format!("tee-{name}"));
    host.used_public(Fs::Fat32);
    host.lose_ks();
    let key = new_machine(&host);
    (host, key)
}

/// The KEYSTORE stick goes in.
fn plug(host: &Fake) -> String {
    format!("-{}", host.root.join("sdx.out").display())
}

/// Hoodi keys from index 0 of height 16, with the test mnemonic, as far as the KEYSTORE stick. The numbers are typed.
fn typed(count: &'static str) -> Vec<&'static str> {
    vec!["e", "", "0", count, "", "16", ""]
}

/// The first visit for `count` keys on Hoodi, with the end `end`.
fn first_visit(host: &Fake, count: &'static str, end: &str) -> String {
    let plug = plug(host);
    let mut input = vec!["x", "n", "", "0", count];
    input.extend(typed(count));
    input.extend([PW, PW, "12", MNEMONIC, "", "", &plug, "ERASE", LUKS, LUKS, end]);
    go9(host, &input)
}

/// The KEYSTORE stick has every key, with nothing left over on the two sticks.
fn complete(host: &Fake, indices: &[u32]) {
    let ks = host.ks();
    let state = State::load(&ks).unwrap().unwrap();
    assert!(state.finished && state.accounts == indices, "{:?}", state.accounts);
    assert!(!ks.join(vault::NAME).exists(), "the secrets are gone");
    assert!(!tee_dir(host).0.exists(), "the folder pqkeygen-tee is gone");
    let m = read_manifest(&ks).unwrap();
    assert_eq!(m.keys.iter().map(|k| k.account).collect::<Vec<_>>(), indices);
    let public = host.folder();
    verify_sums(&public).unwrap();
    assert_eq!(read_manifest(&public).unwrap().to_json(), m.to_json());
    assert_eq!(files(&public.join(KEYS_DIR)).len(), 2 * indices.len(), "only the caches");
    let gvr = state.net().unwrap().genesis_validators_root;
    for k in &m.keys {
        assert!(key_problems(&ks, &m, k, Some(PW), Some(&gvr), true).is_empty());
        output::check_caches(&public, k).unwrap();
        assert_eq!(k.time, state.started_unix);
    }
    assert!(output::unlisted(&ks, &m).unwrap().is_empty());
    assert_eq!(std::fs::read(host.public_dir().join("photos/cat.jpg")).unwrap(), b"cat");
}

/// The same keys as a normal run with the same mnemonic.
fn same_as_normal(host: &Fake, count: usize) {
    let normal = Fake::new(&format!("tee-normal-{}", host.root.file_name().unwrap().to_string_lossy()));
    create_from_mnemonic(&normal);
    let keys = |h: &Fake| {
        let m = read_manifest(&h.ks()).unwrap().keys;
        m.iter().take(count.min(2)).map(|k| (k.path.clone(), k.pubkey.clone(), k.vrf_root.clone())).collect::<Vec<_>>()
    };
    assert_eq!(keys(host), keys(&normal));
    done_with(normal);
}

#[test]
fn two_visits_make_the_keys_of_a_normal_run() {
    let (host, key) = begin("two-visits");
    let text = first_visit(&host, "2", "");
    assert!(*host.powered_off.lock().unwrap());
    assert!(text.contains("THIS MACHINE IS GENUINE. It can make your keys. It never gets your mnemonic."), "{text}");
    assert!(text.contains(&short_id(&machine_id(key.public()))) && text.contains("about 5 hours to be back"), "{text}");
    assert!(text.contains("ALL DATA ON sdx (16.0 GiB, Fake sdx) WILL BE ERASED."), "{text}");
    assert!(!text.contains("Disk number"), "one new stick needs no number: {text}");
    assert!(text.contains("The secrets of 2 keys are on the PUBLIC stick, locked for this machine."), "{text}");
    // No secret is readable on a stick.
    let seed = derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let account = derive::account_seed(&seed[..], &Path::validator(560048, 0).unwrap()).unwrap();
    for dir in [host.ks(), host.public_dir()] {
        for secret in [MNEMONIC, PW, LUKS, &pqkeygen_core::hex::encode(&account[..])] {
            assert!(!grep(&dir, secret.as_bytes()), "{secret:?} under {}", dir.display());
        }
    }
    let hints = Hints::read(&tee_dir(&host));
    assert_eq!(hints.keystore.unwrap().uuid, "uuid-sdx");

    // Back too early: the stick has no key.
    let text = go9(&host, &["m", "p"]);
    assert!(text.contains("has no finished key yet") && !text.contains("password"), "{text}");

    work(&host, &key, 9);
    // Both sticks are in: two passwords and the last screens. Hoodi has no contract yet.
    let text = go9(&host, &[LUKS, PW, "", ""]);
    assert!(text.contains("The PUBLIC stick has 2 of 2 keys."), "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi (2 finished in this visit"), "{text}");
    assert!(text.contains("Your network has no registration contract yet."), "{text}");
    complete(&host, &[0, 1]);
    same_as_normal(&host, 2);
    let hash = output::sha256_hex(&std::fs::read(host.folder().join("SHA256SUMS")).unwrap());
    assert!(text.contains(&grouped(&hash)));
    // The other entries take the stick as that of a normal run.
    let text = go(&host, &["", "4", "", "1", LUKS, PW, "", "", "", "", "p"]);
    assert!(text.contains("Check PASSED"), "{text}");
    assert!(go(&host, &["", "9", "m", "", "p"]).contains("This is the KEYSTORE stick. Leave it in."));
    done_with(host);
}

/// A new mnemonic, validators.json with gaps on the PUBLIC stick, and the registration in the second visit: after the
/// two passwords Enter goes on to it, and there is no question about signers.
#[test]
fn a_new_mnemonic_and_the_registration_in_the_second_visit() {
    let (host, key) = begin("register");
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap();
    std::fs::write(host.public_dir().join("validators.json"), list_json(&[(2, Some(9), 0), (1, Some(3), 0)])).unwrap();
    let plug = plug(&host);
    // The file has the numbers. Only the height is another one.
    let mut input = vec!["e", "", "", "", "", "16", "n", PW, PW];
    input.extend([""; 25]);
    let art = art();
    input.extend(art.split(' '));
    input.extend([plug.as_str(), "ERASE", LUKS, LUKS, ""]);
    let text = go9(&host, &input);
    assert!(text.contains("Your keys, from validators.json on the PUBLIC stick:"), "{text}");
    assert!(
        text.contains("Validators       2 (index 3, 9)") && text.contains("Building time    about 86 minutes"),
        "{text}"
    );
    assert!(!text.contains("made post-quantum keys before") && !text.contains("Put validators.json"), "{text}");
    work(&host, &key, 9);
    let mut input = vec![LUKS, PW, "", "1"];
    input.extend(SIGN);
    let text = go9(&host, &input);
    assert!(text.contains("[Enter] register these keys now   [b] make a backup   [e] eject the sticks: <>"), "{text}");
    assert!(!text.contains("into a validator client or signer?"), "{text}");
    assert!(text.contains("REGISTERED: 2 validators on Test Net (2 signed now, 0 signed before)."), "{text}");
    complete(&host, &[3, 9]);
    assert_eq!(registered(&host.ks()).1, registered(&host.folder()).1);
    done_with(host);
}

/// An own mnemonic: the station asks if it made keys before, and about signers. The list can come at the second visit.
#[test]
fn an_own_mnemonic_and_a_list_that_comes_later() {
    let (host, key) = begin("own");
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap();
    let plug = plug(&host);
    // No default for the first index: Enter alone asks again.
    let mut input = vec!["x", "y", "", "", "", "4", "", "e", "", "4", "", "", "16", "", PW, PW, "12", MNEMONIC, "", ""];
    input.extend([plug.as_str(), "ERASE", LUKS, LUKS, ""]);
    let text = go9(&host, &input);
    assert!(text.contains("Has this mnemonic made post-quantum keys before?"), "{text}");
    assert!(
        text.contains("Not a number.") && text.contains("Put validators.json on the PUBLIC stick before"),
        "{text}"
    );
    assert!(!text.contains("mainnet,") && !text.contains("1 mainnet"), "{text}");
    work(&host, &key, 9);
    std::fs::write(host.public_dir().join("validators.json"), list_json(&[(1, Some(4), 0)])).unwrap();
    let mut input = vec![LUKS, "a wrong password", PW, "", "n", "1"];
    input.extend(SIGN);
    let text = go9(&host, &input);
    assert!(text.contains("That password does not open the secrets of this run."), "{text}");
    assert!(text.contains("into a validator client or signer?") && text.contains("REGISTERED: 1 validators"), "{text}");
    complete(&host, &[4]);
    done_with(host);
}

/// The machine is lost after 1 of 3 keys. The next visit finishes that key and locks the others for a new machine, with
/// the passwords alone. A machine that made nothing asks for no new mnemonic either.
#[test]
fn a_new_machine_after_a_lost_one() {
    let (host, first) = begin("lost-machine");
    first_visit(&host, "3", "");
    // Nothing was made yet.
    let second = new_machine(&host);
    let text = go9(&host, &[LUKS, PW, ""]);
    assert!(text.contains("0 of 3 are made") && text.contains("Do not make a new mnemonic."), "{text}");
    assert!(text.contains("The secrets of 3 keys are on the PUBLIC stick") && !text.contains("0 of 3 keys"), "{text}");
    assert!(first.open(&tee_dir(&host).get(store::SEALED, 1 << 20).unwrap().unwrap()).is_err());

    work(&host, &second, 1);
    let third = new_machine(&host);
    let text = go9(&host, &[LUKS, PW, "m", "p"]);
    assert!(text.contains("1 of 3 are made") && text.contains("checks and finishes the 1 key,"), "{text}");
    assert!(text.contains("1 of 3 keys are finished and good."), "{text}");
    assert!(text.contains("The secrets of 2 keys are on the PUBLIC stick"), "{text}");
    let (_, job) = pqkeygen_tee::seal::header(&tee_dir(&host).get(store::SEALED, 1 << 20).unwrap().unwrap()).unwrap();
    assert_eq!(job.indices, [1, 2]);
    assert!(host.ks().join(vault::NAME).exists(), "the secrets stay until the last key");

    // The entries for a normal run send the operator to 9.
    let text = go(&host, &["", "5", "", "1", LUKS, "", "p"]);
    assert!(text.contains("Use 9 to go on with it"), "{text}");
    let text = go(&host, &["", "4", "", "1", LUKS, PW, "s", "", "p"]);
    assert!(text.contains("NOT finished (use 9 to go on)"), "{text}");
    let text = go(&host, &["", "7", "", "1", LUKS, "", "p"]);
    assert!(text.contains("Use 9 to go on with it"), "{text}");

    work(&host, &third, 9);
    let text = go9(&host, &[LUKS, PW, "", ""]);
    assert!(text.contains("DONE: 3 validator keys on hoodi (2 finished in this visit"), "{text}");
    complete(&host, &[0, 1, 2]);
    done_with(host);
}

/// A damaged key does not stop the others. The indices go to the online computer, which copies the files again.
#[test]
fn damaged_keys_do_not_stop_the_others() {
    let (host, key) = begin("damaged");
    first_visit(&host, "4", "");
    work(&host, &key, 9);
    let stick = tee_dir(&host);
    let good = tree(&stick.0);
    // One bit, a file that is too long, and a record of another key.
    let change = |name: String, f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = stick.get(&name, 1 << 28).unwrap().unwrap();
        f(&mut b);
        stick.put(&name, &b).unwrap();
    };
    change(store::nodes(0), &|b| b[20] ^= 1);
    change(store::vrf(1), &|b| b.extend([0; 9]));
    let other = stick.get(&store::record(3), 1 << 28).unwrap().unwrap();
    stick.put(&store::record(2), &other).unwrap();
    let text = go9(&host, &[LUKS, PW, "m", "p"]);
    assert!(text.contains("1 of 4 keys are finished and good."), "{text}");
    assert!(text.contains("3 keys are damaged on the PUBLIC stick: index 0-2."), "{text}");
    assert_eq!(Hints::read(&stick).damaged, [0, 1, 2]);
    assert_eq!(read_manifest(&host.ks()).unwrap().keys.len(), 1);

    // The good files again, but for one key: the run can end without it.
    for (n, b) in good.iter().filter(|(n, _)| n.starts_with("results/") && !n.starts_with("results/1.")) {
        std::fs::write(stick.0.join(n), b).unwrap();
    }
    let text = go9(&host, &[LUKS, PW, "f", "n", "f", "y", "", ""]);
    assert!(text.contains("1 key is damaged on the PUBLIC stick: index 1."), "{text}");
    assert!(text.contains("Not made: 1 key. The station deletes their secrets."), "{text}");
    assert!(text.contains("DONE: 3 validator keys on hoodi (2 finished in this visit"), "{text}");
    complete(&host, &[0, 2, 3]);
    done_with(host);
}

/// The machine gives the key `index` a wrong node, with the hash and the MAC that fit it.
fn wrong_node(host: &Fake, key: &MachineKey, index: u32) -> zeroize::Zeroizing<[u8; 32]> {
    let stick = tee_dir(host);
    let (_, secrets) = key.open(&stick.get(store::SEALED, 1 << 20).unwrap().unwrap()).unwrap();
    let record = stick.get(&store::record(index), 1 << 20).unwrap().unwrap();
    let mut e = result::decode(&secrets.result_key, &record, index).unwrap();
    let [mut nodes, vrf] = result::caches(&stick, &e).unwrap();
    nodes[10 + 20 * 5] ^= 1;
    e.xmss_cache.sha256 = output::sha256_hex(&nodes);
    result::store(&stick, &result::encode(&secrets.result_key, &e), index, [&nodes, &vrf]).unwrap();
    secrets.result_key.clone()
}

/// The run has ended for good: every entry of the menu and the command line refuse the KEYSTORE stick, and nothing of it
/// changes any more.
fn ended(host: &Fake) {
    assert!(!host.ks().join(vault::NAME).exists(), "the secrets are gone");
    let before = (tree(&host.ks()), tree(&host.public_dir()));
    refused(host);
    // 6 first asks for the stick with the list, and about signers.
    for input in [&["6", "", "n", "", "1", LUKS][..], &["7", "", "1", LUKS]] {
        let text = go(host, &[&[""], input, &["", "p"]].concat());
        assert!(stopped(&text).contains("this run had a wrong node"), "{input:?}: {text}");
    }
    let text = go9(host, &[LUKS, "", "p"]);
    assert!(stopped(&text).contains("this run had a wrong node"), "{text}");
    assert!(!text.contains("Keystore password"), "{text}");
    assert!(crate::register::lock(&host.ks()).is_err(), "the command line signs nothing");
    assert!(before == (tree(&host.ks()), tree(&host.public_dir())), "something was written");
}

/// The check of the second key finds a wrong node under the right MAC. The first one is stored already and passed, and the
/// third one is not looked at. None of them is good for anything then.
#[test]
fn a_wrong_node_from_the_machine_ends_the_run() {
    let (host, key) = begin("wrong-node");
    first_visit(&host, "3", "");
    work(&host, &key, 9);
    let result_key = wrong_node(&host, &key, 1);
    let text = go9(&host, &[LUKS, PW, "", "p"]);
    let screen = stopped(&text);
    assert!(screen.contains("STOPPED: a node of index 1 is wrong.\nTHE KEYS OF THIS RUN CAN BE WRONG."), "{screen}");
    assert!(screen.contains("Finished keys: index 0-2\n") && screen.contains("Detail: index 1: "), "{screen}");
    assert!(!screen.contains("this GPU") && !text.contains("DONE:") && !text.contains("damaged"), "{text}");
    assert_eq!(read_manifest(&host.ks()).unwrap().keys.len(), 1);
    // The online computer learns it from the note.
    let note = tee_dir(&host).get(store::WRONG_NODE, 1 << 12).unwrap().unwrap();
    assert_eq!(result::check_wrong_node(&result_key, &note).unwrap(), 1);
    ended(&host);
    // Good files of the same keys change nothing.
    let (_, secrets) = key.open(&tee_dir(&host).get(store::SEALED, 1 << 20).unwrap().unwrap()).unwrap();
    assert_eq!(secrets.result_key, result_key);
    work(&host, &key, 9);
    tee_dir(&host).put(store::HINTS, b"{}").unwrap();
    std::fs::remove_file(tee_dir(&host).0.join(store::WRONG_NODE)).unwrap();
    ended(&host);
    done_with(host);
}

/// The machine found the wrong node itself. Its note ends the run before the station looks at a key, also if an earlier
/// visit finished some.
#[test]
fn the_note_of_the_machine_ends_the_run() {
    let (host, key) = begin("wrong-note");
    first_visit(&host, "3", "");
    work(&host, &key, 1);
    let text = go9(&host, &[LUKS, PW, "m", "p"]);
    assert!(text.contains("1 of 3 keys are finished and good."), "{text}");
    let stick = tee_dir(&host);
    let (_, secrets) = key.open(&stick.get(store::SEALED, 1 << 20).unwrap().unwrap()).unwrap();
    work(&host, &key, 2);
    stick.put(store::WRONG_NODE, result::wrong_node(&secrets.result_key, 2).as_bytes()).unwrap();
    let text = go9(&host, &[LUKS, PW, "", "p"]);
    let screen = stopped(&text);
    assert!(
        screen.contains("a node of index 2 is wrong.") && screen.contains("Finished keys: index 0-2\n"),
        "{screen}"
    );
    ended(&host);

    // The same mnemonic makes a new run with other sticks.
    let second = Fake::new("tee-wrong-note-2");
    second.used_public(Fs::Fat32);
    second.lose_ks();
    let key = new_machine(&second);
    first_visit(&second, "3", "");
    work(&second, &key, 9);
    go9(&second, &[LUKS, PW, "", ""]);
    complete(&second, &[0, 1, 2]);
    done_with(second);
    done_with(host);
}

/// The station cannot check who wrote a note without the right MAC. Nothing happens without an answer. END ends the run, and
/// GOOD deletes the note and finishes the keys. For a note of the online tool there is no GOOD.
#[test]
fn a_note_that_the_station_cannot_check() {
    let (host, key) = begin("wrong-unsigned");
    first_visit(&host, "3", "");
    work(&host, &key, 2);
    let stick = tee_dir(&host);
    let before = tree(&host.ks());
    let unsigned = result::unsigned_wrong_node(2);
    for note in [&unsigned, &result::wrong_node(&[1; 32], 2), "{", &" ".repeat(result::MAX_WRONG_NODE + 1)] {
        stick.put(store::WRONG_NODE, note.as_bytes()).unwrap();
        // Another word and `m` are no answer either.
        let tool = *note == unsigned;
        let other = if tool { "GOOD" } else { "yes" };
        let text = go9(&host, &[LUKS, PW, other, "", "", "9", LUKS, PW, "m", "", "p"]);
        assert!(text.contains("STOPPED: it is not clear whether a key of this run is wrong."), "{text}");
        assert!(!text.contains("finished and good"), "{text}");
        assert_eq!(text.contains("the machine found a wrong key"), tool, "{text}");
        assert_eq!(text.contains("GOOD   only if"), !tool, "{text}");
        assert_eq!(text.contains("The note alone is no reason for END."), !tool, "{text}");
        assert!(tree(&host.ks()) == before, "nothing changed on the KEYSTORE stick");
        assert_eq!(std::fs::read(stick.0.join(store::WRONG_NODE)).unwrap(), note.as_bytes());
    }
    // The last of them was not from the tool.
    let text = go9(&host, &[LUKS, PW, "good", "m", "p"]);
    assert!(text.contains("2 of 3 keys are finished and good."), "{text}");
    assert!(stick.get(store::WRONG_NODE, 1 << 12).unwrap().is_none());

    // The machine said so, and the online computer wrote the note. The third key was never made.
    stick.put(store::WRONG_NODE, unsigned.as_bytes()).unwrap();
    let text = go9(&host, &[LUKS, PW, "END", "", "p"]);
    let screen = stopped(&text);
    assert!(
        screen.contains("a node of index 2 is wrong.") && screen.contains("Finished keys: index 0-2\n"),
        "{screen}"
    );
    ended(&host);
    done_with(host);
}

/// The same after the last key, when the secrets are gone: a note of somebody and a power cut at the end of the run.
#[test]
fn a_note_after_the_last_key() {
    for (n, answer) in ["GOOD", "END"].into_iter().enumerate() {
        let (host, key) = begin(&format!("wrong-after-{n}"));
        first_visit(&host, "1", "");
        work(&host, &key, 9);
        killed(&host, "tee secrets deleted", &[LUKS, PW]);
        assert!(!host.ks().join(vault::NAME).exists());
        tee_dir(&host).put(store::WRONG_NODE, b"{").unwrap();
        if answer == "GOOD" {
            let text = go9(&host, &[LUKS, answer, PW, "", ""]);
            assert!(text.contains("DONE: 1 validator keys"), "{text}");
            complete(&host, &[0]);
        } else {
            let text = go9(&host, &[LUKS, answer, "", "p"]);
            assert!(stopped(&text).contains("a node of a key of this run is wrong."), "{text}");
            assert!(stopped(&text).contains("Finished keys: index 0\n"), "{text}");
            ended(&host);
        }
        done_with(host);
    }
}

/// While a machine makes the other keys, no finished key leaves the run: 6 and the command line refuse it like 5 and 7. After
/// the last key, or after f, they take it.
#[test]
fn no_registration_before_the_machine_is_done() {
    let (host, key) = begin("early-register");
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap();
    std::fs::write(
        host.public_dir().join("validators.json"),
        list_json(&[(1, Some(0), 0), (2, Some(1), 0), (3, Some(2), 0)]),
    )
    .unwrap();
    let plug = plug(&host);
    let mut input = vec!["e", "", "", "", "", "16", "x", "n", PW, PW, "12", MNEMONIC, "", ""];
    input.extend([plug.as_str(), "ERASE", LUKS, LUKS, ""]);
    go9(&host, &input);
    work(&host, &key, 1);
    let text = go9(&host, &[LUKS, PW, "m", "p"]);
    assert!(text.contains("1 of 3 keys are finished and good."), "{text}");
    let before = tree(&host.ks());
    let text = go(&host, &["", "6", "", "n", "", "1", LUKS, "", "p"]);
    assert!(stopped(&text).contains("a rented machine makes the keys of this run. Use 9"), "{text}");
    assert!(crate::register::lock(&host.ks()).err().unwrap().contains("a rented machine"), "the command line");
    assert!(tree(&host.ks()) == before, "nothing was signed");
    assert_eq!(crate::register::RENTED_RUN, vault::NAME);
    // The operator ends the run with this key, and then it can be registered.
    std::fs::write(host.public_dir().join("validators.json"), list_json(&[(1, Some(0), 0)])).unwrap();
    let mut input = vec![LUKS, PW, "f", "y", "", "n", "1"];
    input.extend(SIGN);
    let text = go9(&host, &input);
    assert!(text.contains("REGISTERED: 1 validators on Test Net"), "{text}");
    assert!(crate::register::lock(&host.ks()).is_ok());
    done_with(host);
}

/// The power goes right after the mark. The secrets stay as long as the mark is not there.
#[test]
fn a_cut_while_the_run_ends() {
    let (host, key) = begin("wrong-cut");
    first_visit(&host, "2", "");
    work(&host, &key, 9);
    wrong_node(&host, &key, 1);
    killed(&host, "tee run ended", &[LUKS, PW]);
    assert!(tee_dir(&host).get(store::WRONG_NODE, 1 << 12).unwrap().is_none(), "the note comes after the mark");
    ended(&host);
    done_with(host);
}

/// With a new machine a damaged key joins its job, and its old files go.
#[test]
fn a_damaged_key_goes_to_the_new_machine() {
    let (host, key) = begin("damaged-new");
    first_visit(&host, "2", "");
    work(&host, &key, 9);
    let stick = tee_dir(&host);
    stick.put(&store::vrf(1), b"bad").unwrap();
    let second = new_machine(&host);
    let text = go9(&host, &[LUKS, PW, ""]);
    assert!(text.contains("The secrets of 1 key are on the PUBLIC stick"), "{text}");
    assert_eq!(Hints::read(&stick).damaged, [1]);
    assert!(stick.get(&store::record(1), 1 << 20).unwrap().is_none());
    work(&host, &second, 9);
    go9(&host, &[LUKS, PW, "", ""]);
    complete(&host, &[0, 1]);
    done_with(host);
}

#[test]
fn a_refused_ticket_gets_nothing() {
    let (host, _) = begin("refused");
    type Change = fn(&mut serde_json::Value);
    let cases: [(Change, &str); 8] = [
        (
            |c| c["submods"]["container"]["image_digest"] = format!("sha256:{}", "0b".repeat(32)).into(),
            "does not run the program",
        ),
        (|c| c["dbgstat"] = "enabled".into(), "somebody can log in"),
        (|c| c["hwmodel"] = "GCP_AMD_SEV".into(), "its memory is not locked"),
        (
            |c| c["tdx"]["gcp_attester_tcb_status"] = "ConfigurationAndSWHardeningNeeded".into(),
            "its Intel TDX is not up to date. Google says:\n       ConfigurationAndSWHardeningNeeded",
        ),
        (|c| c["tdx"]["gcp_attester_tcb_status"] = "Old\u{1b}[2J".into(), "Google says: Old?[2J"),
        (|c| c["submods"]["nvidia_gpu"]["cc_mode"] = "DEVTOOLS".into(), "mode for developers"),
        (
            |c| c["submods"]["nvidia_gpu"]["gpus"][0]["driver_version"] = "580.95.05".into(),
            "driver 580.95.05 is too old",
        ),
        (|c| c["eat_nonce"] = "00".repeat(32).into(), "is not the key of this machine"),
    ];
    for (change, why) in cases {
        new_machine_with(&host, change);
        let before = tree(&host.root);
        let text = go9(&host, &["d", "", "m", "p"]);
        assert!(text.contains("DO NOT USE THIS MACHINE. It got nothing from you."), "{text}");
        let runs = text.contains("It runs       0b0b 0b0b");
        assert!(text.contains("Reason   ") || runs, "{text}");
        assert!(text.contains(why) && text.contains("Press d, then type STOP"), "{why}: {text}");
        assert!(!text.contains("GENUINE") && !text.contains("[n] new mnemonic"), "{text}");
        only_the_run_record_changed(&before, &tree(&host.root));
    }
    // A damaged file, and one that is no ticket.
    for bad in ["{", "[]"] {
        tee_dir(&host).put(store::TICKET, bad.as_bytes()).unwrap();
        assert!(go9(&host, &["m", "p"]).contains("Google did not sign this ticket."));
    }
    done_with(host);
}

/// Until release.json names an image, nobody can use a rented machine, and the menu does not offer one.
#[test]
fn without_an_image_the_menu_has_no_entry_9() {
    let (host, _) = begin("no-image");
    let menu = |has_image: bool| {
        let term = Script::new(&["", "9", "m", "", "p"][..if has_image { 5 } else { 2 }]);
        let mut st = Station { has_image, ..station(&term, &host) };
        let end = st.main();
        (end.is_ok(), term.text())
    };
    let (_, text) = menu(true);
    assert!(
        text.contains("9  keys from a rented machine") && text.contains("==== keys from a rented machine"),
        "{text}"
    );
    // 9 is no answer: the menu comes again, and the script is at its end there.
    let (ok, text) = menu(false);
    assert!(!ok && !text.contains("rented machine") && text.matches("Choice: ").count() == 2, "{text}");
    done_with(host);
}

/// A station that is no release knows no machine image.
#[test]
fn a_station_without_a_release_refuses_every_machine() {
    let (host, _) = begin("no-release");
    let term = Script::new(&["", "9", "", "p"]);
    let real = ConfidentialSpace::new();
    let mut st = Station { attestation: &real, ..station(&term, &host) };
    st.main().unwrap();
    // A build with an image in release.json looks at the signature.
    let text = term.text();
    assert!(text.contains("This station cannot check a rented machine.") || text.contains("DO NOT USE"), "{text}");
    done_with(host);
}

#[test]
fn an_old_ticket_and_a_wrong_clock() {
    let (host, _) = begin("old");
    let at = |secs: u64, input: &[&str]| {
        let mut all = vec!["", "9"];
        all.extend(input);
        go_at(&host, secs as i64, &all)
    };
    // The machine has stopped waiting: a warning before any mnemonic, with a way on.
    let text = at(WAIT + 3600, &[""]);
    assert!(text.contains("THIS TICKET IS TOO OLD.") && !text.contains("GENUINE"), "{text}");
    let right = backup::date(MADE + 3600);
    let right = right.trim_end_matches(" UTC");
    let text = at(WAIT + 3600, &["c", "nonsense", right, "m", "", "p"]);
    assert!(
        text.contains("That is not a date") && text.contains("GENUINE") && text.contains("about 5 hours"),
        "{text}"
    );
    // More than a day: refused, unless the clock is wrong.
    let text = at(3 * 86400, &[""]);
    assert!(text.contains("The ticket is too old, or the clock of this computer is wrong."), "{text}");
    assert!(at(3 * 86400, &["c", right, "m", "", "p"]).contains("GENUINE"));
    // A clock that is behind the ticket.
    assert!(go_at(&host, -7200, &["", "9", "m", "", "p"]).contains("at most 6 hours"));
    // The machine renewed its token while it waited. The note of the online computer says so.
    let stick = tee_dir(&host);
    Hints { wait_until: Some(MADE + 1800), ..Hints::default() }.write(&stick).unwrap();
    assert!(at(3600, &[""]).contains("THIS TICKET IS TOO OLD."));
    // It is only a note, so the operator can go on.
    let text = at(3600, &["g", "m", "", "p"]);
    assert!(text.contains("GENUINE") && text.contains("an unknown time"), "{text}");
    // A note cannot make the time longer.
    Hints { wait_until: Some(MADE + 3 * WAIT), ..Hints::default() }.write(&stick).unwrap();
    assert!(at(WAIT + 3600, &[""]).contains("THIS TICKET IS TOO OLD."));
    done_with(host);
}

#[test]
fn wrong_sticks_are_named() {
    let host = Fake::new("tee-sticks");
    host.lose_ks();
    let no_public = host.root.join("sdy.out");
    std::fs::write(&no_public, "").unwrap();
    let (sdy_in, plug_ks) = (format!("-{}", no_public.display()), plug(&host));
    host.used_public(Fs::Fat32);
    // Nothing, then a stick with photos, then one with an empty folder.
    let text = go9(&host, &["", &sdy_in, "m", "", "p"]);
    assert!(text.contains("Insert the PUBLIC stick, the one from your online computer."), "{text}");
    assert!(text.contains("This stick has nothing from pqkeygen-tee. Take it out."), "{text}");
    std::fs::create_dir_all(tee_dir(&host).0).unwrap();
    assert!(go9(&host, &["m", "", "p"]).contains("The PUBLIC stick has no ticket."));

    // The KEYSTORE stick of another run: named before any password. Its own one is taken as soon as it is in.
    let key = new_machine(&host);
    first_visit(&host, "1", "");
    work(&host, &key, 9);
    host.lose_ks();
    host.spare("sdb");
    std::fs::write(host.root.join("sdb.luks"), format!("{KEYSTORE_LABEL}\n{LUKS}")).unwrap();
    let text = go9(&host, &["m", "", "p"]);
    assert!(text.contains("This is not the KEYSTORE stick of this run. Nothing was changed on it."), "{text}");
    assert!(
        text.contains(&format!("made here on {}", backup::date(MADE + 2100))) && !text.contains("password"),
        "{text}"
    );
    // The note can be wrong, so the operator can insist. The secrets on the stick decide.
    let text = go9(&host, &["u", LUKS, "m", "", "p"]);
    assert_eq!(text.matches("This is not the KEYSTORE stick of this run.").count(), 2, "{text}");
    // A backup stick.
    std::fs::write(host.root.join("sdb.luks"), format!("{BACKUP_LABEL}\n{LUKS}")).unwrap();
    assert!(go9(&host, &["m", "", "p"]).contains("This is a backup stick. Take it out."));
    let text = go9(&host, &[&plug_ks, LUKS, PW, "", ""]);
    assert!(text.contains("DONE: 1 validator keys"), "{text}");
    complete(&host, &[0]);
    done_with(host);
}

/// A changed or missing note never leads to another decision than a longer way.
#[test]
fn a_wrong_note_changes_nothing() {
    let (host, key) = begin("note");
    first_visit(&host, "2", "");
    work(&host, &key, 9);
    let stick = tee_dir(&host);
    let good = Hints::read(&stick);
    // Another stick, and good keys that are called damaged.
    let mut bad = good.clone();
    bad.damaged = vec![0, 1, 77];
    bad.keystore.as_mut().unwrap().uuid = "uuid-sdz".into();
    bad.write(&stick).unwrap();
    let text = go9(&host, &["u", LUKS, PW, "", ""]);
    assert!(text.contains("DONE: 2 validator keys on hoodi (2 finished"), "{text}");
    complete(&host, &[0, 1]);
    done_with(host);
}

/// The KEYSTORE stick is lost before the second visit: the same keys again on another one, with the same mnemonic.
#[test]
fn a_lost_keystore_stick() {
    let (host, key) = begin("lost-stick");
    first_visit(&host, "2", "");
    work(&host, &key, 1);
    host.lose_ks();
    let text = go9(&host, &["l", "n", ""]);
    assert!(text.contains("Start again with the same mnemonic") && text.contains("start a new machine"), "{text}");
    let second = new_machine(&host);
    // The first one is gone for good. sdx is another stick now.
    std::fs::remove_dir_all(host.ks()).unwrap();
    *host.luks.lock().unwrap() = None;
    let plug = plug(&host);
    let input = ["l", "n", "", "x", PW, PW, "12", MNEMONIC, "", "", &plug, "ERASE", LUKS, LUKS, ""];
    let text = go9(&host, &input);
    assert!(!text.contains("[n] new mnemonic") && text.contains("Validators       2 (index 0-1)"), "{text}");
    assert!(tee_dir(&host).get(&store::record(0), 1 << 20).unwrap().is_none(), "the old key is of no use");
    work(&host, &second, 9);
    go9(&host, &[LUKS, PW, "", ""]);
    complete(&host, &[0, 1]);
    done_with(host);
}

/// The keys of the lost stick have signed: no second set with an empty list of used leaves.
#[test]
fn a_lost_keystore_stick_whose_keys_have_signed() {
    let (host, key) = begin("lost-signed");
    first_visit(&host, "1", "");
    work(&host, &key, 9);
    new_machine(&host);
    host.lose_ks();
    let text = go9(&host, &["l", "y", "", "p"]);
    assert!(text.contains("The list of the leaves that the keys have used is lost with the stick."), "{text}");
    assert!(text.contains("Do not make these keys again.") && text.contains("pick 8"), "{text}");
    assert!(!text.contains("GENUINE") && !text.contains("Start again with"), "{text}");
    done_with(host);
}

/// Files that can have used leaves are named, as in menu 2. One that cannot be read needs a yes.
#[test]
fn an_export_that_cannot_be_read_is_named() {
    let (host, key) = begin("unread");
    let public = host.public_dir();
    std::fs::write(public.join("export.json"), "{\"metadata\": {").unwrap();
    let text = go9(&host, &["x", "n", "p"]);
    assert!(text.contains("NOT READ     export.json: it is not complete JSON"), "{text}");
    assert!(!text.contains("made post-quantum keys before"), "{text}");
    // A new mnemonic has no earlier leaves.
    assert!(!go9(&host, &["n", "m", "", "p"]).contains("NOT READ"));
    let plug = plug(&host);
    let mut input = vec!["x", "y", "n", "", "0", "1"];
    input.extend(typed("1"));
    input.extend([PW, PW, "12", MNEMONIC, "", "", &plug, "ERASE", LUKS, LUKS, ""]);
    go9(&host, &input);
    assert!(State::load(&host.ks()).unwrap().unwrap().had_exports);
    work(&host, &key, 9);
    let text = go9(&host, &[LUKS, PW, "", ""]);
    let last = text.split("==== done").last().unwrap();
    assert!(last.contains("NOT READ     export.json"), "{text}");
    done_with(host);
    // Other files are named too, and need no yes.
    let (host, _) = begin("not-used");
    std::fs::write(host.public_dir().join("letter.doc"), "x").unwrap();
    assert!(go9(&host, &["x", "", "m", "", "p"]).contains("Not used     letter.doc"));
    done_with(host);
}

/// Old or changed files on the PUBLIC stick do not lock out the right KEYSTORE stick.
#[test]
fn files_of_another_run_do_not_refuse_the_keystore_stick() {
    let (host, key) = begin("stale");
    first_visit(&host, "2", "");
    work(&host, &key, 9);
    let stick = tee_dir(&host);
    let good = tree(&stick.0);
    // The sealed file of an older run beside the new note.
    let (_, job) = pqkeygen_tee::seal::header(&good[store::SEALED]).unwrap();
    let old = String::from_utf8(good[store::SEALED].clone()).unwrap().replace(&job.time.to_string(), "1798000000");
    stick.put(store::SEALED, old.as_bytes()).unwrap();
    let text = go9(&host, &[LUKS, "", "m", "", "p"]);
    assert!(text.contains("WARNING: the two sticks do not name the same run."), "{text}");
    let before = tree(&host.ks());
    let text = go9(&host, &[LUKS, "yes", PW, "", ""]);
    assert!(text.contains("DONE: 2 validator keys on hoodi (2 finished"), "{text}");
    complete(&host, &[0, 1]);
    // No sealed file, and a note with another time.
    put_tree(&host.ks(), &before);
    std::fs::remove_dir_all(host.public_dir()).unwrap();
    host.used_public(Fs::Fat32);
    for (n, b) in good.iter().filter(|(n, _)| *n != store::SEALED) {
        stick.put(n, b).unwrap();
    }
    let mut h = Hints::read(&stick);
    h.keystore.as_mut().unwrap().made = 5;
    h.wait_until = Some(1);
    h.write(&stick).unwrap();
    go9(&host, &[LUKS, "yes", PW, "", ""]);
    complete(&host, &[0, 1]);
    done_with(host);
}

/// The lost KEYSTORE stick turns up after a second start. The keys of the second run stay on the PUBLIC stick.
#[test]
fn an_older_keystore_stick_is_refused() {
    let (host, key) = begin("older");
    first_visit(&host, "2", "");
    work(&host, &key, 9);
    let stick = tee_dir(&host);
    let sealed = String::from_utf8(stick.get(store::SEALED, 1 << 20).unwrap().unwrap()).unwrap();
    let (_, job) = pqkeygen_tee::seal::header(sealed.as_bytes()).unwrap();
    // The second run began an hour later. Its machine is lost too, so there is a new ticket.
    let later = sealed.replace(&job.time.to_string(), &(job.time + 3600).to_string());
    stick.put(store::SEALED, later.as_bytes()).unwrap();
    new_machine(&host);
    let (public, ks) = (tree(&host.public_dir()), tree(&host.ks()));
    let text = go9(&host, &[LUKS, "", "m", "", "p"]);
    assert!(text.contains("This KEYSTORE stick is older than the run on the PUBLIC stick."), "{text}");
    assert!(!text.contains("Keystore password") && !text.contains("Type yes"), "{text}");
    assert!(tree(&host.public_dir()) == public && tree(&host.ks()) == ks, "nothing was changed");
    done_with(host);
}

/// Another run on the PUBLIC stick has a key of this run. It leaves the run, as in a normal one.
#[test]
fn a_key_that_another_run_has_made() {
    let (host, key) = begin("second-copy");
    first_visit(&host, "2", "");
    work(&host, &key, 9);
    let normal = Fake::new("tee-second-copy-normal");
    create_from_mnemonic(&normal);
    let mut m = read_manifest(&normal.folder()).unwrap();
    m.keys.truncate(1);
    let other = host.public_dir().join("pqkeygen-hoodi-7");
    std::fs::create_dir_all(other.join(KEYS_DIR)).unwrap();
    std::fs::write(other.join(MANIFEST), m.to_json()).unwrap();
    let text = go9(&host, &[LUKS, PW, "", "p"]);
    assert!(text.contains("already made the keys with index 0") && text.contains(WITHOUT_USED_9), "{text}");
    assert!(!text.contains("ick 5"), "{text}");
    assert_eq!(State::load(&host.ks()).unwrap().unwrap().accounts, [1]);
    let text = go9(&host, &[LUKS, PW, "", ""]);
    assert!(text.contains("DONE: 1 validator keys"), "{text}");
    complete(&host, &[1]);
    // At the first visit the station refuses the index before it writes. The height of the other key does not count.
    let (host2, _) = begin("second-copy-first");
    std::fs::create_dir_all(host2.public_dir().join("pqkeygen-hoodi-7").join(KEYS_DIR)).unwrap();
    for of_17 in [false, true] {
        if of_17 {
            with_height_17(&mut m.keys[0]);
        }
        std::fs::write(host2.public_dir().join("pqkeygen-hoodi-7").join(MANIFEST), m.to_json()).unwrap();
        let mut input = vec!["x", "n", "", "0", "2"];
        input.extend(typed("2"));
        input.extend([PW, PW, "12", MNEMONIC, "", "", "", "p"]);
        assert!(go9(&host2, &input).contains("already made the keys with index 0"), "height 17: {of_17}");
        assert!(host2.luks.lock().unwrap().is_none(), "nothing was erased");
    }
    [host, host2, normal].into_iter().for_each(done_with);
}

/// Makes `k` the key of height 17 of the same seed.
fn with_height_17(k: &mut KeyEntry) {
    let seed = derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let p = output::public_param(&seed[..], &k.key_path().unwrap(), 17).unwrap();
    k.b = 17;
    k.pubkey.replace_range(..40, &pqkeygen_core::hex::encode(&p));
}

/// One index has keys of one height, also if a rented machine makes one of them.
#[test]
fn a_key_of_another_height() {
    // A folder with such a key comes onto the PUBLIC stick between the two visits, before and after the key is finished.
    let (host, key) = begin("height");
    first_visit(&host, "3", "");
    let normal = Fake::new("tee-height-normal");
    create_from_mnemonic(&normal);
    let mut m = read_manifest(&normal.folder()).unwrap();
    m.keys.truncate(1);
    with_height_17(&mut m.keys[0]);
    let other = host.public_dir().join("pqkeygen-hoodi-7");
    let put = |m: &Manifest| {
        std::fs::create_dir_all(other.join(KEYS_DIR)).unwrap();
        std::fs::write(other.join(MANIFEST), m.to_json()).unwrap();
    };
    put(&m);
    work(&host, &key, 9);
    let text = go9(&host, &[LUKS, PW, "", "p"]);
    assert!(text.contains("already made the keys with index 0") && text.contains(WITHOUT_USED_9), "{text}");
    assert_eq!(State::load(&host.ks()).unwrap().unwrap().accounts, [1, 2]);
    assert!(read_manifest(&host.ks()).unwrap().keys.is_empty(), "no second key was stored");
    // Key 1 gets finished, and key 2 waits for good files.
    std::fs::remove_dir_all(&other).unwrap();
    let stick = tee_dir(&host);
    stick.put(&store::vrf(2), b"bad").unwrap();
    assert!(go9(&host, &[LUKS, PW, ""]).contains("1 of 2 keys are finished and good."));
    let mut m = read_manifest(&host.ks()).unwrap();
    with_height_17(&mut m.keys[0]);
    put(&m);
    redate(&other.join(MANIFEST), 7);
    let text = go9(&host, &[LUKS, PW, "", "", "p"]);
    assert!(text.contains("  with height 17 in place of 16: one index must not have keys of two heights"), "{text}");
    assert!(text.contains("it is not known which copy of index 1 is the first") && !text.contains("type COPY. It"));
    [host, normal].into_iter().for_each(done_with);

    // The export of a signer, at the first visit.
    let (host, _) = begin("height-export");
    let seed = derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let p = output::public_param(&seed[..], &Path::validator(560048, 1).unwrap(), 17).unwrap();
    let mut e = protection::Interchange::new(network::by_chain_id(560048).unwrap().genesis_validators_root);
    e.record(&[&p[..], &[7; 20]].concat().try_into().unwrap(), 5);
    std::fs::write(host.public_dir().join("signer.json"), e.to_json()).unwrap();
    let mut input = vec!["x", "", "n", "", "0", "2"];
    input.extend(typed("2"));
    input.extend([PW, PW, "12", MNEMONIC, "", "", "", "p"]);
    let text = go9(&host, &input);
    assert!(text.contains("signer.json already has a key of height 17 for this index"), "{text}");
    assert!(host.luks.lock().unwrap().is_none(), "nothing was erased");
    done_with(host);

    // The same keys again after a lost KEYSTORE stick. The lost run may have them with its height already.
    let (host, key) = begin("height-lost");
    first_visit(&host, "2", "");
    work(&host, &key, 1);
    new_machine(&host);
    host.lose_ks();
    let text =
        go9(&host, &["l", "n", "", "e", "", "1", "4", "", "17", "x", "e", "", "2", "4", "", "17", "x", "m", "", "p"]);
    assert!(text.contains("The run with the lost stick has keys of height 16 for index 1."), "{text}");
    assert!(text.contains("Take height 16, or other indices."), "{text}");
    let after = text.rsplit("The run with the lost stick has keys").next().unwrap();
    assert!(after.contains("==== passwords"), "other indices are free: {text}");
    done_with(host);
}

/// A key that is finished here and that an older run has too. The note about it goes to the PUBLIC stick when 9 is through.
#[test]
fn a_finished_key_is_a_second_copy() {
    let (host, key) = begin("noted");
    first_visit(&host, "2", "");
    work(&host, &key, 1);
    assert!(go9(&host, &[LUKS, PW, ""]).contains("1 of 2 keys are finished and good."));
    let normal = Fake::new("tee-noted-normal");
    create_from_mnemonic(&normal);
    let other = host.public_dir().join("pqkeygen-hoodi-7");
    std::fs::create_dir_all(other.join(KEYS_DIR)).unwrap();
    let mut m = read_manifest(&normal.folder()).unwrap();
    m.keys.truncate(1);
    let dated = |time: u64| {
        std::fs::write(other.join(MANIFEST), m.to_json()).unwrap();
        redate(&other.join(MANIFEST), time);
    };
    dated(7);
    // Without an answer the key stays as it is. The way on for the first copy: that folder goes.
    let away = host.root.join("away");
    for answer in ["n", "m"] {
        let text = go9(&host, &[LUKS, PW, answer, "", "p"]);
        assert!(text.contains(MADE_TWICE_9), "{text}");
        assert_eq!(
            text.contains("STOPPED: it is not known which copy of index 0 is the first"),
            answer == "n",
            "{text}"
        );
        assert_eq!(read_manifest(&host.ks()).unwrap().second_copies().count(), 0);
    }
    std::fs::rename(&other, &away).unwrap();
    assert!(go9(&host, &[LUKS, PW, ""]).contains("1 of 2 keys are finished and good."));
    std::fs::rename(&away, &other).unwrap();
    // A later date brings no question.
    dated(4_000_000_000);
    let text = go9(&host, &[LUKS, PW, "", "", "p"]);
    assert!(text.contains("The dates do not show") && text.contains(MADE_TWICE_9), "{text}");
    // More copies than rows for them.
    for n in 10..20 {
        let more = host.public_dir().join(format!("pqkeygen-hoodi-{n}"));
        std::fs::create_dir_all(more.join(KEYS_DIR)).unwrap();
        std::fs::copy(other.join(MANIFEST), more.join(MANIFEST)).unwrap();
    }
    let text = go9(&host, &[LUKS, PW, "", "", "p"]);
    assert!(text.contains("  and 4 more, 0 with a registration"), "{text}");
    // An earlier one does. After COPY the same two sticks go on.
    dated(7);
    let text = go9(&host, &[LUKS, PW, "copy", "", "p"]);
    assert!(text.contains("UTC\n  in pqkeygen-hoodi-7: 1970"), "the oldest one is not left out: {text}");
    assert!(text.contains("Its PUBLIC stick gets the note when 9 has finished."), "{text}");
    assert!(text.contains(WITHOUT_USED_9) && !text.contains("when 5") && !text.contains("ick 5"), "{text}");
    assert!(read_manifest(&host.ks()).unwrap().keys[0].second_copy_of.is_some());
    assert!(go9(&host, &[LUKS, PW, ""]).contains("1 of 2 keys are finished and good."));
    [host, normal].into_iter().for_each(done_with);
}

/// A folder of an older pqkeygen on the PUBLIC stick stops nothing. One with files of both versions stops each visit, the
/// first one before the KEYSTORE stick is erased.
#[test]
fn a_folder_of_an_older_version_on_the_stick() {
    let (host, key) = begin("older");
    let older = |h: &Fake| {
        let d = h.public_dir().join("pqkeygen-hoodi-7");
        std::fs::create_dir_all(d.join("pq_registrations")).unwrap();
        std::fs::write(d.join(MANIFEST), r#"{ "manifest_version": 3, "tool": "pqkeygen", "keys": [] }"#).unwrap();
        d.join("pq_registrations/pq_registration_data-5.json")
    };
    let other = older(&host);
    first_visit(&host, "1", "");
    work(&host, &key, 9);
    std::fs::write(&other, "{").unwrap();
    let text = go9(&host, &[LUKS, PW, "", "p"]);
    assert!(text.contains(MIXED) && text.contains("repair it. Pick\n9 only after that"), "{text}");
    std::fs::remove_file(&other).unwrap();
    let text = go9(&host, &[LUKS, PW, "", ""]);
    assert!(text.contains("DONE: 1 validator keys"), "{text}");
    complete(&host, &[0]);

    let (host2, _) = begin("older-first");
    std::fs::write(older(&host2), "{").unwrap();
    let mut input = vec!["x", "n", "", "0", "1"];
    input.extend(typed("1"));
    input.extend([PW, PW, "12", MNEMONIC, "", "", "", "p"]);
    let text = go9(&host2, &input);
    assert!(text.contains(MIXED) && !text.contains("ALL DATA ON"), "{text}");
    [host, host2].into_iter().for_each(done_with);
}

#[test]
fn keys_that_a_rented_machine_does_not_make() {
    let (host, _) = begin("not-made");
    // More than fit into 3 days.
    let text = go9(&host, &["n", "", "", "301", "", "", "", "", "", "", "300", "m", "", "p"]);
    assert!(
        text.contains("301 keys are too many for one machine.") && text.contains("Take 300 keys or fewer."),
        "{text}"
    );
    let list = |n: u32| {
        let data: Vec<_> = (0..n)
            .map(|i| {
                serde_json::json!({
            "pubkey": format!("0x8a{}{i:08x}", "00".repeat(43)), "index": i })
            })
            .collect();
        serde_json::json!({ "role": "validator", "chain_id": 560048, "data": data }).to_string()
    };
    std::fs::write(host.public_dir().join("validators.json"), list(301)).unwrap();
    assert!(go9(&host, &["n", "m", "", "p"]).contains("Take 300 keys or fewer."));
    std::fs::write(host.public_dir().join("validators.json"), list(150)).unwrap();
    let text = go9(&host, &["d", "", "m", "", "p"]);
    assert!(text.contains("150 (index 0-149)") && text.contains("Building time    about 34 hours"), "{text}");
    // Mainnet.
    let main = list(2).replace("560048", "1");
    std::fs::write(host.public_dir().join("validators.json"), main).unwrap();
    let text = go9(&host, &["", "p"]);
    assert!(text.contains("are for mainnet") && !text.contains("GENUINE"), "{text}");
    done_with(host);
}

#[test]
fn m_goes_to_the_menu_at_every_question_of_menu_9() {
    let hosts = |at: usize| begin(&format!("menu-{at}")).0;
    let plug_at = |h: &Fake| plug(h);
    let mut input = vec!["", "9", "x", "n", "", "0", "1"];
    input.extend(typed("1"));
    input.extend([PW, PW, "12", MNEMONIC, "", "", "PLUG", "ERASE", LUKS, LUKS]);
    let passphrase = input.len() - 5;
    for at in (2..input.len()).filter(|at| *at != passphrase) {
        let host = hosts(at);
        let plug = plug_at(&host);
        let mut with_m: Vec<&str> = input[..at].iter().map(|i| if *i == "PLUG" { plug.as_str() } else { i }).collect();
        with_m.extend(["m", "", "p"]);
        let public = tree(&host.public_dir());
        let text = go_at(&host, 60, &with_m);
        assert!(text.contains("The USB disks are closed.") && !text.contains("STOPPED"), "answer {at}: {text}");
        assert!(tree(&host.public_dir()) == public && !host.ks().join(vault::NAME).exists(), "answer {at}");
        done_with(host);
    }
}

/// Runs only inside [`killed`]: the input is in PQKEYGEN_STATION_INPUT, by lines.
#[test]
#[ignore = "needs the directories of the tests with a kill"]
fn tee_child() {
    let host = Fake::at(PathBuf::from(std::env::var("PQKEYGEN_STATION_ROOT").unwrap()));
    let input = std::env::var("PQKEYGEN_STATION_INPUT").unwrap();
    // The authority of the parent is another one, so the first visit needs a ticket of this one.
    if !host.ks().exists() {
        new_machine(&host);
    }
    go9(&host, &input.split('\n').collect::<Vec<_>>());
}

fn killed(host: &Fake, step: &str, input: &[&str]) {
    use std::os::unix::process::ExitStatusExt;
    let o = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "station::tests::tee::tee_child"])
        .env("PQKEYGEN_STATION_ROOT", &host.root)
        .env("PQKEYGEN_STATION_INPUT", input.join("\n"))
        .env("PQKEYGEN_ALLOW_TEST_SEEDS", "1")
        .env("PQKEYGEN_KILL_AT", step)
        .output()
        .unwrap();
    assert_eq!(o.status.signal(), Some(libc::SIGKILL), "{step}: {}", String::from_utf8_lossy(&o.stdout));
}

/// Power cuts while the first visit writes. As soon as the secrets are on the KEYSTORE stick, two passwords are enough.
#[test]
fn kills_in_the_first_visit() {
    for (step, more) in [
        ("tee run recorded", None),
        ("tee secrets kept", Some(vec!["y", LUKS, PW, ""])),
        ("tee stick noted", Some(vec![LUKS, PW, ""])),
        ("tee secrets sent", Some(vec![LUKS, PW, ""])),
    ] {
        let (host, _) = begin(&format!("kill-1-{}", step.replace(' ', "-")));
        let plug = plug(&host);
        let mut input = vec!["x", "n", "", "0", "2"];
        input.extend(typed("2"));
        input.extend([PW, PW, "12", MNEMONIC, "", "", &plug, "ERASE", LUKS, LUKS, ""]);
        killed(&host, step, &input);
        // The machine of after the power cut.
        let host = Fake::at(host.root.clone());
        let key = new_machine(&host);
        let Some(more) = more else {
            // Nothing is locked for a machine, and the stick says so.
            let text = go9(&host, &["y", LUKS, "", "p"]);
            assert!(text.contains("has no secrets for a rented machine. Take another stick"), "{text}");
            done_with(host);
            continue;
        };
        let text = go9(&host, &more);
        assert!(
            text.contains("The secrets of 2 keys are on the PUBLIC stick") && !text.contains("Word "),
            "{step}: {text}"
        );
        work(&host, &key, 9);
        go9(&host, &[LUKS, PW, "", ""]);
        complete(&host, &[0, 1]);
        done_with(host);
    }
}

/// Power cuts at every step of the second visit. 9 goes on each time, and the result is that of a run without a cut.
#[test]
fn kills_in_the_second_visit() {
    let (host, key) = begin("kills");
    first_visit(&host, "2", "");
    work(&host, &key, 9);
    let (ks, public) = (tree(&host.ks()), tree(&host.public_dir()));
    let steps = [
        "note",
        "keystore",
        "manifest renamed",
        "tee key stored",
        "tee cache moved",
        "tee record deleted",
        "tee run finished",
        "tee secrets deleted",
    ];
    for step in steps {
        put_tree(&host.ks(), &ks);
        put_tree(&host.public_dir(), &public);
        killed(&host, step, &[LUKS, PW, "", ""]);
        let text = go9(&host, &[LUKS, PW, "", ""]);
        assert!(text.contains("DONE: 2 validator keys on hoodi"), "{step}: {text}");
        complete(&host, &[0, 1]);
    }
    done_with(host);
}

/// A cut in the first visit after the secrets are on the KEYSTORE stick: 9 locks them for the machine, with the passwords.
#[test]
fn cuts_in_the_first_visit() {
    let (host, key) = begin("cut-first");
    first_visit(&host, "2", "");
    let stick = tee_dir(&host);
    // The note is on the PUBLIC stick, and the sealed file is not.
    stick.0.join(store::SEALED).metadata().unwrap();
    std::fs::remove_file(stick.0.join(store::SEALED)).unwrap();
    let text = go9(&host, &[LUKS, PW, ""]);
    assert!(text.contains("The secrets of 2 keys are on the PUBLIC stick"), "{text}");
    // Neither is there: the KEYSTORE stick is in, and the station asks about it.
    std::fs::remove_file(stick.0.join(store::SEALED)).unwrap();
    std::fs::remove_file(stick.0.join(store::HINTS)).unwrap();
    let text = go9(&host, &["y", LUKS, PW, ""]);
    assert!(text.contains("A KEYSTORE stick is in.") && !text.contains("GENUINE"), "{text}");
    work(&host, &key, 9);
    go9(&host, &[LUKS, PW, "", ""]);
    complete(&host, &[0, 1]);
    done_with(host);
}

/// A stick that is pulled while the station checks the keys. 9 goes on.
#[test]
fn a_pulled_stick_stops_and_goes_on() {
    let (host, key) = begin("pulled");
    first_visit(&host, "2", "");
    work(&host, &key, 9);
    std::fs::write(host.root.join("pulled"), "sdy").unwrap();
    let text = go9(&host, &[LUKS, PW, "", "p"]);
    assert!(text.contains("STOPPED: the PUBLIC stick is gone") && text.contains("Then pick 9 in the menu."), "{text}");
    assert!(Hints::read(&tee_dir(&host)).damaged.is_empty(), "a stick that is out is not damaged");
    std::fs::remove_file(host.root.join("pulled")).unwrap();
    go9(&host, &[LUKS, PW, "", ""]);
    complete(&host, &[0, 1]);
    done_with(host);
}
