//! End to end through the binary. TEST MNEMONIC ONLY.
//!
//! PQKEYGEN_E2E_BACKENDS (default "cpu") lists the backends to run end to end, e.g. "cpu,cuda,vulkan:1"; build with
//! the matching features. PQKEYGEN_BIN runs the tests against another pqkeygen binary (one from container/build.sh).

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use lean_vrf::VrfKey;
use lean_xmss::LeanXmssExpandedSecretKey;
use pqkeygen_core::cache;
use pqkeygen_core::derive::{self, KeySeeds, Path as KeyPath, Role};
use pqkeygen_core::hex;
use pqkeygen_core::keystore::Keystore;
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry};
use pqkeygen_core::signer::SigningKey;

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// The binary under test: this build's, or PQKEYGEN_BIN (e.g. one built by container/build.sh).
fn bin() -> String {
    std::env::var("PQKEYGEN_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_pqkeygen").into())
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqkeygen-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A mnemonic file (mode 0600) and a passphrase file in `dir`.
fn secrets(dir: &Path) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let m = dir.join("mnemonic.txt");
    let p = dir.join("passphrase.txt");
    std::fs::write(&m, format!("{MNEMONIC}\n")).unwrap();
    std::fs::write(&p, "TREZOR\n").unwrap();
    for f in [&m, &p] {
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    (m, p)
}

/// A non-interactive generate run that accepts building with a single pass (the cpu backend's default).
fn generate(dir: &Path, backend: &str, b: u32, accounts: &str, extra: &[&str]) -> Command {
    let mut c = generate_bare(dir, backend, b, accounts, extra);
    c.arg("--i-accept-single-pass");
    c
}

/// [`generate`] without `--i-accept-single-pass`.
fn generate_bare(dir: &Path, backend: &str, b: u32, accounts: &str, extra: &[&str]) -> Command {
    let (m, p) = secrets(dir);
    let mut c = Command::new(bin());
    c.args(["generate", "--network", "hoodi", "--validators", accounts, "--b", &b.to_string(), "--pruned"])
        .args(["--backend", backend, "--no-keystore", "--allow-network", "--mnemonic-file"])
        .arg(&m)
        .arg("--passphrase-file")
        .arg(&p)
        .arg("--out")
        .arg(dir.join("out"))
        .arg("--checkpoint-dir")
        .arg(dir.join("ckpt"))
        .args(extra)
        .stdin(Stdio::null());
    c
}

fn run(mut c: Command) -> Output {
    let out = c.output().unwrap();
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// What the test expects for account `a` at `b`, straight from leanVM over the ERC-8517 seeds.
fn expected(b: u32, account: u32) -> (String, String, Vec<u8>, Vec<u8>) {
    expected_from(&derive::mnemonic_to_seed(MNEMONIC, "TREZOR").unwrap()[..], b, account)
}

/// [`expected`] for another BIP-39 seed.
fn expected_from(seed: &[u8], b: u32, account: u32) -> (String, String, Vec<u8>, Vec<u8>) {
    let path = KeyPath::validator(560048, account).unwrap();
    let seeds = KeySeeds::from_account_seed(&derive::account_seed(seed, &path).unwrap());
    let sk = LeanXmssExpandedSecretKey::pruned(&seeds.xmss, b).unwrap();
    let vrf = VrfKey::pruned(*seeds.vrf, 0..=((1u64 << b) - 1) as u32).unwrap();
    let pk = sk.public_key();
    let xmss = SigningKey::from_leanvm_cache(&seeds.xmss, &pk, &sk.cache_to_bytes()).unwrap().cache_file();
    let vrf_file = cache::vrf_file(b, &vrf.cache_to_bytes());
    (hex::encode(&pk.to_bytes()), hex::encode(&vrf.root()), xmss, vrf_file)
}

/// The key's entry in the manifest of `out`, if it is finished.
fn done(out: &Path, path: &KeyPath) -> Option<KeyEntry> {
    output::done(out, path).unwrap()
}

fn check_account(out: &Path, b: u32, account: u32) -> KeyEntry {
    let path = KeyPath::validator(560048, account).unwrap();
    let m = done(out, &path).expect("in the manifest");
    let (pk, vrf_root, xcache, vcache) = expected(b, account);
    assert_eq!(m.pubkey, pk, "account {account} pubkey");
    assert_eq!(m.vrf_root, vrf_root, "account {account} vrf root");
    assert!(m.pruned && m.b == b);
    assert_eq!(std::fs::read(out.join(KEYS_DIR).join(&m.names().caches()[0])).unwrap(), xcache);
    assert_eq!(std::fs::read(out.join(KEYS_DIR).join(&m.names().caches()[1])).unwrap(), vcache);
    m
}

fn backends() -> Vec<String> {
    std::env::var("PQKEYGEN_E2E_BACKENDS").unwrap_or_else(|_| "cpu".into()).split(',').map(str::to_string).collect()
}

#[test]
fn end_to_end_b16_and_b20() {
    for backend in backends() {
        for (b, accounts) in [(16u32, "0..2"), (20, "5")] {
            let dir = tmp(&format!("e2e-{}-{b}", backend.replace(':', "_")));
            let t = Instant::now();
            let out = run(generate(&dir, &backend, b, accounts, &[]));
            assert!(out.status.success(), "{backend} b={b}");
            eprintln!("TIME backend={backend} b={b} accounts={accounts}: {:.2} s", t.elapsed().as_secs_f64());
            let list: Vec<u32> = if accounts == "0..2" { vec![0, 1] } else { vec![5] };
            for a in list {
                let m = check_account(&dir.join("out"), b, a);
                assert!(m.backend.starts_with(backend.split(':').next().unwrap()), "{}", m.backend);
                assert!(m.pruned && m.keystore.is_none());
                assert_eq!(m.vrf_choice, "auto");
                assert_eq!(m.mnemonic_language, "english");
                let ps = &m.passes;
                assert_eq!(ps.chosen_by, "default");
                if backend == "cpu" {
                    assert_eq!(ps.passes, 1, "the cpu backend: one pass by default");
                }
                if backend.starts_with("metal") {
                    // An Apple GPU is an integrated GPU, so two passes; --vrf auto keeps the VRF on the CPU,
                    // where it runs while the GPU builds leanXMSS.
                    assert_eq!(ps.passes, 2, "metal: two passes by default");
                    assert_eq!(m.vrf_backend, "cpu", "metal: --vrf auto picks the CPU");
                }
                if ps.passes >= 2 {
                    assert_eq!(ps.xmss_nodes_compared, 1 << (b - 10), "every leanXMSS node compared");
                    assert!(ps.mismatches.is_empty(), "{:?}", ps.mismatches);
                }
                eprintln!("PASSES backend={backend} b={b} account={a}: {} {:?}", ps.passes, m.report);
            }
            assert!(!dir.join("ckpt").join("560048-0-5").exists(), "checkpoints removed after success");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// A trial key has a keystore as a full key has, with its height. The run and the file say what the key is for.
#[test]
fn a_trial_key_gets_a_keystore() {
    let dir = tmp("trial-keystore");
    let pw = dir.join("pw.txt");
    std::fs::copy(secrets(&dir).0, &pw).unwrap(); // mode 0600
    std::fs::write(&pw, "a public test password\n").unwrap();
    let extra = ["--kdf", "pbkdf2", "--keystore-password-file", pw.to_str().unwrap()];
    let command = |b: u32, network: &str| {
        let c = generate(&dir, "cpu", b, "0", &extra);
        let args = c.get_args().filter(|a| *a != "--no-keystore").map(|a| match a.to_str() {
            Some("hoodi") => network.into(),
            _ => a.to_owned(),
        });
        let mut new = Command::new(bin());
        new.args(args).stdin(Stdio::null());
        new
    };
    // Never on mainnet, also without a keystore. Nothing is built or written.
    for extra in [&["--i-accept-mainnet"][..], &["--i-accept-mainnet", "--no-keystore"]] {
        let mut c = command(16, "mainnet");
        c.args(extra);
        let o = run(c);
        let text = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && text.contains("never for mainnet (chain id 1)"), "{text}");
        assert!(!text.contains("building b=") && !dir.join("out").exists(), "{text}");
    }

    let o = run(command(16, "hoodi"));
    let text = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success() && text.contains("TRIAL KEYS of height 16, for development networks only"), "{text}");
    let m = check_account(&dir.join("out"), 16, 0);
    let file = dir.join("out").join(KEYS_DIR).join(m.keystore.as_ref().unwrap());
    let json = std::fs::read_to_string(file).unwrap();
    let ks = Keystore::from_json(&json).unwrap();
    assert!(m.has_heights_of(&ks) && ks.heights() == (16, Some(16)), "{json}");
    assert!(ks.description.ends_with("trial key of height 16, for development networks only"), "{json}");
    let seeds = ks.seeds("a public test password", 560048, Role::Validator).unwrap();
    let [pk, root] = [&m.pubkey, &m.vrf_root].map(|h| hex::decode_array(h).unwrap());
    output::load_key(&dir.join("out"), &m, &seeds, &pk, &root).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn finished_validators_are_skipped() {
    let dir = tmp("skip");
    assert!(run(generate(&dir, "cpu", 16, "0", &[])).status.success());
    let again = run(generate(&dir, "cpu", 16, "0..=1", &[]));
    assert!(again.status.success());
    let log = String::from_utf8_lossy(&again.stderr);
    assert!(log.contains("m/5326/3600/560048/0/0/0: done already"), "{log}");
    check_account(&dir.join("out"), 16, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

fn units(dir: &Path) -> Vec<PathBuf> {
    let d = dir.join("ckpt").join("560048-0-0").join("xmss-0-1048575");
    std::fs::read_dir(d)
        .map(|r| {
            r.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "ckpt")).collect()
        })
        .unwrap_or_default()
}

#[test]
fn resume_after_sigkill_and_refuse_tampered_unit() {
    let dir = tmp("kill");
    let key = dir.join("ckpt.key");
    let extra = ["--threads", "1", "--checkpoint-key-file", key.to_str().unwrap()];
    let mut child = generate(&dir, "cpu", 20, "0", &extra).stderr(Stdio::null()).spawn().unwrap();
    let t = Instant::now();
    while units(&dir).is_empty() {
        assert!(t.elapsed() < Duration::from_secs(120), "no unit written");
        assert!(child.try_wait().unwrap().is_none(), "finished before the kill");
        std::thread::sleep(Duration::from_millis(100));
    }
    child.kill().unwrap(); // SIGKILL
    child.wait().unwrap();
    let written = units(&dir);
    assert!(!written.is_empty() && written.len() < 4, "{} units", written.len());
    assert!(done(&dir.join("out"), &KeyPath::validator(560048, 0).unwrap()).is_none());

    // Tamper with one written unit: the resumed run must refuse it and rebuild it.
    let mut bytes = std::fs::read(&written[0]).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 0x01;
    std::fs::write(&written[0], &bytes).unwrap();

    let out = run(generate(&dir, "cpu", 20, "0", &extra));
    assert!(out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains("rejected checkpoint"), "{log}");
    assert!(log.contains(&format!("{} of 4 units reused", written.len() - 1)), "{log}");
    let m = check_account(&dir.join("out"), 20, 0);
    assert_eq!(m.report.xmss_units_rejected, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refuses_unsafe_invocations() {
    let dir = tmp("refuse");
    // No mnemonic file and stdin is not a terminal.
    let out = run({
        let mut c = Command::new(bin());
        c.args(["generate", "--network", "mainnet", "--validators", "0", "--out"])
            .arg(dir.join("o"))
            .stdin(Stdio::null());
        c
    });
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a terminal"));
    // Mainnet needs a yes, or the flag.
    let (m, p) = secrets(&dir);
    let mainnet = |flag: &[&str]| {
        let mut c = Command::new(bin());
        c.args(["generate", "--network", "mainnet", "--validators", "0", "--mnemonic-file"]).arg(&m);
        c.arg("--passphrase-file").arg(&p).args(["--backend", "none", "--out"]).arg(dir.join("o")).args(flag);
        c.stdin(Stdio::null());
        String::from_utf8_lossy(&run(c).stderr).into_owned()
    };
    assert!(mainnet(&[]).contains("Pass --i-accept-mainnet"));
    let text = mainnet(&["--i-accept-mainnet"]);
    assert!(text.contains("not for mainnet") && !text.contains("Pass --i-accept-mainnet"), "{text}");
    assert!(!dir.join("o").exists());
    // A secret as a flag does not exist.
    let out = run({
        let mut c = Command::new(bin());
        c.args(["generate", "--mnemonic", MNEMONIC]).stdin(Stdio::null());
        c
    });
    assert!(!out.status.success());
    // b < 32 needs --pruned.
    let (m, p) = secrets(&dir);
    let out = run({
        let mut c = Command::new(bin());
        c.args([
            "generate",
            "--network",
            "mainnet",
            "--validators",
            "0",
            "--b",
            "16",
            "--no-keystore",
            "--mnemonic-file",
        ])
        .arg(&m)
        .arg("--passphrase-file")
        .arg(&p)
        .arg("--out")
        .arg(dir.join("o"))
        .stdin(Stdio::null());
        c
    });
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--pruned"));
    // ERC-8570 needs more than 2^15 leaves.
    let out = run(generate(&dir, "cpu", 15, "0", &[]));
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--b must be 16 to 32"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn list_backends_names_all_six() {
    let out = run({
        let mut c = Command::new(bin());
        c.arg("list-backends");
        c
    });
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for name in ["cpu", "cuda", "vulkan", "hip", "sycl", "metal"] {
        assert!(text.lines().any(|l| l.starts_with(name)), "{name} missing:\n{text}");
    }
}

/// Interfaces other than loopback that are up, read the way the tool reads them.
fn net_up() -> bool {
    std::fs::read_dir("/sys/class/net").map_or(true, |d| {
        d.filter_map(|e| e.ok()).any(|e| {
            let state = std::fs::read_to_string(e.path().join("operstate")).unwrap_or_default();
            let flags = std::fs::read_to_string(e.path().join("flags")).unwrap_or_default();
            let flag_up = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).is_ok_and(|f| f & 1 == 1);
            e.file_name() != "lo" && (state.trim() == "up" || (state.trim() == "unknown" && flag_up))
        })
    })
}

#[test]
fn refuses_to_run_online_by_default() {
    let dir = tmp("online");
    let (m, p) = secrets(&dir);
    let mut c = Command::new(bin());
    c.args(["generate", "--network", "hoodi", "--validators", "0", "--b", "16", "--pruned", "--no-keystore"])
        .arg("--i-accept-single-pass")
        .arg("--mnemonic-file")
        .arg(&m)
        .arg("--passphrase-file")
        .arg(&p)
        .arg("--out")
        .arg(dir.join("out"))
        .stdin(Stdio::null());
    let out = run(c);
    let log = String::from_utf8_lossy(&out.stderr);
    if net_up() {
        assert!(!out.status.success(), "ran while online");
        assert!(log.contains("network interfaces up") && log.contains("--allow-network"), "{log}");
        assert!(done(&dir.join("out"), &KeyPath::validator(560048, 0).unwrap()).is_none());
    } else {
        eprintln!("this host is offline: the run must go through");
        assert!(out.status.success(), "{log}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_option_stops_the_run() {
    let dir = tmp("unknown");
    for option in ["--no-treecache", "--treecache"] {
        let o = run(generate(&dir, "cpu", 16, "0", &[option]));
        let log = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && log.contains(&format!("unknown argument \"{option}\"")), "{log}");
    }
    assert!(!dir.join("out").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vrf_flag_picks_where_the_vrf_runs() {
    let help = run({
        let mut c = Command::new(bin());
        c.arg("--help");
        c
    });
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--vrf cpu|gpu|auto"), "{text}");

    let dir = tmp("vrf");
    // Default: auto, which on the cpu backend is the CPU.
    let out = run(generate(&dir, "cpu", 16, "0", &[]));
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("vrf auto: cpu"));
    let m = check_account(&dir.join("out"), 16, 0);
    assert_eq!((m.vrf_choice.as_str(), m.vrf_backend.as_str()), ("auto", "cpu"));
    // --vrf cpu, recorded as asked.
    assert!(run(generate(&dir, "cpu", 16, "1", &["--vrf", "cpu"])).status.success());
    let m = check_account(&dir.join("out"), 16, 1);
    assert_eq!((m.vrf_choice.as_str(), m.vrf_backend.as_str()), ("cpu", "cpu"));
    // --vrf gpu on the cpu backend: refused, nothing written.
    let out = run(generate(&dir, "cpu", 16, "2", &["--vrf", "gpu"]));
    assert!(!out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains("--vrf gpu") && log.contains("not a GPU"), "{log}");
    assert!(done(&dir.join("out"), &KeyPath::validator(560048, 2).unwrap()).is_none());
    // An unknown value.
    let out = run(generate(&dir, "cpu", 16, "2", &["--vrf", "fast"]));
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--vrf fast: cpu, gpu or auto"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--vrf gpu --passes 2` on every GPU backend in PQKEYGEN_E2E_BACKENDS: the VRF tree comes from the backend's
/// kernel, built twice, and the key equals leanVM's.
#[test]
fn vrf_on_the_gpu_end_to_end() {
    for backend in backends().into_iter().filter(|b| b != "cpu") {
        let dir = tmp(&format!("e2e-vrf-gpu-{}", backend.replace(':', "_")));
        let out = run(generate_bare(&dir, &backend, 16, "3", &["--vrf", "gpu", "--passes", "2"]));
        assert!(out.status.success(), "{backend} --vrf gpu");
        let m = check_account(&dir.join("out"), 16, 3);
        let kind = backend.split(':').next().unwrap();
        assert_eq!((m.vrf_choice.as_str(), m.vrf_backend.as_str()), ("gpu", kind));
        assert_eq!(m.passes.passes, 2);
        assert_eq!(m.passes.vrf_nodes_compared, 256, "every cached VRF node compared");
        assert!(m.passes.mismatches.is_empty(), "{:?}", m.passes.mismatches);
        eprintln!("PASS {backend} --vrf gpu --passes 2: VRF root {}", m.vrf_root);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A fake EDAC directory: with a memory controller (`present`) or without (`unknown`).
fn fake_edac(dir: &Path, present: bool) -> PathBuf {
    let root = dir.join(if present { "edac-present" } else { "edac-unknown" });
    let mc = root.join("mc").join("mc0");
    if present {
        std::fs::create_dir_all(&mc).unwrap();
        std::fs::write(mc.join("ce_count"), "0\n").unwrap();
        std::fs::write(mc.join("ue_count"), "0\n").unwrap();
    } else {
        std::fs::create_dir_all(root.join("mc")).unwrap();
    }
    root
}

#[test]
fn edac_dir_needs_test_mode() {
    // A fake controller with error counts the real machine will not have.
    let dir = tmp("edac-gate");
    let fake = fake_edac(&dir, true);
    std::fs::write(fake.join("mc").join("mc0").join("ce_count"), "987654\n").unwrap();
    let ignored = "PQKEYGEN_EDAC_DIR ignored";

    // Without PQKEYGEN_ALLOW_TEST_SEEDS=1 the tool reads the real EDAC and says it ignored the variable.
    let mut c = generate(&dir, "cpu", 16, "0", &[]);
    c.env("PQKEYGEN_EDAC_DIR", &fake).env_remove("PQKEYGEN_ALLOW_TEST_SEEDS");
    let out = run(c);
    assert!(out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains(ignored) && log.contains("PQKEYGEN_ALLOW_TEST_SEEDS=1"), "{log}");
    assert!(!log.contains("987654"), "the fake counts must not be read: {log}");
    let m = check_account(&dir.join("out"), 16, 0);
    assert_ne!(m.ecc_corrected, Some(987654));

    // In test mode it reads the fake directory, without the warning.
    let mut c = generate(&dir, "cpu", 16, "1", &[]);
    c.env("PQKEYGEN_EDAC_DIR", &fake).env("PQKEYGEN_ALLOW_TEST_SEEDS", "1");
    let out = run(c);
    assert!(out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(!log.contains(ignored), "{log}");
    assert!(log.contains("ECC memory (EDAC): present, 987654 corrected errors since boot"), "{log}");
    let m = check_account(&dir.join("out"), 16, 1);
    assert_eq!((m.ecc.as_str(), m.ecc_corrected), ("present", Some(987654)));
    let _ = std::fs::remove_dir_all(&dir);
}

const SINGLE_NO_ECC: &str = "WARNING: NO ECC MEMORY AND A SINGLE PASS";
const SINGLE: &str = "WARNING: SINGLE PASS";
const NO_ECC: &str = "WARNING: NO ECC MEMORY SHOWN";

#[test]
fn passes_flag_warnings_ecc_and_manifest() {
    let help = run({
        let mut c = Command::new(bin());
        c.arg("--help");
        c
    });
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--passes N") && text.contains("--i-accept-single-pass"), "{text}");
    assert!(!text.contains("--second-pass"), "{text}");

    let dir = tmp("passes");
    let unknown = fake_edac(&dir, false);
    let present = fake_edac(&dir, true);
    let with_edac = |mut c: Command, edac: &Path| {
        c.env("PQKEYGEN_EDAC_DIR", edac).env("PQKEYGEN_ALLOW_TEST_SEEDS", "1");
        c
    };

    // The cpu backend, no ECC shown: one pass by default. The banner puts the missing ECC first, shows at the
    // start and again at the end, and goes into the manifest. The flag lets a non-interactive run go on.
    let out = run(with_edac(generate(&dir, "cpu", 16, "0", &[]), &unknown));
    assert!(out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains("1 pass (default for this device)"), "{log}");
    assert_eq!(log.matches(SINGLE_NO_ECC).count(), 2, "start and end: {log}");
    assert!(!log.contains(NO_ECC), "one banner, not two: {log}");
    for risk in ["0.006%", "public key", "mnemonic alone is not a full backup", "8,192 leaves", "--passes 2"] {
        assert!(log.contains(risk), "warning lacks {risk:?}: {log}");
    }
    let m = check_account(&dir.join("out"), 16, 0);
    assert_eq!((m.passes.passes, m.passes.chosen_by.as_str()), (1, "default"));
    assert_eq!(m.ecc, "unknown");
    assert!(m.ecc_warning);
    assert!(log.contains("ECC memory (EDAC): unknown"), "{log}");
    let w = m.passes.warning.as_deref().expect("the warning is recorded");
    assert!(w.starts_with(SINGLE_NO_ECC) && w.contains("backup"), "{w}");
    assert_eq!(m.passes.single_pass_accepted_by.as_deref(), Some("flag"));

    // One pass, stdin not a terminal, no acceptance flag: fails before it writes anything, the checkpoint key
    // included.
    let bare = dir.join("bare");
    std::fs::create_dir_all(&bare).unwrap();
    let key = bare.join("ckpt.key");
    let keyed = generate_bare(&bare, "cpu", 16, "0", &["--checkpoint-key-file", key.to_str().unwrap()]);
    let out = run(with_edac(keyed, &unknown));
    assert!(!out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains(SINGLE_NO_ECC) && log.contains("--i-accept-single-pass"), "{log}");
    assert!(!bare.join("out").exists() && !bare.join("ckpt").exists() && !key.exists(), "nothing written");

    // --passes 1 with ECC memory: the single-pass banner without the ECC alarm.
    let out = run(with_edac(generate(&dir, "cpu", 16, "2", &["--passes", "1"]), &present));
    assert!(out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains("1 pass (--passes)"), "{log}");
    assert_eq!(log.matches(SINGLE).count(), 2, "{log}");
    assert!(!log.contains("NO ECC"), "{log}");
    let m = check_account(&dir.join("out"), 16, 2);
    assert_eq!((m.passes.chosen_by.as_str(), m.ecc.as_str(), m.ecc_warning), ("flag", "present", false));

    // --passes 2 without ECC: no question even without a terminal, every node of both trees compared, and the
    // ECC warning at the start and the end.
    let out = run(with_edac(generate_bare(&dir, "cpu", 16, "1", &["--passes", "2"]), &unknown));
    assert!(out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains("2 passes (--passes)"), "{log}");
    assert!(!log.contains("SINGLE PASS"), "{log}");
    assert_eq!(log.matches(NO_ECC).count(), 2, "start and end: {log}");
    for text in ["Memory errors are more likely", "repeats in every pass", "--passes 3"] {
        assert!(log.contains(text), "ECC warning lacks {text:?}: {log}");
    }
    let m = check_account(&dir.join("out"), 16, 1);
    let ps = &m.passes;
    assert_eq!((ps.passes, ps.chosen_by.as_str()), (2, "flag"));
    assert_eq!((ps.xmss_nodes_compared, ps.vrf_nodes_compared), (64, 256));
    assert!(ps.mismatches.is_empty() && ps.warning.is_none() && ps.single_pass_accepted_by.is_none());
    assert!(m.ecc_warning);

    // --passes 3 with ECC: no warning at all.
    let out = run(with_edac(generate_bare(&dir, "cpu", 16, "3", &["--passes", "3"]), &present));
    assert!(out.status.success());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(!log.contains("NO ECC") && !log.contains("SINGLE PASS"), "{log}");
    let m = check_account(&dir.join("out"), 16, 3);
    assert_eq!((m.passes.passes, m.ecc_warning), (3, false));

    for bad in ["0", "6", "two"] {
        let out = run(generate(&dir, "cpu", 16, "4", &["--passes", bad]));
        assert!(!out.status.success(), "--passes {bad}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--passes"), "--passes {bad}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `cmd` on a pseudo-terminal (util-linux `script`), with `input` typed into it. `None` without `script`, and off
/// Linux: macOS has the BSD `script`, which takes other options.
fn on_terminal(cmd: &Command, input: &str) -> Option<Output> {
    use std::io::Write;
    if !cfg!(target_os = "linux") {
        return None;
    }
    let envs: Vec<String> = cmd
        .get_envs()
        .filter_map(|(k, v)| Some(format!("{}='{}'", k.to_str()?, v?.to_str()?.replace('\'', r"'\''"))))
        .collect();
    let line: Vec<String> = std::iter::once(cmd.get_program())
        .chain(cmd.get_args())
        .map(|a| format!("'{}'", a.to_str().unwrap().replace('\'', r"'\''")))
        .collect();
    let line = if envs.is_empty() { line.join(" ") } else { format!("env {} {}", envs.join(" "), line.join(" ")) };
    let mut child = Command::new("script")
        .args(["-qec", &line, "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    eprintln!("{}", String::from_utf8_lossy(&out.stdout));
    Some(out)
}

#[test]
fn a_single_pass_asks_yes_or_no_on_a_terminal() {
    let dir = tmp("ask");
    let unknown = fake_edac(&dir, false);
    let bare = |accounts: &str, extra: &[&str]| {
        let mut c = generate_bare(&dir, "cpu", 16, accounts, extra);
        c.env("PQKEYGEN_EDAC_DIR", &unknown).env("PQKEYGEN_ALLOW_TEST_SEEDS", "1");
        c
    };
    let Some(no) = on_terminal(&bare("0", &[]), "no\n") else {
        eprintln!("SKIP: no util-linux script here (or not Linux)");
        return;
    };
    // `script` puts the terminal's output, stderr included, on its stdout.
    let text = String::from_utf8_lossy(&no.stdout);
    assert!(!no.status.success(), "{text}");
    assert!(text.contains(SINGLE_NO_ECC) && text.contains("Type yes to go on [no]"), "{text}");
    assert!(text.contains("not accepted") && !dir.join("out").exists(), "{text}");

    // An empty answer is no too.
    let empty = on_terminal(&bare("0", &[]), "\n").unwrap();
    assert!(!empty.status.success() && !dir.join("out").exists());

    // Two keys, one question.
    let yes = on_terminal(&bare("0..2", &[]), "yes\n").unwrap();
    let text = String::from_utf8_lossy(&yes.stdout);
    assert!(yes.status.success(), "{text}");
    assert_eq!(text.matches("Type yes to go on").count(), 1, "asked once per run");
    for a in [0, 1] {
        let m = check_account(&dir.join("out"), 16, a);
        assert_eq!(m.passes.single_pass_accepted_by.as_deref(), Some("prompt"));
    }

    // Two or more passes never ask, also without ECC.
    let two = on_terminal(&bare("2", &["--passes", "2"]), "").unwrap();
    let text = String::from_utf8_lossy(&two.stdout);
    assert!(two.status.success() && !text.contains("Type yes"), "{text}");
    assert!(text.contains(NO_ECC), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The live view needs a terminal. Everything else gets the log lines, without escape codes.
#[test]
fn progress_view_on_a_terminal_only() {
    let dir = tmp("progress");
    let cmd = |out: &str, term: &str, extra: &[&str]| {
        let mut c = generate(&dir.join(out), "cpu", 16, "0..2", extra);
        c.env("TERM", term);
        c
    };
    for d in ["pipe", "plain", "dumb", "live"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    // The log from the first key on, without the numbers and the directory.
    let log = |bytes: &[u8], d: &str| -> Vec<String> {
        let text = String::from_utf8_lossy(bytes).replace('\r', "").replace(&format!("/{d}/"), "/");
        assert!(!text.contains('\x1b'), "{text}");
        text[text.find("m/5326/").unwrap()..]
            .lines()
            .map(|l| l.replace(|c: char| c.is_ascii_digit() || c == ' ', ""))
            .collect()
    };
    let pipe = log(&run(cmd("pipe", "linux", &[])).stderr, "pipe");
    assert!(pipe.iter().any(|l| l.contains("unitsaccepted,chunkbuild")), "{pipe:?}");

    let Some(plain) = on_terminal(&cmd("plain", "linux", &["--plain-progress"]), "") else {
        eprintln!("SKIP: no util-linux script here (or not Linux)");
        return;
    };
    assert_eq!(log(&plain.stdout, "plain"), pipe);
    assert_eq!(log(&on_terminal(&cmd("dumb", "dumb", &[]), "").unwrap().stdout, "dumb"), pipe);

    let live = on_terminal(&cmd("live", "linux", &[]), "").unwrap();
    let text = String::from_utf8_lossy(&live.stdout);
    assert!(live.status.success(), "{text}");
    assert!(text.contains("key 1 of 2") && text.contains("key 2 of 2"), "{text}");
    assert!(!text.contains("units accepted"), "{text}");
    for a in [0, 1] {
        assert!(text.contains(&format!("pubkey {} vrf_root", check_account(&dir.join("live/out"), 16, a).pubkey)));
    }
    let (view, end) = text.rsplit_once("\x1b[J").unwrap();
    assert!(view.contains("index 1   OK") && end.contains("done: 2 built, 0 skipped"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The first Japanese vector of bip32JP/bip32JP.github.io test_JP_BIP39.json, words joined with U+3000.
const JAPANESE: &str = "あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あおぞら";
/// Valid in the English and the French list.
const EN_FR: &str = "crucial relief volume brave figure correct panda volume noble orange stable crucial";

/// Replaces the mnemonic that [`secrets`] wrote for a command built in `dir`.
fn with_mnemonic(dir: &Path, c: Command, mnemonic: &str) -> Command {
    std::fs::write(dir.join("mnemonic.txt"), format!("{mnemonic}\n")).unwrap();
    c
}

#[test]
fn mnemonic_languages() {
    let dir = tmp("lang");
    let path = KeyPath::validator(560048, 0).unwrap();
    // Japanese, detected and printed; the manifest records it and the key comes from the Japanese seed.
    let out = run(with_mnemonic(&dir, generate(&dir, "cpu", 16, "0", &[]), JAPANESE));
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    assert!(log.contains("mnemonic language: japanese (detected)"), "{log}");
    let m = done(&dir.join("out"), &path).unwrap();
    assert_eq!(m.mnemonic_language, "japanese");
    let seed = derive::mnemonic_to_seed(JAPANESE, "TREZOR").unwrap();
    assert_eq!(m.pubkey, expected_from(&seed[..], 16, 0).0);
    std::fs::remove_dir_all(dir.join("out")).unwrap();

    // Valid in two lists: accepted with a note, both lists in the manifest, the seed the same in either.
    let out = run(with_mnemonic(&dir, generate(&dir, "cpu", 16, "0", &[]), EN_FR));
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    assert!(log.contains("mnemonic language: english or french (valid in both; the key is the same)"), "{log}");
    let m = done(&dir.join("out"), &path).unwrap();
    assert_eq!(m.mnemonic_language, "english|french");
    let en = derive::Mnemonic::parse(EN_FR, Some(derive::MnemonicLanguage::English)).unwrap().to_seed("TREZOR");
    let fr = derive::Mnemonic::parse(EN_FR, Some(derive::MnemonicLanguage::French)).unwrap().to_seed("TREZOR");
    assert_eq!(en[..], fr[..]);
    assert_eq!(m.pubkey, expected_from(&en[..], 16, 0).0);
    let pubkey = m.pubkey;
    std::fs::remove_dir_all(dir.join("out")).unwrap();
    // --mnemonic-language still picks one list.
    let out = run(with_mnemonic(&dir, generate(&dir, "cpu", 16, "0", &["--mnemonic-language", "french"]), EN_FR));
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    assert!(log.contains("mnemonic language: french (--mnemonic-language)"), "{log}");
    let m = done(&dir.join("out"), &path).unwrap();
    assert_eq!((m.mnemonic_language.as_str(), m.pubkey), ("french", pubkey));

    // The wrong list named, and a name that is no list.
    let out = run(generate(&dir, "cpu", 16, "1", &["--mnemonic-language", "french"]));
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("french word list"));
    let out = run(generate(&dir, "cpu", 16, "1", &["--mnemonic-language", "English"]));
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--mnemonic-language"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_detected_language_is_confirmed_on_a_terminal() {
    let dir = tmp("lang-ask");
    let cmd = |extra: &[&str]| {
        let c = generate(&dir, "cpu", 16, "0", extra);
        with_mnemonic(&dir, c, JAPANESE)
    };
    let Some(no) = on_terminal(&cmd(&[]), "n\n") else {
        eprintln!("SKIP: no util-linux script here (or not Linux)");
        return;
    };
    let text = String::from_utf8_lossy(&no.stdout);
    assert!(text.contains("mnemonic language: japanese (detected). Right? [Y/n]"), "{text}");
    assert!(!no.status.success() && text.contains("not confirmed") && !dir.join("out").exists(), "{text}");
    // Enter is yes.
    let yes = on_terminal(&cmd(&[]), "\n").unwrap();
    assert!(yes.status.success(), "{}", String::from_utf8_lossy(&yes.stdout));
    assert_eq!(done(&dir.join("out"), &KeyPath::validator(560048, 0).unwrap()).unwrap().mnemonic_language, "japanese");
    // A list named with --mnemonic-language is not asked about.
    std::fs::remove_dir_all(dir.join("out")).unwrap();
    let named = on_terminal(&cmd(&["--mnemonic-language", "japanese"]), "").unwrap();
    let text = String::from_utf8_lossy(&named.stdout);
    assert!(named.status.success() && !text.contains("Right?"), "{text}");
    // A mnemonic valid in two lists is not asked about either: the note names both, and either gives the key.
    std::fs::remove_dir_all(dir.join("out")).unwrap();
    let both = on_terminal(&with_mnemonic(&dir, generate(&dir, "cpu", 16, "0", &[]), EN_FR), "").unwrap();
    let text = String::from_utf8_lossy(&both.stdout);
    assert!(both.status.success() && !text.contains("Right?") && text.contains("english or french"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without --mnemonic-file the mnemonic is typed at the terminal, with echo off.
#[test]
fn a_typed_mnemonic_never_shows_on_the_terminal() {
    use std::io::{Read, Write};
    let dir = tmp("typed");
    let args = "generate --network hoodi --validators 0 --b 16 --pruned --no-keystore --no-passphrase \
                --allow-network --i-accept-single-pass --mnemonic-language english";
    let line = format!("'{}' {args} --out '{}'", bin(), dir.join("out").display());
    if !cfg!(target_os = "linux") {
        return;
    }
    let spawned =
        Command::new("script").args(["-qec", &line, "/dev/null"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
    let Ok(mut script) = spawned else {
        eprintln!("SKIP: no util-linux script here");
        return;
    };
    let (mut to, mut from) = (script.stdin.take().unwrap(), script.stdout.take().unwrap());
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("mnemonic: ") {
        let mut b = [0u8; 256];
        let n = from.read(&mut b).unwrap();
        assert!(n > 0, "no prompt: {}", String::from_utf8_lossy(&seen));
        seen.extend(&b[..n]);
    }
    // The prompt shows just before the echo goes off, and going off drops what was typed before.
    std::thread::sleep(Duration::from_millis(500));
    writeln!(to, "{MNEMONIC}").unwrap();
    from.read_to_end(&mut seen).unwrap();
    let text = String::from_utf8_lossy(&seen);
    assert!(script.wait().unwrap().success(), "{text}");
    assert!(!text.contains("abandon"), "the mnemonic showed: {text}");
    let m = done(&dir.join("out"), &KeyPath::validator(560048, 0).unwrap()).unwrap();
    assert_eq!(m.pubkey, expected_from(&derive::mnemonic_to_seed(MNEMONIC, "").unwrap()[..], 16, 0).0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `generate --account-seeds-file`, as the rented machine of pqkeygen-tee runs it.
#[test]
fn seeds_from_a_pipe_need_no_mnemonic() {
    let dir = tmp("seeds");
    let run = |text: &str, extra: &[&str]| {
        use std::io::Write;
        let mut c = Command::new(bin())
            .args(["generate", "--account-seeds-file", "/dev/stdin", "--allow-network", "--i-accept-single-pass"])
            .arg("--out")
            .arg(dir.join("out"))
            .args(if extra.contains(&"--b") { &[][..] } else { &["--b", "16", "--pruned"] })
            .args(extra)
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let _ = c.stdin.take().unwrap().write_all(text.as_bytes());
        let r = c.wait_with_output().unwrap();
        (r.status.code(), String::from_utf8_lossy(&r.stderr).into_owned())
    };
    let seed = "17".repeat(32);
    let text = format!("pqkeygen account seeds 1\nchain 560048\n7 {seed}\n");
    let (code, log) = run(&text, &[]);
    assert_eq!(code, Some(0), "{log}");
    assert!(!log.contains(&seed));
    let m = output::read_manifest(&dir.join("out")).unwrap();
    let k = &m.keys[0];
    assert_eq!((k.account, k.chain_id, k.mnemonic_language.as_str()), (7, 560048, "none"));
    assert!(k.keystore.is_none() && k.signing_protection.is_none());
    // Again: nothing to do. With another seed: not the same key.
    assert!(run(&text, &[]).1.contains("done already"));
    assert!(run(&text.replace("17", "18"), &[]).1.contains("another key"));
    // Options of a run with a mnemonic do not fit, and mainnet needs its own yes.
    assert!(run(&text, &["--network", "hoodi"]).1.contains("unknown argument"));
    let mainnet = text.replace("560048", "1");
    assert!(run(&mainnet, &["--b", "32"]).1.contains("--i-accept-mainnet"));
    // A trial key is never one of mainnet, and one seed has keys of one height.
    let (code, log) = run(&mainnet, &["--i-accept-mainnet"]);
    assert!(code == Some(1) && log.contains("for development networks only, never for mainnet"), "{log}");
    let (code, log) = run(&text, &["--b", "17", "--pruned"]);
    assert!(code == Some(1) && log.contains("already has a key of height 16 for this index"), "{log}");
    let (code, log) = run(&text[..text.len() - 1], &[]);
    assert!(code == Some(1) && log.contains("cut") && !log.contains(&seed), "{log}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// /sys belongs to a namespace where x0 is down, and the process is in another one where x0 is up. The state counts that the
/// process has.
#[cfg(target_os = "linux")]
#[test]
fn an_interface_of_the_own_namespace_counts() {
    let dir = std::env::temp_dir().join(format!("pqkeygen-netns-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    std::fs::write(dir.join("words"), words).unwrap();
    let run = |x0: &str| {
        let inner = format!(
            "ip link add x0 type dummy && ip link set x0 {x0} && echo ready && exec '{}' generate --network hoodi \
             --validators 0 --b 16 --pruned --no-keystore --passes 2 --mnemonic-file '{d}/words' --no-passphrase \
             --out '{d}/{x0}'",
            env!("CARGO_BIN_EXE_pqkeygen"),
            d = dir.display()
        );
        let outer = "mount -t sysfs none /sys && ip link add x0 type dummy && exec unshare -n sh -c \"$1\"";
        Command::new("unshare").args(["-rnm", "sh", "-c", outer, "sh", &inner]).output()
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    match run("up") {
        Ok(o) if text(&o.stdout).contains("ready") => {
            assert!(!o.status.success() && text(&o.stderr).contains("network interfaces up: x0"), "{o:?}");
            let o = run("down").unwrap();
            assert!(o.status.success(), "{o:?}");
        }
        o => eprintln!("SKIP: no user namespaces, ip or dummy interfaces here: {o:?}"),
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
