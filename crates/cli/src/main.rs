//! pqkeygen: leanXMSS and leanVRF validator keys from an operator's mnemonic, on a pluggable backend.
//!
//!   pqkeygen list-backends
//!   pqkeygen generate --chain-id ID --validators A..B --out DIR [options]
//!   pqkeygen build-test-seed --xmss-seed-hex H --vrf-seed-hex H --b B --out DIR [--backend B]   (TEST SEEDS ONLY)
//!   pqkeygen register --eip8483 VERSION --chain-id ID --validators A..B --out DIR --bls-pubkeys-file F [options]
//!   pqkeygen station   (the menu of the offline keygen ISO; see station/mod.rs)
//!
//! Secrets never come as flags. The mnemonic, BIP-39 passphrase and keystore password come from the terminal (no
//! echo) or from files (`/dev/fd/N` works). Without --mnemonic-file, stdin must be a terminal.

mod register;
// The station mounts and formats disks with Linux calls; it runs only on the ISO.
#[cfg(target_os = "linux")]
mod station;
mod sys;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use pqkeygen_backend::{Spec, SubtreeBackend};
use pqkeygen_core::ckpt::CkptKey;
use pqkeygen_core::derive::{self, KeySeeds, Mnemonic, MnemonicLanguage, Path};
use pqkeygen_core::keygen::{self, KeySpec, Options, VrfChoice};
use pqkeygen_core::keystore::{self, Kdf, Keystore};
use pqkeygen_core::protection::{self, Interchange};
use pqkeygen_core::{ecc, hex, output};
use zeroize::Zeroizing;

const USAGE: &str = "\
usage:
  pqkeygen list-backends
  pqkeygen generate --chain-id ID --validators A..B --out DIR [options]
  pqkeygen register --eip8483 VERSION --chain-id ID --validators A..B --out DIR --bls-pubkeys-file F [options]
                             (pqkeygen help: the register options)
  pqkeygen station           the guided keygen of the offline station ISO (runs as root, erases USB disks)

generate options:
  --chain-id ID              ERC-8517 chain id (1 mainnet, 560048 hoodi). Required.
  --validators A..B          accounts A to B-1; also A..=B or a single A. Required.
  --out DIR                  output directory (0700). Required.
  --backend SPEC             cpu (default), cuda[:N], vulkan[:N], hip[:N], sycl[:N] or metal[:N] (see list-backends)
  --threads N                CPU threads for the cpu backend, checks and the CPU VRF (default: all)
  --vrf cpu|gpu|auto         where the VRF tree is built: the CPU, the backend's GPU, or auto (default): the GPU
                             if it is a discrete GPU with a VRF kernel, else the CPU (metal too: there the CPU
                             VRF runs alongside leanXMSS)
  --b B                      leaf indices 0..2^B (default 32, the full key)
  --pruned                   allow B < 32 (test keys; pruned keys may not be allowed on mainnet)
  --checkpoint-dir DIR       default OUT/checkpoints
  --checkpoint-key-file F    MAC key for checkpoints, created if missing; without it a per-run random key is used
                             and a restarted run rebuilds everything
  --mnemonic-file F          mnemonic from a file instead of the terminal
  --mnemonic-language L      the mnemonic's BIP-39 word list: english, chinese_simplified, chinese_traditional,
                             czech, french, italian, japanese, korean, portuguese or spanish (default: detected)
  --passphrase-file F        BIP-39 passphrase from a file
  --no-passphrase            empty BIP-39 passphrase, no prompt
  --keystore-password-file F ERC-8519 keystore password from a file
  --no-keystore              write no keystore (public bundle only, e.g. on a keygen station)
  --kdf scrypt|pbkdf2        keystore KDF (default scrypt, n = 2^18)
  --no-treecache             skip the ERC-8519 tree cache (written by default for full keys; 80 MiB each)
  --samples N                level-10 nodes the CPU recomputes per key (default 256, plus first and last)
  --auth-paths N             auth paths checked per key (default 16, plus first and last)
  --passes N                 build every cached node N times (1 to 5) and accept it when all builds agree; a
                             mismatch is settled by a strict majority of more builds (default: 2 on GPUs, 1 on
                             CPU devices)
  --i-accept-single-pass     with --passes 1: accept the risk without the yes/no question (needed when stdin is
                             not a terminal); the warning is still printed and recorded
  --allow-network            run even while a network interface other than loopback is up (default: refuse)
  --force                    rebuild validators whose manifest exists
  --genesis-validators-root H  the chain's, for each key's empty EIP-8559 file (built in for mainnet, sepolia and
                             hoodi; on other chains without it no file is written)
";

struct Args {
    rest: Vec<String>,
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        match self.rest.iter().position(|a| a == name) {
            Some(i) => {
                self.rest.remove(i);
                true
            }
            None => false,
        }
    }

    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        match self.rest.iter().position(|a| a == name) {
            Some(i) if i + 1 < self.rest.len() => {
                let v = self.rest.remove(i + 1);
                self.rest.remove(i);
                Ok(Some(v))
            }
            Some(_) => Err(format!("{name} takes a value")),
            None => Ok(None),
        }
    }

    fn num<T: std::str::FromStr>(&mut self, name: &str) -> Result<Option<T>, String> {
        self.value(name)?.map(|v| v.parse().map_err(|_| format!("{name}: bad number {v:?}"))).transpose()
    }

    fn done(self) -> Result<(), String> {
        match self.rest.first() {
            Some(a) => Err(format!("unknown argument {a:?}\n\n{USAGE}")),
            None => Ok(()),
        }
    }
}

/// `A..B`, `A..=B` or `A`.
fn parse_range(s: &str) -> Result<std::ops::Range<u32>, String> {
    let bad = || format!("--validators: {s:?} is not A..B, A..=B or A");
    let n = |x: &str| x.trim().parse::<u32>().map_err(|_| bad());
    let r = if let Some((a, b)) = s.split_once("..=") {
        n(a)?..n(b)?.checked_add(1).ok_or_else(bad)?
    } else if let Some((a, b)) = s.split_once("..") {
        n(a)?..n(b)?
    } else {
        let a = n(s)?;
        a..a + 1
    };
    if r.is_empty() {
        return Err(bad());
    }
    Ok(r)
}

fn elapsed(t0: Instant) -> String {
    format!("[{:>8.1}s]", t0.elapsed().as_secs_f64())
}

fn main() -> ExitCode {
    sys::harden();
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    }
    let cmd = argv.remove(0);
    let args = Args { rest: argv };
    let r = match cmd.as_str() {
        "list-backends" => list_backends(args),
        "generate" => generate(args),
        "build-test-seed" => build_test_seed(args),
        "register" => register::run(args),
        #[cfg(target_os = "linux")]
        "station" => station::run(args),
        #[cfg(not(target_os = "linux"))]
        "station" => Err("the station runs on Linux only (the offline keygen ISO)".into()),
        "-h" | "--help" | "help" => {
            print!("{USAGE}\n{}", register::USAGE);
            Ok(())
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("error: {why}");
            if why.contains("VERIFICATION FAILED") { ExitCode::from(3) } else { ExitCode::FAILURE }
        }
    }
}

fn list_backends(args: Args) -> Result<(), String> {
    args.done()?;
    for l in pqkeygen_backend::list() {
        let built = if l.kind.built() { "built" } else { "not built" };
        match l.devices {
            Ok(devs) if devs.is_empty() => println!("{:<7} {built}: no device", l.kind.name()),
            Ok(devs) => {
                for (i, d) in devs.iter().enumerate() {
                    println!("{:<7} {built}: {}:{i} {d}", l.kind.name(), l.kind.name());
                }
            }
            Err(why) => println!("{:<7} {built}: {why}", l.kind.name()),
        }
    }
    Ok(())
}

/// A secret from `file`, or from the terminal. `confirm` asks twice.
fn secret(file: Option<String>, prompt: &str, confirm: bool) -> Result<Zeroizing<String>, String> {
    if let Some(f) = file {
        return sys::read_secret_file(&PathBuf::from(f));
    }
    let a = sys::prompt_hidden(prompt).map_err(|e| format!("terminal: {e}"))?;
    if confirm {
        let b = sys::prompt_hidden("again: ").map_err(|e| format!("terminal: {e}"))?;
        if a != b {
            return Err("the two entries differ".into());
        }
    }
    Ok(a)
}

struct Common {
    backend: Box<dyn SubtreeBackend>,
    opts: Options,
    out: PathBuf,
    ckpt_dir: PathBuf,
    ckpt_key: CkptKey,
    run: output::RunNotes,
    /// The single-pass or no-ECC warning, shown again at the end of the run.
    warning: Option<String>,
}

/// The parsed options and the open backend, before the operator has accepted the pass count. Nothing is written
/// yet.
struct Setup {
    backend: Box<dyn SubtreeBackend>,
    opts: Options,
    out: PathBuf,
    ckpt_dir: PathBuf,
    ckpt_key_file: Option<PathBuf>,
    accept_single_pass: bool,
}

fn common(args: &mut Args) -> Result<Setup, String> {
    let out = PathBuf::from(args.value("--out")?.ok_or("--out is required")?);
    let ckpt_dir = args.value("--checkpoint-dir")?.map_or_else(|| out.join("checkpoints"), PathBuf::from);
    let ckpt_key_file = args.value("--checkpoint-key-file")?.map(PathBuf::from);
    let threads = args.num("--threads")?.unwrap_or(0);
    let vrf: VrfChoice = args.value("--vrf")?.map_or(Ok(VrfChoice::Auto), |v| v.parse())?;
    let passes: Option<u32> = args.num("--passes")?;
    if let Some(n) = passes
        && !(1..=keygen::MAX_PASSES).contains(&n)
    {
        return Err(format!("--passes {n}: 1 to {}", keygen::MAX_PASSES));
    }
    let accept_single_pass = args.flag("--i-accept-single-pass");
    let mut opts = Options { threads, vrf, passes, ..Options::default() };
    if let Some(dir) = edac_dir_override() {
        opts.edac_dir = dir;
    }
    if let Some(n) = args.num("--samples")? {
        opts.xmss_samples = n;
        opts.vrf_samples = n.min(opts.vrf_samples);
    }
    if let Some(n) = args.num("--auth-paths")? {
        opts.auth_paths = n;
    }
    let spec: Spec = args.value("--backend")?.unwrap_or_else(|| "cpu".into()).parse()?;
    sys::check_offline(sys::interfaces_up(), args.flag("--allow-network"))?;
    let backend = pqkeygen_backend::open(spec, threads).map_err(|e| e.to_string())?;
    let info = backend.info();
    eprintln!("backend {info}");
    let on_device = keygen::vrf_on_backend(vrf, &info).map_err(|e| e.to_string())?;
    eprintln!("vrf {vrf}: {}", if on_device { info.kind } else { "cpu" });
    Ok(Setup { backend, opts, out, ckpt_dir, ckpt_key_file, accept_single_pass })
}

impl Setup {
    /// Settles the pass count: reports it and the machine's ECC. With one pass it shows the risk (the missing ECC
    /// first) and needs a "yes" on the terminal or `--i-accept-single-pass`. With two or more passes and no ECC
    /// shown it warns without asking. Only then opens or creates the checkpoint key.
    fn confirm(self) -> Result<Common, String> {
        let info = self.backend.info();
        let n = self.opts.passes.unwrap_or_else(|| keygen::passes_default(&info));
        let why = if self.opts.passes.is_some() { "--passes" } else { "default for this device" };
        eprintln!("{n} pass{} ({why})", if n == 1 { "" } else { "es" });
        let ecc = ecc::read_in(&self.opts.edac_dir);
        eprintln!(
            "ECC memory (EDAC): {}{}{}{}",
            ecc.status,
            ecc.corrected.map_or(String::new(), |n| format!(", {n} corrected errors since boot")),
            ecc.uncorrected.map_or(String::new(), |n| format!(", {n} uncorrected")),
            ecc::platform_note().filter(|_| ecc.controllers.is_empty()).map_or(String::new(), |n| format!(" ({n})"))
        );
        let (warning, single_pass_accepted_by) = if n >= 2 {
            let warning = (ecc.status != ecc::Status::Present).then(|| output::no_ecc_warning(n));
            if let Some(w) = &warning {
                eprintln!("\n{BANNER}\n{w}\n{BANNER}\n");
            }
            (warning, None)
        } else {
            let warning = output::single_pass_warning(&ecc);
            eprintln!("\n{BANNER}\n{warning}\n{BANNER}\n");
            let how = if self.accept_single_pass {
                eprintln!("--i-accept-single-pass: building with a single pass");
                "flag"
            } else if sys::stdin_is_tty() {
                let answer = sys::prompt_line("Build with a single pass? Type yes to go on [no]: ")
                    .map_err(|e| format!("terminal: {e}"))?;
                if !answer.trim().eq_ignore_ascii_case("yes") {
                    return Err("stopped: a single pass was not accepted. Nothing was written. Run with \
                                --passes 2, or answer yes."
                        .into());
                }
                "prompt"
            } else {
                return Err("one pass and stdin is not a terminal, so nobody can accept the risk above. Pass \
                            --passes 2, or --i-accept-single-pass. Nothing was written."
                    .into());
            };
            (Some(warning), Some(how.to_string()))
        };
        let ckpt_key = match &self.ckpt_key_file {
            Some(f) if f.exists() => CkptKey::from_file(f).map_err(|e| e.to_string())?,
            Some(f) => {
                eprintln!("creating checkpoint key file {}", f.display());
                CkptKey::create_file(f).map_err(|e| e.to_string())?
            }
            None => CkptKey::random().map_err(|e| e.to_string())?,
        };
        Ok(Common {
            backend: self.backend,
            opts: self.opts,
            out: self.out,
            ckpt_dir: self.ckpt_dir,
            ckpt_key,
            run: output::RunNotes { ecc, single_pass_accepted_by, mnemonic_languages: vec![] },
            warning,
        })
    }
}

const BANNER: &str =
    "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!";

impl Common {
    /// The single-pass or no-ECC warning again at the end of the run.
    fn warn_again(&self) {
        if let Some(w) = &self.warning {
            eprintln!("\n{BANNER}\n{w}\n{BANNER}");
        }
    }
}

fn b_arg(args: &mut Args) -> Result<u32, String> {
    let b: u32 = args.num("--b")?.unwrap_or(32);
    let pruned = args.flag("--pruned");
    if !(pqkeygen_backend::MIN_B..=32).contains(&b) {
        return Err(format!("--b must be {} to 32", pqkeygen_backend::MIN_B));
    }
    if b < 32 && !pruned {
        return Err(format!("--b {b} builds a pruned key; pass --pruned to allow it"));
    }
    if b < 32 {
        eprintln!(
            "WARNING: pruned key (leaf indices 0..2^{b}). Pruned keys may not be allowed on mainnet, and ERC-8519 \
             keystores hold full keys only, so no keystore is written."
        );
    }
    Ok(b)
}

fn generate(mut args: Args) -> Result<(), String> {
    let t0 = Instant::now();
    let chain_id: u32 = args.num("--chain-id")?.ok_or("--chain-id is required")?;
    let accounts = parse_range(&args.value("--validators")?.ok_or("--validators is required")?)?;
    let b = b_arg(&mut args)?;
    let mnemonic_file = args.value("--mnemonic-file")?;
    let language: Option<MnemonicLanguage> = args
        .value("--mnemonic-language")?
        .map(|l| l.parse())
        .transpose()
        .map_err(|e| format!("--mnemonic-language: {e}"))?;
    let passphrase_file = args.value("--passphrase-file")?;
    let no_passphrase = args.flag("--no-passphrase");
    let password_file = args.value("--keystore-password-file")?;
    let no_keystore = args.flag("--no-keystore") || b < 32;
    let kdf = match args.value("--kdf")?.as_deref() {
        None | Some("scrypt") => Kdf::SCRYPT,
        Some("pbkdf2") => Kdf::PBKDF2,
        Some(other) => return Err(format!("--kdf {other}: scrypt or pbkdf2")),
    };
    let treecache = !args.flag("--no-treecache");
    let force = args.flag("--force");
    let gvr = match args.value("--genesis-validators-root")? {
        Some(h) => Some(hex::decode_array::<32>(&h).ok_or("--genesis-validators-root: 32 bytes of hex")?),
        None => protection::known_genesis_validators_root(chain_id),
    };
    // Validate every path and index before asking for any secret.
    let paths: Vec<Path> =
        accounts.clone().map(|a| Path::validator(chain_id, a).map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
    if mnemonic_file.is_none() && !sys::stdin_is_tty() {
        return Err("stdin is not a terminal: pass --mnemonic-file (and the other secret files) instead".into());
    }
    let setup = common(&mut args)?;
    args.done()?;
    let mut c = setup.confirm()?;

    let typed = secret(mnemonic_file, "mnemonic: ", false)?;
    let mnemonic = Mnemonic::parse(&typed, language).map_err(|e| e.to_string())?;
    drop(typed);
    confirm_language(mnemonic.languages(), language.is_some())?;
    c.run.mnemonic_languages = mnemonic.languages().to_vec();
    let passphrase = if no_passphrase {
        Zeroizing::new(String::new())
    } else {
        secret(passphrase_file, "BIP-39 passphrase (empty for none): ", false)?
    };
    let seed = mnemonic.to_seed(&passphrase);
    drop((mnemonic, passphrase));
    let password = if no_keystore {
        None
    } else {
        let pw = secret(password_file, "keystore password: ", true)?;
        if keystore::encode_password(&pw).len() < 12 {
            eprintln!("WARNING: the keystore password is short; ERC-8519 asks for 128 bits of entropy");
        }
        Some(pw)
    };

    if gvr.is_none() {
        eprintln!(
            "note: chain {chain_id} has no built-in genesis validators root, so no EIP-8559 file is written. \
             Pass --genesis-validators-root to write one; register writes it on first use."
        );
    }
    let mut built = 0;
    for path in &paths {
        if !force && let Some(m) = output::done(&c.out, path) {
            eprintln!("{} {path}: done already (pubkey {}), skipped", elapsed(t0), m.pubkey);
            continue;
        }
        let account_seed = derive::account_seed(&seed[..], path).map_err(|e| e.to_string())?;
        let seeds = KeySeeds::from_account_seed(&account_seed);
        let spec = KeySpec { path: *path, b };
        let ks = |pubkey: &[u8; 40]| -> Result<Option<Keystore>, String> {
            password.as_ref().map(|pw| make_keystore(&account_seed, pw, pubkey, path, kdf)).transpose()
        };
        let say = |line: &str| eprintln!("{} {path}: {line}", elapsed(t0));
        build_one(&mut c, &seeds, &spec, &ks, treecache, gvr.as_ref(), &say)?;
        built += 1;
    }
    c.backend.wipe().map_err(|e| e.to_string())?;
    eprintln!("{} done: {built} built, {} skipped", elapsed(t0), paths.len() - built);
    c.warn_again();
    Ok(())
}

/// Prints the mnemonic's word list. A detected list is confirmed on a terminal, default yes: a wrong list would
/// have failed the checksum, so the question only makes the operator see it. A mnemonic valid in several lists
/// is not asked about: the note names them all, and the key is the same in each.
fn confirm_language(languages: &[MnemonicLanguage], chosen: bool) -> Result<(), String> {
    let language = match languages {
        [l] => *l,
        _ => {
            let names: Vec<&str> = languages.iter().map(|l| l.name()).collect();
            let all = if names.len() == 2 { "both" } else { "each" };
            eprintln!("mnemonic language: {} (valid in {all}; the key is the same)", names.join(" or "));
            return Ok(());
        }
    };
    if chosen {
        eprintln!("mnemonic language: {language} (--mnemonic-language)");
        return Ok(());
    }
    if !sys::stdin_is_tty() {
        eprintln!("mnemonic language: {language} (detected)");
        return Ok(());
    }
    let answer = sys::prompt_line(&format!("mnemonic language: {language} (detected). Right? [Y/n]: "))
        .map_err(|e| format!("terminal: {e}"))?;
    match answer.trim().to_ascii_lowercase().as_str() {
        "" | "y" | "yes" => Ok(()),
        _ => Err(format!(
            "stopped: the mnemonic language {language} was not confirmed. Name the word list with \
             --mnemonic-language."
        )),
    }
}

/// The ERC-8519 keystore of one account, read back once: the password check (which covers the pubkey) and the
/// secret.
fn make_keystore(
    account_seed: &[u8; 32],
    pw: &str,
    pubkey: &[u8; 40],
    path: &Path,
    kdf: Kdf,
) -> Result<Keystore, String> {
    let ks = keystore::encrypt(account_seed, pw, pubkey, &path.to_string(), kdf).map_err(|e| e.to_string())?;
    let back = Keystore::from_json(&ks.to_json()).and_then(|k| k.decrypt(pw)).map_err(|e| e.to_string())?;
    if back[..] != account_seed[..] {
        return Err(format!("{path}: keystore round trip gave another secret"));
    }
    Ok(ks)
}

type KeystoreFn<'a> = dyn Fn(&[u8; 40]) -> Result<Option<Keystore>, String> + 'a;

/// Builds one key, writes and re-checks its bundle, then removes its checkpoints. `say` gets every log line,
/// without the path.
fn build_one(
    c: &mut Common,
    seeds: &KeySeeds,
    spec: &KeySpec,
    keystore: &KeystoreFn,
    treecache: bool,
    gvr: Option<&[u8; 32]>,
    say: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    let path = spec.path;
    say(&format!("building b={} on {}", spec.b, c.backend.info().kind));
    let r = keygen::build_key(seeds, spec, c.backend.as_mut(), &c.ckpt_dir, &c.ckpt_key, &c.opts, say);
    // Wipe the device after every key, also after a failure.
    let wiped = c.backend.wipe();
    let key = r.map_err(|e| format!("{path}: {e}"))?;
    wiped.map_err(|e| e.to_string())?;
    let ks = keystore(&key.pubkey)?;
    let dir = output::write_bundle(&c.out, spec, &key, ks.as_ref(), treecache, &c.backend.info(), &c.run)
        .map_err(|e| e.to_string())?;
    let m = output::done(&c.out, &path).ok_or("manifest unreadable after writing")?;
    output::check_bundle(&dir, &m).map_err(|e| e.to_string())?;
    if let Some(gvr) = gvr {
        write_empty_protection(&dir, gvr, &key.pubkey).map_err(|e| format!("{path}: {e}"))?;
    }
    keygen::remove_checkpoints(&c.ckpt_dir, &path).map_err(|e| e.to_string())?;
    let r = &key.report;
    say(&format!(
        "pubkey {} vrf_root {} | xmss {:.1} s, vrf {:.1} s ({}), verify {:.1} s, total {:.1} s | {}",
        hex::encode(&key.pubkey),
        hex::encode(&key.vrf_root),
        r.xmss_build_s,
        r.vrf_build_s,
        r.vrf_backend,
        r.verify_s,
        r.total_s,
        dir.display()
    ));
    if r.passes >= 2 {
        say(&format!("{} passes, {} mismatched nodes, {} extra builds", r.passes, r.mismatches.len(), r.extra_builds));
    }
    Ok(())
}

/// Writes the key's EIP-8559 file in `dir`: the chain's genesis validators root and one item for the key with no
/// used leaves. A file already there is kept as it is, because it may record leaves (a rebuild with --force).
fn write_empty_protection(dir: &std::path::Path, gvr: &[u8; 32], pubkey: &[u8; 40]) -> Result<(), String> {
    let file = dir.join(register::SIGNING_PROTECTION);
    let _lock = protection::Lock::acquire(&file).map_err(|e| e.to_string())?;
    if file.exists() {
        return Ok(());
    }
    let mut history = Interchange::new(*gvr);
    history.add_key(pubkey);
    protection::write(&file, &history).map_err(|e| e.to_string())
}

/// Test mode, as `build-test-seed` needs it: PQKEYGEN_ALLOW_TEST_SEEDS=1.
fn test_mode() -> bool {
    std::env::var("PQKEYGEN_ALLOW_TEST_SEEDS").as_deref() == Ok("1")
}

/// PQKEYGEN_EDAC_DIR, which points the ECC check at a fake EDAC tree, in test mode only. Outside test mode the
/// tool reads the real EDAC and warns that it ignored the variable, so a stray setting cannot hide a machine's ECC
/// errors.
fn edac_dir_override() -> Option<PathBuf> {
    let dir = std::env::var_os("PQKEYGEN_EDAC_DIR")?;
    if test_mode() {
        return Some(PathBuf::from(dir));
    }
    eprintln!("warning: PQKEYGEN_EDAC_DIR ignored: it is for tests only, with PQKEYGEN_ALLOW_TEST_SEEDS=1");
    None
}

/// TEST ONLY: a key from raw leanXMSS and leanVRF seeds given in hex, with no mnemonic and no keystore. For
/// comparing against keys built elsewhere from the same test seed (the full32 test key). Refuses to run unless
/// PQKEYGEN_ALLOW_TEST_SEEDS=1.
fn build_test_seed(mut args: Args) -> Result<(), String> {
    if !test_mode() {
        return Err("build-test-seed is for public test seeds only; set PQKEYGEN_ALLOW_TEST_SEEDS=1".into());
    }
    let t0 = Instant::now();
    let xmss: [u8; 32] = hex::decode_array(&args.value("--xmss-seed-hex")?.ok_or("--xmss-seed-hex")?)
        .ok_or("xmss seed: 32 bytes hex")?;
    let vrf: [u8; 32] =
        hex::decode_array(&args.value("--vrf-seed-hex")?.ok_or("--vrf-seed-hex")?).ok_or("vrf seed: 32 bytes hex")?;
    let account: u32 = args.num("--account")?.unwrap_or(0);
    let b = b_arg(&mut args)?;
    let treecache = !args.flag("--no-treecache");
    let setup = common(&mut args)?;
    args.done()?;
    let mut c = setup.confirm()?;
    let seeds = KeySeeds { xmss: Zeroizing::new(xmss), vrf: Zeroizing::new(vrf) };
    // Chain id 1, an unused account: only names the output directory and the checkpoint binding.
    let spec = KeySpec { path: Path::validator(1, account).map_err(|e| e.to_string())?, b };
    let say = |line: &str| eprintln!("{} {}: {line}", elapsed(t0), spec.path);
    build_one(&mut c, &seeds, &spec, &|_| Ok(None), treecache, None, &say)?;
    c.backend.wipe().map_err(|e| e.to_string())?;
    c.warn_again();
    Ok(())
}
