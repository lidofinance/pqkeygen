//! pqkeygen: leanXMSS and leanVRF validator keys from an operator's mnemonic, on a pluggable backend.
//!
//!   pqkeygen list-backends
//!   pqkeygen generate --network NAME --validators A..B --out DIR [options]
//!   pqkeygen build-test-seed --xmss-seed-hex H --vrf-seed-hex H --b B --out DIR [--backend B]   (TEST SEEDS ONLY)
//!   pqkeygen register --network NAME --from-json FILE --out DIR [options]
//!   pqkeygen validators-file | check-registration   (on an online computer, before and after register)
//!   pqkeygen station   (the menu of the offline keygen ISO; see station/mod.rs)
//!   pqkeygen speed --backend B   (one backend's speed test; the station runs it, see speed.rs)
//!
//! Secrets never come as flags. The mnemonic, BIP-39 passphrase and keystore password come from the terminal (no
//! echo) or from files (`/dev/fd/N` works). Without --mnemonic-file, stdin must be a terminal.

mod lists;
mod progress;
mod register;
mod speed;
// The station mounts and formats disks with Linux calls; it runs only on the ISO.
#[cfg(target_os = "linux")]
mod station;
mod sys;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use pqkeygen_backend::{DeviceKind, Spec, SubtreeBackend, XmssJob};
use pqkeygen_core::ckpt::CkptKey;
use pqkeygen_core::derive::{self, KeySeeds, Mnemonic, MnemonicLanguage, Path};
use pqkeygen_core::keygen::{self, KeyOutput, KeySpec, Options, VrfChoice};
use pqkeygen_core::keystore::{self, Kdf, Keystore, Public};
use pqkeygen_core::network::{self, Network};
use pqkeygen_core::seeds::AccountSeeds;
use pqkeygen_core::{ecc, hex, output, protection};
use zeroize::Zeroizing;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: sys::Wiping<std::alloc::System> = sys::Wiping(std::alloc::System);

const USAGE: &str = "\
usage:
  pqkeygen list-backends
  pqkeygen generate --network NAME --validators A..B --out DIR [options]
  pqkeygen generate --account-seeds-file F --out DIR [options]
                             keys from account seeds, for a rented machine that must not have the mnemonic
                             (docs/tee-protocol.md). No keystores and no signing_protection files
  pqkeygen register --network NAME --from-json FILE --out DIR [options]
  pqkeygen validators-file --network NAME --deposit-data FILE|--pubkeys FILE [options]
  pqkeygen check-registration --network NAME --file FILE [options]
                             (pqkeygen help: the options of the last three)
  pqkeygen station           the guided keygen of the offline station ISO (runs as root, erases USB disks)

generate options:
  --network NAME             mainnet, hoodi or sepolia. This or --network-file is required.
  --network-file FILE        another network: a JSON file with its name, chain id, genesis validators root and fork
                             versions (docs/usage.md)
  --validators A..B          accounts A to B-1; also A..=B or a single A. Required.
  --out DIR                  output directory (0700): manifest.json and validator_keys/. A rerun skips the keys the
                             manifest has and adds the others. Required.
  --account-seeds-file F     in place of --network, --validators and the mnemonic: chain, indices and account seeds.
                             /dev/stdin and /dev/fd/N work
  --backend SPEC             cpu (default), cuda[:N], vulkan[:N], hip[:N], sycl[:N] or metal[:N] (see list-backends)
  --threads N                CPU threads for the cpu backend, checks and the CPU VRF (default: all)
  --vrf cpu|gpu|auto         where the VRF tree is built: the CPU, the backend's GPU, or auto (default): the GPU
                             if it is a discrete GPU with a VRF kernel, else the CPU (metal too: there the CPU
                             VRF runs alongside leanXMSS)
  --b B                      leaf indices 0..2^B (default 32, the full key)
  --pruned                   allow B from 16 to 31: small trial keys for development networks, never for mainnet
  --checkpoint-dir DIR       default OUT/checkpoints
  --checkpoint-key-file F    MAC key for checkpoints, created if missing; without it a per-run random key is used
                             and a restarted run rebuilds everything
  --mnemonic-file F          mnemonic from a file instead of the terminal
  --mnemonic-language L      the mnemonic's BIP-39 word list: english, chinese_simplified, chinese_traditional,
                             czech, french, italian, japanese, korean, portuguese or spanish (default: detected)
  --passphrase-file F        BIP-39 passphrase from a file, which must not be empty
  --no-passphrase            empty BIP-39 passphrase, no prompt
  --keystore-password-file F ERC-8519 keystore password from a file
  --no-keystore              write no keystore (public bundle only, e.g. on a keygen station)
  --kdf scrypt|pbkdf2        keystore KDF (default scrypt, n = 2^18)
  --samples N                level-10 nodes the CPU recomputes per key (default 256, plus first and last)
  --auth-paths N             auth paths checked per key (default 16, plus first and last)
  --passes N                 build every cached node N times (1 to 5) and accept it when all builds agree; a
                             mismatch is settled by a strict majority of more builds (default: 2 on GPUs, 1 on
                             CPU devices)
  --i-accept-mainnet         with mainnet: go on without the yes/no question (needed when stdin is not a terminal)
  --i-accept-single-pass     with --passes 1: accept the risk without the yes/no question (needed when stdin is
                             not a terminal); the warning is still printed and recorded
  --allow-network            run even while a network interface other than loopback is up (default: refuse)
  --plain-progress           print log lines instead of the live progress view, as without a terminal
  --force                    build finished validators again, over their files. It must give the same key. The
                             signing_protection file stays as it is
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

    /// The value of an option that [`Args::value`] takes later.
    fn peek(&self, name: &str) -> Option<&str> {
        let i = self.rest.iter().position(|a| a == name)?;
        self.rest.get(i + 1).map(String::as_str)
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

/// The network of `--network` or `--network-file`.
fn network_arg(args: &mut Args) -> Result<Network, String> {
    match (args.value("--network")?, args.value("--network-file")?) {
        (Some(name), None) => network::by_name(&name),
        (None, Some(f)) => {
            let bytes = output::read_at_most(&PathBuf::from(&f), network::MAX_FILE).map_err(|e| e.to_string())?;
            Network::from_file(&bytes).map_err(|e| format!("{f}: {e}"))
        }
        (Some(_), Some(_)) => Err("give --network or --network-file, not both".into()),
        (None, None) => Err("--network NAME or --network-file FILE is required".into()),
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
        "validators-file" => lists::validators_file(args),
        "check-registration" => lists::check_registration(args),
        #[cfg(target_os = "linux")]
        "station" => station::run(args),
        #[cfg(target_os = "linux")]
        "speed" => speed::run(args),
        #[cfg(not(target_os = "linux"))]
        "station" => Err("the station runs on Linux only (the offline keygen ISO)".into()),
        "-h" | "--help" | "help" => {
            print!("{USAGE}\n{}\n{}", register::USAGE, lists::USAGE);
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

const MAINNET_WARNING: &str = "WARNING: pqkeygen is for devnets and testnets, not for mainnet. The formats can still change, \
                               and keys made\nnow may not be valid when mainnet takes post-quantum keys.";

fn accept_mainnet(flag: bool) -> Result<(), String> {
    eprintln!("\n{MAINNET_WARNING}\n");
    if flag {
        eprintln!("--i-accept-mainnet: going on");
        return Ok(());
    }
    if !sys::stdin_is_tty() {
        return Err("stdin is not a terminal. Pass --i-accept-mainnet to make mainnet keys".into());
    }
    let answer = sys::prompt_line("Make mainnet keys all the same? Type yes to go on [no]: ");
    match answer.map_err(|e| format!("terminal: {e}"))?.trim() {
        "yes" => Ok(()),
        _ => Err("stopped. Nothing was written".into()),
    }
}

/// `--passphrase-file` and `--no-passphrase`.
fn passphrase_args(args: &mut Args) -> Result<(Option<String>, bool), String> {
    let (file, none) = (args.value("--passphrase-file")?, args.flag("--no-passphrase"));
    if file.is_some() && none {
        return Err("--passphrase-file and --no-passphrase contradict each other".into());
    }
    Ok((file, none))
}

/// The BIP-39 passphrase. A typed one is asked twice: a wrong one gives other keys and no error.
fn passphrase(file: Option<String>) -> Result<Zeroizing<String>, String> {
    let typed = file.is_none();
    let a = secret(file, "BIP-39 passphrase (empty for none): ", false)?;
    // A command behind /dev/fd/N that fails gives nothing, and the keys would be other ones.
    if !typed && a.is_empty() {
        return Err("--passphrase-file is empty. For a mnemonic without a passphrase, use --no-passphrase".into());
    }
    if typed && !a.is_empty() && secret(None, "again: ", false)? != a {
        return Err("the two entries differ".into());
    }
    Ok(a)
}

struct Common {
    backend: Box<dyn SubtreeBackend>,
    opts: Options,
    out: PathBuf,
    ckpt_dir: PathBuf,
    /// Random until [`Common::open_ckpt_key`].
    ckpt_key: CkptKey,
    ckpt_key_file: Option<PathBuf>,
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
    /// shown it warns without asking.
    fn confirm(self) -> Result<Common, String> {
        let info = self.backend.info();
        let n = self.opts.passes.unwrap_or_else(|| keygen::passes_default(&info));
        let why = if self.opts.passes.is_some() { "--passes" } else { "default for this device" };
        eprintln!("{n} pass{} ({why})", if n == 1 { "" } else { "es" });
        let ecc = ecc::read_in(&self.opts.edac_dir);
        eprintln!(
            "ECC memory (EDAC): {}{}{}{}{}",
            ecc.status,
            if ecc.status == ecc::Status::InBand {
                " (the firmware may protect only a part of the memory)"
            } else {
                ""
            },
            ecc.corrected.map_or(String::new(), |n| format!(", {n} corrected errors since boot")),
            ecc.uncorrected.map_or(String::new(), |n| format!(", {n} uncorrected")),
            ecc::platform_note().filter(|_| ecc.controllers.is_empty()).map_or(String::new(), |n| format!(" ({n})"))
        );
        let (warning, single_pass_accepted_by) = if n >= 2 {
            let warning = (!ecc.shown()).then(|| output::no_ecc_warning(n));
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
                return Err("stdin is not a terminal. Pass --passes 2, or --i-accept-single-pass to accept \
                            the risk above. Nothing was written."
                    .into());
            };
            (Some(warning), Some(how.to_string()))
        };
        Ok(Common {
            backend: self.backend,
            opts: self.opts,
            out: self.out,
            ckpt_dir: self.ckpt_dir,
            ckpt_key: CkptKey::random().map_err(|e| e.to_string())?,
            ckpt_key_file: self.ckpt_key_file,
            run: output::RunNotes {
                time: output::unix_now(),
                ecc,
                single_pass_accepted_by,
                mnemonic_languages: vec![],
            },
            warning,
        })
    }
}

const BANNER: &str =
    "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!";

impl Common {
    /// Opens or creates the checkpoint key file, if the run has one. The first thing a run writes, so it comes after
    /// every check of the output directory.
    fn open_ckpt_key(&mut self) -> Result<(), String> {
        let Some(f) = &self.ckpt_key_file else { return Ok(()) };
        self.ckpt_key = if f.exists() {
            sys::warn_if_shared(f);
            CkptKey::from_file(f)
        } else {
            eprintln!("creating checkpoint key file {}", f.display());
            CkptKey::create_file(f)
        }
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The single-pass or no-ECC warning again at the end of the run.
    fn warn_again(&self) {
        if let Some(w) = &self.warning {
            eprintln!("\n{BANNER}\n{w}\n{BANNER}");
        }
    }
}

/// For every run that makes or registers trial keys.
fn trial_warning(b: u32) -> String {
    format!("WARNING: TRIAL KEYS of height {b}, for development networks only. Never use them on mainnet.")
}

fn b_arg(args: &mut Args) -> Result<u32, String> {
    let b: u32 = args.num("--b")?.unwrap_or(32);
    let pruned = args.flag("--pruned");
    if !(protection::MIN_B..=32).contains(&b) {
        return Err(format!("--b must be {} to 32", protection::MIN_B));
    }
    if b < 32 && !pruned {
        return Err(format!("--b {b} builds a pruned key; pass --pruned to allow it"));
    }
    if b < 32 {
        eprintln!("{}", trial_warning(b));
    }
    Ok(b)
}

/// `generate --account-seeds-file`: chain and indices come from the file too, which is a pipe on the rented machine. The
/// used-leaf files and the keystores are made later, on the offline station.
fn generate_from_seeds(mut args: Args) -> Result<(), String> {
    let t0 = Instant::now();
    let file = args.value("--account-seeds-file")?.expect("peeked");
    let b = b_arg(&mut args)?;
    let live = !args.flag("--plain-progress") && progress::stderr_can_show();
    // There is nothing to encrypt, so the flag changes nothing.
    args.flag("--no-keystore");
    let mainnet = args.flag("--i-accept-mainnet");
    let setup = common(&mut args)?;
    args.done()?;
    sys::warn_if_shared(&PathBuf::from(&file));
    let from = std::fs::File::open(&file).map_err(|e| format!("{file}: {e}"))?;
    let keys = AccountSeeds::read(from)?;
    keystore::check_height(keys.chain_id(), b).map_err(|e| e.to_string())?;
    if keys.chain_id() == 1 {
        accept_mainnet(mainnet)?;
    }
    let mut c = setup.confirm()?;
    let registered = register::Old::read(&c.out)?;
    let before = |index: u32, seeds: &KeySeeds| {
        let path = Path::validator(keys.chain_id(), index).map_err(|e| e.to_string())?;
        output::one_height(&c.out, &path, &seeds.xmss, b, &registered.pubkeys(&path)).map_err(|e| e.to_string())?;
        let job = XmssJob::new(&seeds.xmss, b).ok_or("--b")?;
        let done = output::before_build(&c.out, &path, false, None, Some(job.public_param()));
        Ok::<_, String>((path, done.map_err(|e| e.to_string())?))
    };
    let mut todo = Vec::new();
    let mut finished = Vec::new();
    for (index, seed) in keys.keys() {
        let seeds = KeySeeds::from_account_seed(seed);
        let (path, done) = before(*index, &seeds)?;
        finished.push(done.is_some());
        todo.push((path, seeds, done));
    }
    c.open_ckpt_key()?;
    let view = live.then(|| {
        progress::quiet_on_panic();
        let passes = c.opts.passes.unwrap_or_else(|| keygen::passes_default(&c.backend.info()));
        let screen = progress::Screen {
            out: Box::new(|s| eprint!("{s}")),
            size: Box::new(|| sys::terminal_size(2)),
            gpu_temp: Box::new(|| None),
            head: vec![],
        };
        progress::View::new(screen, c.opts.progress.clone(), passes, None, finished)
    });
    let view = view.as_ref();
    let mut build_all = || -> Result<(), String> {
        for (i, (path, seeds, done)) in todo.iter().enumerate() {
            let say = |line: &str| {
                let full = format!("{} {path}: {line}", elapsed(t0));
                match view {
                    Some(view) => view.line(line, &full),
                    None => eprintln!("{full}"),
                }
            };
            if let Some(e) = done {
                say(&format!("done already (pubkey {}), skipped", e.pubkey));
                if let Some(view) = view {
                    view.key_skipped(i);
                }
                continue;
            }
            if let Some(view) = view {
                view.start_key(i);
            }
            let spec = KeySpec { path: *path, b };
            let store = Store { keystore: &|_| Ok(None), gvr: None, force: false, seed: None, second_copy_of: None };
            build_one(&mut c, seeds, &spec, &store, &say).map_err(|e| with_suspects(e, &c.out))?;
            if let Some(view) = view {
                view.key_done(path.account, "OK");
            }
        }
        c.backend.wipe().map_err(|e| e.to_string())
    };
    match view {
        Some(view) => view.watch(build_all)?,
        None => build_all()?,
    }
    c.warn_again();
    Ok(())
}

fn generate(mut args: Args) -> Result<(), String> {
    if args.peek("--account-seeds-file").is_some() {
        return generate_from_seeds(args);
    }
    let t0 = Instant::now();
    let Network { chain_id, genesis_validators_root: gvr, .. } = network_arg(&mut args)?;
    let accounts = parse_range(&args.value("--validators")?.ok_or("--validators is required")?)?;
    let b = b_arg(&mut args)?;
    let mnemonic_file = args.value("--mnemonic-file")?;
    let language: Option<MnemonicLanguage> = args
        .value("--mnemonic-language")?
        .map(|l| l.parse())
        .transpose()
        .map_err(|e| format!("--mnemonic-language: {e}"))?;
    let (passphrase_file, no_passphrase) = passphrase_args(&mut args)?;
    let password_file = args.value("--keystore-password-file")?;
    let no_keystore = args.flag("--no-keystore");
    let kdf = match args.value("--kdf")?.as_deref() {
        None | Some("scrypt") => Kdf::SCRYPT,
        Some("pbkdf2") => Kdf::PBKDF2,
        Some(other) => return Err(format!("--kdf {other}: scrypt or pbkdf2")),
    };
    let force = args.flag("--force");
    let live = !args.flag("--plain-progress") && progress::stderr_can_show();
    // Validate every path and index before asking for any secret.
    let paths: Vec<Path> =
        accounts.clone().map(|a| Path::validator(chain_id, a).map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
    if mnemonic_file.is_none() && !sys::stdin_is_tty() {
        return Err("stdin is not a terminal: pass --mnemonic-file (and the other secret files) instead".into());
    }
    keystore::check_height(chain_id, b).map_err(|e| e.to_string())?;
    if chain_id == 1 {
        accept_mainnet(args.flag("--i-accept-mainnet"))?;
    }
    let out = PathBuf::from(args.peek("--out").ok_or("--out is required")?);
    for path in &paths {
        output::before_build(&out, path, force, Some(&gvr), None).map_err(|e| e.to_string())?;
    }
    let backend = args.peek("--backend").and_then(|s| s.parse::<Spec>().ok());
    let first_card = backend.is_none_or(|s| s.device.unwrap_or(0) == 0);
    let setup = common(&mut args)?;
    args.done()?;
    let mut c = setup.confirm()?;

    let typed = secret(mnemonic_file, "mnemonic: ", false)?;
    let mnemonic = Mnemonic::parse(&typed, language).map_err(|e| e.to_string())?;
    drop(typed);
    confirm_language(mnemonic.languages(), language.is_some())?;
    c.run.mnemonic_languages = mnemonic.languages().to_vec();
    let passphrase = if no_passphrase { Zeroizing::new(String::new()) } else { passphrase(passphrase_file)? };
    let seed = mnemonic.to_seed(&passphrase);
    drop((mnemonic, passphrase));
    // The folder's other keys, and a used-leaf file that waits for its key, must be of this mnemonic.
    output::check_mnemonic(&c.out, &seed[..]).map_err(|e| e.to_string())?;
    let registered = register::Old::read(&out)?;
    let before = |path: &Path| {
        let keys = registered.pubkeys(path);
        let xmss = output::key_seeds(&seed[..], path).map_err(|e| e.to_string())?.xmss;
        output::one_height(&out, path, &xmss, b, &keys).map_err(|e| e.to_string())?;
        let p = output::public_param(&seed[..], path, b).map_err(|e| e.to_string())?;
        let done = output::before_build(&out, path, force, Some(&gvr), Some(&p)).map_err(|e| e.to_string())?;
        if done.is_none()
            && keys.iter().any(|k| k.starts_with(&p))
            && !output::has_history(&out, path).map_err(|e| e.to_string())?
        {
            return Err(format!(
                "{path}: {} has a registration of this key, but the key has no signing_protection file in {}. A new one \
                 would forget the leaves this key has used. Put your latest copy back. Nothing was changed",
                register::REG_DIR,
                output::KEYS_DIR
            ));
        }
        if !no_keystore && done.as_ref().is_some_and(|e| e.keystore.is_none()) {
            return Err(format!(
                "{path}: this key is finished, but it was made without a keystore. Build it again with --force to get \
                 one, or pass --no-keystore"
            ));
        }
        Ok(done)
    };
    let finished: Vec<bool> = paths.iter().map(|path| Ok(before(path)?.is_some())).collect::<Result<_, String>>()?;
    for (k, older) in output::read_manifest(&out).map_err(|e| e.to_string())?.second_copies() {
        eprintln!(
            "WARNING: {} is a second copy of the key in {}. Do not sign with it or import it.",
            k.path, older.folder
        );
    }
    c.open_ckpt_key()?;
    let password = if no_keystore {
        None
    } else {
        let pw = secret(password_file, "keystore password: ", true)?;
        if keystore::encode_password(&pw).len() < 12 {
            eprintln!("WARNING: the keystore password is short; ERC-8519 asks for 128 bits of entropy");
        }
        Some(pw)
    };

    let view = live.then(|| {
        progress::quiet_on_panic();
        let info = c.backend.info();
        // The sensor is that of the first card.
        let gpu = info.device_kind != DeviceKind::Cpu && first_card;
        let screen = progress::Screen {
            out: Box::new(|s| eprint!("{s}")),
            size: Box::new(|| sys::terminal_size(2)),
            gpu_temp: Box::new(move || if gpu { gpu_temp() } else { None }),
            head: vec![],
        };
        let passes = c.opts.passes.unwrap_or_else(|| keygen::passes_default(&info));
        progress::View::new(screen, c.opts.progress.clone(), passes, None, finished)
    });
    let view = view.as_ref();
    let mut built = 0;
    let mut build_all = || -> Result<(), String> {
        for (i, path) in paths.iter().enumerate() {
            let say = |line: &str| {
                let full = format!("{} {path}: {line}", elapsed(t0));
                match view {
                    Some(view) => view.line(line, &full),
                    None => eprintln!("{full}"),
                }
            };
            // Again: another process may have finished the key by now.
            if let Some(e) = before(path)? {
                say(&format!("done already (pubkey {}), skipped", e.pubkey));
                if let Some(view) = view {
                    view.key_skipped(i);
                }
                continue;
            }
            if let Some(view) = view {
                view.start_key(i);
            }
            let account_seed = derive::account_seed(&seed[..], path).map_err(|e| e.to_string())?;
            let seeds = KeySeeds::from_account_seed(&account_seed);
            let spec = KeySpec { path: *path, b };
            let ks = |key: &KeyOutput| -> Result<Option<Keystore>, String> {
                password.as_ref().map(|pw| make_keystore(&account_seed, pw, key, spec, kdf)).transpose()
            };
            let store = Store { keystore: &ks, gvr: Some(&gvr), force, seed: Some(&seed[..]), second_copy_of: None };
            let new = build_one(&mut c, &seeds, &spec, &store, &say).map_err(|e| with_suspects(e, &c.out))?;
            built += usize::from(new);
            match view {
                Some(view) if new => view.key_done(path.account, "OK"),
                Some(view) => view.key_skipped(i),
                None => {}
            }
        }
        c.backend.wipe().map_err(|e| e.to_string())
    };
    match view {
        Some(view) => view.watch(build_all)?,
        None => build_all()?,
    }
    eprintln!("{} done: {built} built, {} skipped", elapsed(t0), paths.len() - built);
    c.warn_again();
    Ok(())
}

#[cfg(target_os = "linux")]
fn gpu_temp() -> Option<String> {
    station::gpu_temp()
}

#[cfg(not(target_os = "linux"))]
fn gpu_temp() -> Option<String> {
    None
}

fn with_suspects(e: BuildError, out: &std::path::Path) -> String {
    match e.fault {
        Fault::WrongNode => e.why + &also_suspect(out),
        _ => e.why,
    }
}

/// After a wrong node: the finished keys in `out` that a GPU built, or can have built a part of. Other wrong nodes can be in
/// them. The backend that runs now need not be the one that gave the wrong node.
fn also_suspect(out: &std::path::Path) -> String {
    let keys = match output::read_manifest(out) {
        Ok(m) => m.keys,
        Err(e) => return format!("\nThe finished keys in {} can be wrong too: {e}", out.display()),
    };
    let paths: Vec<&str> = keys.iter().filter(|k| !k.cpu_only()).map(|k| k.path.as_str()).collect();
    if paths.is_empty() {
        return String::new();
    }
    format!(
        "\nFinished keys in {} that a GPU built can be wrong too: a check of a key samples its nodes. Do not register or \
         import them. Build them again with another backend in a new folder:\n  {}",
        out.display(),
        paths.join("\n  ")
    )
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

/// The ERC-8519 keystore of one account, read back once: the password check (which covers the public key, the VRF root and
/// the heights) and the secret.
fn make_keystore(
    account_seed: &[u8; 32],
    pw: &str,
    key: &KeyOutput,
    KeySpec { path, b }: KeySpec,
    kdf: Kdf,
) -> Result<Keystore, String> {
    let path = &path;
    let public = Public { pubkey: &key.pubkey, xmss_b: b, vrf: Some((&key.vrf_root, b)) };
    let ks = keystore::encrypt(account_seed, pw, &public, path, kdf).map_err(|e| e.to_string())?;
    let back = Keystore::from_json(&ks.to_json())
        .and_then(|k| k.decrypt(pw, path.chain_id, path.role))
        .map_err(|e| e.to_string())?;
    if back[..] != account_seed[..] {
        return Err(format!("{path}: keystore round trip gave another secret"));
    }
    Ok(ks)
}

type KeystoreFn<'a> = dyn Fn(&KeyOutput) -> Result<Option<Keystore>, String> + 'a;

/// How a key is stored.
struct Store<'a> {
    keystore: &'a KeystoreFn<'a>,
    gvr: Option<&'a [u8; 32]>,
    force: bool,
    seed: Option<&'a [u8]>,
    second_copy_of: Option<output::OlderKey>,
}

/// Why [`build_one`] stopped.
struct BuildError {
    why: String,
    fault: Fault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The backend gave an error. What it built until then stays.
    Backend,
    /// The CPU's checks refuse a node of this key. No build uses its checkpoints again.
    WrongNode,
    /// The memory of the computer.
    Memory,
    Other,
}

impl Fault {
    fn of(e: &keygen::Error) -> Self {
        match e {
            keygen::Error::Backend(_) => Self::Backend,
            keygen::Error::Verify(_) => Self::WrongNode,
            keygen::Error::Memory(_) => Self::Memory,
            keygen::Error::Ckpt(_) | keygen::Error::Invalid(_) => Self::Other,
        }
    }
}

impl From<String> for BuildError {
    fn from(why: String) -> Self {
        Self { why, fault: Fault::Other }
    }
}

impl From<&str> for BuildError {
    fn from(why: &str) -> Self {
        why.to_string().into()
    }
}

impl From<BuildError> for String {
    fn from(e: BuildError) -> Self {
        e.why
    }
}

/// Builds one key, stores it with [`output::write_key`], then removes its checkpoints. `say` gets every log line,
/// without the path. `false` if another process finished the key in the meantime.
fn build_one(
    c: &mut Common,
    seeds: &KeySeeds,
    spec: &KeySpec,
    store: &Store,
    say: &(dyn Fn(&str) + Sync),
) -> Result<bool, BuildError> {
    let path = spec.path;
    let elsewhere = |e: &output::KeyEntry| {
        say(&format!("another pqkeygen finished this key first (pubkey {}); its files stay", e.pubkey));
        Ok(false)
    };
    say(&format!("building b={} on {}", spec.b, c.backend.info().kind));
    let r = keygen::build_key(seeds, spec, c.backend.as_mut(), &c.ckpt_dir, &c.ckpt_key, &c.opts, say);
    // Wipe the device after every key, also after a failure.
    let wiped = c.backend.wipe().map_err(|e| BuildError { why: e.to_string(), fault: Fault::Backend });
    let key = match r {
        Ok(key) => key,
        Err(e) => {
            // The other process has removed the checkpoints this build was using.
            if !store.force
                && matches!(Fault::of(&e), Fault::Backend | Fault::Other)
                && let Ok(Some(e)) = output::done(&c.out, &path)
            {
                wiped?;
                return elsewhere(&e);
            }
            return Err(BuildError { why: format!("{path}: {e}"), fault: Fault::of(&e) });
        }
    };
    wiped?;
    let ks = (store.keystore)(&key)?;
    let new = output::NewKey {
        spec,
        seeds,
        key: &key,
        keystore: ks.as_ref(),
        gvr: store.gvr,
        backend: &c.backend.info(),
        run: &c.run,
        force: store.force,
        seed: store.seed,
        second_copy_of: store.second_copy_of.clone(),
    };
    let entry = match output::write_key(&c.out, &new, &kill_point).map_err(|e| e.to_string())? {
        output::Written::New(e) => e,
        output::Written::Already(e) if e.pubkey == hex::encode(&key.pubkey) => return elsewhere(&e),
        output::Written::Already(e) => {
            return Err(format!(
                "{path}: another process stored another key (pubkey {}) while this one was built. Nothing was changed",
                e.pubkey
            )
            .into());
        }
    };
    keygen::remove_checkpoints(&c.ckpt_dir, &path).map_err(|e| e.to_string())?;
    let r = &key.report;
    say(&format!(
        "pubkey {} vrf_root {} | xmss {:.1} s, vrf {:.1} s ({}), verify {:.1} s, total {:.1} s | {}",
        entry.pubkey,
        entry.vrf_root,
        r.xmss_build_s,
        r.vrf_build_s,
        r.vrf_backend,
        r.verify_s,
        r.total_s,
        c.out.join(output::KEYS_DIR).join(&entry.xmss_cache.file).display()
    ));
    if r.passes >= 2 {
        say(&format!("{} passes, {} mismatched nodes, {} extra builds", r.passes, r.mismatches.len(), r.extra_builds));
    }
    Ok(true)
}

/// In test mode, PQKEYGEN_KILL_AT names the step of [`output::write_key`], of `register` or of a copy to the PUBLIC USB at
/// which the process kills itself.
fn kill_point(step: &str) {
    if test_mode() && std::env::var("PQKEYGEN_KILL_AT").as_deref() == Ok(step) {
        unsafe { libc::raise(libc::SIGKILL) };
    }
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
    let setup = common(&mut args)?;
    args.done()?;
    let mut c = setup.confirm()?;
    let seeds = KeySeeds { xmss: Zeroizing::new(xmss), vrf: Zeroizing::new(vrf) };
    // Chain id 1, an unused account: only names the output directory and the checkpoint binding.
    let spec = KeySpec { path: Path::validator(1, account).map_err(|e| e.to_string())?, b };
    let say = |line: &str| eprintln!("{} {}: {line}", elapsed(t0), spec.path);
    if let Some(e) = output::before_build(&c.out, &spec.path, false, None, None).map_err(|e| e.to_string())? {
        say(&format!("done already (pubkey {}), skipped", e.pubkey));
        return Ok(());
    }
    c.open_ckpt_key()?;
    let store = Store { keystore: &|_| Ok(None), gvr: None, force: false, seed: None, second_copy_of: None };
    build_one(&mut c, &seeds, &spec, &store, &say)?;
    c.backend.wipe().map_err(|e| e.to_string())?;
    c.warn_again();
    Ok(())
}
