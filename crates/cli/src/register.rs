//! `pqkeygen register`: the EIP-8483 proof of possession of each validator, its EIP-8559 record, and the
//! registration calldata.
//!
//! The key comes from the validator's ERC-8519 keystore and caches in the generate output, or is rebuilt from
//! the mnemonic (`--from-mnemonic`, the same build and checks as generate). The leaf is ERC-8570's occasional leaf
//! over the key's EIP-8559 history, and is written to the EIP-8559 file before the key signs.

use std::path::{Path as FsPath, PathBuf};
use std::time::Instant;

use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey};
use pqkeygen_core::derive::{self, KeySeeds, Mnemonic, MnemonicLanguage, Path};
use pqkeygen_core::hex;
use pqkeygen_core::keygen::{self, KeySpec};
use pqkeygen_core::keystore::Keystore;
use pqkeygen_core::output::{self, Found, KeyEntry, Names};
use pqkeygen_core::protection::{self, Interchange};
use pqkeygen_core::register::{self, Eip8483, Registration, Request};
use zeroize::Zeroizing;

use super::{Args, b_arg, common, confirm_language, elapsed, parse_range, secret, sys, test_mode};

/// Why chain id 1 is refused.
pub const MAINNET_REFUSED: &str = "chain id 1 (mainnet): refused. EIP-8483 is a draft and its two versions differ \
                                   in domain, byte order, contract and fee; pqkeygen signs mainnet registrations only \
                                   once EIP-8483 is final. Nothing was signed.";

pub const USAGE: &str = "\
  pqkeygen register --eip8483 VERSION --chain-id ID --validators A..B --out DIR --bls-pubkeys-file F [options]

register: signs each validator's EIP-8483 proof of possession at its ERC-8570 occasional leaf, records the leaf in
the validator's EIP-8559 file before signing, and writes the registration calldata to
DIR/pq_registrations/pq_registration_data-<unix time>.json. Send each calldata from the validator's withdrawal
address. Nothing else is signed: EIP-8483 needs the BLS public key only, no BLS signature.

register options:
  --eip8483 VERSION          hegota-devnet-1 (EIPs 113fd339: contract 0x8874...8483, fee 0.0005 ETH) or
                             eip8483-pr12998 (hegota-devnet-2 draft: contract 0x4971...8483, no fee). Required.
  --chain-id ID              chain id, signed into the proof. Required. Chain id 1 (mainnet) is refused until
                             EIP-8483 is final.
  --validators A..B          accounts, as for generate. Required.
  --out DIR                  the generate output directory: keys are read from DIR/validator_keys/ as DIR/manifest.json
                             lists them, and each EIP-8559 file is updated there. Required.
  --bls-pubkeys-file F       the validators' BLS public keys, 48-byte hex, one per line, in account order (blank
                             lines and lines starting with # are skipped). Required.
  --sweep-threshold N        whole ETH, the same for every validator: 0 (none, default) or 32 to 8192. Not signed.
  --genesis-validators-root H  the chain's, for the EIP-8559 file (built in for mainnet, sepolia and hoodi)
  --signing-protection F     the EIP-8559 file to read and update for every validator (default: each validator's
                             signing_protection file in DIR/validator_keys/, which is updated in any case if it is
                             there). Give the file of every signer that ever signed with these keys.
  --no-history               a key with no EIP-8559 file has never signed: go on without asking (needed when stdin
                             is not a terminal and a file is missing)
  --keystore-password-file F keystore password from a file (keystore mode, the default)
  --from-mnemonic            rebuild each key from the mnemonic instead of reading its keystore, with the generate
                             options --mnemonic-file, --mnemonic-language, --passphrase-file, --no-passphrase, --b,
                             --pruned, --backend, --threads, --vrf, --passes, --i-accept-single-pass,
                             --checkpoint-dir, --checkpoint-key-file, --samples, --auth-paths
  --allow-network            run even while a network interface other than loopback is up
";

/// Reads the BLS public keys, one per line.
fn bls_pubkeys(file: &FsPath, n: usize) -> Result<Vec<[u8; 48]>, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut keys: Vec<[u8; 48]> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let k = hex::decode_array::<48>(line)
            .ok_or_else(|| format!("{} line {}: not a 48-byte hex BLS public key", file.display(), i + 1))?;
        register::check_bls_pubkey(&k).map_err(|e| format!("{} line {}: {e}", file.display(), i + 1))?;
        if keys.contains(&k) {
            return Err(format!("{} line {}: the same BLS public key twice", file.display(), i + 1));
        }
        keys.push(k);
    }
    if keys.len() != n {
        return Err(format!("{}: {} BLS public keys for {n} validators", file.display(), keys.len()));
    }
    Ok(keys)
}

/// Where a key comes from.
enum Source {
    /// ERC-8519 keystore and caches in the output directory.
    Keystore { password_file: Option<String> },
    /// Rebuilt from the mnemonic.
    Mnemonic {
        mnemonic_file: Option<String>,
        language: Option<MnemonicLanguage>,
        passphrase_file: Option<String>,
        no_passphrase: bool,
        b: u32,
    },
    /// TEST ONLY: raw seeds and an output directory with one key (`build-test-seed`).
    TestSeed { xmss: Zeroizing<[u8; 32]>, vrf: Zeroizing<[u8; 32]>, bundle: PathBuf },
}

/// A loaded key: the signing key, its VRF root, and the leaves it has.
struct Loaded {
    sk: LeanXmssExpandedSecretKey,
    vrf_root: [u8; 40],
}

fn decode40(s: &str, what: &str) -> Result<[u8; 40], String> {
    hex::decode_array(s).ok_or_else(|| format!("{what} {s:?} is not 40 bytes of hex"))
}

fn load(out: &FsPath, e: &KeyEntry, seeds: &KeySeeds, pubkey: &[u8; 40]) -> Result<Loaded, String> {
    let (sk, _) = output::load_key(out, e, seeds, pubkey).map_err(|e| e.to_string())?;
    Ok(Loaded { sk, vrf_root: decode40(&e.vrf_root, "manifest vrf_root")? })
}

/// The keystore-mode key of `path` from `out`: the account seed under the password, the public key from the
/// keystore (its checksum covers it), and the caches.
fn load_keystore(out: &FsPath, path: &Path, password: &str) -> Result<Loaded, String> {
    let e = output::done(out, path).map_err(|e| e.to_string())?.ok_or_else(|| {
        format!("{path}: {} does not list this key. Without a keystore, use --from-mnemonic", output::MANIFEST)
    })?;
    let name = e.keystore.as_ref().ok_or_else(|| format!("{path}: the key has no keystore. Use --from-mnemonic"))?;
    let file = out.join(output::KEYS_DIR).join(name);
    let json = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let ks = Keystore::from_json(&json).map_err(|e| format!("{}: {e}", file.display()))?;
    if ks.path != path.to_string() {
        return Err(format!("{}: path {}, expected {path}", file.display(), ks.path));
    }
    let pubkey = decode40(&ks.pubkey, "keystore pubkey")?;
    if decode40(&e.pubkey, "manifest pubkey")? != pubkey {
        return Err(format!("{}: the manifest's public key is not the keystore's", file.display()));
    }
    let account_seed = ks.decrypt(password).map_err(|e| format!("{}: {e}", file.display()))?;
    load(out, &e, &KeySeeds::from_account_seed(&account_seed), &pubkey)
}

/// The EIP-8559 files of one validator.
struct History {
    /// The file to read and to update: `--signing-protection`, else the key's own.
    main: PathBuf,
    /// The key's own file, if there is one and `main` is another.
    own: Option<PathBuf>,
}

/// Finds the validator's EIP-8559 files. The key's own file is the one with the key's time in its name. Fails if there is
/// another one for the key, if the manifest names it and it is gone, or if the key was never finished. `time` names the
/// file of a key that is not in `out`, which --from-mnemonic can sign for.
fn history(out: &FsPath, path: &Path, given: &Option<PathBuf>, time: u64) -> Result<History, String> {
    let text = |e: output::Error| e.to_string();
    let manifest = output::read_manifest(out).map_err(text)?;
    let time = match output::find(out, &manifest, path).map_err(text)? {
        Found::Done(e) => {
            if given.is_none() {
                output::check_history(out, &e).map_err(text)?;
            }
            e.time
        }
        Found::History(t) => t,
        Found::Cut(_) => {
            return Err(format!(
                "{path}: a run was cut while it wrote this key. Run the same generate command again first. Nothing \
                 was signed"
            ));
        }
        Found::Nothing => time,
    };
    let own = out.join(output::KEYS_DIR).join(Names::new(path, time).signing_protection());
    let Some(given) = given else { return Ok(History { main: own, own: None }) };
    let same = match (given.canonicalize(), own.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    Ok(History { main: given.clone(), own: (!same && own.exists()).then_some(own) })
}

/// Signs one registration: the history read and the leaf recorded under the locks, the files written before the key
/// signs.
fn register_one(loaded: &Loaded, request: &Request, run: &Run, path: &Path) -> Result<(Registration, PathBuf), String> {
    let text = |e: protection::Error| e.to_string();
    let _folder = output::Lock::acquire(&run.out).map_err(|e| e.to_string())?;
    // Again, now that no other pqkeygen can change the directory.
    let History { main, own } = history(&run.out, path, &run.given_file, run.time)?;
    if let Some(parent) = main.parent().filter(|p| !p.as_os_str().is_empty()) {
        pqkeygen_core::ckpt::create_private_dir(parent).map_err(|e| e.to_string())?;
    }
    let _lock = protection::Lock::acquire(&main).map_err(text)?;
    let _own_lock = own.as_deref().map(protection::Lock::acquire).transpose().map_err(text)?;
    let read = |f: &FsPath| -> Result<Interchange, String> {
        Ok(protection::read(f, &run.gvr).map_err(text)?.unwrap_or_else(|| Interchange::new(run.gvr)))
    };
    let mut used = read(&main)?;
    let pubkey = loaded.sk.public_key().to_bytes();
    let mut own = own.map(|f| read(&f).map(|h| (f, h))).transpose()?;
    if let Some((_, h)) = &own {
        used.add_ranges(&pubkey, &h.history(&pubkey));
    }
    let reg = register::register(&loaded.sk, &loaded.vrf_root, request, &mut used, |h| {
        protection::write(&main, h).map_err(text)?;
        if let Some((f, own)) = &mut own {
            own.add_ranges(&pubkey, &h.history(&pubkey));
            protection::write(f, own).map_err(text)?;
        }
        if run.given_file.is_none() {
            output::record_history(&run.out, path).map_err(|e| e.to_string())?;
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    Ok((reg, main))
}

/// Asks once, before any key is loaded, about the validators that have no EIP-8559 file: ERC-8570 asks occasional
/// signers to get the key's file, and a key that signed elsewhere could sign at one of its leaves again.
fn confirm_missing_history(missing: &[PathBuf], no_history: bool) -> Result<(), String> {
    if missing.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = missing.iter().map(|f| format!("  {}", f.display())).collect();
    eprintln!(
        "No EIP-8559 signing protection file for {} validator(s):\n{}\nWithout it, pqkeygen takes the key as one that \
         has never signed: no proof of possession by another tool, never imported into a validator client or signer. \
         If one has, stop and pass that tool's file with --signing-protection.",
        missing.len(),
        list.join("\n")
    );
    if no_history {
        eprintln!("--no-history: going on");
        return Ok(());
    }
    if !sys::stdin_is_tty() {
        return Err("stdin is not a terminal, so nobody can confirm that. Pass --signing-protection with the file, \
                    or --no-history. Nothing was signed."
            .into());
    }
    let answer = sys::prompt_line("Have these keys never signed? Type yes to go on [no]: ")
        .map_err(|e| format!("terminal: {e}"))?;
    if answer.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err("stopped: missing EIP-8559 files not accepted. Nothing was signed.".into())
    }
}

/// Writes the registrations so far, in account order, to `file`.
fn write_registrations(file: &FsPath, entries: &[serde_json::Value]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(entries).expect("JSON values serialize");
    pqkeygen_core::ckpt::write_private(file, json.as_bytes()).map_err(|e| e.to_string())
}

pub fn run(mut args: Args) -> Result<(), String> {
    let t0 = Instant::now();
    let eip8483: Eip8483 = args.value("--eip8483")?.ok_or("--eip8483 is required")?.parse()?;
    let chain_id: u32 = args.num("--chain-id")?.ok_or("--chain-id is required")?;
    if chain_id == 1 {
        return Err(MAINNET_REFUSED.into());
    }
    let accounts = parse_range(&args.value("--validators")?.ok_or("--validators is required")?)?;
    let bls_file = PathBuf::from(args.value("--bls-pubkeys-file")?.ok_or("--bls-pubkeys-file is required")?);
    let sweep_threshold: u16 = args.num("--sweep-threshold")?.unwrap_or(0);
    register::check_sweep_threshold(sweep_threshold).map_err(|e| e.to_string())?;
    let gvr = match args.value("--genesis-validators-root")? {
        Some(h) => hex::decode_array::<32>(&h).ok_or("--genesis-validators-root: 32 bytes of hex")?,
        None => protection::known_genesis_validators_root(chain_id).ok_or_else(|| {
            format!("chain {chain_id}: pass --genesis-validators-root, which the EIP-8559 file needs")
        })?,
    };
    let given_file = args.value("--signing-protection")?.map(PathBuf::from);
    let no_history = args.flag("--no-history");
    let paths: Vec<Path> =
        accounts.clone().map(|a| Path::validator(chain_id, a).map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
    let keys = bls_pubkeys(&bls_file, paths.len())?;

    let source = if args.flag("--from-mnemonic") {
        let b = b_arg(&mut args)?;
        Source::Mnemonic {
            mnemonic_file: args.value("--mnemonic-file")?,
            language: args
                .value("--mnemonic-language")?
                .map(|l| l.parse())
                .transpose()
                .map_err(|e| format!("--mnemonic-language: {e}"))?,
            passphrase_file: args.value("--passphrase-file")?,
            no_passphrase: args.flag("--no-passphrase"),
            b,
        }
    } else if let Some(xmss) = args.value("--xmss-seed-hex")? {
        if !test_mode() {
            return Err("--xmss-seed-hex is for public test seeds only; set PQKEYGEN_ALLOW_TEST_SEEDS=1".into());
        }
        let vrf = args.value("--vrf-seed-hex")?.ok_or("--vrf-seed-hex is required with --xmss-seed-hex")?;
        let bundle = PathBuf::from(args.value("--bundle")?.ok_or("--bundle is required with --xmss-seed-hex")?);
        if paths.len() != 1 {
            return Err("--xmss-seed-hex signs for one validator".into());
        }
        Source::TestSeed {
            xmss: Zeroizing::new(hex::decode_array(&xmss).ok_or("xmss seed: 32 bytes hex")?),
            vrf: Zeroizing::new(hex::decode_array(&vrf).ok_or("vrf seed: 32 bytes hex")?),
            bundle,
        }
    } else {
        Source::Keystore { password_file: args.value("--keystore-password-file")? }
    };
    // A rebuild takes generate's build options, which also run the offline check.
    let (out, build) = match &source {
        Source::Mnemonic { mnemonic_file, .. } => {
            if mnemonic_file.is_none() && !sys::stdin_is_tty() {
                return Err("stdin is not a terminal: pass --mnemonic-file (and the other secret files)".into());
            }
            let setup = common(&mut args)?;
            args.done()?;
            let out = setup.out.clone();
            (out, Some(setup.confirm()?))
        }
        _ => {
            let out = PathBuf::from(args.value("--out")?.ok_or("--out is required")?);
            sys::check_offline(sys::interfaces_up(), args.flag("--allow-network"))?;
            args.done()?;
            (out, None)
        }
    };
    let time = output::unix_now();
    let run = Run { t0, time, eip8483, chain_id, sweep_threshold, gvr, given_file, no_history, out };
    sign_all(&run, &paths, &keys, source, build)
}

/// The settings of one register run.
struct Run {
    t0: Instant,
    time: u64,
    eip8483: Eip8483,
    chain_id: u32,
    sweep_threshold: u16,
    gvr: [u8; 32],
    given_file: Option<PathBuf>,
    no_history: bool,
    out: PathBuf,
}

fn sign_all(
    run: &Run,
    paths: &[Path],
    keys: &[[u8; 48]],
    source: Source,
    mut build: Option<super::Common>,
) -> Result<(), String> {
    let Run { t0, eip8483, chain_id, sweep_threshold, ref given_file, no_history, ref out, .. } = *run;
    let mut missing: Vec<PathBuf> = Vec::new();
    for p in paths {
        let main = history(out, p, given_file, run.time)?.main;
        if !main.exists() {
            missing.push(main);
        }
    }
    missing.dedup();
    confirm_missing_history(&missing, no_history)?;

    // Secrets, asked once for every validator.
    let password = match &source {
        Source::Keystore { password_file } => Some(secret(password_file.clone(), "keystore password: ", false)?),
        _ => None,
    };
    let seed = match &source {
        Source::Mnemonic { mnemonic_file, language, passphrase_file, no_passphrase, .. } => {
            let typed = secret(mnemonic_file.clone(), "mnemonic: ", false)?;
            let mnemonic = Mnemonic::parse(&typed, *language).map_err(|e| e.to_string())?;
            drop(typed);
            confirm_language(mnemonic.languages(), language.is_some())?;
            let passphrase = if *no_passphrase {
                Zeroizing::new(String::new())
            } else {
                secret(passphrase_file.clone(), "BIP-39 passphrase (empty for none): ", false)?
            };
            let seed = mnemonic.to_seed(&passphrase);
            // Before anything is built, signed or written.
            output::check_mnemonic(out, &seed[..]).map_err(|e| e.to_string())?;
            build.as_mut().expect("built for --from-mnemonic").open_ckpt_key()?;
            Some(seed)
        }
        _ => None,
    };

    let reg_dir = out.join("pq_registrations");
    pqkeygen_core::ckpt::create_private_dir(&reg_dir).map_err(|e| e.to_string())?;
    let reg_file = reg_dir.join(format!("pq_registration_data-{}.json", output::unix_now()));
    let mut entries = Vec::new();
    for (path, bls) in paths.iter().zip(keys) {
        let loaded = match &source {
            Source::Keystore { .. } => load_keystore(out, path, password.as_ref().expect("asked above"))?,
            Source::TestSeed { xmss, vrf, bundle } => {
                let seeds = KeySeeds { xmss: xmss.clone(), vrf: vrf.clone() };
                let m = output::read_manifest(bundle).map_err(|e| e.to_string())?;
                let [e] = m.keys.as_slice() else {
                    return Err(format!("{}: {} keys, want one", bundle.display(), m.keys.len()));
                };
                load(bundle, e, &seeds, &decode40(&e.pubkey, "manifest pubkey")?)?
            }
            Source::Mnemonic { b, .. } => {
                let c = build.as_mut().expect("built for --from-mnemonic");
                let account_seed =
                    derive::account_seed(&seed.as_ref().expect("asked above")[..], path).map_err(|e| e.to_string())?;
                let seeds = KeySeeds::from_account_seed(&account_seed);
                rebuild(c, &seeds, &KeySpec { path: *path, b: *b }, out, t0)?
            }
        };
        let request = Request { eip8483, chain_id, bls_pubkey: *bls, sweep_threshold };
        let (reg, file) = register_one(&loaded, &request, run, path).map_err(|e| format!("{path}: {e}"))?;
        eprintln!(
            "{} {path}: proof of possession at leaf {} for BLS 0x{}, leaf recorded in {}",
            elapsed(t0),
            reg.leaf,
            hex::encode(bls),
            file.display()
        );
        entries.push(reg.to_json(&path.to_string()));
        write_registrations(&reg_file, &entries)?;
    }
    if let Some(c) = build.as_mut() {
        c.backend.wipe().map_err(|e| e.to_string())?;
    }
    eprintln!(
        "{} done: {} registration(s) in {}\nSend each calldata to {} from the validator's withdrawal address with \
         value {} wei ({}).\nImport each key's EIP-8559 file, as it is now, into every signer of the key together \
         with the key, and never sign for it again with a copy of an older file.",
        elapsed(t0),
        entries.len(),
        reg_file.display(),
        eip8483.validator_contract(),
        eip8483.value_wei(),
        eip8483.name()
    );
    Ok(())
}

/// Rebuilds a key from the mnemonic with generate's build and checks, in memory. When the manifest in `out` lists the
/// key, its public key and VRF root must match the rebuilt ones.
fn rebuild(
    c: &mut super::Common,
    seeds: &KeySeeds,
    spec: &KeySpec,
    out: &FsPath,
    t0: Instant,
) -> Result<Loaded, String> {
    let path = spec.path;
    eprintln!("{} {path}: rebuilding b={} on {}", elapsed(t0), spec.b, c.backend.info().kind);
    let log = |line: &str| eprintln!("{} {path}: {line}", elapsed(t0));
    let r = keygen::build_key(seeds, spec, c.backend.as_mut(), &c.ckpt_dir, &c.ckpt_key, &c.opts, &log);
    let wiped = c.backend.wipe();
    let key = r.map_err(|e| format!("{path}: {e}"))?;
    wiped.map_err(|e| e.to_string())?;
    keygen::remove_checkpoints(&c.ckpt_dir, &path).map_err(|e| e.to_string())?;
    if let Some(m) = output::done(out, &path).map_err(|e| e.to_string())?
        && (decode40(&m.pubkey, "manifest pubkey")? != key.pubkey
            || decode40(&m.vrf_root, "manifest vrf_root")? != key.vrf_root)
    {
        return Err(format!(
            "{path}: the key rebuilt from the mnemonic (pubkey {}) is not the one in {} (pubkey {}): another \
                 mnemonic, passphrase or --b, or a damaged bundle",
            hex::encode(&key.pubkey),
            out.display(),
            m.pubkey
        ));
    }
    let sk = LeanXmssExpandedSecretKey::from_cache_bytes(
        &seeds.xmss,
        &LeanXmssPublicKey::from_bytes(&key.pubkey),
        &key.xmss_cache,
    )
    .ok_or_else(|| format!("{path}: VERIFICATION FAILED: the rebuilt cache does not load"))?;
    Ok(Loaded { sk, vrf_root: key.vrf_root })
}
