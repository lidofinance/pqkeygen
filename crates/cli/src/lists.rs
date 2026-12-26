//! Two commands for the online computer, before and after `register`: `validators-file` makes the list, and
//! `check-registration` checks what came back. Neither needs a secret, so neither asks for an offline machine.

use std::io::Write;
use std::path::PathBuf;

use pqkeygen_core::register;
use pqkeygen_core::validators::{self, DEPOSIT_WARNING, File, Link, List};
use pqkeygen_core::{json, output};

use super::{Args, network_arg};

pub const USAGE: &str = "\
  pqkeygen validators-file --network NAME --deposit-data FILE|--pubkeys FILE [options]

validators-file: makes the validators.json for register and for the station, in the format of the EthStaker deposit
CLI's --from_json. It gives every validator the index of its key. Take out exited validators before you make the list.

validators-file options:
  --network NAME             or --network-file FILE, as for generate. Required.
  --deposit-data FILE        a deposit_data-*.json
  --pubkeys FILE             BLS public keys: a text file with one a line, or a JSON list
  --start-index N            index of the first validator, the others count up (default 0)
  --out FILE                 default validators.json. A file that is there is not overwritten.

  pqkeygen check-registration --network NAME --file FILE [options]

check-registration: checks a pq_registration_data file before you send the calls: the proof in every calldata, the
contract, the value and the chain, and prints its SHA-256 and the list code of its validators.

check-registration options:
  --network NAME             or --network-file FILE with --registration-contract NAME, as for register. Required.
  --file FILE                the pq_registration_data-*.json. Required.
  --sha256 H                 the hash you wrote down. Another hash is an error.
";

pub fn validators_file(mut args: Args) -> Result<(), String> {
    let network = network_arg(&mut args)?;
    let start: u32 = args.num("--start-index")?.unwrap_or(0);
    let (deposits, pubkeys) = (args.value("--deposit-data")?, args.value("--pubkeys")?);
    let out = PathBuf::from(args.value("--out")?.unwrap_or_else(|| "validators.json".into()));
    args.done()?;
    let read = |f: &str| output::read_at_most(&PathBuf::from(f), validators::MAX_FILE).map_err(|e| e.to_string());
    let list = match (deposits, pubkeys) {
        (Some(f), None) => {
            let file = File::parse(&read(&f)?).map_err(|e| format!("{f}: {e}"))?;
            if !file.is_deposit_file() {
                return Err(format!("{f}: not a deposit file"));
            }
            eprintln!("{DEPOSIT_WARNING}");
            file.list(&network, Some(start)).map_err(|e| format!("{f}: {e}"))?
        }
        (None, Some(f)) => {
            let keys = validators::pubkeys(&read(&f)?).map_err(|e| format!("{f}: {e}"))?;
            let link = |(n, bls_pubkey)| {
                let index = u32::try_from(n).ok().and_then(|n| start.checked_add(n));
                let index = index.filter(|&i| i <= pqkeygen_core::derive::Path::MAX_INDEX);
                index.map(|index| Link { index, bls_pubkey, sweep_threshold: 0 })
            };
            let links = keys.into_iter().enumerate().map(link).collect::<Option<_>>();
            List::new(network.chain_id, links.ok_or("--start-index is too high")?)?
        }
        _ => return Err("give --deposit-data FILE or --pubkeys FILE".into()),
    };
    let json = serde_json::to_string_pretty(&list.to_json()).expect("JSON values serialize");
    let mut f = std::fs::File::create_new(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    writeln!(f, "{json}").and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", out.display()))?;
    println!("Network      {} (chain id {})\n{}", network.name, network.chain_id, list.summary());
    println!("\nWrote {}. The station shows the same list code.", out.display());
    Ok(())
}

pub fn check_registration(mut args: Args) -> Result<(), String> {
    let network = super::register::network_with_rules(&mut args)?;
    let eip8483 = network.registration()?;
    let file = PathBuf::from(args.value("--file")?.ok_or("--file is required")?);
    let want = args.value("--sha256")?.map(|h| h.replace(char::is_whitespace, "").to_lowercase());
    args.done()?;
    let bytes = output::read_at_most(&file, register::MAX_FILE).map_err(|e| e.to_string())?;
    let name = file.display();
    let hash = output::sha256_hex(&bytes);
    println!("sha256       {hash}");
    if let Some(w) = &want
        && *w != hash
    {
        return Err(format!("{name}: this is not the file with the sha256 {}", json::printable(w, 64)));
    }
    let entries = register::read_entries(&bytes).map_err(|e| format!("{name}: {e}"))?;
    for e in &entries {
        let r = &e.registration.request;
        if r.chain_id != network.chain_id {
            return Err(format!("{name}: index {} is for chain id {}, not {}", e.index, r.chain_id, network.chain_id));
        }
        if r.eip8483 != eip8483 {
            return Err(format!(
                "{name}: index {} is for the contract {} ({}), but {} has {} ({})",
                e.index,
                r.eip8483.validator_contract(),
                r.eip8483.name(),
                network.name,
                eip8483.validator_contract(),
                eip8483.name()
            ));
        }
    }
    let links = entries.iter().map(|e| Link {
        index: e.index,
        bls_pubkey: e.registration.request.bls_pubkey,
        sweep_threshold: e.registration.request.sweep_threshold,
    });
    let list = List::new(network.chain_id, links.collect())?;
    println!("{}", super::register::target(&network, eip8483));
    println!("{}", list.summary());
    println!("\nGOOD: every proof, contract and value is right.");
    if want.is_none() {
        println!("Compare the sha256 with the one on your paper.");
    }
    println!("Send each calldata to the contract, with the value, from the validator's withdrawal address.");
    Ok(())
}
