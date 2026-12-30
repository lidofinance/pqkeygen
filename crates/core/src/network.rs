//! The networks: chain id, genesis validators root, fork version and the EIP-8483 contract.
//!
//! A network is built in, or it comes from a file in the format of the EthStaker deposit CLI's
//! `--devnet_chain_setting`. The file has no contract and no fee: it comes from an online computer, and a changed
//! address would send ETH to the wrong place. The operator names the built-in rules instead ([`Network::with_rules`]).
//! Nothing here guesses a contract version.

use serde_json::Value;

use crate::json::{self, printable};
use crate::register::Eip8483;
use crate::{derive, hex};

/// One chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub name: String,
    pub chain_id: u32,
    pub genesis_validators_root: [u8; 32],
    pub genesis_fork_version: [u8; 4],
    /// The registration contract's version, `None` when it is not known.
    pub contract: Option<Eip8483>,
}

/// Name, chain id, genesis validators root, genesis fork version. Hoodi: eth-clients/hoodi, metadata/config.yaml and
/// metadata/genesis_validators_root.txt. Mainnet and Sepolia: ethstaker_deposit/settings.py of
/// eth-educators/ethstaker-deposit-cli at afc4a20, with the chain ids of metadata/config.yaml in eth-clients/mainnet and
/// eth-clients/sepolia. None of the three has a known EIP-8483 contract.
const BUILT_IN: [(&str, u32, &str, &str); 3] = [
    ("mainnet", 1, "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95", "00000000"),
    ("hoodi", 560048, "212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f", "10000910"),
    ("sepolia", 11155111, "d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078", "90000069"),
];

/// The networks whose contract is known. Their chain id and genesis validators root were not published on 2026-12-26
/// (notes.ethereum.org/@ethpandaops/hegota-devnet-1, github.com/ethpandaops/hegota-devnets): they come from a network
/// file until they are, and then belong in [`BUILT_IN`].
///
/// hegota-devnet-2 has the contract of ethereum/sys-asm PR 64 and of EIP-8483 since PR 13058. The address before that
/// stays under a name of its own, for registrations that were made for it.
const RULES: [(&str, Eip8483); 3] = [
    ("hegota-devnet-1", Eip8483::HegotaDevnet1),
    ("hegota-devnet-2", Eip8483::Pr13058),
    ("hegota-devnet-2-old", Eip8483::Pr12998),
];

/// The names [`Network::with_rules`] takes, with the contract version of each.
pub fn rules() -> &'static [(&'static str, Eip8483)] {
    &RULES
}

/// The most bytes of a network file.
pub const MAX_FILE: u64 = 64 << 10;

const NAME_LEN: usize = 40;
const REQUIRED: [&str; 5] =
    ["network_name", "genesis_fork_version", "exit_fork_version", "chain_id", "genesis_validator_root"];
/// EthStaker's other keys, for deposits. They are checked and not used.
const AMOUNTS: [&str; 3] = ["multiplier", "min_activation_amount", "min_deposit_amount"];

/// The built-in networks that keys can be made for.
pub fn built_in() -> Vec<Network> {
    BUILT_IN
        .iter()
        .map(|&(name, chain_id, root, fork)| Network {
            name: name.into(),
            chain_id,
            genesis_validators_root: hex::decode_array(root).expect("a constant"),
            genesis_fork_version: hex::decode_array(fork).expect("a constant"),
            contract: RULES.iter().find(|r| r.0 == name).map(|r| r.1),
        })
        .collect()
}

pub fn by_chain_id(chain_id: u32) -> Option<Network> {
    built_in().into_iter().find(|n| n.chain_id == chain_id)
}

/// The built-in network `name`.
pub fn by_name(name: &str) -> Result<Network, String> {
    if let Some(n) = built_in().into_iter().find(|n| n.name == name) {
        return Ok(n);
    }
    if RULES.iter().any(|r| r.0 == name) {
        return Err(format!(
            "{name}: this version does not have its chain id and genesis validators root. Take them from the network's \
             page and use --network-file. For register, add --registration-contract {name}"
        ));
    }
    let names: Vec<String> = built_in().into_iter().map(|n| n.name).collect();
    Err(format!("unknown network {:?}: {}, or use --network-file", printable(name, NAME_LEN), names.join(", ")))
}

impl Network {
    /// Reads a network file: EthStaker's devnet_chain_setting object. pqkeygen also needs its optional keys `chain_id`
    /// and `genesis_validator_root`. A file for a built-in chain must have that chain's values.
    pub fn from_file(bytes: &[u8]) -> Result<Self, String> {
        let doc = json::strict(bytes)?;
        let doc = doc.as_object().ok_or("not a JSON object")?;
        for k in doc.keys() {
            if !REQUIRED.contains(&k.as_str()) && !AMOUNTS.contains(&k.as_str()) {
                return Err(format!("unknown key {:?}", printable(k, NAME_LEN)));
            }
        }
        if let Some(k) = REQUIRED.iter().find(|k| !doc.contains_key(**k)) {
            return Err(format!("no {k}"));
        }
        for k in AMOUNTS {
            if doc.get(k).is_some_and(|v| !v.as_f64().is_some_and(|n| n > 0.0)) {
                return Err(format!("{k} is not a number above 0"));
            }
        }
        let name = doc["network_name"].as_str().unwrap_or("").trim();
        if name.is_empty() || name.len() > NAME_LEN || printable(name, NAME_LEN) != name {
            return Err(format!("network_name is not a text of 1 to {NAME_LEN} printable ASCII characters"));
        }
        let chain_id = doc["chain_id"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| derive::Path::validator(n, 0).is_ok())
            .ok_or("chain_id is not a whole number from 1 to 2147483647")?;
        fn fixed<const N: usize>(doc: &serde_json::Map<String, Value>, k: &str) -> Result<[u8; N], String> {
            let h = doc[k].as_str().and_then(hex::decode_array::<N>);
            h.ok_or_else(|| format!("{k} is not {N} bytes of hex"))
        }
        fixed::<4>(doc, "exit_fork_version")?;
        let n = Network {
            name: name.into(),
            chain_id,
            genesis_validators_root: fixed(doc, "genesis_validator_root")?,
            genesis_fork_version: fixed(doc, "genesis_fork_version")?,
            contract: None,
        };
        for b in built_in() {
            let same = [
                n.name.eq_ignore_ascii_case(&b.name),
                n.chain_id == b.chain_id,
                n.genesis_validators_root == b.genesis_validators_root,
                n.genesis_fork_version == b.genesis_fork_version,
            ];
            if same == [true; 4] {
                return Ok(b);
            }
            if same.contains(&true) {
                return Err(format!(
                    "the file mixes values of {} with others. {} has chain id {}, genesis validators root 0x{} and \
                     genesis fork version 0x{}",
                    b.name,
                    b.name,
                    b.chain_id,
                    hex::encode(&b.genesis_validators_root),
                    hex::encode(&b.genesis_fork_version)
                ));
            }
        }
        Ok(n)
    }

    pub fn is_built_in(&self) -> bool {
        by_chain_id(self.chain_id).is_some()
    }

    /// The network with the contract of the built-in network `like`. Only for a network from a file: a built-in one
    /// has its own.
    pub fn with_rules(mut self, like: &str) -> Result<Self, String> {
        let names: Vec<&str> = RULES.iter().map(|r| r.0).collect();
        if self.is_built_in() {
            return Err(format!("--registration-contract does not go with {}, which is built in", self.name));
        }
        let rule = RULES.iter().find(|r| r.0 == like).ok_or_else(|| {
            format!("--registration-contract {:?}: {}", printable(like, NAME_LEN), names.join(" or "))
        })?;
        self.contract = Some(rule.1);
        Ok(self)
    }

    /// The contract, or why nothing can be registered.
    pub fn registration(&self) -> Result<Eip8483, String> {
        if self.chain_id == 1 {
            return Err(MAINNET_REFUSED.into());
        }
        self.contract.ok_or_else(|| {
            format!(
                "pqkeygen knows no EIP-8483 registration contract for {}. Your keys are fine. Register later. Nothing \
                 was signed",
                self.name
            )
        })
    }
}

/// Why chain id 1 is refused.
pub const MAINNET_REFUSED: &str = "chain id 1 (mainnet): refused. EIP-8483 is a draft and its versions differ \
                                   in domain, byte order, contract and fee; pqkeygen signs mainnet registrations only \
                                   once EIP-8483 is final. Your keys are fine. Nothing was signed";

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, chain_id: u32, root: &str, fork: &str) -> Vec<u8> {
        serde_json::json!({
            "network_name": name, "genesis_fork_version": fork, "exit_fork_version": "0x40000001",
            "chain_id": chain_id, "genesis_validator_root": root,
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn names() {
        assert_eq!(by_name("hoodi").unwrap().chain_id, 560048);
        assert_eq!(by_name("mainnet").unwrap().chain_id, 1);
        assert!(by_name("hegota-devnet-1").unwrap_err().contains("--network-file"));
        assert!(by_name("latest").unwrap_err().contains("unknown network"));
        // No version is guessed: today no built-in chain has a contract.
        for n in built_in() {
            let why = n.registration().unwrap_err();
            assert!(why.contains("Your keys are fine") && why.contains("Nothing was signed"), "{why}");
        }
    }

    #[test]
    fn mainnet_is_refused_even_with_a_contract() {
        let mut n = by_name("mainnet").unwrap();
        n.contract = Some(Eip8483::Pr12998);
        assert_eq!(n.registration(), Err(MAINNET_REFUSED.into()));
    }

    #[test]
    fn a_network_file() {
        let n = Network::from_file(&file("my-devnet", 7011, &"21".repeat(32), "0x10000001")).unwrap();
        assert_eq!((n.name.as_str(), n.chain_id, n.genesis_validators_root), ("my-devnet", 7011, [0x21; 32]));
        assert!(n.registration().unwrap_err().contains("Register later"));
        assert_eq!(n.clone().with_rules("hegota-devnet-1").unwrap().registration(), Ok(Eip8483::HegotaDevnet1));
        assert_eq!(n.clone().with_rules("hegota-devnet-2").unwrap().registration(), Ok(Eip8483::Pr13058));
        assert_eq!(n.clone().with_rules("hegota-devnet-2-old").unwrap().registration(), Ok(Eip8483::Pr12998));
        for bad in ["latest", "hoodi", "", "eip8483-pr12998", "eip8483-pr13058"] {
            assert!(n.clone().with_rules(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_file_of_a_built_in_chain_needs_its_values() {
        let hoodi = by_name("hoodi").unwrap();
        let root = hex::encode(&hoodi.genesis_validators_root);
        let same = Network::from_file(&file("hoodi", 560048, &root, "10000910")).unwrap();
        assert_eq!(same, hoodi);
        assert!(same.with_rules("hegota-devnet-1").unwrap_err().contains("built in"));
        let other = "21".repeat(32);
        for bad in [
            file("hoodi", 560048, &other, "10000910"),
            file("hoodi", 7011, &other, "0x10000001"),
            file("Hoodi", 7011, &other, "0x10000001"),
            file("x", 560048, &other, "0x10000001"),
            file("x", 7011, &root, "0x10000001"),
            file("x", 7011, &other, "10000910"),
            file("x", 1, &other, "0x10000001"),
        ] {
            assert!(Network::from_file(&bad).unwrap_err().contains("mixes values of"));
        }
    }

    #[test]
    fn bad_files() {
        let good: Value = serde_json::from_slice(&file("d", 7011, &"21".repeat(32), "0x10000001")).unwrap();
        let with = |k: &str, v: Value| {
            let mut d = good.clone();
            d[k] = v;
            Network::from_file(d.to_string().as_bytes()).unwrap_err()
        };
        assert!(with("contract", "0x00".into()).contains("unknown key \"contract\""));
        assert!(with("network_name", "a\u{1b}[2J".into()).contains("network_name"));
        assert!(with("network_name", "a".repeat(41).into()).contains("network_name"));
        for v in [Value::from(0), (1u64 << 31).into(), "7011".into(), 7011.0.into()] {
            assert!(with("chain_id", v).contains("chain_id"));
        }
        assert!(with("genesis_validator_root", "0x21".into()).contains("genesis_validator_root is not 32 bytes"));
        assert!(with("genesis_fork_version", 1.into()).contains("genesis_fork_version is not 4 bytes"));
        assert!(with("multiplier", 0.into()).contains("multiplier"));
        for k in REQUIRED {
            let mut d = good.clone();
            d.as_object_mut().unwrap().remove(k);
            assert!(Network::from_file(d.to_string().as_bytes()).unwrap_err().contains(k));
        }
        assert!(Network::from_file(b"[]").is_err());
    }
}
