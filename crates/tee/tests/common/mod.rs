//! A fake cloud for tests: a certificate authority in the shape of Google's, tokens that it signs, and a folder in place
//! of the bucket. No network, no real key.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::OnceLock;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use pqkeygen_core::derive::Path as KeyPath;
use pqkeygen_core::hex;
use pqkeygen_core::output::{self, FileInfo, Manifest};
use pqkeygen_tee::attest::{ConfidentialSpace, GpuModel, Release, Root};
use pqkeygen_tee::machine::{Built, Tokens};
use pqkeygen_tee::store::Store;
use rsa::PrivateKey;
use rsa::sha2::Sha256;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};

pub const IMAGE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
/// The time of every token.
pub const MADE: u64 = 1_798_300_000;

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let head = match len {
        0..=127 => vec![tag, len as u8],
        128..=255 => vec![tag, 0x81, len as u8],
        _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
    };
    [head, content.to_vec()].concat()
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn int(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len() - 1);
    let zero = if bytes[first] & 0x80 != 0 { vec![0] } else { vec![] };
    der(2, &[zero, bytes[first..].to_vec()].concat())
}

/// sha256WithRSAEncryption, or sha1WithRSAEncryption.
fn rsa_with(sha1: bool) -> Vec<u8> {
    seq(&[der(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, if sha1 { 5 } else { 11 }]), der(5, &[])])
}

fn name(cn: &str) -> Vec<u8> {
    seq(&[der(0x31, &seq(&[der(6, &[0x55, 4, 3]), der(12, cn.as_bytes())]))])
}

/// What a test can get wrong in a certificate.
#[derive(Clone, Copy, PartialEq)]
pub enum Flaw {
    None,
    NoCa,
    Expired,
    Sha1,
    OtherIssuer,
}

pub fn certificate(subject: &str, key: &PrivateKey, issuer: &str, by: &PrivateKey, ca: bool, flaw: Flaw) -> Vec<u8> {
    let extension = |oid: &[u8], value: Vec<u8>| seq(&[der(6, oid), der(1, &[0xff]), der(4, &value)]);
    let is_ca = ca && flaw != Flaw::NoCa;
    let constraints = extension(&[0x55, 0x1d, 0x13], seq(&if is_ca { vec![der(1, &[0xff])] } else { vec![] }));
    // keyCertSign and cRLSign, or digitalSignature.
    let usage = extension(&[0x55, 0x1d, 0x0f], der(3, if ca { &[1, 6] } else { &[7, 0x80] }));
    let to: &[u8] = if flaw == Flaw::Expired { b"250101000000Z" } else { b"340116221049Z" };
    let issuer = if flaw == Flaw::OtherIssuer { "somebody else" } else { issuer };
    let public = seq(&[int(&key.n_bytes()), int(&key.e_bytes())]);
    let algorithm = seq(&[der(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]), der(5, &[])]);
    let tbs = seq(&[
        der(0xa0, &int(&[2])),
        int(&[42]),
        rsa_with(flaw == Flaw::Sha1),
        name(issuer),
        seq(&[der(0x17, b"240119221050Z"), der(0x17, to)]),
        name(subject),
        seq(&[algorithm, der(3, &[vec![0], public].concat())]),
        der(0xa3, &seq(&[constraints, usage])),
    ]);
    let signature = by.pkcs1v15_sign::<Sha256>(&tbs).unwrap();
    seq(&[tbs, rsa_with(flaw == Flaw::Sha1), der(3, &[vec![0], signature].concat())])
}

pub fn new_key(bits: usize) -> PrivateKey {
    PrivateKey::new(&mut rsa::rand_core::UnwrapErr(getrandom_04::SysRng), bits).unwrap()
}

/// Root, intermediate and leaf, made once for a test program.
pub struct Authority {
    pub keys: [PrivateKey; 3],
}

pub fn authority() -> &'static Authority {
    static A: OnceLock<Authority> = OnceLock::new();
    A.get_or_init(|| Authority { keys: [new_key(2048), new_key(2048), new_key(2048)] })
}

impl Authority {
    pub fn root(&self) -> Vec<u8> {
        certificate("Test Root", &self.keys[0], "Test Root", &self.keys[0], true, Flaw::None)
    }

    /// Leaf, intermediate, root.
    pub fn chain(&self, leaf: Flaw, middle: Flaw) -> Vec<Vec<u8>> {
        let [r, m, l] = &self.keys;
        vec![
            certificate("Test Leaf", l, "Test Middle", m, false, leaf),
            certificate("Test Middle", m, "Test Root", r, true, middle),
            self.root(),
        ]
    }

    pub fn check(&self) -> ConfidentialSpace {
        ConfidentialSpace::test(Root::test(self.root()), release())
    }

    pub fn sign(&self, claims: &str) -> String {
        token(&json!({"alg": "RS256", "typ": "JWT"}), &self.chain(Flaw::None, Flaw::None), claims, &self.keys[2])
    }
}

pub fn token(header: &Value, chain: &[Vec<u8>], claims: &str, key: &PrivateKey) -> String {
    let mut header = header.clone();
    header["x5c"] = chain.iter().map(|c| Base64::encode_string(c)).collect();
    let part = |s: &str| Base64UrlUnpadded::encode_string(s.as_bytes());
    let signed = format!("{}.{}", part(&header.to_string()), part(claims));
    let signature = key.pkcs1v15_sign::<Sha256>(signed.as_bytes()).unwrap();
    format!("{signed}.{}", Base64UrlUnpadded::encode_string(&signature))
}

pub fn release() -> Release {
    Release {
        image_digests: vec![IMAGE.into()],
        gpus: vec![GpuModel {
            model: "GCP_NVIDIA_H100".into(),
            min_driver: "595.58.03".into(),
            min_firmware: "96.00.DB.00.02".into(),
        }],
    }
}

/// The claims of a good machine, in the shape of a real token of 2026-12-29. The names and numbers are made up.
pub fn claims(audience: &str, nonce: &str) -> Value {
    json!({
        "iss": "https://confidentialcomputing.googleapis.com",
        "aud": audience,
        "iat": MADE, "nbf": MADE, "exp": MADE + 3600,
        "eat_nonce": nonce,
        "sub": "https://www.googleapis.com/compute/v1/projects/test/zones/us-central1-a/instances/m",
        "dbgstat": "disabled-since-boot",
        "swname": "CONFIDENTIAL_SPACE",
        "swversion": ["261200"],
        "secboot": true,
        "oemid": 11129,
        "attester_tcb": ["INTEL"],
        "eat_profile": "https://cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims",
        "google_service_accounts": ["m@test.iam.gserviceaccount.com"],
        "tdx": {
            "gcp_attester_tcb_date": "2025-05-14T00:00:00Z",
            "gcp_attester_tcb_status": "UpToDate",
            "tcb_evaluation_data_number": 19
        },
        "hwmodel": "GCP_INTEL_TDX",
        "submods": {
            "confidential_space": {"monitoring_enabled": {"memory": false}, "support_attributes": ["LATEST", "STABLE", "USABLE"]},
            "container": {
                "image_digest": IMAGE,
                "args": ["/agent"],
                "env": {"HOSTNAME": "m", "LD_LIBRARY_PATH": "/usr/local/nvidia/lib64", "PATH": "/usr/bin"},
                "image_id": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "image_reference": "registry.example/pqkeygen-tee",
                "restart_policy": "Never"
            },
            "gce": {"project_id": "test", "project_number": "1", "zone": "us-central1-a", "instance_id": "2", "instance_name": "m"},
            "nvidia_gpu": {
                "cc_mode": "ON",
                "cc_feature": "SPT",
                "gpus": [{
                    "hwmodel": "GCP_NVIDIA_H100",
                    "driver_version": "595.58.03",
                    "vbios_version": "96.00.DB.00.02",
                    "ueid": "0x00112233445566778899aabbccddeeff00112233",
                    "l4_serial_number": "0x410011223344556677"
                }]
            }
        }
    })
}

/// The launcher of a good machine.
pub struct GoodMachine;

impl Tokens for GoodMachine {
    fn token(&self, audience: &str, nonce: &str) -> Result<String, String> {
        Ok(authority().sign(&claims(audience, nonce).to_string()))
    }
}

/// A folder in place of a bucket.
pub struct Folder(pub PathBuf);

impl Store for Folder {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let to = self.0.join(name);
        std::fs::create_dir_all(to.parent().unwrap()).map_err(|e| e.to_string())?;
        let tmp = to.with_extension("tmp");
        std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, &to)).map_err(|e| format!("{name}: {e}"))
    }

    fn get(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
        match std::fs::read(self.0.join(name)) {
            Ok(b) if b.len() > max => Err(format!("{name} has more than {max} bytes")),
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{name}: {e}")),
        }
    }

    fn set_aside(&self, name: &str) -> Result<(), String> {
        let (from, to) = (self.0.join(name), self.0.join("aside").join(name));
        std::fs::create_dir_all(to.parent().unwrap()).map_err(|e| e.to_string())?;
        match std::fs::rename(from, to) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{name}: {e}")),
            _ => Ok(()),
        }
    }
}

/// A finished trial key with made-up nodes: a record looks right to everybody without the key of the MACs. `salt` makes two
/// builds of an index different.
pub fn made_up(index: u32, salt: u8) -> Built {
    let (nodes, vrf) = (vec![salt; 1000], vec![salt ^ 0xff; 300]);
    let some = include_bytes!("../../../../fuzz/seeds/manifest/pruned");
    let mut entry = Manifest::from_json(some).unwrap().keys.remove(0);
    entry.path = KeyPath::validator(560048, index).unwrap().to_string();
    (entry.account, entry.time, entry.b) = (index, MADE, 16);
    (entry.leaf_indices, entry.vrf_slots) = ([0, 0xffff], [0, 0xffff]);
    (entry.pubkey, entry.vrf_root) = (hex::encode(&[salt; 40]), hex::encode(&[6; 40]));
    (entry.backend, entry.passes.passes) = ("cuda: NVIDIA H100 80GB HBM3 [xmss+vrf]".into(), 2);
    entry.leanvm_commit = output::LEANVM_COMMIT.into();
    let [xmss_name, vrf_name] = entry.names().caches();
    let info = |file, bytes: &[u8]| FileInfo {
        file,
        format: "made up".into(),
        bytes: bytes.len() as u64,
        sha256: output::sha256_hex(bytes),
    };
    (entry.xmss_cache, entry.vrf_cache) = (info(xmss_name, &nodes), info(vrf_name, &vrf));
    Built { entry, nodes, vrf }
}

/// An empty folder of its own for a test.
pub fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqkeygen-tee-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
