//! Whether a ticket is of a genuine machine: Google's signature, and what it says about the machine.
//!
//! The token is of Google's PKI type. Its header has the certificate chain, which ends at a root that is valid for ten years
//! and is part of this program, so the check needs no network and no key set that changes.
//!
//! [`Machine`] has no public constructor. Whoever has one has passed the check, and [`crate::seal::seal`] takes nothing
//! else. What a release accepts is in `release.json`, and the names of the claims are in this file only.

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use pqkeygen_core::json::{printable, strict};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::Sha256;
use rsa::signature::Verifier;
use rsa::{BoxedUint, PublicKey};
use serde_json::Value;
use x509_cert::Certificate;
use x509_cert::der::asn1::UintRef;
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::{Decode, Encode, Reader, SliceReader};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use crate::ticket::{AUDIENCE, PUBLIC_KEY_LEN, Ticket};

const ISSUER: &str = "https://confidentialcomputing.googleapis.com";
const RS256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// How far the clock of the station and the time in the token may be apart, either way. The clock of an offline computer
/// can run on local time. The token's own end, one hour, is for services that take a token as a password: here it only
/// says which key the machine has, and that key is as good on the way back as it was at the start.
pub const MAX_AGE: u64 = 24 * 3600;

/// Why a machine gets nothing. The text is for logs; the station's screens have their own.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("Google did not sign this ticket: {0}")]
    Signature(String),
    #[error("this program is not a release: it knows no machine image")]
    NoRelease,
    #[error("the ticket is from {made}, and the clock says {now}")]
    Age { made: u64, now: u64 },
    #[error("the token is not for this use: {0}")]
    Purpose(String),
    #[error("the public key in the ticket is not the one of the attested machine")]
    Key,
    #[error("the machine has a debug image")]
    Debug,
    #[error("the system image is not a stable Confidential Space: {0}")]
    System(String),
    #[error("the start of the program was changed: {0}")]
    Override(&'static str),
    #[error("the machine runs the program {0}")]
    Program(String),
    #[error("the memory is not protected by Intel TDX: {0}")]
    Memory(String),
    #[error("Google does not call the TDX firmware of the machine up to date: {0}")]
    MemoryOld(String),
    #[error("the GPU is not in confidential mode: {0}")]
    GpuMode(String),
    #[error("not exactly one known GPU: {0}")]
    Gpu(String),
    #[error("the GPU driver {0} is older than this release allows, or cannot be read")]
    Driver(String),
    #[error("the GPU firmware {0} is older than this release allows, or cannot be read")]
    Firmware(String),
}

/// What a genuine machine said about itself, for the screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub made: u64,
    pub project: String,
    pub zone: String,
    pub system: String,
    pub program: String,
    pub gpu: String,
    pub driver: String,
    pub firmware: String,
}

/// A machine that passed the check.
#[derive(Debug)]
pub struct Machine {
    id: String,
    public_key: [u8; PUBLIC_KEY_LEN],
    facts: Facts,
}

impl Machine {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public_key
    }
    pub fn facts(&self) -> &Facts {
        &self.facts
    }
}

/// The one door between a ticket and a machine that gets secrets. Only this module can make a [`Machine`].
pub trait Attestation {
    /// `now` is unix time, from the clock or from the operator.
    fn check(&self, ticket: &Ticket, now: u64) -> Result<Machine, Refused>;
}

/// The certificate that a chain has to end at.
pub struct Root(Vec<u8>);

impl Root {
    /// "Confidential Space Root CA" of Google LLC, valid until 2034-01-16, from
    /// <https://confidentialcomputing.googleapis.com/.well-known/confidential_space_root.crt>.
    pub fn google() -> Self {
        Self(include_bytes!("google-root.der").to_vec())
    }

    /// A root of a test. A release build does not have this function: its profile has no debug assertions.
    #[cfg(debug_assertions)]
    pub fn test(der: Vec<u8>) -> Self {
        Self(der)
    }
}

/// What a release accepts: `release.json`. It has no image until one is built.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// `sha256:<hex>`.
    pub image_digests: Vec<String>,
    pub gpus: Vec<GpuModel>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuModel {
    /// The `hwmodel` of the token.
    pub model: String,
    /// `595.58.03`: two or three groups of digits.
    pub min_driver: String,
    /// `96.00.DA.00.00`: five groups of two hex digits.
    pub min_firmware: String,
}

impl Release {
    pub fn this() -> Self {
        serde_json::from_slice(include_bytes!("release.json")).expect("a test parses it")
    }
}

/// Every claim about the GPU that Google documents. A new one could be a failed result, so a token with one is refused until
/// somebody has read what it means.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GpuClaims {
    cc_mode: String,
    cc_feature: String,
    gpus: Vec<Gpu>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Gpu {
    hwmodel: String,
    driver_version: String,
    vbios_version: String,
    ueid: String,
    l4_serial_number: String,
}

/// `595.58.03` as numbers. `595.58` is `595.58.0`.
fn driver_version(s: &str) -> Option<[u32; 3]> {
    let group =
        |g: &str| ((1..=4).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_digit())).then(|| g.parse().ok())?;
    let v: Vec<u32> = s.split('.').map(group).collect::<Option<_>>()?;
    match v[..] {
        [a, b] => Some([a, b, 0]),
        [a, b, c] => Some([a, b, c]),
        _ => None,
    }
}

fn firmware_version(s: &str) -> Option<[u8; 5]> {
    let hex = |g: &str| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit());
    let group = |g: &str| hex(g).then(|| u8::from_str_radix(g, 16).ok())?;
    s.split('.').map(group).collect::<Option<Vec<u8>>>()?.try_into().ok()
}

/// Whether `v` is a version that is not below `min`.
fn at_least<T: PartialOrd>(read: impl Fn(&str) -> Option<T>, v: &str, min: &str) -> bool {
    read(v).zip(read(min)).is_some_and(|(v, min)| v >= min)
}

/// Google Confidential Space on Intel TDX with one GPU.
pub struct ConfidentialSpace {
    root: Root,
    release: Release,
}

impl ConfidentialSpace {
    /// The check of this release.
    pub fn new() -> Self {
        Self { root: Root::google(), release: Release::this() }
    }

    #[cfg(debug_assertions)]
    pub fn test(root: Root, release: Release) -> Self {
        Self { root, release }
    }

    fn check_gpu(&self, claims: Option<&Value>) -> Result<Gpu, Refused> {
        let claims = claims.ok_or_else(|| Refused::GpuMode("the token names no GPU".into()))?;
        let odd = |e: serde_json::Error| Refused::Gpu(printable(&e.to_string(), 200));
        let g: GpuClaims = serde_json::from_value(claims.clone()).map_err(odd)?;
        if g.cc_mode != "ON" {
            return Err(Refused::GpuMode(printable(&g.cc_mode, 40)));
        }
        if g.cc_feature != "SPT" {
            return Err(Refused::Gpu(format!("cc_feature {}", printable(&g.cc_feature, 40))));
        }
        let [gpu] = <[Gpu; 1]>::try_from(g.gpus).map_err(|v| Refused::Gpu(format!("{} GPUs", v.len())))?;
        // Google writes `0x` in front of both. Its documents only say "hex string".
        let id = |s: &str| {
            let s = s.strip_prefix("0x").unwrap_or(s);
            (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
        };
        if !id(&gpu.ueid) || !id(&gpu.l4_serial_number) {
            return Err(Refused::Gpu("its ueid or serial number is not hex".into()));
        }
        let Some(m) = self.release.gpus.iter().find(|m| m.model == gpu.hwmodel) else {
            return Err(Refused::Gpu(printable(&gpu.hwmodel, 60)));
        };
        if !at_least(driver_version, &gpu.driver_version, &m.min_driver) {
            return Err(Refused::Driver(printable(&gpu.driver_version, 40)));
        }
        if !at_least(firmware_version, &gpu.vbios_version, &m.min_firmware) {
            return Err(Refused::Firmware(printable(&gpu.vbios_version, 40)));
        }
        Ok(gpu)
    }
}

impl Default for ConfidentialSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl Attestation for ConfidentialSpace {
    fn check(&self, ticket: &Ticket, now: u64) -> Result<Machine, Refused> {
        if self.release.image_digests.is_empty() {
            return Err(Refused::NoRelease);
        }
        let (claims, made) = signed_claims(&ticket.token, &self.root).map_err(Refused::Signature)?;
        let id = ticket.machine_id();
        let c = Claims(&claims);

        if c.str("iss") != ISSUER {
            return Err(Refused::Purpose(format!("issuer {}", c.shown("iss"))));
        }
        if c.list("aud") != [AUDIENCE] {
            return Err(Refused::Purpose(format!("audience {}", c.shown("aud"))));
        }
        if !c.list("eat_nonce").contains(&id.as_str()) {
            return Err(Refused::Key);
        }
        if now.abs_diff(made) > MAX_AGE {
            return Err(Refused::Age { made, now });
        }

        if c.str("dbgstat") != "disabled-since-boot" {
            return Err(Refused::Debug);
        }
        if c.str("swname") != "CONFIDENTIAL_SPACE" {
            return Err(Refused::System(c.shown("swname")));
        }
        if c.at("secboot") != Some(&Value::Bool(true)) {
            return Err(Refused::System("no Secure Boot".into()));
        }
        if !c.list("submods.confidential_space.support_attributes").contains(&"STABLE") {
            return Err(Refused::System(c.shown("submods.confidential_space.support_attributes")));
        }

        for name in ["cmd_override", "env_override", "args_override"] {
            let empty = match c.at(&format!("submods.container.{name}")) {
                None | Some(Value::Null) => true,
                Some(Value::Array(a)) => a.is_empty(),
                Some(Value::Object(o)) => o.is_empty(),
                Some(_) => false,
            };
            if !empty {
                return Err(Refused::Override(name));
            }
        }
        let program = c.str("submods.container.image_digest");
        if !self.release.image_digests.iter().any(|d| d == program) {
            return Err(Refused::Program(c.shown("submods.container.image_digest")));
        }

        if c.str("hwmodel") != "GCP_INTEL_TDX" {
            return Err(Refused::Memory(c.shown("hwmodel")));
        }
        // Google compares with Intel's values of the day when it began to install the firmware, not with those of today.
        if c.str("tdx.gcp_attester_tcb_status") != "UpToDate" {
            return Err(Refused::MemoryOld(c.shown("tdx.gcp_attester_tcb_status")));
        }
        let gpu = self.check_gpu(c.at("submods.nvidia_gpu"))?;
        let facts = Facts {
            made,
            project: c.shown("submods.gce.project_id"),
            zone: c.shown("submods.gce.zone"),
            system: c.list("swversion").first().map_or("unknown".into(), |v| printable(v, 60)),
            program: program.into(),
            gpu: gpu.hwmodel,
            driver: gpu.driver_version,
            firmware: gpu.vbios_version,
        };
        Ok(Machine { id, public_key: ticket.public_key, facts })
    }
}

/// Claims by dotted names. A claim that is missing or of another type gives an empty value, which no check accepts.
struct Claims<'a>(&'a Value);

impl<'a> Claims<'a> {
    fn at(&self, name: &str) -> Option<&'a Value> {
        name.split('.').try_fold(self.0, |v, part| v.as_object()?.get(part))
    }
    fn str(&self, name: &str) -> &'a str {
        self.at(name).and_then(Value::as_str).unwrap_or("")
    }
    /// A string, or an array of strings.
    fn list(&self, name: &str) -> Vec<&'a str> {
        match self.at(name) {
            Some(Value::String(s)) => vec![s],
            Some(Value::Array(a)) => a.iter().map(Value::as_str).collect::<Option<_>>().unwrap_or_default(),
            _ => vec![],
        }
    }
    /// For the screen.
    fn shown(&self, name: &str) -> String {
        match self.at(name) {
            None => "nothing".into(),
            Some(Value::String(s)) => printable(s, 100),
            Some(v) => printable(&v.to_string(), 100),
        }
    }
}

/// The claims of a token that `root` vouches for, and the time it was made. No key is twice in an object: two parsers could
/// read different values from the same signed bytes.
fn signed_claims(token: &str, root: &Root) -> Result<(Value, u64), String> {
    let parts: Vec<&str> = token.trim_end().split('.').collect();
    let [header, payload, signature] = parts[..] else { return Err("a token has three parts".into()) };
    let decode = |s: &str| Base64UrlUnpadded::decode_vec(s).map_err(|_| "the token is not base64url".to_string());
    let head = strict(&decode(header)?)?;
    let head = Claims(&head);
    // The algorithm is fixed. The header only has to agree.
    if head.str("alg") != "RS256" || head.at("crit").is_some() {
        return Err("not an RS256 token".into());
    }
    let Some(Value::Array(chain)) = head.at("x5c") else { return Err("the token has no certificates".into()) };
    let [leaf, middle, top] = &chain[..] else { return Err("the token has not three certificates".into()) };
    let der = |v: &Value| {
        let text = v.as_str().ok_or("a certificate is not text")?;
        Base64::decode_vec(text).map_err(|_| "a certificate is not base64")
    };
    if der(top)? != root.0 {
        return Err("the certificates do not end at the root in this program".into());
    }
    let read =
        |b: &[u8]| Certificate::from_der(b).map_err(|e| format!("certificate: {}", printable(&e.to_string(), 100)));
    let (leaf, middle, top) = (read(&der(leaf)?)?, read(&der(middle)?)?, read(&root.0)?);
    issued(&middle, &top)?;
    issued(&leaf, &middle)?;
    verify(&leaf, format!("{header}.{payload}").as_bytes(), &decode(signature)?)?;

    // Google signed the rest.
    let claims = strict(&decode(payload)?)?;
    let time = |name: &str| Claims(&claims).at(name).and_then(Value::as_u64).ok_or(format!("the token has no {name}"));
    let made = time("iat")?;
    if time("exp")? <= made {
        return Err("the token ends before it begins".into());
    }
    for c in [&leaf, &middle, &top] {
        let v = c.tbs_certificate().validity();
        let (from, to) = (v.not_before.to_unix_duration().as_secs(), v.not_after.to_unix_duration().as_secs());
        if !(from..=to).contains(&made) {
            return Err("a certificate was not valid when the token was made".into());
        }
    }
    Ok((claims, made))
}

/// Fails unless `by`, a certificate authority, signed `cert`.
fn issued(cert: &Certificate, by: &Certificate) -> Result<(), String> {
    let text = |e: x509_cert::der::Error| format!("certificate: {}", printable(&e.to_string(), 100));
    let (tbs, authority) = (cert.tbs_certificate(), by.tbs_certificate());
    if tbs.issuer() != authority.subject() {
        return Err("a certificate names another issuer".into());
    }
    let ca = authority.get_extension::<BasicConstraints>().map_err(text)?.is_some_and(|(_, c)| c.ca);
    let signs = authority.get_extension::<KeyUsage>().map_err(text)?.is_none_or(|(_, u)| u.key_cert_sign());
    if !ca || !signs {
        return Err("an issuer is not a certificate authority".into());
    }
    if cert.signature_algorithm().oid != RS256 || tbs.signature().oid != RS256 {
        return Err("a certificate is not signed with RSA and SHA-256".into());
    }
    verify(by, &tbs.to_der().map_err(text)?, cert.signature().as_bytes().ok_or("a signature with odd bits")?)
}

/// Checks an RSA PKCS #1 v1.5 signature with SHA-256 by the key of `cert`, which has 2048 bits or more.
fn verify(cert: &Certificate, message: &[u8], signature: &[u8]) -> Result<(), String> {
    let info = cert.tbs_certificate().subject_public_key_info();
    if info.algorithm.oid != RSA {
        return Err("a certificate has no RSA key".into());
    }
    let bytes = info.subject_public_key.as_bytes().ok_or("an RSA key with odd bits")?;
    let numbers = || -> x509_cert::der::Result<(BoxedUint, BoxedUint)> {
        let mut r = SliceReader::new(bytes)?;
        let two = r.sequence(|r| Ok::<_, x509_cert::der::Error>((UintRef::decode(r)?, UintRef::decode(r)?)))?;
        r.finish()?;
        let big = |u: UintRef| BoxedUint::from_be_slice_vartime(u.as_bytes());
        Ok((big(two.0), big(two.1)))
    };
    let (n, e) = numbers().map_err(|_| "a certificate has a damaged RSA key")?;
    let key = PublicKey::new_with_size_limits(n, e, 2048..=8192).map_err(|_| "a certificate has a weak RSA key")?;
    let signature = Signature::try_from(signature).map_err(|_| "a signature is damaged")?;
    VerifyingKey::<Sha256>::new(key).verify(message, &signature).map_err(|_| "a signature is wrong".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_and_the_release_of_this_program() {
        // Google prints the SHA-1 of this certificate on its page "connect external resources".
        assert_eq!(
            pqkeygen_core::output::sha256_hex(&Root::google().0),
            "148b293821bb0c6a317f413c8ba475814091cb22d49b9e3c94198db8e8f86c39"
        );
        let root = Certificate::from_der(&Root::google().0).unwrap();
        issued(&root, &root).unwrap();
        let release = Release::this();
        for m in &release.gpus {
            assert!(driver_version(&m.min_driver).is_some() && firmware_version(&m.min_firmware).is_some(), "{m:?}");
        }
        // Until there is an image, the real check refuses every machine.
        assert_eq!(release.image_digests, Vec::<String>::new());
        let ticket = Ticket { token: String::new(), public_key: [0; PUBLIC_KEY_LEN] };
        assert_eq!(ConfidentialSpace::new().check(&ticket, 0).unwrap_err(), Refused::NoRelease);
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert!(at_least(driver_version, "595.112.07", "595.58.03"));
        assert!(at_least(driver_version, "595.58", "595.58.00"));
        assert!(!at_least(driver_version, "590.48.01", "595.58.03"));
        assert!(at_least(firmware_version, "96.00.DA.00.01", "96.00.D9.00.00"));
        assert!(at_least(firmware_version, "96.00.da.00.01", "96.00.D9.00.00"));
        assert!(!at_least(firmware_version, "96.00.99.00.01", "96.00.D9.00.00"));
        for bad in ["", "595", "595.", "595.58.03.1", "+595.58", "595.58-beta", "99999.1"] {
            assert_eq!(driver_version(bad), None, "{bad:?}");
        }
        for bad in ["", "96.00.DA.00", "96.00.DA.00.01.02", "96.00.+A.00.01", "96.00.DAA.0.01"] {
            assert_eq!(firmware_version(bad), None, "{bad:?}");
        }
    }
}
