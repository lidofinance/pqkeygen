//! Checkpoint units: runs of consecutive cached nodes, one file each, under HMAC-SHA256. With two or more passes,
//! each unit also has a marker under the same scheme (`XmssBuilds`, `VrfBuilds`): SHA-256 of the unit body, how
//! many builds agreed with it, and how many were made.
//!
//! The MAC key never comes from a seed. It is either 32 bytes from a key file, so a later run can resume, or 32
//! random bytes held only in this process's memory, so a new run cannot check (and rebuilds) what an earlier run
//! wrote. The header binds a unit to the scheme, the range, the ERC-8517 path, a public tag of the key (leanXMSS
//! `P`, which depends on the account seed) and the unit's position, so a valid unit cannot be replayed into
//! another key or position. A unit holds only public nodes; the MAC stops a planted node, not a reader.
//!
//! Record: `"PQKU" | version 1 | scheme | CODE_EPOCH (BE32) | chain_id | role | account | first | last (BE32 each)
//! | tag[20] | j0 (BE64) | count (BE32) | body | HMAC-SHA256(K, "pqkeygen unit v1" | header | body)`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path as FsPath, PathBuf};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::derive::Path;

const MAGIC: &[u8; 4] = b"PQKU";
const VERSION: u8 = 1;
/// Bump to void every unit an older build wrote.
pub const CODE_EPOCH: u32 = 1;
const MAC_CONTEXT: &[u8] = b"pqkeygen unit v1";
const HEADER_LEN: usize = 4 + 1 + 1 + 4 + 4 + 1 + 4 + 4 + 4 + 20 + 8 + 4;
const TAG_LEN: usize = 32;
/// A pass marker's body: SHA-256 of the unit body | agreeing builds | builds made.
pub const MARKER_LEN: usize = 34;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    #[error("checkpoint key file {0}: {1}")]
    KeyFile(String, String),
    #[error("random: {0}")]
    Random(String),
}

/// The checkpoint MAC key. Wiped on drop.
pub struct CkptKey(Zeroizing<[u8; 32]>);

impl CkptKey {
    /// 32 random bytes from the OS, for this run only.
    pub fn random() -> Result<Self, Error> {
        let mut k = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut k[..]).map_err(|e| Error::Random(e.to_string()))?;
        Ok(Self(k))
    }

    /// Exactly 32 raw bytes from `path`.
    pub fn from_file(path: &FsPath) -> Result<Self, Error> {
        let bytes = Zeroizing::new(fs::read(path).map_err(|e| Error::Io(path.display().to_string(), e))?);
        let k: [u8; 32] = bytes[..]
            .try_into()
            .map_err(|_| Error::KeyFile(path.display().to_string(), format!("{} bytes, want 32", bytes.len())))?;
        Ok(Self(Zeroizing::new(k)))
    }

    /// A new random key written to `path` (mode 0600). Refuses to overwrite.
    pub fn create_file(path: &FsPath) -> Result<Self, Error> {
        let key = Self::random()?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| Error::Io(path.display().to_string(), e))?;
        f.write_all(&key.0[..]).and_then(|_| f.sync_all()).map_err(|e| Error::Io(path.display().to_string(), e))?;
        Ok(key)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Xmss = 1,
    Vrf = 2,
    /// A pass marker for a leanXMSS unit: SHA-256 of the unit body, then the builds that agreed with it and the
    /// builds made (one byte each). Scheme bytes 3 and 4 were the second pass's hash-only markers; nothing reads
    /// them now.
    XmssBuilds = 5,
    /// The same for a leanVRF unit.
    VrfBuilds = 6,
}

impl Scheme {
    /// Body bytes of a record over `count` nodes.
    pub fn body_len(self, count: u32) -> usize {
        match self {
            Scheme::Xmss => 20 * count as usize,
            Scheme::Vrf => 40 * count as usize,
            Scheme::XmssBuilds | Scheme::VrfBuilds => MARKER_LEN,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Scheme::Xmss => "xmss",
            Scheme::Vrf => "vrf",
            Scheme::XmssBuilds => "xmss-builds",
            Scheme::VrfBuilds => "vrf-builds",
        }
    }
}

/// The units of one key and scheme, in one directory.
pub struct UnitStore {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
    scheme: Scheme,
    base: [u8; HEADER_LEN - 12],
}

/// Creates `dir` and its missing parents with mode 0700.
pub fn create_private_dir(dir: &FsPath) -> Result<(), Error> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| Error::Io(dir.display().to_string(), e))
}

/// Writes `bytes` to `path` with mode 0600: a temporary file, synced, then renamed, so a kill leaves the old file or
/// the new one.
pub fn write_private(path: &FsPath, bytes: &[u8]) -> Result<(), Error> {
    let err = |e| Error::Io(path.display().to_string(), e);
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    // What a killed process with the same id left, or a link that somebody planted. It is not followed.
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(err)?;
    f.set_permissions(fs::Permissions::from_mode(0o600)).map_err(err)?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(err)?;
    fs::rename(&tmp, path).map_err(err)
}

impl UnitStore {
    /// `range` is the key's leaf indices (leanXMSS) or slots (leanVRF); `tag` is the leanXMSS `P` of the account.
    pub fn new(
        root: &FsPath,
        key: &CkptKey,
        scheme: Scheme,
        path: &Path,
        range: (u32, u32),
        tag: [u8; 20],
    ) -> Result<Self, Error> {
        // Without the generation, of which there is only 0. The tag is of the key itself, so units of another key are
        // refused anyway.
        let dir = root.join(format!("{}-{}-{}", path.chain_id, path.role as u32, path.account)).join(format!(
            "{}-{}-{}",
            scheme.name(),
            range.0,
            range.1
        ));
        create_private_dir(&dir)?;
        let mut base = [0u8; HEADER_LEN - 12];
        let parts: [&[u8]; 10] = [
            MAGIC,
            &[VERSION],
            &[scheme as u8],
            &CODE_EPOCH.to_be_bytes(),
            &path.chain_id.to_be_bytes(),
            &[path.role as u8],
            &path.account.to_be_bytes(),
            &range.0.to_be_bytes(),
            &range.1.to_be_bytes(),
            &tag,
        ];
        let mut at = 0;
        for p in parts {
            base[at..at + p.len()].copy_from_slice(p);
            at += p.len();
        }
        assert_eq!(at, base.len());
        Ok(Self { dir, key: Zeroizing::new(*key.0), scheme, base })
    }

    pub fn unit_path(&self, j0: u64) -> PathBuf {
        self.dir.join(format!("u-{j0:016x}.ckpt"))
    }

    fn header(&self, j0: u64, count: u32) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..self.base.len()].copy_from_slice(&self.base);
        h[self.base.len()..self.base.len() + 8].copy_from_slice(&j0.to_be_bytes());
        h[self.base.len() + 8..].copy_from_slice(&count.to_be_bytes());
        h
    }

    fn tag(&self, header: &[u8], body: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key[..]).expect("HMAC takes any key length");
        mac.update(MAC_CONTEXT);
        mac.update(header);
        mac.update(body);
        mac
    }

    /// Writes the unit of `count` nodes from `j0`.
    pub fn store(&self, j0: u64, count: u32, body: &[u8]) -> Result<(), Error> {
        assert_eq!(body.len(), self.scheme.body_len(count), "body length");
        let header = self.header(j0, count);
        let tag = self.tag(&header, body).finalize().into_bytes();
        write_private(&self.unit_path(j0), &[&header[..], body, &tag[..]].concat())
    }

    /// The unit's nodes, if its file exists (`None` otherwise) and is this unit under a valid tag (`Err(why)`
    /// otherwise).
    pub fn load(&self, j0: u64, count: u32) -> Option<Result<Vec<u8>, String>> {
        let bytes = fs::read(self.unit_path(j0)).ok()?;
        Some(self.open(j0, count, &bytes))
    }

    fn open(&self, j0: u64, count: u32, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let body_len = self.scheme.body_len(count);
        if bytes.len() != HEADER_LEN + body_len + TAG_LEN {
            return Err(format!("unit {j0}: {} bytes, want {}", bytes.len(), HEADER_LEN + body_len + TAG_LEN));
        }
        let (header, rest) = bytes.split_at(HEADER_LEN);
        let (body, tag) = rest.split_at(body_len);
        if header != self.header(j0, count) {
            return Err(format!("unit {j0}: header is not this key's, range's or position's"));
        }
        self.tag(header, body).verify_slice(tag).map_err(|_| format!("unit {j0}: bad MAC"))?;
        Ok(body.to_vec())
    }

    /// Deletes every unit file of this store and its directory.
    pub fn remove_all(&self) -> Result<(), Error> {
        match fs::remove_dir_all(&self.dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::Io(self.dir.display().to_string(), e)),
            _ => Ok(()),
        }
    }
}
