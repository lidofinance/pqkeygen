//! The last step, on the offline station: each key that the machine made is checked and stored as a normal run stores its
//! own, with [`output::write_key`].

use std::path::Path as FsPath;

use pqkeygen_backend::{BackendInfo, DeviceKind, Kind, XmssJob};
use pqkeygen_core::derive::{KeySeeds, MnemonicLanguage, Path};
use pqkeygen_core::ecc::{Ecc, Status};
use pqkeygen_core::keygen::{self, KeyOutput, KeySpec, Options, Report};
use pqkeygen_core::keystore::Keystore;
use pqkeygen_core::output::{self, KeyEntry, NewKey, OlderKey, RunNotes, Written};
use pqkeygen_core::{hex, seeds::AccountSeed};

use crate::seal::{Job, Secrets};
use crate::store::{self, Store};
use crate::{Error, result};

/// The keystore of an account seed, for a checked key with its path and height.
pub type MakeKeystore<'a> = dyn Fn(&AccountSeed, &KeyOutput, KeySpec) -> Result<Option<Keystore>, String> + 'a;

pub struct Finish<'a> {
    /// The top folder of the KEYSTORE stick.
    pub out: &'a FsPath,
    pub job: &'a Job,
    pub secrets: &'a Secrets,
    /// The genesis validators root of the chain, for the used-leaf files.
    pub gvr: &'a [u8; 32],
    /// The word lists of the mnemonic.
    pub languages: &'a [MnemonicLanguage],
    pub keystore: &'a MakeKeystore<'a>,
    /// The keys of the job that are second copies of older ones, by index. Their entries get the note.
    pub second_copies: &'a [(u32, OlderKey)],
    pub opts: &'a Options,
    /// Hears each step of storing a key, as in [`output::write_key`].
    pub step: &'a dyn Fn(&str),
}

#[derive(Debug)]
pub enum Finished {
    /// Checked and stored now.
    New(Box<KeyEntry>),
    /// An earlier try stored it.
    Already(Box<KeyEntry>),
    /// The machine did not make it, or it is not on the stick.
    Missing,
}

/// The public parameter of the key of `seed` with height `b`: the first 20 bytes of its public key.
pub fn public_param(seed: &AccountSeed, b: u32) -> Option<[u8; 20]> {
    XmssJob::new(&KeySeeds::from_account_seed(seed).xmss, b).map(|j| *j.public_param())
}

impl Finish<'_> {
    /// Fails if the stick has a key that is not one of this job: of another mnemonic, height or run. The mnemonic itself
    /// is not here, so [`output::write_key`] cannot check that.
    fn only_this_job(&self) -> Result<(), Error> {
        for e in output::read_manifest(self.out).map_err(|e| Error::Other(e.to_string()))?.keys {
            let at = self.job.indices.iter().position(|i| *i == e.account);
            let of_job = Path::validator(self.job.chain_id, e.account).is_ok_and(|p| p.to_string() == e.path);
            let param = at.and_then(|i| public_param(self.secrets.seeds.get(i)?, self.job.b));
            let same = param.is_some_and(|p| e.pubkey.starts_with(&hex::encode(&p)));
            if !of_job || e.b != self.job.b || !same {
                return Err(Error::Other(format!(
                    "the KEYSTORE stick has the key {} (pubkey {}), which is not of this run. Nothing was changed",
                    e.path, e.pubkey
                )));
            }
        }
        Ok(())
    }

    /// Checks and stores the key `index` of the job from `from`. After a power cut it can be called again.
    pub fn key(&self, from: &dyn Store, index: u32) -> Result<Finished, Error> {
        let other = |e: output::Error| Error::Other(e.to_string());
        let at = self.job.indices.iter().position(|i| *i == index);
        let seed = at.and_then(|i| self.secrets.seeds.get(i)).ok_or_else(|| Error::Other("not in this run".into()))?;
        let path = Path::validator(self.job.chain_id, index).map_err(|e| Error::Other(e.to_string()))?;
        let spec = KeySpec { path, b: self.job.b };
        self.only_this_job()?;
        let param = public_param(seed, self.job.b).ok_or_else(|| Error::Other("the key height".into()))?;
        // The same checks as before a normal build: the finished key is this one, and its used-leaf file is there.
        if let Some(e) = output::before_build(self.out, &path, false, Some(self.gvr), Some(&param)).map_err(other)? {
            return Ok(Finished::Already(Box::new(e)));
        }
        let Some(record) = from.get(&store::record(index), result::MAX_FILE).map_err(Error::Other)? else {
            return Ok(Finished::Missing);
        };
        let e = result::decode(&self.secrets.result_key, &record, index)?;
        let mismatch =
            |what: &str| Error::Changed(format!("index {index}: the machine made a key with another {what}"));
        if e.path != path.to_string() || e.b != spec.b || e.passes.passes != self.job.passes {
            return Err(mismatch("path, height or number of passes"));
        }
        if e.leanvm_commit != output::LEANVM_COMMIT {
            return Err(mismatch("version of leanVM"));
        }
        let backends = backends(&e).ok_or_else(|| mismatch("backend"))?;
        let [xmss_cache, vrf_cache] = result::caches(from, &e)?;
        let (pubkey, vrf_root) =
            hex::decode_array(&e.pubkey).zip(hex::decode_array(&e.vrf_root)).ok_or_else(|| mismatch("public key"))?;

        let seeds = KeySeeds::from_account_seed(seed);
        let verification = keygen::check_key(&seeds, &spec, &pubkey, &vrf_root, &xmss_cache, &vrf_cache, self.opts)
            .map_err(|why| {
                // Under the right MAC the machine made these nodes, if this computer's memory still has them.
                let same = |bytes: &[u8], f: &output::FileInfo| output::sha256_hex(bytes) == f.sha256;
                let same = same(&xmss_cache, &e.xmss_cache) && same(&vrf_cache, &e.vrf_cache);
                match why {
                    keygen::Error::Verify(_) if same => Error::WrongNode(format!("index {index}: {why}")),
                    keygen::Error::Verify(_) => Error::Other(format!(
                        "index {index}: the files of this key changed in the memory of this computer. Test its memory"
                    )),
                    why => Error::Other(format!("index {index}: {why}")),
                }
            })?;
        let report = Report { builders: backends.iter().map(BackendInfo::to_string).collect(), ..report(&e) };
        let key = KeyOutput { pubkey, vrf_root, xmss_cache, vrf_cache, verification, report };
        let keystore = (self.keystore)(seed, &key, spec).map_err(Error::Other)?;
        let run = RunNotes {
            time: self.job.time,
            ecc: ecc(&e),
            single_pass_accepted_by: e.passes.single_pass_accepted_by.clone(),
            mnemonic_languages: self.languages.to_vec(),
        };
        let new = NewKey {
            spec: &spec,
            seeds: &seeds,
            key: &key,
            keystore: keystore.as_ref(),
            gvr: Some(self.gvr),
            backend: &backends[0],
            run: &run,
            force: false,
            seed: None,
            second_copy_of: self.second_copies.iter().find(|c| c.0 == index).map(|c| c.1.clone()),
        };
        match output::write_key(self.out, &new, self.step).map_err(other)? {
            Written::New(e) => Ok(Finished::New(Box::new(e))),
            Written::Already(e) if e.pubkey == hex::encode(&key.pubkey) => Ok(Finished::Already(Box::new(e))),
            Written::Already(e) => {
                Err(Error::Other(format!("{path}: another process stored another key (pubkey {})", e.pubkey)))
            }
        }
    }
}

/// What the machine wrote about the build, for the manifest. The checks in it are the station's own.
fn report(e: &KeyEntry) -> Report {
    Report {
        xmss_reused: e.report.xmss_units_reused,
        vrf_reused: e.report.vrf_units_reused,
        vrf_choice: e.vrf_choice.clone(),
        vrf_backend: e.vrf_backend.clone(),
        passes: e.passes.passes,
        passes_chosen_by: e.passes.chosen_by.clone(),
        xmss_nodes_compared: e.passes.xmss_nodes_compared,
        vrf_nodes_compared: e.passes.vrf_nodes_compared,
        mismatches: e.passes.mismatches.clone(),
        extra_builds: e.passes.extra_builds,
        ecc_corrected_during: e.ecc_corrected_during,
        ecc_uncorrected_during: e.ecc_uncorrected_during,
        xmss_build_s: e.report.xmss_build_s,
        vrf_build_s: e.report.vrf_build_s,
        verify_s: e.report.verify_s,
        total_s: e.report.total_s,
        ..Report::default()
    }
}

fn ecc(e: &KeyEntry) -> Ecc {
    let status = [Status::Present, Status::InBand].into_iter().find(|s| s.to_string() == e.ecc);
    Ecc {
        status: status.unwrap_or(Status::Unknown),
        controllers: vec![],
        corrected: e.ecc_corrected,
        uncorrected: e.ecc_uncorrected,
    }
}

/// The backends of `cuda: NVIDIA H100 80GB HBM3 [xmss+vrf]`, or of several with ` + ` between them, so that the manifest
/// shows the same text. At least one.
fn backends(e: &KeyEntry) -> Option<Vec<BackendInfo>> {
    e.backend.split(output::BUILDER_SEPARATOR).map(backend).collect()
}

fn backend(text: &str) -> Option<BackendInfo> {
    let (kind, rest) = text.split_once(": ")?;
    let (device, trees) = rest.rsplit_once(" [")?;
    let kind = Kind::ALL.iter().map(|k| k.name()).find(|n| *n == kind)?;
    let info = BackendInfo {
        kind,
        device: device.into(),
        device_kind: DeviceKind::Other,
        xmss: true,
        vrf: trees == "xmss+vrf]",
        vrf_auto_on_device: false,
    };
    (info.to_string() == text).then_some(info)
}
