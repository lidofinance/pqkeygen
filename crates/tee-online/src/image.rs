//! The image of the program on the machine. It is a file of the release, an OCI archive. This program has the hash of the
//! image, and the hash covers every byte of it, so it does not matter where the archive comes from.
//!
//! The tool gives the archive to a registry in the operator's own project, as it is. Google's registry takes each file of an
//! image only as a whole ("You must use monolithic uploads", read on 2027-01-01). After a lost connection the file that was on
//! its way begins again, and those that are there stay.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use pqkeygen_core::hex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::gcloud::{Fail, Gcloud};
use crate::ui::about;
use crate::web::{Answer, Web};

/// Where the releases are.
const RELEASES: &str = "https://github.com/lidofinance/pqkeygen/releases/download";
/// The name of the image in the registry.
pub const REPOSITORY: &str = "pqkeygen-tee";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
/// The most bytes of a manifest, and of files in an archive.
const MAX_MANIFEST: u64 = 1 << 20;
const MAX_FILES: usize = 1000;

/// The name of the archive, in the release and on this computer.
pub fn file_name() -> String {
    format!("pqkeygen-{}-tee-image.oci.tar", env!("CARGO_PKG_VERSION"))
}

/// The address of a server of a test.
fn test_server() -> Option<String> {
    #[cfg(debug_assertions)]
    return std::env::var("PQKEYGEN_TEE_TEST_WEB").ok();
    #[cfg(not(debug_assertions))]
    None
}

/// A file of the image.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Blob {
    digest: String,
    at: u64,
    size: u64,
}

/// An archive that has the image, whole and right.
pub struct Image {
    path: PathBuf,
    digest: String,
    manifest: Vec<u8>,
    blobs: Vec<Blob>,
}

/// The files of a tar archive: name, first byte and length. Only files and folders with short names, as BuildKit writes them.
fn files(f: &mut File) -> Result<Vec<(String, u64, u64)>, String> {
    let text = |e: std::io::Error| e.to_string();
    let end = f.metadata().map_err(text)?.len();
    let (mut at, mut all) = (0, vec![]);
    let mut head = [0u8; 512];
    while at + 512 <= end && all.len() < MAX_FILES {
        f.seek(SeekFrom::Start(at)).and_then(|_| f.read_exact(&mut head)).map_err(text)?;
        if head == [0; 512] {
            return Ok(all);
        }
        let field = |r: std::ops::Range<usize>| {
            let s = head[r].split(|b| *b == 0).next().unwrap_or_default();
            std::str::from_utf8(s).map(str::trim).map_err(|_| "a strange name in the archive".to_string())
        };
        let size = u64::from_str_radix(field(124..136)?, 8).map_err(|_| "a strange size in the archive")?;
        let name = field(0..100)?.to_string();
        match head[156] {
            b'0' | 0 => all.push((name, at + 512, size)),
            b'5' => {}
            _ => return Err("the archive has something that is no file".into()),
        }
        at = at.checked_add(512 + size.div_ceil(512) * 512).ok_or("a strange size in the archive")?;
    }
    Err("the archive has no end".into())
}

fn sha256(mut from: impl Read) -> std::io::Result<String> {
    let (mut h, mut b) = (Sha256::new(), vec![0; 1 << 20]);
    loop {
        match from.read(&mut b)? {
            0 => return Ok(format!("sha256:{}", hex::encode(&h.finalize()))),
            n => h.update(&b[..n]),
        }
    }
}

impl Image {
    /// The archive `path`, if it has the image `digest` and every file of it is right.
    pub fn open(path: &Path, digest: &str) -> Result<Self, String> {
        let text = |e: std::io::Error| e.to_string();
        let mut f = File::open(path).map_err(text)?;
        let all = files(&mut f)?;
        let mut blob = |digest: &str, size: Option<u64>| -> Result<Blob, String> {
            let hash = digest.strip_prefix("sha256:").ok_or("a hash that is no SHA-256")?;
            let name = format!("blobs/sha256/{hash}");
            let (_, at, len) = all.iter().find(|e| e.0 == name).ok_or("a file of the image is missing")?;
            f.seek(SeekFrom::Start(*at)).map_err(text)?;
            if size.is_some_and(|s| s != *len) || sha256((&mut f).take(*len)).map_err(text)? != digest {
                return Err("a file of the image has another hash".into());
            }
            Ok(Blob { digest: digest.into(), at: *at, size: *len })
        };
        let m = blob(digest, None)?;
        if m.size > MAX_MANIFEST {
            return Err("the manifest is too large".into());
        }
        let mut manifest = vec![0; m.size as usize];
        let mut g = File::open(path).map_err(text)?;
        g.seek(SeekFrom::Start(m.at)).and_then(|_| g.read_exact(&mut manifest)).map_err(text)?;
        let v: Value = serde_json::from_slice(&manifest).map_err(text_of_json)?;
        let layers =
            v["layers"].as_array().filter(|_| v["mediaType"] == MANIFEST).ok_or("the manifest is of another kind")?;
        let mut blobs: Vec<Blob> = vec![];
        for d in layers.iter().chain([&v["config"]]) {
            let (digest, size) = d["digest"].as_str().zip(d["size"].as_u64()).ok_or("a strange manifest")?;
            if !blobs.iter().any(|b| b.digest == digest) {
                blobs.push(blob(digest, Some(size))?);
            }
        }
        Ok(Self { path: path.into(), digest: digest.into(), manifest, blobs })
    }

    fn size(&self) -> u64 {
        self.blobs.iter().map(|b| b.size).sum()
    }

    /// Writes one file of the image to `to`.
    fn extract(&self, b: &Blob, to: &Path) -> Result<(), Fail> {
        let text = |e: std::io::Error| Fail::Other(format!("{}: {e}", to.display()));
        let mut f = File::open(&self.path).map_err(text)?;
        f.seek(SeekFrom::Start(b.at)).map_err(text)?;
        let mut out = File::create(to).map_err(text)?;
        std::io::copy(&mut f.take(b.size), &mut out).and_then(|_| out.flush()).map_err(text)
    }
}

fn text_of_json(e: serde_json::Error) -> String {
    e.to_string()
}

/// `45% of 180 MB, about 3 minutes left`. `began`: when the part `from` was reached.
pub fn how_far(done: u64, all: u64, from: u64, secs: f64) -> String {
    let mb = all.div_ceil(1_000_000);
    let text = format!("{}% of {mb} MB", done * 100 / all.max(1));
    let speed = (done - from) as f64 / secs;
    // The first seconds say nothing about the speed.
    if secs < 5.0 || speed < 1.0 {
        text
    } else {
        format!("{text}, {} left", about(((all - done) as f64 / speed) as u64))
    }
}

/// Hears how far a transfer is. `false` ends it.
pub type Hear<'a> = dyn Fn(&str) -> bool + 'a;

/// The archive of this release on this computer: beside the program, in `home`, or from the release. The inner error is an
/// archive that is not the one of this release.
pub fn get(web: &Web, home: &Path, digest: &str, hear: &Hear) -> Result<Result<Image, String>, Fail> {
    let name = file_name();
    let beside = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join(&name)));
    let here = home.join(&name);
    for p in beside.iter().chain([&here]).filter(|p| p.is_file()) {
        if let Ok(i) = Image::open(p, digest) {
            return Ok(Ok(i));
        }
    }
    let from = test_server()
        .map_or(format!("{RELEASES}/v{}/{name}", env!("CARGO_PKG_VERSION")), |t| format!("{t}/release/{name}"));
    let part = home.join(format!("{name}.part"));
    let to = part.to_str().ok_or(Fail::Other("a folder name is not UTF-8".into()))?;
    let secure = if test_server().is_some() { "=http" } else { "=https" };
    let settings = [
        ("url", &from[..]),
        ("output", to),
        // From where it stopped.
        ("continue-at", "-"),
        ("location", ""),
        ("max-redirs", "5"),
        ("proto", secure),
        ("proto-redir", secure),
        ("fail", ""),
    ];
    let mut opened = Err(String::new());
    for _ in 0..2 {
        let resumed = part.exists();
        match web.run(&settings, &|p| hear(&format!("{}%", (p * 100.0) as u32))) {
            Ok(_) => {}
            // A part that is whole already, or a server that cannot go on in the middle.
            Err(Fail::Other(e)) if resumed && (e.contains("416") || e.contains("curl: (33)")) => {}
            Err(e) => return Err(e),
        }
        opened = Image::open(&part, digest);
        // Two halves that do not fit say nothing about the release. Once more from the start.
        if opened.is_ok() || !resumed {
            break;
        }
        std::fs::remove_file(&part).map_err(|e| Fail::Other(format!("{}: {e}", part.display())))?;
    }
    match opened {
        Ok(mut i) => {
            std::fs::rename(&part, &here).map_err(|e| Fail::Other(format!("{}: {e}", here.display())))?;
            // Those of older releases are of no use.
            let old = |n: &str| n != name && n.starts_with("pqkeygen-") && n.contains("-tee-image.oci.tar");
            let all = std::fs::read_dir(home).into_iter().flatten().flatten();
            for f in all.filter(|f| f.file_name().to_str().is_some_and(old)) {
                let _ = std::fs::remove_file(f.path());
            }
            i.path = here;
            Ok(Ok(i))
        }
        Err(why) => {
            let _ = std::fs::remove_file(&part);
            Ok(Err(why))
        }
    }
}

/// The registry of a run.
pub struct Registry<'a> {
    pub web: &'a Web<'a>,
    pub g: &'a Gcloud<'a>,
    /// `europe-west4-docker.pkg.dev`.
    pub host: String,
    /// `project/repository/image`.
    pub path: String,
    /// For the files on their way.
    pub scratch: PathBuf,
}

impl Registry<'_> {
    fn base(&self) -> String {
        test_server().unwrap_or(format!("https://{}", self.host))
    }

    /// The address of an upload. The access token goes to the registry only.
    fn upload(&self, location: &str) -> Result<String, Fail> {
        let base = self.base();
        let own = location.strip_prefix(&base).unwrap_or(location);
        if !own.starts_with('/') || own.starts_with("//") {
            return Err(Fail::Other("the registry sends the image to another server".into()));
        }
        Ok(format!("{base}{own}"))
    }

    /// One request, with a new access token: one ends after an hour.
    fn call(&self, url: &str, settings: &[(&str, &str)], on: &dyn Fn(f64) -> bool) -> Result<Answer, Fail> {
        let header = format!("Authorization: Bearer {}", self.g.token()?);
        let secure = if test_server().is_some() { "=http" } else { "=https" };
        let own = [("url", url), ("header", &header), ("proto", secure)];
        self.web.call(&[&own, settings].concat(), on)
    }

    fn refused(what: &str, a: &Answer) -> Fail {
        let text = pqkeygen_core::json::printable(&String::from_utf8_lossy(&a.body), 200);
        Fail::Other(format!("Google's registry does not take {what}: {} {text}", a.status))
    }

    /// Whether the registry has the image, byte for byte.
    pub fn has(&self, digest: &str) -> Result<bool, Fail> {
        let url = format!("{}/v2/{}/manifests/{digest}", self.base(), self.path);
        let a = self.call(&url, &[("header", &format!("Accept: {MANIFEST}"))], &|_| true)?;
        match a.status {
            200 => Ok(sha256(&a.body[..]).is_ok_and(|d| d == digest)),
            404 => Ok(false),
            _ => Err(Self::refused("a question", &a)),
        }
    }

    /// Gives the image to the registry. What is there already stays. The manifest is the last file, so an image that is there is
    /// whole.
    pub fn push(&self, image: &Image, hear: &Hear) -> Result<(), Fail> {
        let base = format!("{}/v2/{}", self.base(), self.path);
        let (all, start) = (image.size(), Instant::now());
        // What was there before this call says nothing about the speed.
        let (mut done, mut there) = (0, 0);
        let file = self.scratch.join("image.upload");
        for b in &image.blobs {
            let say =
                |p: f64| hear(&how_far(done + (b.size as f64 * p) as u64, all, there, start.elapsed().as_secs_f64()));
            if self.call(&format!("{base}/blobs/{}", b.digest), &[("head", "")], &say)?.status == 200 {
                (done, there) = (done + b.size, there + b.size);
                continue;
            }
            let a = self.call(&format!("{base}/blobs/uploads/"), &[("request", "POST"), ("data", "")], &say)?;
            let to = a.location.as_ref().filter(|_| a.status == 202).ok_or_else(|| Self::refused("an upload", &a))?;
            let to = self.upload(to)?;
            let url = format!("{to}{}digest={}", if to.contains('?') { '&' } else { '?' }, b.digest);
            image.extract(b, &file)?;
            let from = file.to_str().ok_or(Fail::Other("a folder name is not UTF-8".into()))?;
            let kind = ("header", "Content-Type: application/octet-stream");
            let r = self.call(&url, &[("upload-file", from), kind], &say);
            let _ = std::fs::remove_file(&file);
            let a = r?;
            if a.status != 201 {
                return Err(Self::refused("a file of the image", &a));
            }
            done += b.size;
        }
        crate::state::write_file(&file, &image.manifest).map_err(Fail::Other)?;
        let from = file.to_str().ok_or(Fail::Other("a folder name is not UTF-8".into()))?;
        let kind = ("header", &format!("Content-Type: {MANIFEST}")[..]);
        let a = self.call(&format!("{base}/manifests/{}", image.digest), &[("upload-file", from), kind], &|_| true);
        let _ = std::fs::remove_file(&file);
        let a = a?;
        if a.status == 201 { Ok(()) } else { Err(Self::refused("the image", &a)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One entry of a tar archive.
    fn entry(name: &str, kind: u8, bytes: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[124..135].copy_from_slice(format!("{:011o}", bytes.len()).as_bytes());
        h[156] = kind;
        let mut v = h.to_vec();
        v.extend(bytes);
        v.resize(v.len().div_ceil(512) * 512, 0);
        v
    }

    fn digest(b: &[u8]) -> String {
        sha256(b).unwrap()
    }

    #[test]
    fn only_the_right_archive_is_taken() {
        let (config, layer) = (b"{}".to_vec(), vec![7u8; 3000]);
        let d = |b: &[u8]| serde_json::json!({"digest": digest(b), "size": b.len()});
        let m = serde_json::json!({"mediaType": MANIFEST, "config": d(&config), "layers": [d(&layer), d(&layer)]})
            .to_string();
        let blob = |b: &[u8]| entry(&format!("blobs/sha256/{}", &digest(b)[7..]), b'0', b);
        let end = vec![0; 1024];
        let good = [entry("blobs/", b'5', b""), blob(&config), blob(&layer), blob(m.as_bytes()), end.clone()].concat();
        let file = std::env::temp_dir().join(format!("pqkeygen-tee-image-{}", std::process::id()));
        let open = |bytes: &[u8], digest: &str| {
            std::fs::write(&file, bytes).unwrap();
            Image::open(&file, digest).map_err(|e| e.to_string())
        };
        let want = digest(m.as_bytes());
        let image = open(&good, &want).unwrap();
        assert_eq!((image.blobs.len(), image.size(), &image.manifest[..]), (2, 3002, m.as_bytes()));
        let out = file.with_extension("blob");
        image.extract(&image.blobs[0], &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), layer);
        std::fs::remove_file(out).unwrap();

        // One bit anywhere in a file of the image.
        let at = good.windows(100).position(|w| w == [7; 100]).unwrap();
        for at in [at, at + 2999] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(open(&bad, &want).is_err_and(|e| e.contains("another hash")));
        }
        assert!(open(&good, &digest(b"another image")).is_err());
        assert!(open(&good, "sha512:00").is_err());
        // Cut, without a file, and with a link.
        for cut in [0, 100, 600, good.len() - 1024] {
            assert!(open(&good[..cut], &want).is_err(), "{cut}");
        }
        assert!(
            open(&[blob(&config), blob(m.as_bytes()), end.clone()].concat(), &want)
                .is_err_and(|e| e.contains("missing"))
        );
        assert!(open(&[entry("x", b'2', b""), good.clone()].concat(), &want).is_err());
        // A manifest of another kind under its right hash.
        let index = br#"{"mediaType": "application/vnd.oci.image.index.v1+json", "layers": []}"#;
        assert!(open(&[blob(index), end].concat(), &digest(index)).is_err_and(|e| e.contains("another kind")));
        std::fs::remove_file(file).unwrap();
    }

    /// The archive of a real build: `PQKEYGEN_TEE_IMAGE` is the output folder of `container/build.sh tee`.
    #[test]
    #[ignore = "needs a build of the image (PQKEYGEN_TEE_IMAGE)"]
    fn a_real_archive() {
        let dir = PathBuf::from(std::env::var_os("PQKEYGEN_TEE_IMAGE").expect("PQKEYGEN_TEE_IMAGE"));
        let info: Value = serde_json::from_slice(&std::fs::read(dir.join("build-info.json")).unwrap()).unwrap();
        let image = Image::open(&dir.join("image.oci.tar"), info["image_manifest_digest"].as_str().unwrap()).unwrap();
        println!("{} files, {} bytes", image.blobs.len(), image.size());
        // So that the first screen and docs/tee.md are right.
        assert!(image.size() < 50_000_000, "{}", image.size());
    }

    #[test]
    fn progress() {
        assert_eq!(how_far(0, 180_000_000, 0, 0.0), "0% of 180 MB");
        assert_eq!(how_far(90_000_000, 180_000_000, 0, 60.0), "50% of 180 MB, about 1 minute left");
        assert_eq!(how_far(0, 0, 0, 9.0), "0% of 0 MB");
    }
}
