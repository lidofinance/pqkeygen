//! The two servers that the tool talks to with curl: GitHub with the file of the release, and Google's registry. Both keep
//! their files in the folder of the fake gcloud. `web.log` has a line for each request.
//!
//! release/:        the files of the release. registry/: what the registry has.
//! web/cut:         so many transfers stop in the middle.
//! web/other-image: the registry shows another image than it got.
//! web/no-ranges:   a proxy in between drops the question for the rest of a file.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

use pqkeygen_core::output::sha256_hex;
use serde_json::json;

pub const TOKEN: &str = "ya29.a-token-of-the-test";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

fn digest(b: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(b))
}

/// An OCI archive with three small files, and the hash of its image.
pub fn archive() -> (Vec<u8>, String) {
    let blobs = [b"{}".to_vec(), vec![7; 300_000], vec![9; 5000]];
    let d = |b: &Vec<u8>| json!({"digest": digest(b), "size": b.len()});
    let manifest = json!({"schemaVersion": 2, "mediaType": MANIFEST, "config": d(&blobs[0]), "layers": [d(&blobs[1]), d(&blobs[2])]});
    let manifest = manifest.to_string().into_bytes();
    let mut tar = vec![];
    for b in blobs.iter().chain([&manifest]) {
        let mut h = [0u8; 512];
        let name = format!("blobs/sha256/{}", sha256_hex(b));
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[124..135].copy_from_slice(format!("{:011o}", b.len()).as_bytes());
        h[156] = b'0';
        tar.extend(h);
        tar.extend(b);
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }
    tar.extend([0; 1024]);
    (tar, digest(&manifest))
}

/// Starts the servers for the world in `dir` and returns their address.
pub fn start(dir: &Path) -> String {
    let (dir, server) = (dir.join("fake"), TcpListener::bind("127.0.0.1:0").unwrap());
    let address = format!("http://{}", server.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in server.incoming().flatten() {
            let dir = dir.clone();
            std::thread::spawn(move || serve(s, &dir));
        }
    });
    address
}

/// Whether this transfer is one that stops.
fn cut(dir: &Path) -> bool {
    let file = dir.join("web/cut");
    let left = std::fs::read_to_string(&file).ok().and_then(|n| n.trim().parse::<u32>().ok()).unwrap_or(0);
    if left > 0 {
        std::fs::write(file, (left - 1).to_string()).unwrap();
    }
    left > 0
}

fn serve(stream: TcpStream, dir: &Path) {
    let mut from = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if from.read_line(&mut line).is_err() {
        return;
    }
    let mut w = line.split(' ');
    let (Some(method), Some(target)) = (w.next(), w.next()) else { return };
    let (mut length, mut range, mut token) = (0, 0, false);
    loop {
        let mut h = String::new();
        if from.read_line(&mut h).is_err() || h.trim().is_empty() {
            break;
        }
        let (name, value) = h.trim().split_once(": ").unwrap_or((h.trim(), ""));
        match &name.to_ascii_lowercase()[..] {
            "content-length" => length = value.parse().unwrap(),
            "range" => range = value.trim_start_matches("bytes=").trim_end_matches('-').parse().unwrap(),
            "authorization" => token = value == format!("Bearer {TOKEN}"),
            "expect" => _ = (&stream).write_all(b"HTTP/1.1 100 Continue\r\n\r\n"),
            _ => {}
        }
    }
    let note = |what: &str| {
        let log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("web.log"));
        let _ = writeln!(log.unwrap(), "{method} {target} {what}");
    };
    if length > 1000 && cut(dir) {
        let _ = from.read_exact(&mut vec![0; length / 2]);
        return note("cut");
    }
    let mut body = vec![0; length];
    if from.read_exact(&mut body).is_err() {
        return note("broken");
    }
    let (status, headers, bytes) = answer(dir, method, target, range, token, &body);
    note(&status.to_string());
    let head = format!("HTTP/1.1 {status} x\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n", bytes.len());
    let _ = (&stream).write_all(head.as_bytes());
    if method == "HEAD" {
        return;
    }
    let half = method == "GET" && bytes.len() > 10_000 && cut(dir);
    let _ = (&stream).write_all(if half { &bytes[..bytes.len() / 2] } else { &bytes });
}

type Reply = (u16, String, Vec<u8>);

fn answer(dir: &Path, method: &str, target: &str, range: usize, token: bool, body: &[u8]) -> Reply {
    let plain = |status: u16| (status, String::new(), vec![]);
    if let Some(name) = target.strip_prefix("/release/") {
        // GitHub sends to another address first.
        return (302, format!("Location: /files/{name}\r\n"), vec![]);
    }
    if let Some(name) = target.strip_prefix("/files/") {
        assert!(!token, "the token is for the registry only");
        return match std::fs::read(dir.join("release").join(name)) {
            Ok(b) if range == 0 || dir.join("web/no-ranges").exists() => (200, String::new(), b),
            Ok(b) if range < b.len() => {
                (206, format!("Content-Range: bytes {range}-{}/{}\r\n", b.len() - 1, b.len()), b[range..].to_vec())
            }
            Ok(_) => plain(416),
            Err(_) => plain(404),
        };
    }
    if !token {
        return plain(401);
    }
    let name = std::fs::read_to_string(dir.join("res/registry")).unwrap_or_default();
    let name = name.lines().next().unwrap_or("none");
    let have = |d: &str| -> PathBuf { dir.join("registry").join(d.trim_start_matches("sha256:")) };
    // An upload has an address of its own, as at Google.
    if let Some(rest) = target.strip_prefix("/uploads/1?digest=") {
        return match digest(body) == rest {
            true => {
                std::fs::write(have(rest), body).unwrap();
                plain(201)
            }
            false => plain(400),
        };
    }
    let Some(rest) = target.strip_prefix(&format!("/v2/my-validators/{name}/pqkeygen-tee/")) else { return plain(404) };
    match (method, rest.split_once('/')) {
        ("POST", _) if rest == "blobs/uploads/" => (202, "Location: /uploads/1\r\n".into(), vec![]),
        ("HEAD", Some(("blobs", d))) => plain(if have(d).exists() { 200 } else { 404 }),
        ("GET", Some(("manifests", d))) => match std::fs::read(have(d)) {
            Ok(_) if dir.join("web/other-image").exists() => (200, String::new(), b"{}".to_vec()),
            Ok(b) => (200, String::new(), b),
            Err(_) => plain(404),
        },
        ("PUT", Some(("manifests", d))) => {
            let m: serde_json::Value = serde_json::from_slice(body).unwrap();
            let all = m["layers"].as_array().unwrap().iter().chain([&m["config"]]);
            let whole = all.into_iter().all(|b| have(b["digest"].as_str().unwrap()).exists());
            if !whole || digest(body) != d {
                return plain(400);
            }
            std::fs::write(have(d), body).unwrap();
            plain(201)
        }
        _ => plain(404),
    }
}
