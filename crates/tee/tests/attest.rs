//! Which tickets the check takes: a good one, and none with a single thing wrong. The root is one of the test.

// A release build has no test root.
#![cfg(debug_assertions)]

mod common;

use common::{Flaw, IMAGE, MADE, authority, claims, new_key, token};
use pqkeygen_tee::attest::{Attestation, ConfidentialSpace, MAX_AGE, Machine, Refused, Root};
use pqkeygen_tee::seal::MachineKey;
use pqkeygen_tee::ticket::{AUDIENCE, Ticket, machine_id, short_id};
use serde_json::{Value, json};

fn ticket(key: &MachineKey, token: String) -> Ticket {
    // Through the file, as in a run.
    Ticket::parse(Ticket { token, public_key: *key.public() }.to_json().as_bytes()).unwrap()
}

/// The answer to a good ticket whose claims `change` has changed.
fn with(change: impl FnOnce(&mut Value)) -> Result<Machine, Refused> {
    let key = MachineKey::generate();
    let mut c = claims(AUDIENCE, &machine_id(key.public()));
    change(&mut c);
    authority().check().check(&ticket(&key, authority().sign(&c.to_string())), MADE + 60)
}

#[test]
fn a_good_machine() {
    let key = MachineKey::generate();
    let id = machine_id(key.public());
    let t = ticket(&key, authority().sign(&claims(AUDIENCE, &id).to_string()));
    let m = authority().check().check(&t, MADE + 60).unwrap();
    assert_eq!((m.id(), m.public_key()), (id.as_str(), key.public()));
    let f = m.facts();
    assert_eq!(
        (f.made, f.project.as_str(), f.zone.as_str(), f.program.as_str()),
        (MADE, "test", "us-central1-a", IMAGE)
    );
    assert_eq!((f.gpu.as_str(), f.driver.as_str()), ("GCP_NVIDIA_H100", "595.58.03"));
    assert_eq!(short_id("7f3a21c4ff"), "7F3A-21C4");
    // An operator can walk for a day, and an offline clock can run on local time, either way.
    for now in [MADE - MAX_AGE, MADE + MAX_AGE] {
        assert!(authority().check().check(&t, now).is_ok());
    }
    for now in [0, MADE - MAX_AGE - 1, MADE + MAX_AGE + 1, u64::MAX] {
        assert_eq!(authority().check().check(&t, now).unwrap_err(), Refused::Age { made: MADE, now });
    }
    // The nonce can be one of several.
    assert!(with(|c| c["eat_nonce"] = json!(["something else", c["eat_nonce"]])).is_ok());
    assert!(with(|c| c["submods"]["container"]["cmd_override"] = json!([])).is_ok());
    // A real token has `0x` in front of both numbers. One without it is as good.
    let gpu = |c: &mut Value, name: &str, v: &str| c["submods"]["nvidia_gpu"]["gpus"][0][name] = json!(v);
    assert!(with(|c| gpu(c, "ueid", "00112233445566778899aabbccddeeff00112233")).is_ok());
    assert!(with(|c| gpu(c, "l4_serial_number", "410011223344556677")).is_ok());
    // The release and the root of this program do not take it.
    assert_eq!(ConfidentialSpace::new().check(&t, MADE).unwrap_err(), Refused::NoRelease);
    let google = ConfidentialSpace::test(Root::google(), common::release());
    assert!(matches!(google.check(&t, MADE), Err(Refused::Signature(_))));
}

#[test]
fn one_wrong_claim_is_enough() {
    type Kind = fn(&Refused) -> bool;
    let cases: &[(&str, Value, Kind)] = &[
        ("/iss", json!("https://example.org"), |r| matches!(r, Refused::Purpose(_))),
        ("/aud", json!("https://sts.googleapis.com"), |r| matches!(r, Refused::Purpose(_))),
        ("/aud", json!([AUDIENCE, "another"]), |r| matches!(r, Refused::Purpose(_))),
        ("/eat_nonce", json!("00".repeat(32)), |r| matches!(r, Refused::Key)),
        ("/eat_nonce", json!([1]), |r| matches!(r, Refused::Key)),
        ("/iat", json!("now"), |r| matches!(r, Refused::Signature(_))),
        ("/exp", json!(MADE), |r| matches!(r, Refused::Signature(_))),
        ("/dbgstat", json!("enabled"), |r| matches!(r, Refused::Debug)),
        ("/swname", json!("GCE"), |r| matches!(r, Refused::System(_))),
        ("/secboot", json!(false), |r| matches!(r, Refused::System(_))),
        ("/secboot", json!("true"), |r| matches!(r, Refused::System(_))),
        ("/submods/confidential_space/support_attributes", json!(["USABLE"]), |r| matches!(r, Refused::System(_))),
        ("/submods/container/image_digest", json!("sha256:22"), |r| matches!(r, Refused::Program(_))),
        ("/submods/container/cmd_override", json!(["sh"]), |r| matches!(r, Refused::Override("cmd_override"))),
        ("/submods/container/args_override", json!(["-x"]), |r| matches!(r, Refused::Override("args_override"))),
        ("/submods/container/env_override", json!({"A": "b"}), |r| matches!(r, Refused::Override("env_override"))),
        ("/submods/container/env_override", json!("A=b"), |r| matches!(r, Refused::Override("env_override"))),
        ("/hwmodel", json!("GCP_AMD_SEV"), |r| matches!(r, Refused::Memory(_))),
        ("/hwmodel", json!("GCP_AMD_SEV_ES"), |r| matches!(r, Refused::Memory(_))),
        ("/tdx/gcp_attester_tcb_status", json!("OutOfDate"), |r| matches!(r, Refused::MemoryOld(_))),
        ("/tdx/gcp_attester_tcb_status", json!("SWHardeningNeeded"), |r| matches!(r, Refused::MemoryOld(_))),
        ("/tdx/gcp_attester_tcb_status", json!(["UpToDate", "Revoked"]), |r| matches!(r, Refused::MemoryOld(_))),
        ("/submods/nvidia_gpu", json!({}), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/cc_mode", json!("OFF"), |r| matches!(r, Refused::GpuMode(_))),
        ("/submods/nvidia_gpu/cc_mode", json!("DEVTOOLS"), |r| matches!(r, Refused::GpuMode(_))),
        ("/submods/nvidia_gpu/cc_feature", json!("MPT"), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/result", json!("failed"), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/gpus", json!([]), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/gpus/0/hwmodel", json!("GCP_NVIDIA_B200"), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/gpus/0/ueid", json!("not hex"), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/gpus/0/ueid", json!("0x"), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/gpus/0/ueid", json!("0x0x12"), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/gpus/0/l4_serial_number", json!(""), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/gpus/0/warning", json!("x"), |r| matches!(r, Refused::Gpu(_))),
        ("/submods/nvidia_gpu/gpus/0/driver_version", json!("590.48.01"), |r| matches!(r, Refused::Driver(_))),
        ("/submods/nvidia_gpu/gpus/0/vbios_version", json!("96.00.CF.00.01"), |r| matches!(r, Refused::Firmware(_))),
        ("/submods/nvidia_gpu/gpus/0/vbios_version", json!("96.00.DB.00.01"), |r| matches!(r, Refused::Firmware(_))),
    ];
    for (at, value, kind) in cases {
        let (parent, name) = at.rsplit_once('/').unwrap();
        let r = with(|c| c.pointer_mut(parent).unwrap()[name] = value.clone()).err();
        assert!(r.as_ref().is_some_and(kind), "{at} = {value}: {r:?}");
        // The same claim missing. Only what must be absent may be.
        let optional = at.contains("override") || at.contains("result") || at.contains("warning");
        if !optional {
            let r = with(|c| _ = c.pointer_mut(parent).unwrap().as_object_mut().unwrap().remove(name));
            assert!(r.is_err(), "without {at}");
        }
    }
    let two = with(|c| {
        let gpus = &mut c["submods"]["nvidia_gpu"]["gpus"];
        *gpus = json!([gpus[0], gpus[0]]);
    });
    assert_eq!(two.unwrap_err(), Refused::Gpu("2 GPUs".into()));
}

#[test]
fn the_signature_and_the_chain() {
    let a = authority();
    let key = MachineKey::generate();
    let good = claims(AUDIENCE, &machine_id(key.public())).to_string();
    let rs256 = json!({"alg": "RS256"});
    let chain = |leaf, middle| a.chain(leaf, middle);
    let ok = chain(Flaw::None, Flaw::None);
    let check = |t: String| match a.check().check(&ticket(&key, t), MADE) {
        Ok(_) => String::new(),
        Err(Refused::Signature(why)) => why,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(check(token(&rs256, &ok, &good, &a.keys[2])), "");

    let stranger = new_key(2048);
    assert_eq!(check(token(&rs256, &ok, &good, &stranger)), "a signature is wrong");
    for alg in ["none", "HS256", "RS384", ""] {
        assert_eq!(check(token(&json!({"alg": alg}), &ok, &good, &a.keys[2])), "not an RS256 token");
    }
    assert_eq!(check(token(&json!({"alg": "RS256", "crit": []}), &ok, &good, &a.keys[2])), "not an RS256 token");

    // A chain of the stranger's own, also with our root put at its end.
    let own = common::Authority { keys: [new_key(2048), new_key(2048), stranger] };
    let mut forged = own.chain(Flaw::None, Flaw::None);
    assert!(check(token(&rs256, &forged, &good, &own.keys[2])).contains("do not end at the root"));
    forged[2] = a.root();
    assert_eq!(check(token(&rs256, &forged, &good, &own.keys[2])), "a signature is wrong");

    assert!(check(token(&rs256, &ok[..2], &good, &a.keys[2])).contains("three certificates"));
    // The leaf signs a leaf: it is no authority.
    let [_, middle, leaf] = &a.keys;
    let below = common::certificate("x", &own.keys[2], "Test Leaf", leaf, false, Flaw::None);
    let long = [below, ok[0].clone(), a.root()];
    assert!(!check(token(&rs256, &long, &good, &own.keys[2])).is_empty());
    let _ = middle;

    for (leaf, middle, want) in [
        (Flaw::None, Flaw::NoCa, "not a certificate authority"),
        (Flaw::Expired, Flaw::None, "was not valid"),
        (Flaw::None, Flaw::Expired, "was not valid"),
        (Flaw::Sha1, Flaw::None, "not signed with RSA and SHA-256"),
        (Flaw::OtherIssuer, Flaw::None, "another issuer"),
        (Flaw::None, Flaw::OtherIssuer, "another issuer"),
    ] {
        let why = check(token(&rs256, &chain(leaf, middle), &good, &a.keys[2]));
        assert!(why.contains(want), "{why}");
    }

    // A weak key that the authority did sign.
    let weak = new_key(1024);
    let mut c = ok.clone();
    c[0] = common::certificate("Test Leaf", &weak, "Test Middle", &a.keys[1], false, Flaw::None);
    assert!(check(token(&rs256, &c, &good, &weak)).contains("weak"));

    // A claim twice, with a good and a bad value.
    let twice = good.replacen('{', r#"{"dbgstat":"enabled","#, 1);
    assert!(check(token(&rs256, &ok, &twice, &a.keys[2])).contains("repeated key"));

    // Every byte counts.
    let t = token(&rs256, &ok, &good, &a.keys[2]);
    for at in (0..t.len()).step_by(97) {
        let mut bad = t.clone().into_bytes();
        bad[at] = if bad[at] == b'A' { b'B' } else { b'A' };
        assert_ne!(check(String::from_utf8(bad).unwrap()), "", "byte {at}");
    }
    for bad in ["", ".", "..", "a.b", "a.b.c.d", "e30.e30.", "====.e30.e30"] {
        assert_ne!(check(bad.into()), "", "{bad:?}");
    }
}

#[test]
fn the_key_in_the_ticket_is_the_attested_one() {
    let (machine, other) = (MachineKey::generate(), MachineKey::generate());
    let t = authority().sign(&claims(AUDIENCE, &machine_id(machine.public())).to_string());
    assert_eq!(authority().check().check(&ticket(&other, t), MADE).unwrap_err(), Refused::Key);
}
