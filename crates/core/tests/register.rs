//! EIP-8483 proof of possession and calldata. TEST SEEDS ONLY.

use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, Message};
use pqkeygen_core::hex;
use pqkeygen_core::protection::{Interchange, OCCASIONAL_COUNT, occasional_leaf};
use pqkeygen_core::register::{self, Eip8483, Entry, Error, Request, VALIDATOR_CALLDATA_LEN};

/// A BLS public key in compressed form (top bit set, not infinity). Not a real key: nothing here checks the curve.
const BLS: [u8; 48] = {
    let mut k = [0x5a; 48];
    k[0] = 0x8a;
    k
};
const GVR: [u8; 32] = [0x11; 32];
const VRF_ROOT: [u8; 40] = [0x44; 40];

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn key(b: u32, seed: u8) -> LeanXmssExpandedSecretKey {
    LeanXmssExpandedSecretKey::pruned(&[seed; 32], b).unwrap()
}

fn request(eip8483: Eip8483) -> Request {
    Request { eip8483, chain_id: 560048, bls_pubkey: BLS, sweep_threshold: 0 }
}

#[test]
fn pop_domains_are_the_eips() {
    assert_eq!(
        hex::encode(&Eip8483::HegotaDevnet1.pop_domain()),
        "2fe199f0484c92004a7143682fc0a7d76126031eb8591245f6db46fed8589497"
    );
    for v in [Eip8483::Pr12998, Eip8483::Pr13058] {
        assert_eq!(hex::encode(&v.pop_domain()), "b9052fef9c1d7bf181bb4b7cc035611927d16315c98efa9cb0ab1b20d9ce5333");
    }
}

/// The addresses and the fee as the EIP texts have them.
#[test]
fn contracts_are_the_eips() {
    let all = Eip8483::ALL.map(|v| (v.name(), v.validator_contract(), v.value_wei()));
    assert_eq!(
        all,
        [
            ("hegota-devnet-1", "0x8874C93c00294137fc7f76089058d1cdf40A8483", 500_000_000_000_000),
            ("eip8483-pr12998", "0x49712d0f0EB49256e45299F9b50F1Df6080A8483", 0),
            ("eip8483-pr13058", "0x8b60B223EedAaffD3d87794C0233a8cB540a8483", 0),
        ]
    );
}

#[test]
fn pop_message_layout() {
    let xmss = [0x33; 40];
    let m = register::pop_message(Eip8483::HegotaDevnet1, 560048, &BLS, &xmss);
    let mut chain = [0u8; 32];
    chain[29..].copy_from_slice(&[0x08, 0x8b, 0xb0]); // 560048
    let preimage = [&Eip8483::HegotaDevnet1.pop_domain()[..], &chain, &BLS, &xmss].concat();
    assert_eq!(preimage.len(), 32 + 32 + 48 + 40);
    assert_eq!(m[..32], keccak256::hash(&preimage));
    assert_eq!(m[32..], [0; 8]);
    // Chain id, BLS key, leanXMSS key and version each change it.
    assert_ne!(m, register::pop_message(Eip8483::HegotaDevnet1, 1, &BLS, &xmss));
    assert_ne!(m, register::pop_message(Eip8483::HegotaDevnet1, 560048, &[0x8b; 48], &xmss));
    assert_ne!(m, register::pop_message(Eip8483::HegotaDevnet1, 560048, &BLS, &[0x34; 40]));
    assert_ne!(m, register::pop_message(Eip8483::Pr12998, 560048, &BLS, &xmss));
}

/// The lean-xmss specification's known answer (formal/Tests/Spec.lean at 3b90ffe0, copied from leanVM's
/// tests/lean_xmss/spec.hex): seed 80..9f, b = 2, a message signed at leaf 3. The specification signs with the
/// smallest admissible randomizer, so this is byte for byte the deterministic signature.
#[test]
fn sign_pop_is_the_specifications_signature() {
    let lines: Vec<Vec<u8>> =
        include_str!("vectors/lean-xmss-spec.hex").lines().filter(|l| !l.starts_with('#')).map(unhex).collect();
    let seed: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
    let sk = LeanXmssExpandedSecretKey::pruned(&seed, 2).unwrap();
    assert_eq!(sk.public_key().to_bytes()[..], lines[2][..]);
    let message: Message = lines[3][..].try_into().unwrap();
    let sig = register::sign_pop(&sk, &message, 3).unwrap();
    assert_eq!(sig.to_bytes()[..], lines[4][..]);
    // And upstream leanVM's `sign`.
    assert_eq!(sig.to_bytes(), lean_xmss::sign(&sk, &message, 3).to_bytes());
    assert!(register::sign_pop(&sk, &message, 4).is_none(), "outside the key");
}

#[test]
fn sign_pop_matches_leanvm_and_repeats() {
    let sk = key(12, 3);
    let m = register::pop_message(Eip8483::HegotaDevnet1, 560048, &BLS, &sk.public_key().to_bytes());
    for leaf in [0, 1, 777, 4095] {
        let a = register::sign_pop(&sk, &m, leaf).unwrap().to_bytes();
        let b = register::sign_pop(&sk, &m, leaf).unwrap().to_bytes();
        assert_eq!(a, b, "leaf {leaf}");
        assert_eq!(a, lean_xmss::sign(&sk, &m, leaf).to_bytes(), "leaf {leaf}");
        assert_eq!(a[..4], leaf.to_be_bytes(), "big-endian leaf index first");
    }
}

#[test]
fn register_signs_at_the_occasional_leaf_and_records_it_first() {
    let sk = key(12, 3);
    let pk = sk.public_key().to_bytes();
    let req = request(Eip8483::HegotaDevnet1);
    let mut history = Interchange::new(GVR);
    let mut stored = None;
    let reg = register::register(&sk, &VRF_ROOT, &req, &mut history, |h| {
        stored = Some(h.history(&pk));
        Ok(())
    })
    .unwrap();
    let m = register::pop_message(Eip8483::HegotaDevnet1, 560048, &BLS, &pk);
    assert_eq!(Some(reg.leaf), occasional_leaf(&m, &[], 1 << 12));
    assert_eq!(stored, Some(vec![(reg.leaf, reg.leaf)]), "the leaf was stored before signing");
    assert_eq!(history.history(&pk), vec![(reg.leaf, reg.leaf)]);
    assert_eq!(reg.signature, lean_xmss::sign(&sk, &m, reg.leaf).to_bytes());
    assert_eq!(register::check_validator_calldata(Eip8483::HegotaDevnet1, 560048, &reg.calldata).unwrap(), reg.leaf);

    // Layout: validator_pubkey | pq_data | sweep_threshold | signature.
    let c = &reg.calldata;
    assert_eq!(c.len(), VALIDATOR_CALLDATA_LEN);
    assert_eq!(c[..48], BLS);
    assert_eq!(c[48..88], pk);
    assert_eq!(c[88..128], VRF_ROOT);
    assert_eq!(c[128..130], [0, 0]);
    assert_eq!(c[130..], reg.signature);
    let sig = LeanXmssSignature::from_bytes(c[130..].try_into().unwrap());
    assert!(lean_xmss::verify(&LeanXmssPublicKey::from_bytes(&pk), &m, &sig));

    // The same message from the same history: the same leaf and the same bytes (another occasional signer).
    let again = register::register(&sk, &VRF_ROOT, &req, &mut Interchange::new(GVR), |_| Ok(())).unwrap();
    assert_eq!((again.leaf, &again.calldata), (reg.leaf, &reg.calldata));

    // With the updated history the leaf is used, so the next one up is taken, as ERC-8570 says.
    let next = register::register(&sk, &VRF_ROOT, &req, &mut history, |_| Ok(())).unwrap();
    assert_eq!(next.leaf, (reg.leaf + 1) % (1 << 12));
    assert_eq!(history.history(&pk), vec![(reg.leaf, reg.leaf), (next.leaf, next.leaf)]);
}

#[test]
fn nothing_is_signed_when_the_history_is_not_stored() {
    let sk = key(10, 4);
    let mut history = Interchange::new(GVR);
    let e =
        register::register(&sk, &VRF_ROOT, &request(Eip8483::HegotaDevnet1), &mut history, |_| Err("disk full".into()))
            .unwrap_err();
    assert!(matches!(e, Error::Persist(_)), "{e}");
}

#[test]
fn a_used_up_range_is_refused() {
    let sk = key(10, 5);
    let pk = sk.public_key().to_bytes();
    let mut history = Interchange::new(GVR);
    for leaf in 0..1024 {
        history.record(&pk, leaf);
    }
    let e = register::register(&sk, &VRF_ROOT, &request(Eip8483::HegotaDevnet1), &mut history, |_| {
        panic!("must not store")
    })
    .unwrap_err();
    assert!(matches!(e, Error::UsedUp(..)), "{e}");
}

#[test]
fn the_occasional_range_by_key_size() {
    // The OCCASIONAL range for keys of 2^20 leaves or more, all leaves of a smaller key.
    assert_eq!(register::occasional_count(&key(10, 1)), Some(1 << 10));
    assert_eq!(register::occasional_count_below((1 << 19) - 1), 1 << 19);
    assert_eq!(register::occasional_count_below((1 << 20) - 1), OCCASIONAL_COUNT);
    assert_eq!(register::occasional_count_below(u32::MAX), OCCASIONAL_COUNT);
}

#[test]
fn sweep_threshold_byte_order_follows_the_version() {
    let sk = key(10, 6);
    let big = [0x08, 0x00];
    for (v, bytes) in [(Eip8483::HegotaDevnet1, [0x00, 0x08]), (Eip8483::Pr12998, big), (Eip8483::Pr13058, big)] {
        let req = Request { sweep_threshold: 2048, ..request(v) };
        let reg = register::register(&sk, &VRF_ROOT, &req, &mut Interchange::new(GVR), |_| Ok(())).unwrap();
        assert_eq!(reg.calldata[128..130], bytes, "{}", v.name());
        assert!(register::check_validator_calldata(v, 560048, &reg.calldata).is_ok());
        // The other version's contract refuses it: another domain.
        let other = if v == Eip8483::HegotaDevnet1 { Eip8483::Pr12998 } else { Eip8483::HegotaDevnet1 };
        assert!(register::check_validator_calldata(other, 560048, &reg.calldata).is_err());
    }
}

#[test]
fn the_contract_checks_refuse_bad_calls() {
    let sk = key(10, 7);
    let reg =
        register::register(&sk, &VRF_ROOT, &request(Eip8483::HegotaDevnet1), &mut Interchange::new(GVR), |_| Ok(()))
            .unwrap();
    let check = |c: &[u8]| register::check_validator_calldata(Eip8483::HegotaDevnet1, 560048, c);
    assert!(check(&reg.calldata).is_ok());
    assert!(register::check_validator_calldata(Eip8483::HegotaDevnet1, 1, &reg.calldata).is_err(), "other chain");
    assert!(check(&reg.calldata[..2393]).is_err());
    // The sweep threshold and the VRF bytes are not signed: changing them keeps the proof valid.
    let mut c = reg.calldata.clone();
    c[128] = 0x40;
    c[100] ^= 1;
    assert!(check(&c).is_ok());
    // Every signed part is: the BLS key, the leanXMSS key, the leaf index, the randomizer, a chain value, a sibling.
    for i in [0, 47, 48, 87, 130, 133, 134, 200, 2393] {
        let mut c = reg.calldata.clone();
        c[i] ^= 1;
        assert!(check(&c).is_err(), "byte {i} flipped");
    }
    // 32 zero bytes at the start of pq_data mark a consolidation.
    let mut c = reg.calldata.clone();
    c[48..80].fill(0);
    assert!(check(&c).is_err());
}

#[test]
fn bad_inputs_are_refused_before_any_leaf_is_used() {
    let sk = key(10, 8);
    let mut history = Interchange::new(GVR);
    let mut infinity = BLS;
    infinity[0] = 0xc0;
    let mut uncompressed = BLS;
    uncompressed[0] = 0x0a;
    for req in [
        Request { bls_pubkey: infinity, ..request(Eip8483::HegotaDevnet1) },
        Request { bls_pubkey: uncompressed, ..request(Eip8483::HegotaDevnet1) },
        Request { sweep_threshold: 31, ..request(Eip8483::HegotaDevnet1) },
        Request { sweep_threshold: 8193, ..request(Eip8483::HegotaDevnet1) },
    ] {
        let e = register::register(&sk, &VRF_ROOT, &req, &mut history, |_| panic!("must not store")).unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{e}");
    }
    assert!(history.history(&sk.public_key().to_bytes()).is_empty());
}

#[test]
fn registration_json_has_the_ethstaker_keys() {
    let sk = key(10, 9);
    let reg =
        register::register(&sk, &VRF_ROOT, &request(Eip8483::HegotaDevnet1), &mut Interchange::new(GVR), |_| Ok(()))
            .unwrap();
    let v = Entry { index: 0, network_name: "hoodi".into(), registration: reg.clone() }.to_json();
    for k in [
        "role",
        "bls_pubkey",
        "xmss_pubkey",
        "vrf_root",
        "sweep_threshold",
        "pq_data",
        "signature",
        "calldata",
        "chain_id",
        "network_name",
    ] {
        assert!(v.get(k).is_some(), "{k}");
    }
    assert_eq!(v["role"], "validator");
    assert_eq!(v["network_name"], "hoodi");
    assert_eq!(v["calldata"], format!("0x{}", hex::encode(&reg.calldata)));
    assert_eq!(v["pq_data"], format!("0x{}{}", hex::encode(&reg.xmss_pubkey), hex::encode(&VRF_ROOT)));
    assert_eq!(v["leaf_index"], reg.leaf);
    assert_eq!(v["contract"], "0x8874C93c00294137fc7f76089058d1cdf40A8483");
    assert_eq!(v["value_wei"], "500000000000000");
}

/// The full 2^32-leaf test key (PQKEYGEN_FULL32_DIR; skipped when missing): loaded from its .treecache under its seed, the ASCII "full32-TEST-seed-NOT-A-REAL-KEY!", it signs at
/// a leaf of the OCCASIONAL range, and the call checks out.
#[test]
fn full_key_from_its_cache() {
    let Some(files) = pqkeygen_backend::conformance::full32() else { return };
    let mut cache = std::fs::read(&files.nodes).unwrap();
    if files.nodes.extension().is_some_and(|x| x == "treecache") {
        cache = pqkeygen_core::output::leanvm_cache(&cache).expect("an ERC-8519 tree cache");
    }
    let pk =
        hex::decode_array::<40>("adb2d35dd35716522064869f783cec8ec0a9978ec2bb665f485a684531d6d0fbe91e0da8127e73f0")
            .unwrap();
    let seed: [u8; 32] = *b"full32-TEST-seed-NOT-A-REAL-KEY!";
    let sk = LeanXmssExpandedSecretKey::from_cache_bytes(&seed, &LeanXmssPublicKey::from_bytes(&pk), &cache).unwrap();
    assert_eq!(register::occasional_count(&sk), Some(OCCASIONAL_COUNT));
    for v in Eip8483::ALL {
        let req = Request { chain_id: 1, ..request(v) };
        let reg = register::register(&sk, &VRF_ROOT, &req, &mut Interchange::new(GVR), |_| Ok(())).unwrap();
        assert!(reg.leaf < OCCASIONAL_COUNT);
        assert_eq!(register::check_validator_calldata(v, 1, &reg.calldata).unwrap(), reg.leaf);
        let m = register::pop_message(v, 1, &BLS, &pk);
        assert_eq!(reg.signature, lean_xmss::sign(&sk, &m, reg.leaf).to_bytes());
    }
}
