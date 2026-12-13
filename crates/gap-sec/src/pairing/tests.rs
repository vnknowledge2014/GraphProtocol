//! Unit tests for RFC 10073 hybrid peer identity, BLAKE3 SAS / QR pairing, and `0600` TOFU
//! `LanTrustStore` (`FED-023`, `FED-024`, `FED-025`, `FED-027`, `SEC-040`, `SEC-113`, `INV-08`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use gap_core::clock::Timestamp;
use gap_core::error::ErrorCode;
use gap_core::snapshot::{BranchStatus, TrustTier};

use super::*;
use crate::authn::crypto::{
    Ed25519SigningKey, MLDSA65_SIG_LEN, MlDsa65SigningKey, base64url_decode, base64url_encode,
    hex_encode, sha256,
};
use crate::manifest::{
    BranchManifest, HybridBranchManifest, ManifestVerificationPolicy, TrustedKeyRing,
};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 temp dir");
        }
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// spec: SEC-113, FED-023, FED-024
#[test]
fn rfc10073_hybrid_identity_requires_both_mldsa65_and_ed25519_signatures() {
    let kp = HybridPeerKeypair::from_seed([0x41; 32]).expect("deterministic hybrid keypair");
    let kp_same = HybridPeerKeypair::from_seed([0x41; 32]).expect("same seed");
    let kp_other = HybridPeerKeypair::generate().expect("random hybrid keypair");

    let pk = kp.public_key().expect("public key");
    let pk_bytes = pk.to_bytes();
    assert_eq!(pk_bytes.len(), HYBRID_PEER_PK_LEN);
    assert_eq!(pk, kp_same.public_key().expect("same pk"));
    assert_ne!(pk, kp_other.public_key().expect("other pk"));

    let decoded_pk = HybridPeerPublicKey::from_bytes(&pk_bytes).expect("decode pk bytes");
    assert_eq!(decoded_pk, pk);
    let b64_pk = HybridPeerPublicKey::from_base64url(&pk.to_base64url()).expect("decode b64");
    assert_eq!(b64_pk, pk);

    let fp = pk.fingerprint();
    let fp_str = fp.to_prefixed_string();
    assert!(fp_str.starts_with(PEER_FINGERPRINT_PREFIX));
    assert_eq!(fp_str.len(), PEER_FINGERPRINT_PREFIX.len() + 64);
    assert!(fp.ct_eq(&PeerFingerprint::parse(&fp_str).expect("parse prefixed fp")));
    assert!(!fp.ct_eq(&kp_other.fingerprint().expect("other fp")));

    let msg = b"gap.lan.peer.challenge.v1";
    let sig = kp.sign_with_context(b"lan-auth", msg).expect("hybrid sign");
    assert_eq!(sig.alg, RFC10073_HYBRID_ALG);
    assert_eq!(sig.mldsa65.len(), MLDSA65_SIG_LEN);
    assert_eq!(sig.to_bytes().len(), HYBRID_PEER_SIG_LEN);

    pk.verify_with_context(b"lan-auth", msg, &sig)
        .expect("both ML-DSA-65 and Ed25519 verify");

    // Wrong domain context must fail closed.
    let wrong_ctx = pk
        .verify_with_context(b"other-ctx", msg, &sig)
        .expect_err("wrong context rejected");
    assert_eq!(wrong_ctx.code(), ErrorCode::Unauthenticated);

    // Flip 1 byte in ML-DSA-65 signature while Ed25519 remains valid -> must fail closed.
    let mut bad_pq = sig.clone();
    bad_pq.mldsa65[0] ^= 0x01;
    let pq_err = pk
        .verify_with_context(b"lan-auth", msg, &bad_pq)
        .expect_err("corrupted ML-DSA-65 rejected even when Ed25519 is valid");
    assert_eq!(pq_err.code(), ErrorCode::Unauthenticated);

    // Flip 1 byte in Ed25519 signature while ML-DSA-65 remains valid -> must fail closed.
    let mut bad_ed = sig.clone();
    bad_ed.ed25519[0] ^= 0x01;
    let ed_err = pk
        .verify_with_context(b"lan-auth", msg, &bad_ed)
        .expect_err("corrupted Ed25519 rejected even when ML-DSA-65 is valid");
    assert_eq!(ed_err.code(), ErrorCode::Unauthenticated);

    // Algorithm downgrade attempt -> must fail closed.
    let mut downgraded = sig.clone();
    downgraded.alg = "Ed25519".to_owned();
    let alg_err = pk
        .verify_with_context(b"lan-auth", msg, &downgraded)
        .expect_err("downgrade alg string rejected");
    assert_eq!(alg_err.code(), ErrorCode::Unauthenticated);

    // Raw bytes roundtrip + truncation rejection.
    let raw_msg = b"plain-msg";
    let raw_sig = kp.sign(raw_msg).expect("sign plain");
    pk.verify_raw_bytes(raw_msg, &raw_sig.to_bytes())
        .expect("raw verify");
    let trunc_err = pk
        .verify_raw_bytes(raw_msg, &raw_sig.to_bytes()[..HYBRID_PEER_SIG_LEN - 1])
        .expect_err("truncated sig rejected");
    assert_eq!(trunc_err.code(), ErrorCode::Unauthenticated);
}

// spec: FED-024
#[test]
fn canonical_blake3_sas_is_symmetric_and_bound_to_both_keys_and_nonce() {
    // 256 unique non-empty words guarantee modulo-bias-free 32-bit selection.
    let uniq: BTreeSet<&str> = SAS_WORDLIST.iter().copied().collect();
    assert_eq!(uniq.len(), 256);
    assert!(uniq.iter().all(|w| !w.is_empty() && w.is_ascii()));

    let alice = HybridPeerKeypair::from_seed([0x11; 32])
        .expect("alice kp")
        .public_key()
        .expect("alice pk");
    let bob = HybridPeerKeypair::from_seed([0x22; 32])
        .expect("bob kp")
        .public_key()
        .expect("bob pk");
    let carol = HybridPeerKeypair::from_seed([0x33; 32])
        .expect("carol kp")
        .public_key()
        .expect("carol pk");
    let nonce = generate_pairing_nonce().expect("os csprng nonce");

    let sas_ab = derive_sas(&alice, &bob, &nonce).expect("sas A->B");
    let sas_ba = derive_sas(&bob, &alice, &nonce).expect("sas B->A");
    assert_eq!(sas_ab, sas_ba);
    assert_eq!(sas_ab.digits.len(), 7);
    assert_eq!(sas_ab.digits.as_bytes()[3], b'-');
    assert_eq!(sas_ab.words.len(), 4);
    assert!(sas_ab.qr_uri.starts_with("gap-pair://v1/sas?"));

    // Matching accepts compact digits or hyphenated digits, and space or hyphen separated words.
    let compact_digits = sas_ab.digits.replace('-', "");
    assert!(sas_ab.matches_digits(&sas_ab.digits));
    assert!(sas_ab.matches_digits(&compact_digits));
    assert!(!sas_ab.matches_digits("000-000") || sas_ab.digits == "000-000");

    let spaced_upper = sas_ab.words.join("  ").to_ascii_uppercase();
    assert!(sas_ab.matches_mnemonic(&sas_ab.mnemonic));
    assert!(sas_ab.matches_mnemonic(&spaced_upper));
    assert!(!sas_ab.matches_mnemonic("acorn-acorn-acorn"));

    // Changing either peer's key or the nonce changes the bound SAS digest.
    let mut flipped_nonce = nonce;
    flipped_nonce[0] ^= 0xff;
    let sas_nonce2 = derive_sas(&alice, &bob, &flipped_nonce).expect("sas flipped nonce");
    assert_ne!(sas_ab.digest, sas_nonce2.digest);

    let sas_ac = derive_sas(&alice, &carol, &nonce).expect("sas A->C");
    assert_ne!(sas_ab.digest, sas_ac.digest);

    assert_eq!(
        derive_sas(&alice, &bob, &[])
            .expect_err("empty nonce rejected")
            .code(),
        ErrorCode::ValidationError
    );
}

// spec: FED-024, SEC-113
#[test]
fn signed_qr_pairing_token_binds_both_keys_and_rejects_tamper_and_expiry() {
    let issuer = HybridPeerKeypair::from_seed([0x51; 32]).expect("issuer kp");
    let local = HybridPeerKeypair::from_seed([0x52; 32]).expect("local kp");
    let bystander = HybridPeerKeypair::from_seed([0x53; 32]).expect("bystander kp");

    let issuer_pk = issuer.public_key().expect("issuer pk");
    let local_pk = local.public_key().expect("local pk");
    let bystander_pk = bystander.public_key().expect("bystander pk");
    let nonce = vec![0x9a; 32];
    let now_ms = 1_700_000_000_000_i64;

    let token = SignedPairingToken::issue(
        "mac-studio",
        "lan+pqc://192.168.1.42:9444",
        &issuer,
        &local_pk,
        nonce.clone(),
        now_ms,
        60_000,
    )
    .expect("issue QR token");
    let uri = token.to_qr_uri().expect("encode QR URI");
    assert!(uri.starts_with("gap-pair://v1/tok/"));

    let verified = SignedPairingToken::parse_and_verify(&uri, &local_pk, now_ms + 5_000)
        .expect("valid QR token verifies");
    assert_eq!(verified.peer_id, "mac-studio");
    assert_eq!(verified.issuer_fingerprint, issuer_pk.fingerprint());
    assert_eq!(
        verified.sas,
        derive_sas(&issuer_pk, &local_pk, &nonce).expect("expected bound SAS")
    );

    // Wrong intended target key fails closed.
    let wrong_target = SignedPairingToken::parse_and_verify(&uri, &bystander_pk, now_ms + 5_000)
        .expect_err("wrong target public key rejected");
    assert_eq!(wrong_target.code(), ErrorCode::Unauthenticated);

    // Expired token fails closed.
    let expired = SignedPairingToken::parse_and_verify(&uri, &local_pk, now_ms + 60_001)
        .expect_err("expired QR token rejected");
    assert_eq!(expired.code(), ErrorCode::Unauthenticated);

    // Tampered payload fails dual-signature verification even with intact signature format.
    let rest = uri.strip_prefix("gap-pair://v1/tok/").expect("prefix");
    let (payload_b64, sig_b64) = rest.split_once('.').expect("dot separator");
    let payload_str =
        String::from_utf8(base64url_decode(payload_b64).expect("decode payload")).expect("utf8");
    let tampered_payload = payload_str.replace("mac-studio", "evil-node1");
    assert_ne!(tampered_payload, payload_str);
    let tampered_uri = format!(
        "gap-pair://v1/tok/{}.{}",
        base64url_encode(tampered_payload.as_bytes()),
        sig_b64
    );
    let tamper_err = SignedPairingToken::parse_and_verify(&tampered_uri, &local_pk, now_ms + 5_000)
        .expect_err("tampered payload rejected");
    assert_eq!(tamper_err.code(), ErrorCode::Unauthenticated);

    // Tampering a single byte in the QR token signature fails closed.
    let mut sig_bytes = base64url_decode(sig_b64).expect("decode sig");
    sig_bytes[MLDSA65_SIG_LEN + 3] ^= 0x80;
    let bad_sig_uri = format!(
        "gap-pair://v1/tok/{payload_b64}.{}",
        base64url_encode(&sig_bytes)
    );
    let sig_err = SignedPairingToken::parse_and_verify(&bad_sig_uri, &local_pk, now_ms + 5_000)
        .expect_err("tampered QR sig rejected");
    assert_eq!(sig_err.code(), ErrorCode::Unauthenticated);

    // Insecure cleartext http:// endpoint is refused in pairing tokens.
    let http_err = SignedPairingToken::issue(
        "mac-studio",
        "http://192.168.1.42:9444",
        &issuer,
        &local_pk,
        nonce,
        now_ms,
        60_000,
    )
    .expect_err("http:// rejected in pairing token");
    assert_eq!(http_err.code(), ErrorCode::ValidationError);
}

// spec: FED-024, FED-025, FED-027, INV-08, SEC-060
#[test]
fn lan_trust_store_defaults_t2_enforces_tofu_drift_quarantine_promotion_and_revocation() {
    let dir = TempDir::new("gap-lan-store-lifecycle");
    let store_path = dir.path().join("peers.json");
    let t0 = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let t1 = Timestamp::from_unix_millis(1_700_000_010_000).expect("ts");
    let t2 = Timestamp::from_unix_millis(1_700_000_020_000).expect("ts");

    let local_kp = HybridPeerKeypair::from_seed([0x61; 32]).expect("local");
    let peer_a_kp = HybridPeerKeypair::from_seed([0x62; 32]).expect("peer A");
    let peer_b_kp = HybridPeerKeypair::from_seed([0x63; 32]).expect("peer B");
    let impostor_kp = HybridPeerKeypair::from_seed([0x64; 32]).expect("impostor");

    let local_pk = local_kp.public_key().expect("local pk");
    let peer_a_pk = peer_a_kp.public_key().expect("peer A pk");
    let impostor_pk = impostor_kp.public_key().expect("impostor pk");
    let nonce = [0xab; 32];

    let sas = derive_sas(&local_pk, &peer_a_pk, &nonce).expect("derive sas");

    let mut store = LanTrustStore::open(&store_path).expect("open store");

    // Wrong SAS confirmation fails before touching trust store.
    let bad_sas_err = store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: "mac-studio",
                endpoint: "lan+pqc://192.168.1.42:9444",
                pinned_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))),
                local_pk: &local_pk,
                remote_pk: &peer_a_pk,
                nonce: &nonce,
                confirmation: SasConfirmation::Digits("999-998".to_owned()),
            },
            t0,
        )
        .expect_err("wrong SAS rejected");
    assert!(matches!(bad_sas_err, PairingError::SasMismatch));
    assert!(store.is_empty());

    // Valid SAS TOFU pair ALWAYS defaults to TrustTier::T2 (FED-025).
    let rec_a = store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: "mac-studio",
                endpoint: "lan+pqc://192.168.1.42:9444",
                pinned_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))),
                local_pk: &local_pk,
                remote_pk: &peer_a_pk,
                nonce: &nonce,
                confirmation: SasConfirmation::Mnemonic(sas.mnemonic),
            },
            t0,
        )
        .expect("SAS pairing succeeds");
    assert_eq!(rec_a.trust_tier, TrustTier::T2);
    assert_eq!(rec_a.status, BranchStatus::Active);
    assert_eq!(rec_a.promoted_at, None);

    // Valid QR pairing also defaults strictly to TrustTier::T2 (FED-025).
    let qr_token = SignedPairingToken::issue(
        "mac-mini",
        "lan+pqc://192.168.1.43:9444",
        &peer_b_kp,
        &local_pk,
        nonce.to_vec(),
        t0.unix_millis(),
        60_000,
    )
    .expect("issue QR");
    let rec_b = store
        .pair_with_qr_token(&qr_token.to_qr_uri().expect("uri"), &local_pk, None, t0)
        .expect("QR pairing succeeds");
    assert_eq!(rec_b.trust_tier, TrustTier::T2);
    assert_eq!(rec_b.status, BranchStatus::Active);
    assert_eq!(
        store.active_paired_ips(),
        vec![
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 43)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
        ]
    );

    // Silent TOFU overwrite with a different key is rejected (FED-024).
    let overwrite_sas = derive_sas(&local_pk, &impostor_pk, &nonce).expect("impostor sas");
    let overwrite_err = store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: "mac-studio",
                endpoint: "lan+pqc://192.168.1.42:9444",
                pinned_ip: None,
                local_pk: &local_pk,
                remote_pk: &impostor_pk,
                nonce: &nonce,
                confirmation: SasConfirmation::Digits(overwrite_sas.digits),
            },
            t1,
        )
        .expect_err("TOFU key overwrite rejected");
    assert!(matches!(
        overwrite_err,
        PairingError::AlreadyPairedDifferentKey { .. }
    ));

    // Pinned peer matches constant-time check.
    let verified = store
        .verify_peer_public_key("mac-studio", &peer_a_pk, t1)
        .expect("pinned key verifies");
    assert_eq!(verified.last_verified_at, Some(t1));

    // Explicit promotion T2 -> T1 succeeds (FED-025).
    let promoted = store.promote("mac-studio", t1).expect("promote to T1");
    assert_eq!(promoted.trust_tier, TrustTier::T1);
    assert_eq!(promoted.promoted_at, Some(t1));

    // Direct T0 promotion requires a verified signed hybrid org manifest (FED-025, SEC-060).
    let org_ed = Ed25519SigningKey::from_seed([0x71; 32]).expect("org ed");
    let org_pqc = MlDsa65SigningKey::from_seed(&[0x72; 32]);
    let digest = hex_encode(&sha256(b"gap-lan-peer-mac-mini"));
    let manifest = HybridBranchManifest::sign_hybrid(
        BranchManifest {
            branch_id: "mac-mini".to_owned(),
            version: "1.0.0".to_owned(),
            trust_tier: TrustTier::T0,
            artifact_sha256: digest.clone(),
            key_id: String::new(),
            signature_b64: String::new(),
            egress_hosts: vec![],
            exec_binaries: vec![],
        },
        "org-root-1",
        &org_ed,
        &org_pqc,
    )
    .expect("sign hybrid manifest");
    let mut keyring = TrustedKeyRing::new();
    keyring.add_key("org-root-1", org_ed.verifying_key().expect("ed vk"));
    let mut pqc_keys = BTreeMap::new();
    pqc_keys.insert("org-root-1".to_owned(), org_pqc.verifying_key());
    let policy = ManifestVerificationPolicy {
        actual_artifact_sha256: digest,
        expected_t1_pinned_sha256: None,
        allow_unsigned_t1_with_digest_pin: false,
    };

    // Tampered manifest cannot promote to T0.
    let mut tampered_manifest = manifest.clone();
    tampered_manifest.manifest.version = "9.9.9".to_owned();
    let t0_err = store
        .promote_with_verified_t0(
            "mac-mini",
            &tampered_manifest,
            &keyring,
            &pqc_keys,
            &policy,
            t1,
        )
        .expect_err("tampered manifest rejected for T0");
    assert!(matches!(t0_err, PairingError::T0ManifestRequired(_)));
    assert_eq!(
        store.get("mac-mini").expect("mac-mini").trust_tier,
        TrustTier::T2
    );

    // Valid hybrid manifest promotes to T0.
    let t0_rec = store
        .promote_with_verified_t0("mac-mini", &manifest, &keyring, &pqc_keys, &policy, t1)
        .expect("verified manifest promotes to T0");
    assert_eq!(t0_rec.trust_tier, TrustTier::T0);

    // Key drift quarantines peer as DRIFT + demotes to T2 + persists atomically (FED-024, INV-08).
    let drift_err = store
        .verify_peer_public_key("mac-studio", &impostor_pk, t2)
        .expect_err("drifted peer rejected");
    assert!(matches!(drift_err, PairingError::FingerprintDrift { .. }));

    let reloaded = LanTrustStore::load(&store_path).expect("reload persisted drift");
    let drifted = reloaded.get("mac-studio").expect("mac-studio record");
    assert_eq!(drifted.status, BranchStatus::Drift);
    assert_eq!(drifted.trust_tier, TrustTier::T2);
    assert_eq!(drifted.drift_detected_at, Some(t2));
    // Quarantined peer IP is dropped from active paired IPs immediately (FED-026).
    assert_eq!(
        reloaded.active_paired_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 43))]
    );

    // Quarantined peer refuses verify & promote until unpair/re-pair.
    let mut store = reloaded;
    assert!(matches!(
        store.verify_peer_public_key("mac-studio", &peer_a_pk, t2),
        Err(PairingError::PeerQuarantined {
            status: BranchStatus::Drift,
            ..
        })
    ));
    assert!(matches!(
        store.promote("mac-studio", t2),
        Err(PairingError::PeerQuarantined {
            status: BranchStatus::Drift,
            ..
        })
    ));

    // Revoke purges key + fingerprint immediately (FED-027).
    let revoked = store.revoke("mac-studio").expect("revoke mac-studio");
    assert_eq!(revoked.peer_id, "mac-studio");
    assert_eq!(revoked.purged_fingerprint, peer_a_pk.fingerprint());
    assert!(store.get("mac-studio").is_none());
    assert!(matches!(
        store.verify_peer_fingerprint("mac-studio", &peer_a_pk.fingerprint(), t2),
        Err(PairingError::UnknownPeer(_))
    ));
}

// spec: SEC-040, FED-024
#[test]
fn lan_trust_store_enforces_0600_symlink_free_atomic_persistence_and_integrity() {
    let dir = TempDir::new("gap-lan-store-sec040");
    let nested_dir = dir.path().join("private");
    let store_path = nested_dir.join("lan-peers.json");
    let now = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");

    let local_pk = HybridPeerKeypair::from_seed([0x81; 32])
        .expect("local")
        .public_key()
        .expect("local pk");
    let remote_pk = HybridPeerKeypair::from_seed([0x82; 32])
        .expect("remote")
        .public_key()
        .expect("remote pk");
    let nonce = [0x44; 32];
    let sas = derive_sas(&local_pk, &remote_pk, &nonce).expect("sas");

    let mut store = LanTrustStore::open(&store_path).expect("open");
    store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: "peer-1",
                endpoint: "lan+pqc://10.0.0.5:9444",
                pinned_ip: None,
                local_pk: &local_pk,
                remote_pk: &remote_pk,
                nonce: &nonce,
                confirmation: SasConfirmation::Digits(sas.digits),
            },
            now,
        )
        .expect("pair peer-1");

    // No temp files remain after atomic rename, and permissions are strictly 0600 / 0700.
    let entries: Vec<_> = fs::read_dir(&nested_dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_mode = fs::symlink_metadata(&nested_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);

        let file_mode = fs::symlink_metadata(&store_path)
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);

        // Relaxing permissions to 0644 causes strict load rejection (SEC-040).
        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(matches!(
            LanTrustStore::load(&store_path),
            Err(PairingError::InsecurePermissions { mode: 0o644, .. })
        ));
        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");

        // Symlinked file target or symlinked parent directory is rejected (SEC-040).
        let link_file = nested_dir.join("symlink-peers.json");
        std::os::unix::fs::symlink(&store_path, &link_file).expect("symlink file");
        assert!(matches!(
            LanTrustStore::load(&link_file),
            Err(PairingError::SymlinkRejected(_))
        ));
        assert!(matches!(
            store.save_to(&link_file),
            Err(PairingError::SymlinkRejected(_))
        ));

        let link_dir = dir.path().join("link-dir");
        std::os::unix::fs::symlink(&nested_dir, &link_dir).expect("symlink dir");
        assert!(matches!(
            LanTrustStore::load(link_dir.join("lan-peers.json")),
            Err(PairingError::SymlinkRejected(_))
        ));
    }

    // Tampering trust_tier in persisted JSON fails integrity_blake3 verification.
    let contents = fs::read_to_string(&store_path).expect("read store");
    let tampered = contents.replacen(r#""trust_tier":"T2""#, r#""trust_tier":"T0""#, 1);
    assert_ne!(tampered, contents);
    fs::write(&store_path, tampered).expect("write tampered");
    assert!(matches!(
        LanTrustStore::load(&store_path),
        Err(PairingError::CorruptStore(_))
    ));
}
