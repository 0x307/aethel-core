//! v0.8.0 Security Hardening Release Gate:
//! 1. Versioned full-context tag binding (`derive_context_tag` & `ProjectionContext`)
//!    eliminating `>32`-byte shared-prefix and trailing-zero collisions.
//! 2. `aethel-plp-2` wire version rejection of legacy `WIRE_VERSION_PLP1` envelopes.
//! 3. Key-handle lifetime, drop glue, and multi-handle isolation.

use aethel_core::plp::{derive_context_tag, MasterIdentity, ProjectionContext};
use aethel_core::signing::{verify_strict_with_purpose, Identity};
use aethel_core::wire::{
    decode_projection, encode_proof, encode_projection, verify_projection,
    verify_projection_in_context, WIRE_VERSION_PLP1, WIRE_VERSION_PLP2,
};
use aethel_core::IdentityError;

#[test]
fn gate_1_long_shared_prefix_and_trailing_nul_contexts_never_collide_or_cross_verify() {
    let id = Identity::generate(&[0x41u8; 32]).expect("generate identity");
    let rho = [0x99u8; 32];

    // Two >32-byte URLs with identical first 40 bytes (previously collided under pad_tau)
    let url_alpha = b"https://api.aethel.network/v1/resource/account-alpha";
    let url_beta = b"https://api.aethel.network/v1/resource/account-beta";
    assert_eq!(&url_alpha[..32], &url_beta[..32]);
    assert_ne!(
        derive_context_tag(url_alpha),
        derive_context_tag(url_beta),
        "shared 32-byte prefix contexts must produce distinct tags"
    );

    let proj_alpha = encode_projection(&id.project_at_context(url_alpha, &rho).unwrap());
    let proof_alpha = encode_proof(&id.prove(url_alpha, &rho).unwrap());

    assert_eq!(
        verify_projection(&proj_alpha, &proof_alpha, url_alpha),
        Ok(true)
    );
    assert_eq!(
        verify_projection(&proj_alpha, &proof_alpha, url_beta),
        Ok(false),
        "projection for url_alpha must NOT verify at url_beta"
    );

    // Short context vs trailing-zero-padded context (previously collided under pad_tau)
    let short_ctx = b"short-context";
    let nul_ctx_1 = b"short-context\0";
    let nul_ctx_2 = b"short-context\0\0";

    assert_ne!(derive_context_tag(short_ctx), derive_context_tag(nul_ctx_1));
    assert_ne!(derive_context_tag(nul_ctx_1), derive_context_tag(nul_ctx_2));

    let proj_short = encode_projection(&id.project_at_context(short_ctx, &rho).unwrap());
    let proof_short = encode_proof(&id.prove(short_ctx, &rho).unwrap());

    assert_eq!(
        verify_projection(&proj_short, &proof_short, short_ctx),
        Ok(true)
    );
    assert_eq!(
        verify_projection(&proj_short, &proof_short, nul_ctx_1),
        Ok(false),
        "trailing NUL byte must change the context tag and reject cross-verification"
    );
    assert_eq!(
        verify_projection(&proj_short, &proof_short, nul_ctx_2),
        Ok(false)
    );
}

#[test]
fn gate_2_structured_projection_context_enforces_domain_and_version_separation() {
    let id = Identity::generate(&[0x52u8; 32]).expect("generate identity");
    let rho = [0x77u8; 32];

    let ctx_a = ProjectionContext::v1(
        b"aethel-mainnet",
        b"https://verifier.example",
        b"/v1/committee",
        b"epoch:42",
    );
    // Boundary-shift attempt moving bytes across adjacent fields
    let ctx_shifted = ProjectionContext::v1(
        b"aethel-",
        b"mainnethttps://verifier.example",
        b"/v1/committee",
        b"epoch:42",
    );
    let mut ctx_v2 = ctx_a;
    ctx_v2.version = 2;

    assert_ne!(ctx_a.to_tag(), ctx_shifted.to_tag());
    assert_ne!(ctx_a.to_tag(), ctx_v2.to_tag());

    let proj = encode_projection(&id.project_at_canonical_context(&ctx_a, &rho).unwrap());
    let proof = encode_proof(&id.prove_at_canonical_context(&ctx_a, &rho).unwrap());

    assert_eq!(verify_projection_in_context(&proj, &proof, &ctx_a), Ok(true));
    assert_eq!(
        verify_projection_in_context(&proj, &proof, &ctx_shifted),
        Ok(false)
    );
    assert_eq!(
        verify_projection_in_context(&proj, &proof, &ctx_v2),
        Ok(false)
    );
}

#[test]
fn gate_3_legacy_plp1_wire_envelopes_fail_closed_with_bad_version() {
    let id = Identity::generate(&[0x63u8; 32]).expect("generate identity");
    let proj = id.project_at_context(b"v2-wire-check", &[0x11u8; 32]).unwrap();
    let mut encoded = encode_projection(&proj);
    assert_eq!(encoded[4], WIRE_VERSION_PLP2);

    // Downgrade version header byte to legacy v1 (truncated pad_tau era)
    encoded[4] = WIRE_VERSION_PLP1;
    assert_eq!(
        decode_projection(&encoded).err(),
        Some(IdentityError::WireBadVersion)
    );
}

#[test]
fn gate_4_identity_handle_lifetime_drop_glue_and_isolation() {
    assert!(
        core::mem::needs_drop::<Identity>(),
        "Identity must carry Drop glue to zeroize plp_seed, entropy, and ML-DSA secret key"
    );
    assert!(
        core::mem::needs_drop::<MasterIdentity>(),
        "MasterIdentity must carry Drop glue to zeroize its lattice secret vector"
    );

    let seal_key_a = [0xA1u8; 32];
    let seal_key_b = [0xB2u8; 32];

    let handle_a = Identity::generate(&[0x10u8; 48]).expect("handle A");
    let pk_a = handle_a.public_key();
    let sealed_a = handle_a.export_sealed(&seal_key_a).expect("seal A");

    {
        // Create, exercise, and drop an isolated sibling handle B inside an inner scope
        let handle_b = Identity::generate(&[0x20u8; 48]).expect("handle B");
        assert_ne!(pk_a, handle_b.public_key());
        assert!(
            Identity::import_sealed(&sealed_a, &seal_key_b).is_err(),
            "cross-handle seal key must fail AEAD authentication"
        );
        let sig_b = handle_b
            .sign_with_purpose(aethel_core::signing::purpose::AGENT_RECEIPT_V1, b"msg-b")
            .unwrap();
        assert!(verify_strict_with_purpose(
            &handle_b.public_key(),
            aethel_core::signing::purpose::AGENT_RECEIPT_V1,
            b"msg-b",
            &sig_b
        )
        .is_ok());
    } // handle_b drops and zeroizes here

    // Surviving handle_a and re-imported handle_a remain bit-exact and isolated
    let restored_a = Identity::import_sealed(&sealed_a, &seal_key_a).expect("unseal A");
    assert_eq!(restored_a.public_key(), pk_a);

    let sig_a1 = handle_a
        .sign_with_purpose(aethel_core::signing::purpose::AGENT_RECEIPT_V1, b"msg-a")
        .unwrap();
    let sig_a2 = restored_a
        .sign_with_purpose(aethel_core::signing::purpose::AGENT_RECEIPT_V1, b"msg-a")
        .unwrap();
    assert_eq!(sig_a1, sig_a2);
    assert!(verify_strict_with_purpose(
        &pk_a,
        aethel_core::signing::purpose::AGENT_RECEIPT_V1,
        b"msg-a",
        &sig_a1
    )
    .is_ok());
}
