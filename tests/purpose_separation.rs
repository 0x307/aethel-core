//! Purpose separation (K3): a signature made under one registered purpose must
//! not verify under any other registered purpose.
//!
//! `docs/PURPOSES.md` says cross-purpose replay is structurally impossible
//! because the purpose is the FIPS 204 context string. That holds only while
//! every constant in `signing::purpose::ALL` is a distinct byte string, so this
//! test checks the behaviour itself, not the constants: it signs under each
//! purpose and verifies under every purpose, including itself. A purpose that
//! gets the same bytes as another makes a cross-purpose pair verify and fails
//! the test.

use aethel_core::signing::{purpose, verify_with_purpose, Identity};

const ENTROPY: [u8; 32] = [0x5A; 32];
const MESSAGE: &[u8] = b"purpose-separation test message";

#[test]
fn a_signature_verifies_under_its_own_purpose_only() {
    let identity = Identity::generate(&ENTROPY).expect("identity");
    let public_key = identity.public_key();

    assert!(purpose::ALL.len() >= 2, "need at least two purposes to compare");

    let signatures: Vec<Vec<u8>> = purpose::ALL
        .iter()
        .map(|(name, bytes)| {
            identity
                .sign_with_purpose(bytes, MESSAGE)
                .unwrap_or_else(|e| panic!("signing under {name} failed: {e:?}"))
        })
        .collect();

    for (i, (signed_under, signed_bytes)) in purpose::ALL.iter().enumerate() {
        // Control: the signature does verify under the purpose it was made for,
        // so a rejection below is about the purpose and not a broken signature.
        assert_eq!(
            verify_with_purpose(&public_key, signed_bytes, MESSAGE, &signatures[i]),
            Ok(true),
            "{signed_under} does not verify under its own purpose"
        );

        for (j, (checked_under, checked_bytes)) in purpose::ALL.iter().enumerate() {
            if i == j {
                continue;
            }
            assert_eq!(
                verify_with_purpose(&public_key, checked_bytes, MESSAGE, &signatures[i]),
                Ok(false),
                "a signature made under {signed_under} verifies under {checked_under}"
            );
        }
    }
}
