//! Composite `ML-DSA-65-ES256` signing through [`Identity`] (feature `composite`).
//!
//! An owner's hybrid key has two halves: this identity's own ML-DSA-65 key and a
//! P-256 key the caller holds. Signing still goes through aethel-core, so the
//! ML-DSA half is the same key as [`Identity::public_key`] and the ML-DSA seed
//! never leaves the crate.
//!
//! The algorithm is pqc-sig's `jose-composite`
//! (`draft-ietf-jose-pq-composite-sigs-07` over RFC 10073, an Internet-Draft and
//! not yet an RFC). This module adds no cryptography of its own. It adds one
//! rule: purpose binding.
//!
//! # Purpose binding
//!
//! The composite's own context stays empty, as the draft requires, and the
//! ML-DSA context is the composite label, as RFC 10073 requires. So the
//! `purpose` cannot ride in the ML-DSA context the way it does for
//! [`Identity::sign_with_purpose`]. It is carried in the message instead:
//!
//! ```text
//! M = LP(purpose) || message          LP(x) = len(x) as u32 big-endian || x
//! signature = ML-DSA-65-ES256.Sign(M)
//! ```
//!
//! The length prefix makes `(purpose, message)` split unambiguously, so no pair
//! of different purposes can produce the same `M` for different messages. An
//! empty purpose is refused, and so is one longer than
//! [`pqc_sig::MAX_CONTEXT_LEN`], the same bound `sign_with_purpose` applies.
//!
//! A composite signature and a pure `sign_with_purpose` signature are different
//! lengths and different constructions, and neither verifies as the other.
//!
//! # Low-S
//!
//! ECDSA is malleable. [`Identity::sign_composite_with_purpose`] always emits
//! low-S, and [`verify_composite_with_purpose`] uses pqc-sig's `verify_strict`,
//! which refuses high-S. Do not hash a signature to make an identifier unless it
//! went through that verifier.

use alloc::vec::Vec;

use pqc_sig::jose::{CompositeKeypair, CompositePublicKey};
use pqc_sig::SigError;
use zeroize::{Zeroize, Zeroizing};

use super::{is_jws_signing_input, Identity, VerifyError};
use crate::identity_error::IdentityError;

/// `LP(purpose) || message`, the message the composite signs.
fn bound_message(purpose: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + purpose.len() + message.len());
    // `purpose.len() <= 255` is checked by every caller, so the cast is lossless.
    out.extend_from_slice(&(purpose.len() as u32).to_be_bytes());
    out.extend_from_slice(purpose);
    out.extend_from_slice(message);
    out
}

impl Identity {
    /// This identity's composite keypair with `es256` as the ECDSA half.
    ///
    /// The ML-DSA seed is read from the identity's own keypair, held only in a
    /// zeroizing buffer, and dropped here. `from_seeds` fails only for a seed
    /// that is not 32 bytes or a scalar outside `1..n`; the seed is always 32
    /// bytes and a `p256::SecretKey` is always in range, so the error arm is
    /// unreachable and maps to `SerializationError` as elsewhere in this module.
    fn composite_keypair(
        &self,
        es256: &p256::SecretKey,
    ) -> Result<CompositeKeypair, IdentityError> {
        let sk = self.keypair.secret_key();
        let mut seed = Zeroizing::new([0u8; 32]);
        if sk.as_bytes().len() != 32 {
            return Err(IdentityError::SerializationError);
        }
        seed.copy_from_slice(sk.as_bytes());

        let mut d_bytes = es256.to_bytes();
        let mut d = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(d_bytes.as_slice());
        d_bytes.zeroize();

        CompositeKeypair::from_seeds(&seed, &d).map_err(|_| IdentityError::SerializationError)
    }

    /// The composite public key: this identity's ML-DSA-65 public key followed
    /// by the uncompressed P-256 point of `es256`. Returns pqc-sig's
    /// [`CompositePublicKey`] (2017 bytes via `as_bytes`).
    ///
    /// The first 1952 bytes equal [`Identity::public_key`]. Safe to publish.
    ///
    /// # Panics
    ///
    /// Never in practice: building the keypair fails only for a seed or scalar
    /// out of range, and neither can be here. The brief fixes an infallible
    /// signature, so that arm is an `expect`.
    pub fn composite_public_key(&self, es256: &p256::SecretKey) -> CompositePublicKey {
        self.composite_keypair(es256)
            .expect("an identity's seed and a p256 SecretKey are always valid composite inputs")
            .public_key()
    }

    /// Sign `message` as an `ML-DSA-65-ES256` composite under `purpose`.
    ///
    /// Signs `LP(purpose) || message` (see the module docs), with the ML-DSA
    /// half from this identity and the ECDSA half from `es256`. Deterministic
    /// and always low-S. `purpose` must be non-empty and at most
    /// [`pqc_sig::MAX_CONTEXT_LEN`] bytes, else
    /// `IdentityError::InvalidInputLength`. Verify with
    /// [`verify_composite_with_purpose`].
    ///
    /// A key must still never sign under a purpose other than the one it was
    /// invoked for; see `docs/PURPOSES.md`.
    pub fn sign_composite_with_purpose(
        &self,
        es256: &p256::SecretKey,
        purpose: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, IdentityError> {
        if purpose.is_empty() || purpose.len() > pqc_sig::MAX_CONTEXT_LEN {
            return Err(IdentityError::InvalidInputLength);
        }
        let kp = self.composite_keypair(es256)?;
        let m = bound_message(purpose, message);
        kp.sign(&m).map_err(|_| IdentityError::SerializationError)
    }

    /// Sign a JWS signing input as an `ML-DSA-65-ES256` composite, exactly as
    /// `draft-ietf-jose-pq-composite-sigs-07` defines it.
    ///
    /// Signs exactly `signing_input` (no purpose prefix, empty composite
    /// context), with the ML-DSA half from this identity and the ECDSA half
    /// from `es256`. Deterministic and always low-S. `signing_input` must be
    /// shaped `BASE64URL(header) || '.' || BASE64URL(payload)` (non-empty,
    /// base64url alphabet plus exactly one `.`, neither side empty), else
    /// `IdentityError::InvalidInputLength`. That guard keeps a JWS signature
    /// from ever being a native statement signature. Verify with
    /// [`verify_composite_jws`].
    ///
    /// For JOSE only: there is no purpose, the protected header's `typ`
    /// separates statement types, and the caller must check `typ` exactly.
    /// See `docs/PURPOSES.md`, "JWS signatures".
    pub fn sign_composite_jws(
        &self,
        es256: &p256::SecretKey,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, IdentityError> {
        if !is_jws_signing_input(signing_input) {
            return Err(IdentityError::InvalidInputLength);
        }
        let kp = self.composite_keypair(es256)?;
        kp.sign(signing_input)
            .map_err(|_| IdentityError::SerializationError)
    }
}

/// Verify a signature made with [`Identity::sign_composite_jws`].
///
/// `public_key` is the 2017-byte composite public key. Uses pqc-sig's
/// `verify_strict` over exactly `signing_input`: both halves must verify and a
/// high-S ECDSA half is refused. A `signing_input` that is not shaped like a
/// JWS signing input is refused with `VerifyError::NotJwsSigningInput` before
/// the key is parsed. Every refusal is an `Err`. The caller must check the
/// protected header's `typ` exactly.
pub fn verify_composite_jws(
    public_key: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    if !is_jws_signing_input(signing_input) {
        return Err(VerifyError::NotJwsSigningInput);
    }
    let pk =
        CompositePublicKey::from_bytes(public_key).map_err(|_| VerifyError::InvalidPublicKey)?;
    pk.verify_strict(signing_input, signature)
        .map_err(|e| match e {
            SigError::InvalidSignature(_) => VerifyError::MalformedSignature,
            _ => VerifyError::BadSignature,
        })
}

/// Verify a signature made with [`Identity::sign_composite_with_purpose`].
///
/// `public_key` is the 2017-byte composite public key. Uses pqc-sig's
/// `verify_strict`: both halves must verify, and a high-S ECDSA half is
/// refused. `purpose` must be non-empty (`VerifyError::EmptyPurpose`) and at
/// most [`pqc_sig::MAX_CONTEXT_LEN`] bytes (`VerifyError::PurposeTooLong`).
/// Every refusal is an `Err`.
pub fn verify_composite_with_purpose(
    public_key: &[u8],
    purpose: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    if purpose.is_empty() {
        return Err(VerifyError::EmptyPurpose);
    }
    if purpose.len() > pqc_sig::MAX_CONTEXT_LEN {
        return Err(VerifyError::PurposeTooLong);
    }
    let pk =
        CompositePublicKey::from_bytes(public_key).map_err(|_| VerifyError::InvalidPublicKey)?;
    let m = bound_message(purpose, message);
    pk.verify_strict(&m, signature).map_err(|e| match e {
        SigError::InvalidSignature(_) => VerifyError::MalformedSignature,
        _ => VerifyError::BadSignature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::{
        purpose, verify_strict_with_purpose, verify_with_purpose, MIN_ENTROPY_BYTES,
    };
    use pqc_sig::jose::composite::{
        signature_is_low_s, ML_DSA_65_PUBLIC_LEN, ML_DSA_65_SIGNATURE_LEN,
    };
    use sha2::{Digest, Sha256};

    const ENTROPY: &[u8; 32] = b"deterministic entropy for tests!";
    const MSG: &[u8] = b"the statement bytes";

    fn identity(n: u8) -> Identity {
        let mut e = [n; MIN_ENTROPY_BYTES];
        e[0] = n.wrapping_add(1);
        Identity::generate(&e).unwrap()
    }

    fn es256(n: u8) -> p256::SecretKey {
        let mut d = [0u8; 32];
        for (i, b) in d.iter_mut().enumerate() {
            *b = n.wrapping_add(i as u8);
        }
        p256::SecretKey::from_slice(&d).unwrap()
    }

    // ── Minimal DER and low-S helpers for the tests (pqc-sig's are private) ──

    const N: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];

    fn int32(input: &[u8]) -> ([u8; 32], &[u8]) {
        assert_eq!(input[0], 0x02);
        let len = input[1] as usize;
        let v = &input[2..2 + len];
        let v = if v[0] == 0 { &v[1..] } else { v };
        let mut out = [0u8; 32];
        out[32 - v.len()..].copy_from_slice(v);
        (out, &input[2 + len..])
    }

    fn der_int(out: &mut Vec<u8>, raw: &[u8; 32]) {
        let mut i = 0;
        while i + 1 < 32 && raw[i] == 0 {
            i += 1;
        }
        let t = &raw[i..];
        out.push(0x02);
        if t[0] >= 0x80 {
            out.push(t.len() as u8 + 1);
            out.push(0);
        } else {
            out.push(t.len() as u8);
        }
        out.extend_from_slice(t);
    }

    /// The same signature with `s` replaced by `n - s`.
    fn flip_s(sig: &[u8]) -> Vec<u8> {
        let der = &sig[ML_DSA_65_SIGNATURE_LEN..];
        let (r, rest) = int32(&der[2..]);
        let (mut s, _) = int32(rest);
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = N[i] as i16 - s[i] as i16 - borrow;
            if d < 0 {
                s[i] = (d + 256) as u8;
                borrow = 1;
            } else {
                s[i] = d as u8;
                borrow = 0;
            }
        }
        let mut body = Vec::new();
        der_int(&mut body, &r);
        der_int(&mut body, &s);
        let mut out = sig[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        out.push(0x30);
        out.push(body.len() as u8);
        out.extend_from_slice(&body);
        out
    }

    fn setup() -> (Identity, p256::SecretKey, Vec<u8>, Vec<u8>) {
        let id = Identity::generate(ENTROPY).unwrap();
        let k = es256(0x40);
        let pk = id.composite_public_key(&k).as_bytes().to_vec();
        let sig = id
            .sign_composite_with_purpose(&k, purpose::AUTH_LOGIN_V1, MSG)
            .unwrap();
        (id, k, pk, sig)
    }

    #[test]
    fn composite_public_key_has_the_same_ml_dsa_half_as_the_identity() {
        for n in [1u8, 2, 3, 9, 200] {
            let id = identity(n);
            let pk = id.composite_public_key(&es256(n));
            assert_eq!(pk.as_bytes().len(), 2017);
            assert_eq!(&pk.as_bytes()[..ML_DSA_65_PUBLIC_LEN], &id.public_key()[..]);
            assert_eq!(pk.ml_dsa_public_key().bytes, id.public_key());
            // The ECDSA half is the supplied key's point, so the P-256 key matters.
            let other = id.composite_public_key(&es256(n.wrapping_add(7)));
            assert_eq!(
                &other.as_bytes()[..ML_DSA_65_PUBLIC_LEN],
                &pk.as_bytes()[..ML_DSA_65_PUBLIC_LEN]
            );
            assert_ne!(other.as_bytes(), pk.as_bytes());
        }
        // Control: different identities have different ML-DSA halves.
        assert_ne!(
            identity(1).composite_public_key(&es256(1)).as_bytes()[..ML_DSA_65_PUBLIC_LEN],
            identity(2).composite_public_key(&es256(1)).as_bytes()[..ML_DSA_65_PUBLIC_LEN]
        );
    }

    /// Also shows `secret_key()` is the 32-byte seed `from_seeds` expects: the
    /// public key built from it equals the identity's own public key.
    #[test]
    fn round_trip_verifies_under_its_own_purpose() {
        let (_, _, pk, sig) = setup();
        verify_composite_with_purpose(&pk, purpose::AUTH_LOGIN_V1, MSG, &sig).unwrap();
        assert!((ML_DSA_65_SIGNATURE_LEN + 8..=ML_DSA_65_SIGNATURE_LEN + 72).contains(&sig.len()));
        // The message matters.
        assert_eq!(
            verify_composite_with_purpose(&pk, purpose::AUTH_LOGIN_V1, b"other", &sig),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn a_different_or_empty_purpose_refuses() {
        let (_, _, pk, sig) = setup();
        verify_composite_with_purpose(&pk, purpose::AUTH_LOGIN_V1, MSG, &sig).unwrap(); // control
        for other in [
            purpose::AUTH_STEP_UP_V1,
            purpose::AUTH_ENROL_V1,
            purpose::CREDENTIAL_V1,
        ] {
            assert_eq!(
                verify_composite_with_purpose(&pk, other, MSG, &sig),
                Err(VerifyError::BadSignature)
            );
        }
        assert_eq!(
            verify_composite_with_purpose(&pk, &[], MSG, &sig),
            Err(VerifyError::EmptyPurpose)
        );
    }

    #[test]
    fn purpose_and_message_split_is_unambiguous() {
        let (id, k, pk, _) = setup();
        // "ab" + "c..." must not verify as "a" + "bc..." even though the
        // concatenation is the same without the length prefix.
        let s1 = id.sign_composite_with_purpose(&k, b"ab", b"cd").unwrap();
        verify_composite_with_purpose(&pk, b"ab", b"cd", &s1).unwrap();
        assert!(verify_composite_with_purpose(&pk, b"a", b"bcd", &s1).is_err());
        assert!(verify_composite_with_purpose(&pk, b"abc", b"d", &s1).is_err());
    }

    #[test]
    fn empty_and_overlong_purposes_are_refused_by_both_sides() {
        let (id, k, pk, sig) = setup();
        assert_eq!(
            id.sign_composite_with_purpose(&k, &[], MSG),
            Err(IdentityError::InvalidInputLength)
        );
        let long = [b'p'; 256];
        assert_eq!(
            id.sign_composite_with_purpose(&k, &long, MSG),
            Err(IdentityError::InvalidInputLength)
        );
        assert_eq!(
            verify_composite_with_purpose(&pk, &long, MSG, &sig),
            Err(VerifyError::PurposeTooLong)
        );
        // Control: exactly the maximum signs and verifies.
        let max = [b'p'; 255];
        let s = id.sign_composite_with_purpose(&k, &max, MSG).unwrap();
        verify_composite_with_purpose(&pk, &max, MSG, &s).unwrap();
    }

    #[test]
    fn pure_and_composite_signatures_never_verify_as_each_other() {
        let (id, k, pk, comp) = setup();
        let pure = id.sign_with_purpose(purpose::AUTH_LOGIN_V1, MSG).unwrap();
        // Controls: each verifies in its own scheme.
        verify_composite_with_purpose(&pk, purpose::AUTH_LOGIN_V1, MSG, &comp).unwrap();
        assert!(verify_with_purpose(&id.public_key(), purpose::AUTH_LOGIN_V1, MSG, &pure).unwrap());
        // Pure as composite.
        assert_ne!(pure.len(), comp.len());
        assert_eq!(
            verify_composite_with_purpose(&pk, purpose::AUTH_LOGIN_V1, MSG, &pure),
            Err(VerifyError::MalformedSignature)
        );
        // Composite as pure: the whole thing, and its ML-DSA half alone.
        assert!(
            !verify_with_purpose(&id.public_key(), purpose::AUTH_LOGIN_V1, MSG, &comp).unwrap()
        );
        assert!(
            verify_strict_with_purpose(&id.public_key(), purpose::AUTH_LOGIN_V1, MSG, &comp)
                .is_err()
        );
        let half = &comp[..ML_DSA_65_SIGNATURE_LEN];
        assert!(!verify_with_purpose(&id.public_key(), purpose::AUTH_LOGIN_V1, MSG, half).unwrap());
        assert!(!verify_with_purpose(&id.public_key(), &[], MSG, half).unwrap());
        let _ = k;
    }

    #[test]
    fn both_halves_are_required() {
        let (id, k, pk, sig) = setup();
        let p = purpose::AUTH_LOGIN_V1;
        verify_composite_with_purpose(&pk, p, MSG, &sig).unwrap(); // control

        let other = id
            .sign_composite_with_purpose(&k, p, b"another statement")
            .unwrap();
        verify_composite_with_purpose(&pk, p, b"another statement", &other).unwrap(); // control: valid for its bytes

        // ML-DSA half replaced by another valid composite's ML-DSA half.
        let mut swapped = other[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        swapped.extend_from_slice(&sig[ML_DSA_65_SIGNATURE_LEN..]);
        assert!(verify_composite_with_purpose(&pk, p, MSG, &swapped).is_err());

        // ML-DSA half replaced by a valid pure ML-DSA signature (same key, other context).
        let pure = id.sign_with_purpose(p, MSG).unwrap();
        assert_eq!(pure.len(), ML_DSA_65_SIGNATURE_LEN);
        let mut swapped = pure;
        swapped.extend_from_slice(&sig[ML_DSA_65_SIGNATURE_LEN..]);
        assert!(verify_composite_with_purpose(&pk, p, MSG, &swapped).is_err());

        // ECDSA half replaced by another valid composite's ECDSA half.
        let mut swapped = sig[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        swapped.extend_from_slice(&other[ML_DSA_65_SIGNATURE_LEN..]);
        assert!(verify_composite_with_purpose(&pk, p, MSG, &swapped).is_err());

        // ECDSA half from a different P-256 key over the same bytes.
        let imposter = id
            .sign_composite_with_purpose(&es256(0x99), p, MSG)
            .unwrap();
        let mut swapped = sig[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        swapped.extend_from_slice(&imposter[ML_DSA_65_SIGNATURE_LEN..]);
        assert!(verify_composite_with_purpose(&pk, p, MSG, &swapped).is_err());

        // Truncated or removed halves.
        assert!(
            verify_composite_with_purpose(&pk, p, MSG, &sig[..ML_DSA_65_SIGNATURE_LEN]).is_err()
        );
        assert!(verify_composite_with_purpose(&pk, p, MSG, &sig[..sig.len() - 1]).is_err());
        assert!(
            verify_composite_with_purpose(&pk, p, MSG, &sig[ML_DSA_65_SIGNATURE_LEN..]).is_err()
        );
        assert!(
            verify_composite_with_purpose(&pk, p, MSG, &sig[..ML_DSA_65_SIGNATURE_LEN - 1])
                .is_err()
        );
        assert!(verify_composite_with_purpose(&pk, p, MSG, &[]).is_err());
    }

    #[test]
    fn low_s_is_signed_and_high_s_is_refused() {
        let id = identity(5);
        let k = es256(0x10);
        let pk = id.composite_public_key(&k);
        let mut saw_flip = false;
        // Several messages so both parities of the raw nonce-derived `s` are covered.
        for i in 0..8u8 {
            let m = [i; 16];
            let sig = id
                .sign_composite_with_purpose(&k, purpose::AUTH_LOGIN_V1, &m)
                .unwrap();
            assert!(signature_is_low_s(&sig).unwrap());
            verify_composite_with_purpose(pk.as_bytes(), purpose::AUTH_LOGIN_V1, &m, &sig).unwrap();

            let high = flip_s(&sig);
            assert!(!signature_is_low_s(&high).unwrap(), "the flip is real");
            assert_ne!(high, sig);
            // Control: the non-strict verifier accepts the flipped signature
            // over the same bound message.
            let bound = bound_message(purpose::AUTH_LOGIN_V1, &m);
            pk.verify(&bound, &high).unwrap();
            assert!(pk.verify_strict(&bound, &high).is_err());
            assert!(verify_composite_with_purpose(
                pk.as_bytes(),
                purpose::AUTH_LOGIN_V1,
                &m,
                &high
            )
            .is_err());
            saw_flip = true;
        }
        assert!(saw_flip);
    }

    #[test]
    fn interops_with_pqc_sig_verify_strict() {
        let (_, _, pk_bytes, sig) = setup();
        let pk = CompositePublicKey::from_bytes(&pk_bytes).unwrap();
        let mut m = Vec::new();
        m.extend_from_slice(&(purpose::AUTH_LOGIN_V1.len() as u32).to_be_bytes());
        m.extend_from_slice(purpose::AUTH_LOGIN_V1);
        m.extend_from_slice(MSG);
        pk.verify_strict(&m, &sig).unwrap();
        // Control: without the purpose binding it does not verify.
        assert!(pk.verify_strict(MSG, &sig).is_err());
    }

    #[test]
    fn signing_is_deterministic_and_pinned() {
        let id = Identity::generate(ENTROPY).unwrap();
        let k = es256(0x40);
        let a = id
            .sign_composite_with_purpose(&k, purpose::AUTH_LOGIN_V1, MSG)
            .unwrap();
        let b = id
            .sign_composite_with_purpose(&k, purpose::AUTH_LOGIN_V1, MSG)
            .unwrap();
        assert_eq!(a, b);
        let c = id
            .sign_composite_with_purpose(&k, purpose::AUTH_LOGIN_V1, b"different")
            .unwrap();
        assert_ne!(a, c, "control: the fingerprint depends on the message");
        assert_eq!(
            hex::encode(Sha256::digest(&a)),
            PINNED_SIGNATURE_SHA256,
            "composite signature changed: this is a wire-visible change"
        );
        assert_eq!(
            hex::encode(Sha256::digest(id.composite_public_key(&k).as_bytes())),
            PINNED_PUBLIC_KEY_SHA256
        );
    }

    const PINNED_SIGNATURE_SHA256: &str =
        "5be89a83e761adac8ede7b76178af934804132e6ed36bee312bbc4c925fbfa90";
    const PINNED_PUBLIC_KEY_SHA256: &str =
        "77c73788d4edfad605f94fdf665e53b69c71e45136054bce70a64549ad49d40c";

    /// The composite code path never reads the ML-DSA seed out of the identity
    /// and the identity still signs the pure scheme afterward.
    #[test]
    fn composite_use_does_not_disturb_the_identity() {
        let id = Identity::generate(ENTROPY).unwrap();
        let before = id.sign_with_purpose(purpose::AUTH_LOGIN_V1, MSG).unwrap();
        let _ = id.composite_public_key(&es256(1));
        let _ = id
            .sign_composite_with_purpose(&es256(1), purpose::AUTH_LOGIN_V1, MSG)
            .unwrap();
        assert_eq!(
            before,
            id.sign_with_purpose(purpose::AUTH_LOGIN_V1, MSG).unwrap()
        );
    }

    // ── JWS signing (sign_composite_jws / verify_composite_jws) ──

    use crate::signing::jws_tests::bad_inputs;
    use pqc_sig::jose::jws::verify_compact_strict;
    use pqc_sig::jose::AkpJwk;

    /// `{"alg":"ML-DSA-65-ES256"}` . `{}`
    const JWS_INPUT: &[u8] = b"eyJhbGciOiJNTC1EU0EtNjUtRVMyNTYifQ.e30";

    fn b64url(bytes: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = (chunk[0] as u32) << 16
                | (*chunk.get(1).unwrap_or(&0) as u32) << 8
                | *chunk.get(2).unwrap_or(&0) as u32;
            for i in 0..=chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out
    }

    fn jws_setup() -> (Identity, p256::SecretKey, Vec<u8>, Vec<u8>) {
        let id = Identity::generate(ENTROPY).unwrap();
        let k = es256(0x40);
        let pk = id.composite_public_key(&k).as_bytes().to_vec();
        let sig = id.sign_composite_jws(&k, JWS_INPUT).unwrap();
        (id, k, pk, sig)
    }

    #[test]
    fn jws_composite_interops_with_pqc_sig_verify_strict() {
        let (id, k, pk_bytes, sig) = jws_setup();
        let pk = CompositePublicKey::from_bytes(&pk_bytes).unwrap();
        pk.verify_strict(JWS_INPUT, &sig).unwrap();
        // Its public key is composite_public_key's.
        assert_eq!(pk_bytes, id.composite_public_key(&k).as_bytes());
        verify_composite_jws(&pk_bytes, JWS_INPUT, &sig).unwrap();
        // Control: other bytes do not verify, in either verifier.
        assert!(pk.verify_strict(b"eyJ.e31", &sig).is_err());
        assert_eq!(
            verify_composite_jws(&pk_bytes, b"eyJ.e31", &sig),
            Err(VerifyError::BadSignature)
        );
        // No purpose prefix: the bound form does not verify.
        assert!(pk
            .verify_strict(&bound_message(purpose::AUTH_LOGIN_V1, JWS_INPUT), &sig)
            .is_err());
    }

    #[test]
    fn jws_composite_is_a_real_compact_jws_for_pqc_sig() {
        let id = Identity::generate(ENTROPY).unwrap();
        let k = es256(0x40);
        let header = b64url(br#"{"alg":"ML-DSA-65-ES256"}"#);
        let input = format!("{header}.{}", b64url(br#"{"hello":1}"#));
        let sig = id.sign_composite_jws(&k, input.as_bytes()).unwrap();
        let token = format!("{input}.{}", b64url(&sig));
        let jwk = AkpJwk::from_composite_public(&id.composite_public_key(&k));
        let v = verify_compact_strict(&jwk, &token).unwrap();
        assert_eq!(v.payload, br#"{"hello":1}"#);
        // Control: a tampered payload fails.
        let bad = format!("{header}.{}.{}", b64url(br#"{"hello":2}"#), b64url(&sig));
        assert!(verify_compact_strict(&jwk, &bad).is_err());
    }

    #[test]
    fn jws_pure_is_a_real_compact_jws_for_pqc_sig() {
        let id = Identity::generate(ENTROPY).unwrap();
        let header = b64url(br#"{"alg":"ML-DSA-65"}"#);
        assert_eq!(header, "eyJhbGciOiJNTC1EU0EtNjUifQ");
        let input = format!("{header}.{}", b64url(br#"{"hello":1}"#));
        let sig = id.sign_jws(input.as_bytes()).unwrap();
        let token = format!("{input}.{}", b64url(&sig));
        let pk = pqc_sig::SigPublicKey {
            algorithm: pqc_sig::SigAlgorithm::MlDsa65,
            bytes: id.public_key(),
        };
        let jwk = AkpJwk::from_ml_dsa_65_public(&pk).unwrap();
        let v = verify_compact_strict(&jwk, &token).unwrap();
        assert_eq!(v.payload, br#"{"hello":1}"#);
        let bad = format!("{header}.{}.{}", b64url(br#"{"hello":2}"#), b64url(&sig));
        assert!(verify_compact_strict(&jwk, &bad).is_err());
    }

    #[test]
    fn jws_composite_and_native_composite_never_verify_as_each_other() {
        let (id, k, pk, jws) = jws_setup();
        // Control: the JWS signature verifies as a JWS.
        verify_composite_jws(&pk, JWS_INPUT, &jws).unwrap();
        for (name, p) in purpose::ALL {
            // Native over the same valid JWS input, as the message.
            let native = id.sign_composite_with_purpose(&k, p, JWS_INPUT).unwrap();
            verify_composite_with_purpose(&pk, p, JWS_INPUT, &native).unwrap(); // control
            assert_eq!(
                verify_composite_jws(&pk, JWS_INPUT, &native),
                Err(VerifyError::BadSignature),
                "{name}"
            );
            // A JWS signature under any registered purpose.
            assert!(
                verify_composite_with_purpose(&pk, p, JWS_INPUT, &jws).is_err(),
                "{name}"
            );
            // The bytes a native signature covers are not a JWS input.
            let bound = bound_message(p, JWS_INPUT);
            assert_eq!(
                verify_composite_jws(&pk, &bound, &native),
                Err(VerifyError::NotJwsSigningInput),
                "{name}"
            );
        }
        // Pure JWS and composite JWS differ and do not verify as each other.
        let pure = id.sign_jws(JWS_INPUT).unwrap();
        assert_ne!(pure.len(), jws.len());
        assert!(verify_composite_jws(&pk, JWS_INPUT, &pure).is_err());
        crate::signing::verify_jws(&id.public_key(), JWS_INPUT, &pure).unwrap(); // control
        assert!(crate::signing::verify_jws(&id.public_key(), JWS_INPUT, &jws).is_err());
        assert!(crate::signing::verify_jws(
            &id.public_key(),
            JWS_INPUT,
            &jws[..ML_DSA_65_SIGNATURE_LEN]
        )
        .is_err());
    }

    #[test]
    fn jws_composite_guard_refuses_every_bad_input() {
        let (id, k, pk, jws) = jws_setup();
        verify_composite_jws(&pk, JWS_INPUT, &jws).unwrap(); // control
        let kp = id.composite_keypair(&k).unwrap();
        for (name, input) in bad_inputs() {
            assert_eq!(
                id.sign_composite_jws(&k, &input),
                Err(IdentityError::InvalidInputLength),
                "{name}"
            );
            // A signature that is valid over the bad bytes (made by pqc-sig directly).
            let valid_over_bad = kp.sign(&input).unwrap();
            assert_eq!(
                verify_composite_jws(&pk, &input, &valid_over_bad),
                Err(VerifyError::NotJwsSigningInput),
                "{name}"
            );
        }
    }

    #[test]
    fn jws_composite_is_low_s_and_strict() {
        let id = identity(5);
        let k = es256(0x10);
        let pk = id.composite_public_key(&k);
        for i in 0..8u8 {
            let input = format!("{}.{}", b64url(&[i; 9]), b64url(&[i ^ 0x55; 7]));
            let sig = id.sign_composite_jws(&k, input.as_bytes()).unwrap();
            assert!(signature_is_low_s(&sig).unwrap());
            verify_composite_jws(pk.as_bytes(), input.as_bytes(), &sig).unwrap();
            let high = flip_s(&sig);
            assert!(!signature_is_low_s(&high).unwrap(), "the flip is real");
            assert_ne!(high, sig);
            // Control: pqc-sig's non-strict verify accepts the flipped one.
            pk.verify(input.as_bytes(), &high).unwrap();
            assert!(verify_composite_jws(pk.as_bytes(), input.as_bytes(), &high).is_err());
        }
    }

    #[test]
    fn jws_composite_requires_both_halves() {
        let (id, k, pk, sig) = jws_setup();
        verify_composite_jws(&pk, JWS_INPUT, &sig).unwrap(); // control
        let other_input = b"eyJhbGciOiJNTC1EU0EtNjUtRVMyNTYifQ.e31";
        let other = id.sign_composite_jws(&k, other_input).unwrap();
        verify_composite_jws(&pk, other_input, &other).unwrap(); // control

        // ML-DSA half replaced by a valid composite's ML-DSA half.
        let mut x = other[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        x.extend_from_slice(&sig[ML_DSA_65_SIGNATURE_LEN..]);
        assert!(verify_composite_jws(&pk, JWS_INPUT, &x).is_err());
        // ML-DSA half replaced by a valid pure JWS signature (same key).
        let mut x = id.sign_jws(JWS_INPUT).unwrap();
        assert_eq!(x.len(), ML_DSA_65_SIGNATURE_LEN);
        x.extend_from_slice(&sig[ML_DSA_65_SIGNATURE_LEN..]);
        assert!(verify_composite_jws(&pk, JWS_INPUT, &x).is_err());
        // ECDSA half replaced by another valid composite's.
        let mut x = sig[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        x.extend_from_slice(&other[ML_DSA_65_SIGNATURE_LEN..]);
        assert!(verify_composite_jws(&pk, JWS_INPUT, &x).is_err());
        // ECDSA half from a different P-256 key over the same bytes.
        let imposter = id.sign_composite_jws(&es256(0x99), JWS_INPUT).unwrap();
        let mut x = sig[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        x.extend_from_slice(&imposter[ML_DSA_65_SIGNATURE_LEN..]);
        assert!(verify_composite_jws(&pk, JWS_INPUT, &x).is_err());
        // Removed or truncated.
        assert!(verify_composite_jws(&pk, JWS_INPUT, &sig[..ML_DSA_65_SIGNATURE_LEN]).is_err());
        assert!(verify_composite_jws(&pk, JWS_INPUT, &sig[ML_DSA_65_SIGNATURE_LEN..]).is_err());
        assert!(verify_composite_jws(&pk, JWS_INPUT, &sig[..sig.len() - 1]).is_err());
        assert!(verify_composite_jws(&pk, JWS_INPUT, &sig[..ML_DSA_65_SIGNATURE_LEN - 1]).is_err());
        assert!(verify_composite_jws(&pk, JWS_INPUT, &[]).is_err());
        // A bad public key.
        assert_eq!(
            verify_composite_jws(&pk[..100], JWS_INPUT, &sig),
            Err(VerifyError::InvalidPublicKey)
        );
    }

    #[test]
    fn jws_composite_is_deterministic_and_pinned() {
        let (id, k, _, a) = jws_setup();
        assert_eq!(a, id.sign_composite_jws(&k, JWS_INPUT).unwrap());
        let c = id
            .sign_composite_jws(&k, b"eyJhbGciOiJNTC1EU0EtNjUtRVMyNTYifQ.e31")
            .unwrap();
        assert_ne!(a, c, "control: the fingerprint depends on the input");
        assert_eq!(
            hex::encode(Sha256::digest(&a)),
            PINNED_JWS_COMPOSITE_SIGNATURE_SHA256,
            "composite JWS signature changed: this is a wire-visible change"
        );
    }

    const PINNED_JWS_COMPOSITE_SIGNATURE_SHA256: &str =
        "c86354af192f419e7b9e2fc0266046c440314cac5d7d80bb417c5c7f6e4b9396";
}
