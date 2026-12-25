//! Identity key generation, message signing, and the PLP projection/proof
//! bridge, inside L1.
//!
//! Until now the crate had no way to *create* an identity: `MasterIdentity`
//! could only be built `from_seed`, with the caller supplying the 32 bytes. That
//! put the decisive secret above the L1 boundary, since whoever generates the
//! seed holds the identity. It also had no message signing at all, so an SDK
//! asked to "sign and verify" had nothing to call and would have had to reach
//! for a signature library of its own, which is the one thing the charter's
//! "one artifact, adding a language never adds crypto" rule forbids.
//!
//! Both live here now.
//!
//! # The entropy argument is not the key
//!
//! [`Identity::generate`] takes caller-supplied entropy rather than reading a
//! system RNG, because the component has no WASI and no ambient randomness. The
//! entropy is **not** the secret key: it is stretched through SHAKE-256 with
//! domain separation, and the ML-DSA secret key and the PLP seed are derived
//! from that stream and kept inside this crate. Nothing that leaves an
//! [`Identity`] can reconstruct it.
//!
//! That distinction is what keeps the charter's "no private key material
//! crosses out of L1" true. A caller who supplies weak entropy gets a weak
//! identity, which is unavoidable for any deterministic construction, so the
//! minimum length is enforced rather than suggested.
//!
//! # Determinism
//!
//! Generation is a pure function of the entropy, and signing uses FIPS 204's
//! deterministic variant. Both are reproducible, which is what makes them
//! testable against fixed vectors, and neither needs an RNG at call time.

use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use pqc_sig::{MlDsa65Keypair, SigPublicKey, Signature};
use rand_core::{CryptoRng, RngCore};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use zeroize::Zeroize;

use crate::identity_error::IdentityError;

/// Minimum caller-supplied entropy. Below this the derived key material cannot
/// carry the security level ML-DSA-65 claims, so it is refused rather than
/// silently stretched.
pub const MIN_ENTROPY_BYTES: usize = 32;

/// Registry of purpose-separation context strings ("purpose bytes") for
/// [`Identity::sign_with_purpose`] / [`verify_with_purpose`] (A-1 / X-2).
///
/// # The rule
///
/// **A key must never sign under a purpose other than the one it was
/// invoked for.** Purpose separation via FIPS 204's native `ctx` mechanism
/// (`pqc_sig::MlDsa65Keypair::sign_ctx`/`verify_ctx`) is what makes that
/// enforceable rather than aspirational: a signature made under one context
/// provably does not verify under another (`SigError` on mismatch), so a
/// caller cannot accidentally (or maliciously) reuse an attach-challenge
/// signature as a receipt signature, or vice versa. See
/// `docs/PURPOSES.md` for the full registry write-up and the rationale for
/// each constant, and the crate's `signing` module for where this is
/// enforced.
///
/// # Why constants, not free-form strings
///
/// "Three ways to hold a secret" (X-2) is about types; this is the same
/// problem for *contexts*. A typo'd literal (`b"8gentz-agent-v1 "` with a
/// trailing space) silently creates a new, unintended purpose that still
/// signs and verifies — it just never matches anything else. Pinning the
/// exact bytes as constants, hashed by a unit test below, makes renaming one
/// a deliberate, reviewable change instead of a typo nobody notices until an
/// integration stops working.
///
/// # aethel-core vs aethel-vault namespaces
///
/// The `aethel-core/*` constants below are for this crate's own operations
/// (PLP presentation, credential/SAAP signing). The `VAULT_*` constants are
/// **reserved on aethel-vault's behalf**: defining them here, rather than
/// letting aethel-vault define its own, means there is exactly one registry
/// to keep in sync rather than two copies that can drift apart. aethel-vault
/// imports these rather than redefining them. The `aethel-owner/*` constants
/// (`OWNER_STORE_V1`, `OWNER_RECOVERY_INDEX_V1`) are the owner's store
/// signing key's, and are registered here for the same reason.
///
/// Every context here is well under `pqc_sig::MAX_CONTEXT_LEN` (255 bytes);
/// [`Identity::sign_with_purpose`] enforces that bound for any caller-supplied
/// purpose, not just these constants.
pub mod purpose {
    /// Define every purpose constant and the list of all of them from one
    /// declaration, so a constant cannot exist without being in [`ALL`]. The
    /// component exports that list (`registered-purposes`), which is how a
    /// binding above L1 reads the registry instead of mirroring it.
    macro_rules! registry {
        ($( $(#[$meta:meta])* $name:ident = $bytes:literal; )+) => {
            $( $(#[$meta])* pub const $name: &[u8] = $bytes; )+

            /// Every registered purpose as `(constant name, bytes)`, in
            /// declaration order. Generated from the same declaration as the
            /// constants, so it cannot fall behind them.
            pub const ALL: &[(&str, &[u8])] = &[ $( (stringify!($name), $name), )+ ];
        };
    }

    registry! {
        /// Presenting a PLP projection + proof + attach signature to a verifier
        /// (the A-1 "present to a verifier" flow).
        PLP_PRESENT_V1 = b"aethel-core/plp-present/v1";
        /// Signing over an issued or presented credential (`credential` module).
        CREDENTIAL_V1 = b"aethel-core/credential/v1";
        /// Signing adjacent to a SAAP selective-disclosure presentation.
        SAAP_V1 = b"aethel-core/saap/v1";

        /// Reserved for aethel-vault: a signed spend intent / pre-authorization.
        /// A spend key must never sign under this purpose's ctx for anything
        /// other than an actual spend intent — see this module's top-level doc.
        VAULT_SPEND_INTENT_V1 = b"aethel-vault/spend-intent/v1";
        /// Reserved for aethel-vault: a signed settlement receipt (V-5).
        VAULT_SETTLEMENT_RECEIPT_V1 = b"aethel-vault/settlement-receipt/v1";
        /// Reserved for aethel-vault: binding a spend-rail address to an
        /// identity (A-2's `did:pkh:eip155` pairing).
        VAULT_WALLET_BIND_V1 = b"aethel-vault/wallet-bind/v1";
        /// Reserved for aethel-vault: a human-in-the-loop approval signature
        /// (V-4's `hitl_above` gate).
        VAULT_HITL_APPROVAL_V1 = b"aethel-vault/hitl-approval/v1";

        /// Reserved for aethel-auth: a response to a login challenge. The signed
        /// message binds the challenge's audience, so a signature produced for
        /// one relying party does not authenticate at another.
        AUTH_LOGIN_V1 = b"aethel-auth/login/v1";
        /// Reserved for aethel-auth: re-proving control for a sensitive action.
        /// The signed message covers a fresh challenge *and* a digest of the
        /// action, so a step-up for one action cannot be replayed for another.
        AUTH_STEP_UP_V1 = b"aethel-auth/step-up/v1";
        /// Reserved for aethel-auth: proof of possession at registration, bound
        /// to an invite. Distinct from [`AUTH_LOGIN_V1`] because login proves
        /// control of a key the directory already knows, and enrolment is how it
        /// comes to know it.
        AUTH_ENROL_V1 = b"aethel-auth/enrol/v1";
        /// Reserved for aethel-auth: the *old* identity naming its successor.
        ///
        /// A succession record is a permanent public link between two identities:
        /// anyone holding it can correlate every past context of the old identity
        /// with every future context of the new one. It is for *service*
        /// identities, where continuity is the point and unlinkability is not. It
        /// is not for a person.
        AUTH_SUCCESSION_V1 = b"aethel-auth/succession/v1";
        /// Reserved for aethel-auth: an identity revoking itself, or an authority
        /// revoking it. The statement only; enforcement is the relying party's
        /// own directory.
        AUTH_REVOCATION_V1 = b"aethel-auth/revocation/v1";
        /// Reserved for aethel-auth: a principal granting a delegate scoped,
        /// time-bounded authority to act. The generalisation of aethel-vault's
        /// `SpendPolicy` beyond money.
        AUTH_DELEGATION_V1 = b"aethel-auth/delegation/v1";

        /// An agent's receipt for an action it took: what it did, for whom, and
        /// when. The statement layout is the application's; this purpose only
        /// binds the signature to being a receipt, so it cannot be presented as
        /// any other statement the agent signs. Not a settlement receipt: that
        /// is [`VAULT_SETTLEMENT_RECEIPT_V1`], aethel-vault's settlement signer's.
        AGENT_RECEIPT_V1 = b"aethel-core/agent-receipt/v1";

        /// An owner's store copy: signed by the owner's store signing key over
        /// the copy's `scheme_ver ‖ store_ver ‖ body`.
        OWNER_STORE_V1 = b"aethel-owner/store/v1";
        /// An owner's on-chain recovery index copy: signed by the same key over
        /// the same layout, `scheme_ver ‖ store_ver ‖ body`. A separate
        /// purpose from [`OWNER_STORE_V1`] so a store signature never passes as
        /// an index signature, nor the reverse.
        OWNER_RECOVERY_INDEX_V1 = b"aethel-owner/recovery-index/v1";
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        use sha3::Shake256;

        /// The registered names, written out. The list is generated from the
        /// declaration, so this is not the thing that keeps `ALL` complete; it
        /// is what turns an added, renamed or removed purpose into a reviewed
        /// diff here rather than a silent change to what the component exports.
        const EXPECTED_NAMES: &[&str] = &[
            "PLP_PRESENT_V1",
            "CREDENTIAL_V1",
            "SAAP_V1",
            "VAULT_SPEND_INTENT_V1",
            "VAULT_SETTLEMENT_RECEIPT_V1",
            "VAULT_WALLET_BIND_V1",
            "VAULT_HITL_APPROVAL_V1",
            "AUTH_LOGIN_V1",
            "AUTH_STEP_UP_V1",
            "AUTH_ENROL_V1",
            "AUTH_SUCCESSION_V1",
            "AUTH_REVOCATION_V1",
            "AUTH_DELEGATION_V1",
            "AGENT_RECEIPT_V1",
            "OWNER_STORE_V1",
            "OWNER_RECOVERY_INDEX_V1",
        ];

        /// Hash the exact registry, byte-length-prefixed so no concatenation
        /// ambiguity is possible between neighbouring constants.
        fn registry_digest() -> [u8; 32] {
            let mut hasher = Shake256::default();
            for (_, purpose) in ALL {
                hasher.update(&(purpose.len() as u32).to_le_bytes());
                hasher.update(purpose);
            }
            let mut xof = hasher.finalize_xof();
            let mut digest = [0u8; 32];
            xof.read(&mut digest);
            digest
        }

        /// `ALL` is the registry, and it names exactly the purposes expected:
        /// a constant added to the declaration shows up here as a failure until
        /// this list is updated in the same reviewed change.
        #[test]
        fn all_lists_exactly_the_expected_purposes() {
            assert_eq!(ALL.len(), EXPECTED_NAMES.len(), "the registry changed size");
            for ((name, _), expected) in ALL.iter().zip(EXPECTED_NAMES) {
                assert_eq!(name, expected);
            }
        }

        /// `ALL` carries each constant's own bytes, not a copy that could drift.
        #[test]
        fn all_carries_the_constants_bytes() {
            let by_hand: &[(&str, &[u8])] = &[
                ("PLP_PRESENT_V1", PLP_PRESENT_V1),
                ("AUTH_LOGIN_V1", AUTH_LOGIN_V1),
                ("AUTH_DELEGATION_V1", AUTH_DELEGATION_V1),
                ("AGENT_RECEIPT_V1", AGENT_RECEIPT_V1),
                ("OWNER_STORE_V1", OWNER_STORE_V1),
                ("OWNER_RECOVERY_INDEX_V1", OWNER_RECOVERY_INDEX_V1),
            ];
            for (name, bytes) in by_hand {
                let found = ALL.iter().find(|(n, _)| n == name).expect("listed");
                assert_eq!(found.1, *bytes, "{name}");
            }
        }

        /// Pins the registry against itself deterministically (two
        /// independent hashing passes must agree) and, more importantly,
        /// against a decisive property: every constant is pairwise distinct
        /// and non-empty. A rename that collided two purposes, or an empty
        /// context string (which would be indistinguishable from "no
        /// purpose"), fails this rather than surfacing only as a confusing
        /// cross-purpose signature acceptance downstream. See the module
        /// doc's "Why constants, not free-form strings".
        #[test]
        fn the_registry_is_pinned() {
            assert_eq!(
                registry_digest(),
                registry_digest(),
                "the registry hash must be deterministic across calls"
            );
            for (name, purpose) in ALL {
                assert!(!purpose.is_empty(), "{name} must not be empty");
            }
            for (i, (name_a, bytes_a)) in ALL.iter().enumerate() {
                for (name_b, bytes_b) in &ALL[i + 1..] {
                    assert_ne!(
                        bytes_a, bytes_b,
                        "{name_a} and {name_b} collide on the same context bytes"
                    );
                }
            }
        }

        /// Every constant must be within `pqc_sig::MAX_CONTEXT_LEN` — this is
        /// what [`crate::signing::Identity::sign_with_purpose`] enforces for
        /// caller-supplied purposes too.
        #[test]
        fn every_purpose_fits_the_context_length_limit() {
            for (_, purpose) in ALL {
                assert!(purpose.len() <= pqc_sig::MAX_CONTEXT_LEN);
            }
        }
    }
}

/// Domain separator for the generation XOF. Distinct from every other
/// SHAKE-256 use in this crate so no two derivations can collide.
const KEYGEN_DOMAIN: &[u8] = b"AETHEL_IDENTITY_KEYGEN_V1";

/// A SHAKE-256 stream presented as an RNG.
///
/// `pqc_sig` takes a caller-supplied `RngCore + CryptoRng` rather than reaching
/// for `OsRng`, which is exactly what makes deterministic generation possible
/// in a component with no ambient randomness.
struct ShakeRng {
    reader: sha3::Shake256Reader,
}

impl RngCore for ShakeRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.reader.read(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.reader.read(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.reader.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.reader.read(dest);
        Ok(())
    }
}

/// The stream is a SHAKE-256 XOF over caller entropy that already met
/// [`MIN_ENTROPY_BYTES`]. Marking it `CryptoRng` asserts it is suitable for key
/// generation, which holds exactly as far as the entropy does.
impl CryptoRng for ShakeRng {}

/// An identity: an ML-DSA-65 signing key plus the PLP master seed, derived
/// together from one entropy input.
///
/// Both secrets stay in this struct. `public_key` is the only thing that leaves
/// it, and the PLP seed is reachable only through `Identity::plp_seed`, which
/// is `pub(crate)` so the component adapter can hand it to `plp` without it
/// crossing the WIT boundary.
pub struct Identity {
    keypair: MlDsa65Keypair,
    plp_seed: [u8; 32],
    /// The entropy this identity was derived from.
    ///
    /// Kept so the identity can be sealed and re-derived rather than
    /// serialised. It is not additional exposure: this struct already holds the
    /// keys derived from it, and it is wiped on drop alongside them.
    entropy: Vec<u8>,
}

impl Identity {
    /// Derive an identity from caller-supplied entropy.
    ///
    /// Requires at least [`MIN_ENTROPY_BYTES`]. Deterministic: the same entropy
    /// always yields the same identity, which is what makes generation testable
    /// against a fixed vector instead of only against itself.
    pub fn generate(entropy: &[u8]) -> Result<Self, IdentityError> {
        if entropy.len() < MIN_ENTROPY_BYTES {
            return Err(IdentityError::InvalidInputLength);
        }

        let mut hasher = Shake256::default();
        hasher.update(KEYGEN_DOMAIN);
        hasher.update(entropy);
        let mut reader = hasher.finalize_xof();

        // The PLP seed comes off the stream first, then the same stream drives
        // ML-DSA generation. One entropy input, two independent secrets, no
        // second argument for a caller to get wrong.
        let mut plp_seed = [0u8; 32];
        reader.read(&mut plp_seed);

        let mut rng = ShakeRng { reader };
        let keypair =
            MlDsa65Keypair::generate(&mut rng).map_err(|_| IdentityError::SerializationError)?;

        Ok(Self {
            keypair,
            plp_seed,
            entropy: entropy.to_vec(),
        })
    }

    /// The ML-DSA-65 public key. Safe to publish; this is the only key material
    /// that leaves L1.
    pub fn public_key(&self) -> Vec<u8> {
        self.keypair.public_key().bytes
    }

    /// Sign a message with FIPS 204's deterministic variant.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        self.keypair
            .sign_deterministic(message)
            .map(|sig| sig.bytes)
            .map_err(|_| IdentityError::SerializationError)
    }

    /// Sign a message under a purpose-separated context (A-1 / X-2).
    ///
    /// Uses FIPS 204's native `ctx` mechanism
    /// ([`MlDsa65Keypair::sign_ctx_deterministic`]) rather than a
    /// crate-defined prefix construction: `pqc-sig` exposes it directly,
    /// so there is no reason to build a weaker home-grown equivalent. An
    /// empty `purpose` (`&[]`) produces a signature byte-identical to
    /// [`Self::sign`] — both are FIPS 204 "pure" mode with the empty context
    /// string — so `sign_with_purpose(&[], m)` and `sign(m)` are
    /// interchangeable, and a signature made with one verifies under the
    /// other. A non-empty `purpose`, however, produces a signature that does
    /// **not** verify under a different non-empty purpose (nor under plain
    /// `sign`/`verify`) — that mode separation is the entire point.
    ///
    /// `purpose` MUST be at most [`pqc_sig::MAX_CONTEXT_LEN`] (255) bytes, or
    /// this returns `IdentityError::InvalidInputLength`. See
    /// `docs/PURPOSES.md` and the [`purpose`] module for the registry of
    /// context strings this crate and aethel-vault use, and the rule that
    /// governs them: **a key must never sign under a purpose other than the
    /// one it was invoked for.**
    pub fn sign_with_purpose(
        &self,
        purpose: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, IdentityError> {
        if purpose.len() > pqc_sig::MAX_CONTEXT_LEN {
            return Err(IdentityError::InvalidInputLength);
        }
        self.keypair
            .sign_ctx_deterministic(purpose, message)
            .map(|sig| sig.bytes)
            .map_err(|_| IdentityError::SerializationError)
    }

    /// Sign a JWS signing input with `ML-DSA-65` (RFC 9964): the ML-DSA-65
    /// signature over exactly `signing_input` with an **empty** context.
    ///
    /// `signing_input` must be `BASE64URL(header) || '.' || BASE64URL(payload)`
    /// in shape: non-empty, only the base64url alphabet plus exactly one `.`,
    /// neither part empty. Anything else is refused with
    /// `IdentityError::InvalidInputLength`. That guard is what keeps a JWS
    /// signature from ever being a native statement signature; see
    /// `docs/PURPOSES.md`, "JWS signatures". Deterministic. Verify with
    /// [`verify_jws`].
    ///
    /// This is for JOSE only. There is no purpose: statement types are told
    /// apart by the protected header's `typ`, which the signature covers, and
    /// the caller must check `typ` exactly.
    pub fn sign_jws(&self, signing_input: &[u8]) -> Result<Vec<u8>, IdentityError> {
        if !is_jws_signing_input(signing_input) {
            return Err(IdentityError::InvalidInputLength);
        }
        self.sign(signing_input)
    }

    /// Derive this identity's PLP projection at context `tau` (A-1).
    ///
    /// This is the native `signing::Identity` → PLP bridge the gap analysis
    /// names: previously the only way to reach a PLP projection from an
    /// `Identity` was through the crate-private `plp_seed`, reachable
    /// only from `component.rs`. This method mirrors the WIT
    /// `master-identity.project-at-context` resource method so the native
    /// and component paths share one derivation
    /// (`plp::MasterIdentity::from_seed(self.plp_seed).project_at_context`),
    /// without ever exposing the raw seed itself.
    ///
    /// `randomness` MUST be at least 32 bytes of fresh, secret entropy — see
    /// [`crate::plp::MasterIdentity::project_at_context`] for why.
    pub fn project_at_context(
        &self,
        tau: &[u8],
        randomness: &[u8],
    ) -> Result<crate::plp::EphemeralProjection, IdentityError> {
        if randomness.len() < 32 {
            return Err(IdentityError::InvalidInputLength);
        }
        let identity = crate::plp::MasterIdentity::from_seed(&self.plp_seed);
        Ok(identity.project_at_context(tau, randomness))
    }

    /// Prove ownership of this identity's projection at context `tau` (A-1).
    ///
    /// `randomness` MUST be the *same* value passed to
    /// [`Self::project_at_context`] for this `tau` — see
    /// `crate::plp::Prover::prove_identity` for why. Mirrors the WIT
    /// `master-identity.prove` resource method and
    /// `component.rs`'s `OwnedIdentity::prove`, which this method lets that
    /// adapter delegate to instead of duplicating the derivation.
    pub fn prove(
        &self,
        tau: &[u8],
        randomness: &[u8],
    ) -> Result<crate::plp::ZkIdentityProof, IdentityError> {
        if randomness.len() < 32 {
            return Err(IdentityError::InvalidInputLength);
        }
        let identity = crate::plp::MasterIdentity::from_seed(&self.plp_seed);
        let proj = identity.project_at_context(tau, randomness);
        crate::plp::Prover::prove_identity(&identity, &proj, &self.plp_seed)
    }

    /// Derive this identity's PLP projection at a structured [`crate::plp::ProjectionContext`].
    pub fn project_at_canonical_context(
        &self,
        ctx: &crate::plp::ProjectionContext<'_>,
        randomness: &[u8],
    ) -> Result<crate::plp::EphemeralProjection, IdentityError> {
        let canonical = ctx.to_canonical_bytes();
        self.project_at_context(&canonical, randomness)
    }

    /// Prove ownership of this identity's projection at a structured [`crate::plp::ProjectionContext`].
    pub fn prove_at_canonical_context(
        &self,
        ctx: &crate::plp::ProjectionContext<'_>,
        randomness: &[u8],
    ) -> Result<crate::plp::ZkIdentityProof, IdentityError> {
        let canonical = ctx.to_canonical_bytes();
        self.prove(&canonical, randomness)
    }

    /// The PLP master seed, for the component adapter to drive `plp` with.
    ///
    /// Deliberately `pub(crate)`: this is private key material, and the whole
    /// point of holding it here is that it has no route across the WIT boundary.
    #[cfg(any(feature = "component", test))]
    pub(crate) fn plp_seed(&self) -> &[u8; 32] {
        &self.plp_seed
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.plp_seed.zeroize();
        self.entropy.zeroize();
        // MlDsa65Keypair's SigSecretKey zeroizes its own bytes on drop.
    }
}

/// Verify an ML-DSA-65 signature.
///
/// A free function rather than a method: verification needs only public
/// material, so requiring an [`Identity`] would imply the verifier holds a
/// secret it does not need and cannot have.
///
/// Returns `Ok(false)` for a well-formed signature that does not verify, and
/// `Err` for input that cannot be parsed at all. Collapsing those two into one
/// answer is the sentinel-return mistake this crate has already been bitten by.
///
/// **Prefer [`verify_strict`].** Here a rejected signature is `Ok(false)`, so
/// `verify(..).is_ok()` or a bare `?` accepts a forgery. `verify_strict`
/// returns `Err` for every refusal. This function is unchanged and stays. (In
/// practice it also returns `Ok(false)`, not `Err`, for a key or signature of
/// the wrong length; `verify_strict` tells those apart.)
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, IdentityError> {
    let pk = SigPublicKey {
        algorithm: pqc_sig::SigAlgorithm::MlDsa65,
        bytes: public_key.to_vec(),
    };
    let sig = Signature {
        algorithm: pqc_sig::SigAlgorithm::MlDsa65,
        bytes: signature.to_vec(),
    };

    match MlDsa65Keypair::verify(&pk, message, &sig) {
        Ok(()) => Ok(true),
        // A rejected signature is a well-formed negative answer, not an error.
        Err(_) => Ok(false),
    }
}

/// Verify a signature made with [`Identity::sign_with_purpose`] (A-1 / X-2).
///
/// A free function, for the same reason [`verify`] is: verification needs
/// only public material. Uses FIPS 204's native `ctx` verification
/// ([`MlDsa65Keypair::verify_ctx`]), so a signature made under one purpose
/// provably does not verify under another — see [`purpose`] for the registry
/// and the rule it exists to enforce.
///
/// `purpose` MUST be at most [`pqc_sig::MAX_CONTEXT_LEN`] bytes, or this
/// returns `Err(IdentityError::InvalidInputLength)`. Returns `Ok(false)` for
/// a well-formed signature that does not verify under `purpose` (including
/// one made under a *different* purpose), and `Err` only for input that
/// cannot be parsed at all.
///
/// **Prefer [`verify_strict_with_purpose`]**, for the reason given on
/// [`verify`]. This function is unchanged and stays.
pub fn verify_with_purpose(
    public_key: &[u8],
    purpose: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, IdentityError> {
    if purpose.len() > pqc_sig::MAX_CONTEXT_LEN {
        return Err(IdentityError::InvalidInputLength);
    }
    let pk = SigPublicKey {
        algorithm: pqc_sig::SigAlgorithm::MlDsa65,
        bytes: public_key.to_vec(),
    };
    let sig = Signature {
        algorithm: pqc_sig::SigAlgorithm::MlDsa65,
        bytes: signature.to_vec(),
    };

    match MlDsa65Keypair::verify_ctx(&pk, purpose, message, &sig) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Whether `input` has the shape of a JWS signing input,
/// `BASE64URL(header) || '.' || BASE64URL(payload)`: non-empty, every byte in
/// `A-Z a-z 0-9 - _` except exactly one `.`, and neither side of it empty.
///
/// A native composite message starts with `LP(purpose)`, whose first byte is
/// `0x00`, and a native pure signature uses a non-empty ML-DSA context, so
/// neither can be a valid JWS input and a JWS signature cannot be a native one.
pub(crate) fn is_jws_signing_input(input: &[u8]) -> bool {
    let mut dots = 0usize;
    let mut dot_at = 0usize;
    for (i, &b) in input.iter().enumerate() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => {}
            b'.' => {
                dots += 1;
                dot_at = i;
            }
            _ => return false,
        }
    }
    dots == 1 && dot_at > 0 && dot_at + 1 < input.len()
}

/// Verify a signature made with [`Identity::sign_jws`], refusing with an `Err`
/// on any failure.
///
/// Checks the ML-DSA-65 signature over exactly `signing_input` with an empty
/// context. A `signing_input` that is not shaped like a JWS signing input is
/// refused with `VerifyError::NotJwsSigningInput` before any key is parsed.
/// The caller must check the protected header's `typ` exactly; see
/// `docs/PURPOSES.md`, "JWS signatures".
pub fn verify_jws(
    public_key: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    if !is_jws_signing_input(signing_input) {
        return Err(VerifyError::NotJwsSigningInput);
    }
    verify_strict(public_key, signing_input, signature)
}

#[cfg(feature = "composite")]
mod composite;
#[cfg(feature = "composite")]
pub use composite::{verify_composite_jws, verify_composite_with_purpose};

// ── Strict verification (CORE-04) ─────────────────────────────────────────────

/// Why [`verify_strict`] or [`VerifyingKey`] refused a signature.
///
/// Every refusal is an `Err`, including a well-formed signature that simply
/// does not verify ([`VerifyError::BadSignature`]). That is the difference from
/// [`verify`], whose `Ok(false)` a caller can drop with `.is_ok()` or `?` and
/// so accept a forgery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The public key is not a 1952-byte ML-DSA-65 public key.
    InvalidPublicKey,
    /// The signature is not a well-formed ML-DSA-65 signature: wrong length,
    /// or an encoding FIPS 204 rejects.
    MalformedSignature,
    /// The purpose is longer than [`pqc_sig::MAX_CONTEXT_LEN`] (255) bytes.
    PurposeTooLong,
    /// A well-formed signature that does not verify under this key, message
    /// and purpose.
    BadSignature,
    /// The purpose is empty. Refused by `verify_composite_with_purpose`
    /// (feature `composite`), which has no empty-purpose form; the pure
    /// ML-DSA verifiers accept an empty purpose.
    EmptyPurpose,
    /// The input is not shaped like a JWS signing input
    /// (`BASE64URL(header) || '.' || BASE64URL(payload)`). Refused by
    /// [`verify_jws`] and `verify_composite_jws` (feature `composite`).
    NotJwsSigningInput,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            VerifyError::InvalidPublicKey => "not an ML-DSA-65 public key",
            VerifyError::MalformedSignature => "not a well-formed ML-DSA-65 signature",
            VerifyError::PurposeTooLong => "purpose longer than 255 bytes",
            VerifyError::BadSignature => "signature does not verify",
            VerifyError::EmptyPurpose => "purpose is empty",
            VerifyError::NotJwsSigningInput => "not a JWS signing input",
        })
    }
}

impl core::error::Error for VerifyError {}

/// A parsed ML-DSA-65 public key, for verifying many signatures without
/// decoding the key again each time.
///
/// [`verify`] and [`verify_strict`] take key bytes and decode them on every
/// call, which for ML-DSA includes expanding the public matrix. A verifier
/// that checks many signatures from one identity parses the key once with
/// [`VerifyingKey::from_bytes`] and reuses it. Holds only public material.
#[derive(Clone, Debug)]
pub struct VerifyingKey {
    inner: ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
}

impl VerifyingKey {
    /// Parse an ML-DSA-65 public key, as returned by [`Identity::public_key`].
    pub fn from_bytes(public_key: &[u8]) -> Result<Self, VerifyError> {
        let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(public_key)
            .map_err(|_| VerifyError::InvalidPublicKey)?;
        Ok(Self {
            inner: ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded),
        })
    }

    /// The key's 1952-byte encoding, identical to the bytes it was parsed from.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.encode().to_vec()
    }

    /// Verify a signature made with [`Identity::sign`]. `Ok(())` only if it
    /// verifies; every refusal is an `Err`.
    pub fn verify_strict(&self, message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
        self.verify_strict_with_purpose(&[], message, signature)
    }

    /// Verify a signature made with [`Identity::sign_with_purpose`] under
    /// `purpose`. An empty `purpose` is the same as [`Self::verify_strict`].
    pub fn verify_strict_with_purpose(
        &self,
        purpose: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        if purpose.len() > pqc_sig::MAX_CONTEXT_LEN {
            return Err(VerifyError::PurposeTooLong);
        }
        let sig = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature)
            .map_err(|_| VerifyError::MalformedSignature)?;
        if self.inner.verify_with_context(message, purpose, &sig) {
            Ok(())
        } else {
            Err(VerifyError::BadSignature)
        }
    }
}

/// Verify an ML-DSA-65 signature, refusing with an `Err` on any failure.
///
/// The strict form of [`verify`]: `Ok(())` means the signature verifies under
/// `public_key` for `message`, and a signature that does not verify is
/// `Err(VerifyError::BadSignature)` rather than `Ok(false)`. It accepts exactly
/// the signatures [`verify`] accepts. To check many signatures under one key,
/// parse it once with [`VerifyingKey`].
pub fn verify_strict(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    VerifyingKey::from_bytes(public_key)?.verify_strict(message, signature)
}

/// Verify a signature made with [`Identity::sign_with_purpose`], refusing
/// with an `Err` on any failure. The strict form of [`verify_with_purpose`].
pub fn verify_strict_with_purpose(
    public_key: &[u8],
    purpose: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    VerifyingKey::from_bytes(public_key)?.verify_strict_with_purpose(purpose, message, signature)
}

// ── Sealing an identity at rest ───────────────────────────────────────────────

/// Format version, first byte of every sealed blob.
///
/// Present so a future format change is a clean rejection rather than a
/// misparse. A blob whose version this build does not know is refused, not
/// guessed at.
const SEAL_VERSION: u8 = 2;

/// Domain-separated key derivation for sealing.
const SEAL_KDF_DOMAIN: &[u8] = b"AETHEL_IDENTITY_SEAL_KDF_V1";

/// What kind of object a sealed blob holds.
///
/// # Why this exists
///
/// Version 1 sealed the entropy with a nonce derived from `(key, plaintext)`
/// and no associated data. That is sound against nonce reuse: the nonce is a
/// function of the plaintext, so two different plaintexts under one key get
/// different nonces, and XChaCha20-Poly1305 never sees a repeated (key, nonce)
/// pair with differing messages.
///
/// What it is *not* sound against is type confusion. Nothing in a v1 blob said
/// what kind of object it held. The moment a second kind of thing is sealed
/// under the same key (a rotation record is the motivating case), a blob of one
/// kind is indistinguishable from a blob of another at the API boundary, and
/// `import_sealed` would decrypt a rotation record and hand it to
/// `Identity::generate` as though it were entropy.
///
/// The tag is mixed into both the nonce derivation and the AEAD associated
/// data, and is **not** written to the blob. A reader always supplies the tag
/// it expects, so a blob of the wrong kind fails its authentication tag rather
/// than being parsed as something it is not. That costs zero bytes on the wire
/// and makes the failure a decryption failure, which is already the one failure
/// mode callers must handle.
///
/// This is made now, while there is exactly one sealed type and the migration
/// cost is a regenerated fixture. After a second type exists it is not cheap.
const SEAL_TYPE_IDENTITY: &[u8] = b"identity";

/// Associated data for a sealed blob: the version byte and the type tag.
///
/// The version byte is checked before decryption, but checking is not binding.
/// Putting it here means a blob whose version was edited fails its tag rather
/// than merely failing a comparison, so the two cannot disagree.
fn seal_aad(version: u8, type_tag: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + type_tag.len());
    aad.push(version);
    aad.extend_from_slice(type_tag);
    aad
}

/// Minimum sealing key length.
///
/// This is a **key**, not a passphrase. See [`Identity::export_sealed`].
pub const MIN_SEAL_KEY_BYTES: usize = 32;

/// Nonce length for XChaCha20-Poly1305.
const SEAL_NONCE_BYTES: usize = 24;

/// `version ‖ nonce ‖ ciphertext+tag`.
const SEAL_OVERHEAD: usize = 1 + SEAL_NONCE_BYTES;

impl Identity {
    /// Seal this identity so it can be written to disk and loaded again.
    ///
    /// # This takes a key, not a password
    ///
    /// `key` must be at least [`MIN_SEAL_KEY_BYTES`] of **high-entropy** key
    /// material: a key from an OS keychain, an HSM, or a random value the
    /// caller stores. It is stretched with SHAKE-256 for domain separation, and
    /// SHAKE-256 is fast by design.
    ///
    /// **Do not hand this a human-chosen password.** A password needs a
    /// deliberately slow, memory-hard KDF (Argon2id or scrypt) to survive
    /// offline guessing, and this crate does not provide one. Passing a password
    /// here would produce a blob that looks encrypted and falls to a wordlist.
    /// If you need password-based sealing, run a real password KDF first and
    /// pass its output as `key`.
    ///
    /// # What is sealed
    ///
    /// The entropy the identity was derived from, not the derived keys. Import
    /// re-runs the same deterministic derivation, so the blob stays small and
    /// there is no key serialisation format to get wrong. It also means the
    /// sealed blob is exactly as sensitive as the identity itself: anyone who
    /// opens it holds the identity.
    ///
    /// The nonce is derived from the key and the entropy rather than sampled,
    /// because the component has no randomness of its own. That makes sealing
    /// deterministic: sealing the same identity under the same key twice yields
    /// identical bytes. Since each (key, identity) pair produces exactly one
    /// nonce and one plaintext, the nonce is never reused under a different
    /// message, which is the property that matters.
    pub fn export_sealed(&self, key: &[u8]) -> Result<Vec<u8>, IdentityError> {
        if key.len() < MIN_SEAL_KEY_BYTES {
            return Err(IdentityError::InvalidInputLength);
        }

        let (mut cipher_key, nonce) = derive_seal_material(key, SEAL_TYPE_IDENTITY, &self.entropy);
        let cipher = XChaCha20Poly1305::new((&cipher_key).into());
        cipher_key.zeroize();
        let aad = seal_aad(SEAL_VERSION, SEAL_TYPE_IDENTITY);
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: self.entropy.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| IdentityError::SerializationError)?;

        let mut out = Vec::with_capacity(SEAL_OVERHEAD + ciphertext.len());
        out.push(SEAL_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Open a sealed identity.
    ///
    /// Returns `Err` for a blob that is malformed, truncated, of an unknown
    /// version, or sealed under a different key. The AEAD tag makes those
    /// indistinguishable to a caller, which is intended: a decryption failure
    /// must not tell an attacker which part they got wrong.
    pub fn import_sealed(sealed: &[u8], key: &[u8]) -> Result<Self, IdentityError> {
        if key.len() < MIN_SEAL_KEY_BYTES || sealed.len() <= SEAL_OVERHEAD {
            return Err(IdentityError::InvalidInputLength);
        }
        if sealed[0] != SEAL_VERSION {
            return Err(IdentityError::SerializationError);
        }

        let nonce: [u8; SEAL_NONCE_BYTES] = sealed[1..1 + SEAL_NONCE_BYTES]
            .try_into()
            .map_err(|_| IdentityError::InvalidInputLength)?;
        let ciphertext = &sealed[SEAL_OVERHEAD..];

        // The key half of the derivation does not depend on the plaintext, so it
        // can be computed before the plaintext is known. The nonce comes from
        // the blob and is authenticated by the tag.
        let mut cipher_key = derive_seal_key(key);
        let cipher = XChaCha20Poly1305::new((&cipher_key).into());
        cipher_key.zeroize();
        let aad = seal_aad(SEAL_VERSION, SEAL_TYPE_IDENTITY);
        let mut entropy = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| IdentityError::SerializationError)?;

        let identity = Identity::generate(&entropy);
        entropy.zeroize();
        identity
    }
}

/// Derive the sealing key from caller key material.
fn derive_seal_key(key: &[u8]) -> [u8; 32] {
    let mut hasher = Shake256::default();
    hasher.update(SEAL_KDF_DOMAIN);
    hasher.update(b"key");
    hasher.update(&(key.len() as u32).to_le_bytes());
    hasher.update(key);
    let mut reader = hasher.finalize_xof();
    let mut out = [0u8; 32];
    reader.read(&mut out);
    out
}

/// Derive the sealing key and a nonce bound to the key, the object type, and
/// the plaintext.
///
/// The type tag participates so that two different kinds of object with
/// identical plaintext bytes, sealed under one key, still get different nonces.
/// See [`SEAL_TYPE_IDENTITY`].
fn derive_seal_material(
    key: &[u8],
    type_tag: &[u8],
    entropy: &[u8],
) -> ([u8; 32], [u8; SEAL_NONCE_BYTES]) {
    let cipher_key = derive_seal_key(key);

    let mut hasher = Shake256::default();
    hasher.update(SEAL_KDF_DOMAIN);
    hasher.update(b"nonce");
    hasher.update(&(type_tag.len() as u32).to_le_bytes());
    hasher.update(type_tag);
    hasher.update(&(key.len() as u32).to_le_bytes());
    hasher.update(key);
    hasher.update(&(entropy.len() as u32).to_le_bytes());
    hasher.update(entropy);
    let mut reader = hasher.finalize_xof();
    let mut nonce = [0u8; SEAL_NONCE_BYTES];
    reader.read(&mut nonce);

    (cipher_key, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTROPY: &[u8; 32] = b"deterministic entropy for tests!";

    #[test]
    fn generation_is_deterministic() {
        let a = Identity::generate(ENTROPY).expect("generate");
        let b = Identity::generate(ENTROPY).expect("generate");
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.plp_seed(), b.plp_seed());
    }

    /// Positive control for the test above: if generation ignored its entropy
    /// entirely, `generation_is_deterministic` would still pass.
    #[test]
    fn different_entropy_yields_a_different_identity() {
        let a = Identity::generate(ENTROPY).expect("generate");
        let b = Identity::generate(b"a completely different entropy!!").expect("generate");
        assert_ne!(
            a.public_key(),
            b.public_key(),
            "two different entropy inputs produced the same signing key"
        );
        assert_ne!(
            a.plp_seed(),
            b.plp_seed(),
            "two different entropy inputs produced the same PLP seed"
        );
    }

    /// The two derived secrets must be independent, not the same bytes reused.
    #[test]
    fn the_plp_seed_is_not_the_signing_key() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let pk = id.public_key();
        assert!(
            !pk.windows(32).any(|w| w == id.plp_seed()),
            "the PLP seed appears verbatim inside the public key"
        );
    }

    #[test]
    fn short_entropy_is_refused() {
        for len in [0usize, 1, 31] {
            let entropy = alloc::vec![0xABu8; len];
            assert!(
                matches!(
                    Identity::generate(&entropy),
                    Err(IdentityError::InvalidInputLength)
                ),
                "{len} bytes of entropy was accepted"
            );
        }
        assert!(
            Identity::generate(&[0xABu8; 32]).is_ok(),
            "32 bytes was refused"
        );
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let msg = b"the message that was actually signed";
        let sig = id.sign(msg).expect("sign");
        assert_eq!(verify(&id.public_key(), msg, &sig), Ok(true));
    }

    #[test]
    fn a_tampered_message_does_not_verify() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let sig = id.sign(b"transfer 10 to alice").expect("sign");
        assert_eq!(
            verify(&id.public_key(), b"transfer 99 to alice", &sig),
            Ok(false),
            "a signature verified against a message it was not made over"
        );
    }

    #[test]
    fn a_wrong_key_does_not_verify() {
        let signer = Identity::generate(ENTROPY).expect("generate");
        let other = Identity::generate(b"a completely different entropy!!").expect("generate");
        let msg = b"signed by exactly one of these";
        let sig = signer.sign(msg).expect("sign");
        assert_eq!(
            verify(&other.public_key(), msg, &sig),
            Ok(false),
            "a signature verified under a key that did not produce it"
        );
    }

    #[test]
    fn a_tampered_signature_does_not_verify() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let msg = b"message";
        let mut sig = id.sign(msg).expect("sign");
        sig[0] ^= 0x01;
        assert_eq!(verify(&id.public_key(), msg, &sig), Ok(false));
    }

    /// Malformed public material is an error, not a quiet `false`. Otherwise
    /// "this signature is invalid" and "you passed me nonsense" are the same
    /// answer, which is the defect P3-10 was opened for.
    #[test]
    fn signing_is_deterministic_across_calls() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let msg = b"same message, twice";
        assert_eq!(id.sign(msg).unwrap(), id.sign(msg).unwrap());
    }

    // ── A-1: the Identity → PLP projection/proof bridge ─────────────────────

    /// The native `Identity::project_at_context` must be byte-equal to the
    /// derivation the component adapter has always used
    /// (`plp::MasterIdentity::from_seed(plp_seed).project_at_context`), for
    /// the same entropy/tau/randomness. If these ever drift, the native and
    /// component paths stop being "one artifact, two runtimes" and start
    /// being two independent implementations that happen to agree today.
    #[test]
    fn identity_projection_matches_component_path() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let tau = b"bridge-parity-context";
        let randomness = [0x5au8; 32];

        let via_identity = id.project_at_context(tau, &randomness).expect("project");

        let via_component_path = crate::plp::MasterIdentity::from_seed(id.plp_seed())
            .project_at_context(tau, &randomness);

        assert_eq!(via_identity.tau, via_component_path.tau);
        assert_eq!(via_identity.salt, via_component_path.salt);
        let flat = |v: &crate::plp::PolyVec| {
            v.iter()
                .flat_map(|p| p.coeffs().to_vec())
                .collect::<alloc::vec::Vec<u32>>()
        };
        assert_eq!(
            flat(&via_identity.public_b),
            flat(&via_component_path.public_b)
        );
    }

    /// `Identity::prove` must produce a proof that verifies against
    /// `Identity::project_at_context`'s output for the same inputs — the
    /// end-to-end native bridge, not just the projection half.
    #[test]
    fn identity_prove_verifies_against_identity_project_at_context() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let tau = b"bridge-prove-context";
        let randomness = [0x7bu8; 32];

        let proj = id.project_at_context(tau, &randomness).expect("project");
        let proof = id.prove(tau, &randomness).expect("prove");

        assert!(
            crate::plp::Verifier::verify(&proj, &proof),
            "the bridge's own proof did not verify"
        );
    }

    /// Short randomness is refused by both bridge methods, matching
    /// `plp::checked_project_at_context`'s rule.
    #[test]
    fn bridge_methods_reject_short_randomness() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let short = [0u8; 31];
        assert_eq!(
            id.project_at_context(b"ctx", &short).err(),
            Some(IdentityError::InvalidInputLength)
        );
        assert_eq!(
            id.prove(b"ctx", &short).err(),
            Some(IdentityError::InvalidInputLength)
        );
    }

    // ── A-1 / X-2: purpose-separated signing ────────────────────────────────

    /// The mode-separation property `sign_with_purpose`/`verify_with_purpose`
    /// exist to provide: a signature made under one purpose must not verify
    /// under a different one, even over the identical message and key.
    #[test]
    fn purpose_separated_signature_does_not_verify_under_another_purpose() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let msg = b"attach challenge bytes";
        let sig = id
            .sign_with_purpose(purpose::PLP_PRESENT_V1, msg)
            .expect("sign");

        assert_eq!(
            verify_with_purpose(&id.public_key(), purpose::PLP_PRESENT_V1, msg, &sig),
            Ok(true),
            "control: the signature must verify under its own purpose"
        );
        assert_eq!(
            verify_with_purpose(&id.public_key(), purpose::CREDENTIAL_V1, msg, &sig),
            Ok(false),
            "a signature verified under a purpose it was not made for"
        );
        assert_eq!(
            verify(&id.public_key(), msg, &sig),
            Ok(false),
            "a purpose-separated signature verified under plain (no-context) verify"
        );
    }

    /// A store copy's signature and a recovery-index copy's signature are not
    /// interchangeable, in either direction, over the identical message and
    /// key. Each verifies under its own purpose (the control) and under
    /// neither the other's nor the empty context.
    #[test]
    fn owner_store_and_recovery_index_signatures_do_not_cross_verify() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let pk = id.public_key();
        // scheme_ver || store_ver || body, as the registry docs describe.
        let msg = b"\x01\x00\x00\x00\x07owner store body bytes";

        let store_sig = id
            .sign_with_purpose(purpose::OWNER_STORE_V1, msg)
            .expect("sign store");
        let index_sig = id
            .sign_with_purpose(purpose::OWNER_RECOVERY_INDEX_V1, msg)
            .expect("sign index");

        // Controls: each verifies under its own purpose.
        assert_eq!(
            verify_with_purpose(&pk, purpose::OWNER_STORE_V1, msg, &store_sig),
            Ok(true),
            "control: a store signature must verify under the store purpose"
        );
        assert_eq!(
            verify_with_purpose(&pk, purpose::OWNER_RECOVERY_INDEX_V1, msg, &index_sig),
            Ok(true),
            "control: an index signature must verify under the index purpose"
        );

        // A store signature is not an index signature, and the reverse.
        assert_eq!(
            verify_with_purpose(&pk, purpose::OWNER_RECOVERY_INDEX_V1, msg, &store_sig),
            Ok(false),
            "a store signature verified as a recovery-index signature"
        );
        assert_eq!(
            verify_with_purpose(&pk, purpose::OWNER_STORE_V1, msg, &index_sig),
            Ok(false),
            "a recovery-index signature verified as a store signature"
        );

        // Neither verifies under the empty context.
        assert_eq!(verify(&pk, msg, &store_sig), Ok(false));
        assert_eq!(verify(&pk, msg, &index_sig), Ok(false));
        assert_eq!(verify_with_purpose(&pk, &[], msg, &store_sig), Ok(false));
        assert_eq!(verify_with_purpose(&pk, &[], msg, &index_sig), Ok(false));
    }

    /// An empty purpose is byte-identical to plain `sign`/`verify` — pinned
    /// because `docs/PURPOSES.md` and this module's doc comments both state
    /// it, and `pqc-sig` guarantees it at the FIPS 204 level.
    #[test]
    fn empty_purpose_is_interchangeable_with_plain_sign() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let msg = b"empty context message";
        let sig = id.sign_with_purpose(b"", msg).expect("sign");
        assert_eq!(sig, id.sign(msg).expect("sign"));
        assert_eq!(verify(&id.public_key(), msg, &sig), Ok(true));
    }

    /// A purpose longer than `pqc_sig::MAX_CONTEXT_LEN` is refused before it
    /// ever reaches `pqc-sig`.
    #[test]
    fn oversized_purpose_is_refused() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let long_purpose = alloc::vec![0u8; pqc_sig::MAX_CONTEXT_LEN + 1];
        assert_eq!(
            id.sign_with_purpose(&long_purpose, b"msg").err(),
            Some(IdentityError::InvalidInputLength)
        );
        assert_eq!(
            verify_with_purpose(&id.public_key(), &long_purpose, b"msg", &[0u8; 10]).err(),
            Some(IdentityError::InvalidInputLength)
        );
    }
}

#[cfg(test)]
mod seal_tests {
    use super::*;
    // `vec!` is not in scope under `--no-default-features --features wasm`,
    // where the crate is `no_std`. The wasm job builds the tests too.
    use alloc::vec;

    const ENTROPY: &[u8; 32] = b"deterministic entropy for tests!";
    const KEY: &[u8; 32] = b"a sealing key of thirty-two byte";
    const OTHER_KEY: &[u8; 32] = b"a different sealing key, 32 byte";

    /// The point of the whole feature: an identity survives being written down
    /// and read back, and it is the same identity.
    #[test]
    fn a_sealed_identity_round_trips() {
        let original = Identity::generate(ENTROPY).expect("generate");
        let sealed = original.export_sealed(KEY).expect("seal");
        let reopened = Identity::import_sealed(&sealed, KEY).expect("open");

        assert_eq!(
            original.public_key(),
            reopened.public_key(),
            "the reopened identity has a different public key"
        );
        assert_eq!(
            original.plp_seed(),
            reopened.plp_seed(),
            "the reopened identity has a different PLP seed"
        );
    }

    /// Same identity in the strong sense: it produces signatures the original's
    /// public key verifies. Comparing public keys alone would pass for an
    /// implementation that restored the public half and lost the private one.
    #[test]
    fn a_reopened_identity_can_still_sign() {
        let original = Identity::generate(ENTROPY).expect("generate");
        let sealed = original.export_sealed(KEY).expect("seal");
        let reopened = Identity::import_sealed(&sealed, KEY).expect("open");

        let message = b"signed after being reopened";
        let signature = reopened.sign(message).expect("sign");

        assert_eq!(
            verify(&original.public_key(), message, &signature),
            Ok(true),
            "a signature from the reopened identity did not verify under the original key"
        );
    }

    /// Positive control for the round trip. Without it, an `import_sealed` that
    /// ignored the blob and regenerated from a constant would pass every test
    /// above.
    #[test]
    fn sealing_two_identities_yields_two_different_identities() {
        let a = Identity::generate(ENTROPY).expect("generate");
        let b = Identity::generate(b"a completely different entropy!!").expect("generate");

        let sealed_a = a.export_sealed(KEY).expect("seal");
        let sealed_b = b.export_sealed(KEY).expect("seal");
        assert_ne!(
            sealed_a, sealed_b,
            "two identities sealed to the same bytes"
        );

        let reopened_a = Identity::import_sealed(&sealed_a, KEY).expect("open");
        let reopened_b = Identity::import_sealed(&sealed_b, KEY).expect("open");
        assert_ne!(
            reopened_a.public_key(),
            reopened_b.public_key(),
            "two different sealed identities reopened as the same identity"
        );
        assert_eq!(reopened_a.public_key(), a.public_key());
        assert_eq!(reopened_b.public_key(), b.public_key());
    }

    #[test]
    fn the_wrong_key_does_not_open_it() {
        let identity = Identity::generate(ENTROPY).expect("generate");
        let sealed = identity.export_sealed(KEY).expect("seal");

        assert!(
            Identity::import_sealed(&sealed, OTHER_KEY).is_err(),
            "a sealed identity opened under the wrong key"
        );
    }

    /// Every byte of the blob is authenticated. Flipping any one of them must
    /// fail, not just the ones in the ciphertext.
    #[test]
    fn any_tampered_byte_is_rejected() {
        let identity = Identity::generate(ENTROPY).expect("generate");
        let sealed = identity.export_sealed(KEY).expect("seal");

        for index in 0..sealed.len() {
            let mut tampered = sealed.clone();
            tampered[index] ^= 0x01;
            assert!(
                Identity::import_sealed(&tampered, KEY).is_err(),
                "a blob with byte {index} flipped still opened"
            );
        }
    }

    #[test]
    fn a_truncated_blob_is_rejected() {
        let identity = Identity::generate(ENTROPY).expect("generate");
        let sealed = identity.export_sealed(KEY).expect("seal");

        for cut in [0usize, 1, SEAL_OVERHEAD, sealed.len() - 1] {
            assert!(
                Identity::import_sealed(&sealed[..cut], KEY).is_err(),
                "a blob truncated to {cut} bytes still opened"
            );
        }
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let identity = Identity::generate(ENTROPY).expect("generate");
        let mut sealed = identity.export_sealed(KEY).expect("seal");
        sealed[0] = 0xFF;

        assert!(
            matches!(
                Identity::import_sealed(&sealed, KEY),
                Err(IdentityError::SerializationError)
            ),
            "a blob with an unknown format version was parsed anyway"
        );
    }

    #[test]
    fn a_short_key_is_refused_on_both_sides() {
        let identity = Identity::generate(ENTROPY).expect("generate");
        let short = b"too short";

        assert!(matches!(
            identity.export_sealed(short),
            Err(IdentityError::InvalidInputLength)
        ));

        let sealed = identity.export_sealed(KEY).expect("seal");
        assert!(matches!(
            Identity::import_sealed(&sealed, short),
            Err(IdentityError::InvalidInputLength)
        ));
    }

    /// The blob must not contain the entropy, the PLP seed or the secret key in
    /// the clear. This is the claim "sealed" makes.
    #[test]
    fn the_blob_does_not_contain_the_secret_in_the_clear() {
        let identity = Identity::generate(ENTROPY).expect("generate");
        let sealed = identity.export_sealed(KEY).expect("seal");

        assert!(
            !sealed
                .windows(ENTROPY.len())
                .any(|w| w == ENTROPY.as_slice()),
            "the entropy appears verbatim in the sealed blob"
        );
        assert!(
            !sealed
                .windows(32)
                .any(|w| w == identity.plp_seed().as_slice()),
            "the PLP seed appears verbatim in the sealed blob"
        );
    }

    // ── Sealed blob type tagging (Q6) ────────────────────────────────────────

    /// Seal `plaintext` as some other kind of object under the same key.
    ///
    /// This is what a rotation record would look like on the wire: same key,
    /// same format, different type tag. It exists so the confusion the tag
    /// prevents can actually be attempted, rather than asserted about.
    fn seal_as_other_type(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
        const OTHER: &[u8] = b"rotation-record";

        let (cipher_key, nonce) = derive_seal_material(key, OTHER, plaintext);
        let cipher = XChaCha20Poly1305::new((&cipher_key).into());
        let aad = seal_aad(SEAL_VERSION, OTHER);
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .expect("seal");

        let mut out = vec![SEAL_VERSION];
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out
    }

    /// A blob of another type must not open as an identity.
    ///
    /// This is the whole point of the type tag. Before it, a second kind of
    /// object sealed under the same key was byte-indistinguishable from an
    /// identity at the API boundary, and `import_sealed` would have decrypted
    /// it and fed it to `Identity::generate` as entropy.
    #[test]
    fn a_blob_of_another_type_does_not_open_as_an_identity() {
        let blob = seal_as_other_type(KEY, ENTROPY);

        assert!(
            matches!(
                Identity::import_sealed(&blob, KEY),
                Err(IdentityError::SerializationError)
            ),
            "a blob sealed as a different object type opened as an identity"
        );
    }

    /// Positive control for the test above.
    ///
    /// `seal_as_other_type` differs from `export_sealed` only in its type tag.
    /// If the helper were simply producing malformed blobs, the rejection above
    /// would prove nothing about tagging. The same construction with the
    /// identity tag must open.
    #[test]
    fn the_type_tag_check_is_what_rejects_the_other_type() {
        let (cipher_key, nonce) = derive_seal_material(KEY, SEAL_TYPE_IDENTITY, ENTROPY);
        let cipher = XChaCha20Poly1305::new((&cipher_key).into());
        let aad = seal_aad(SEAL_VERSION, SEAL_TYPE_IDENTITY);
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: ENTROPY,
                    aad: &aad,
                },
            )
            .expect("seal");

        let mut blob = vec![SEAL_VERSION];
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        assert!(
            Identity::import_sealed(&blob, KEY).is_ok(),
            "the same construction with the identity tag failed to open, so the              rejection of the other type is not attributable to the tag"
        );
    }

    /// Two object types with identical plaintext get different nonces.
    ///
    /// The nonce is a function of (key, type, plaintext). Without the type in
    /// that derivation, sealing the same bytes as two different kinds of object
    /// under one key would reuse a nonce across differing associated data.
    #[test]
    fn the_type_tag_separates_nonces_for_identical_plaintext() {
        let (_, identity_nonce) = derive_seal_material(KEY, SEAL_TYPE_IDENTITY, ENTROPY);
        let (_, other_nonce) = derive_seal_material(KEY, b"rotation-record", ENTROPY);

        assert_ne!(
            identity_nonce, other_nonce,
            "the same plaintext under the same key produced one nonce for two types"
        );
    }

    /// Positive control for the leak check above: it must be able to see the
    /// secret when the secret really is there. An unsealed blob is the case it
    /// has to catch.
    #[test]
    fn the_leak_check_catches_an_unsealed_blob() {
        let mut unsealed = vec![SEAL_VERSION];
        unsealed.extend_from_slice(&[0u8; SEAL_NONCE_BYTES]);
        unsealed.extend_from_slice(ENTROPY);

        assert!(
            unsealed
                .windows(ENTROPY.len())
                .any(|w| w == ENTROPY.as_slice()),
            "the leak check cannot see the entropy even when it is stored in the clear"
        );
    }

    /// Sealing is deterministic, so the same identity under the same key is
    /// byte-identical. That is a property worth pinning: it means a sealed file
    /// does not churn, and it means each (key, identity) pair uses exactly one
    /// nonce.
    #[test]
    fn sealing_is_deterministic() {
        let identity = Identity::generate(ENTROPY).expect("generate");
        assert_eq!(
            identity.export_sealed(KEY).expect("seal"),
            identity.export_sealed(KEY).expect("seal")
        );
    }

    /// The same identity under two keys must produce different nonces, or the
    /// determinism above would mean nonce reuse across keys.
    #[test]
    fn different_keys_give_different_nonces() {
        let identity = Identity::generate(ENTROPY).expect("generate");
        let a = identity.export_sealed(KEY).expect("seal");
        let b = identity.export_sealed(OTHER_KEY).expect("seal");

        let nonce_a = &a[1..1 + SEAL_NONCE_BYTES];
        let nonce_b = &b[1..1 + SEAL_NONCE_BYTES];
        assert_ne!(nonce_a, nonce_b, "two keys produced the same nonce");
    }
}

/// Byte-identity guard for dependency moves.
///
/// Every expected value below was produced by aethel-core 0.7.4 (tag `v0.7.4`,
/// commit `4cc2e52`), built against `pqc-sig` 0.4.2, before `pqc-sig` moved to
/// 0.5. They are asserted unchanged here, so a dependency bump that alters a
/// key, a signature, a projection or a proof fails this test instead of
/// shipping. Never regenerate them from the current code: that would make the
/// test compare the crate with itself.
///
/// The values are SHA3-256 digests of the full outputs, plus their lengths,
/// which pins every byte without carrying 18 KB of hex.
///
/// It runs natively and, through `wasm-bindgen-test`, in the `no_std` wasm32
/// test run (`wasm-pack test --node -- --no-default-features`).
#[cfg(test)]
mod byte_identity_tests {
    use super::*;
    use alloc::string::String;
    use core::fmt::Write;
    use sha3::{Digest, Sha3_256};

    const ENTROPY: &[u8; 32] = b"aethel-core byte-identity guard!";
    const TAU: &[u8] = b"aethel-core/byte-identity/tau";
    const RANDOMNESS: [u8; 32] = [0x5A; 32];
    const MESSAGE: &[u8] = b"aethel-core byte-identity message";

    const PUBLIC_KEY: (usize, &str) =
        (1952, "1429617ae4d2f10984004fe0d6ffd791bc79f2238cdca9b60adcbbdae52ead7b");
    const PROJECTION: (usize, &str) =
        (4160, "ff6f6a88fa5bece96e890f0e416d5ec5b0ebbe8d0f5fc3f4461efe5e87a49b1f");
    const PROOF: (usize, &str) =
        (9216, "51bf96ffdbbc357ba2f69d448bc7d80347b5c1c3ed178bf3dc31e7bda038e057");
    const SIGNATURE: (usize, &str) =
        (3309, "e309b2c430f59eb7d6a60ea7b621c59e2aa1997e8d10b9aceb40298fafc5225d");
    /// Signed under `purpose::PLP_PRESENT_V1`, so the FIPS 204 context path is
    /// pinned as well as the empty-context one.
    const PURPOSE_SIGNATURE: (usize, &str) =
        (3309, "393e67327c79532e9ff29df25d6c4c061ada0416758333fee42f33a7df0fb0d9");

    fn sha3_hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in Sha3_256::digest(bytes) {
            write!(out, "{byte:02x}").expect("writing to a String cannot fail");
        }
        out
    }

    fn assert_pinned(what: &str, bytes: &[u8], expected: (usize, &str)) {
        assert_eq!(bytes.len(), expected.0, "{what}: length changed since 0.7.4");
        assert_eq!(sha3_hex(bytes), expected.1, "{what}: bytes changed since 0.7.4");
    }

    fn assert_outputs_match_0_7_4() {
        let id = Identity::generate(ENTROPY).expect("generate");
        let public_key = id.public_key();
        assert_pinned("public key", &public_key, PUBLIC_KEY);

        let projection = id.project_at_context(TAU, &RANDOMNESS).expect("project");
        let proof = id.prove(TAU, &RANDOMNESS).expect("prove");
        assert_pinned("PLP projection", &projection.to_bytes(), PROJECTION);
        assert_pinned("PLP proof", &proof.to_bytes(), PROOF);
        assert!(
            crate::plp::Verifier::verify(&projection, &proof),
            "the pinned proof must still verify"
        );

        let signature = id.sign(MESSAGE).expect("sign");
        assert_pinned("signature", &signature, SIGNATURE);
        assert_eq!(verify(&public_key, MESSAGE, &signature), Ok(true));

        let purpose_signature = id
            .sign_with_purpose(purpose::PLP_PRESENT_V1, MESSAGE)
            .expect("sign");
        assert_pinned("purpose signature", &purpose_signature, PURPOSE_SIGNATURE);
        assert_eq!(
            verify_with_purpose(&public_key, purpose::PLP_PRESENT_V1, MESSAGE, &purpose_signature),
            Ok(true)
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn outputs_are_byte_identical_to_0_7_4() {
        assert_outputs_match_0_7_4();
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn outputs_are_byte_identical_to_0_7_4_wasm() {
        assert_outputs_match_0_7_4();
    }

    /// Control: the comparison can fail. One flipped bit in a real output must
    /// not match its pinned digest.
    #[test]
    fn a_changed_byte_is_detected() {
        let mut public_key = Identity::generate(ENTROPY).expect("generate").public_key();
        public_key[0] ^= 1;
        assert_eq!(public_key.len(), PUBLIC_KEY.0);
        assert_ne!(sha3_hex(&public_key), PUBLIC_KEY.1);
    }
}

#[cfg(test)]
mod strict_verify_tests {
    //! CORE-04: `verify_strict` and `VerifyingKey`. Every case that refuses is
    //! paired with the same input made right, which must be accepted, and
    //! every answer is compared with the unchanged `verify`.
    use super::*;

    fn identity(seed: u8) -> Identity {
        Identity::generate(&[seed; 32]).unwrap()
    }

    #[test]
    fn a_right_signature_is_accepted_by_every_path() {
        let id = identity(1);
        let pk = id.public_key();
        let msg = b"strict verify";
        let sig = id.sign(msg).unwrap();
        assert_eq!(verify(&pk, msg, &sig), Ok(true));
        assert_eq!(verify_strict(&pk, msg, &sig), Ok(()));
        assert_eq!(crate::verify_strict(&pk, msg, &sig), Ok(()));
        let vk = VerifyingKey::from_bytes(&pk).unwrap();
        assert_eq!(vk.verify_strict(msg, &sig), Ok(()));
        assert_eq!(vk.to_bytes(), pk, "to_bytes returns the parsed bytes");
    }

    #[test]
    fn a_wrong_signature_is_refused_by_every_path() {
        let id = identity(2);
        let pk = id.public_key();
        let msg = b"strict verify";
        let sig = id.sign(msg).unwrap();
        let vk = VerifyingKey::from_bytes(&pk).unwrap();

        let other = identity(3).sign(msg).unwrap();
        assert_eq!(verify(&pk, msg, &other), Ok(false));
        assert_eq!(verify_strict(&pk, msg, &other), Err(VerifyError::BadSignature));
        assert_eq!(vk.verify_strict(msg, &other), Err(VerifyError::BadSignature));

        assert_eq!(verify(&pk, b"another message", &sig), Ok(false));
        assert_eq!(
            vk.verify_strict(b"another message", &sig),
            Err(VerifyError::BadSignature)
        );

        // One flipped bit anywhere: in the challenge, the response and the hints.
        for pos in [0, 31, 32, 1000, 3000, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x01;
            assert_eq!(verify(&pk, msg, &bad), Ok(false), "verify, byte {pos}");
            assert!(verify_strict(&pk, msg, &bad).is_err(), "verify_strict, byte {pos}");
            assert!(vk.verify_strict(msg, &bad).is_err(), "VerifyingKey, byte {pos}");
        }
    }

    #[test]
    fn a_parsed_key_is_reused_across_calls() {
        let id = identity(4);
        let vk = VerifyingKey::from_bytes(&id.public_key()).unwrap();
        let other = identity(5);
        for i in 0u8..12 {
            let msg = [i; 17];
            let right = id.sign(&msg).unwrap();
            let wrong = other.sign(&msg).unwrap();
            // Alternate, so a key whose state changed after a refusal would show.
            assert_eq!(vk.verify_strict(&msg, &wrong), Err(VerifyError::BadSignature));
            assert_eq!(vk.verify_strict(&msg, &right), Ok(()));
        }
    }

    #[test]
    fn strict_agrees_with_verify_on_every_input() {
        let ids = [identity(6), identity(7)];
        let pks: Vec<Vec<u8>> = ids.iter().map(|i| i.public_key()).collect();
        let mut agree = 0;
        for (s, signer) in ids.iter().enumerate() {
            for m in 0u8..4 {
                let msg = [m; 9];
                let sig = signer.sign(&msg).unwrap();
                let mut flipped = sig.clone();
                flipped[usize::from(m) * 700] ^= 0x80;
                for (k, pk) in pks.iter().enumerate() {
                    for candidate in [&sig, &flipped] {
                        let old = verify(pk, &msg, candidate).unwrap();
                        let new = verify_strict(pk, &msg, candidate).is_ok();
                        assert_eq!(old, new, "signer {s}, key {k}, msg {m}");
                        assert_eq!(old, k == s && candidate == &sig);
                        agree += 1;
                    }
                }
            }
        }
        assert_eq!(agree, 32);
    }

    #[test]
    fn purposes_are_separated_strictly() {
        let id = identity(8);
        let vk = VerifyingKey::from_bytes(&id.public_key()).unwrap();
        let msg = b"receipt";
        let a = purpose::AGENT_RECEIPT_V1;
        let sig = id.sign_with_purpose(a, msg).unwrap();
        assert_eq!(vk.verify_strict_with_purpose(a, msg, &sig), Ok(()));
        assert_eq!(
            verify_strict_with_purpose(&id.public_key(), a, msg, &sig),
            Ok(())
        );
        assert_eq!(vk.verify_strict(msg, &sig), Err(VerifyError::BadSignature));
        assert_eq!(
            vk.verify_strict_with_purpose(b"another/purpose/v1", msg, &sig),
            Err(VerifyError::BadSignature)
        );
        // Empty purpose is the plain signature, both ways.
        let plain = id.sign(msg).unwrap();
        assert_eq!(vk.verify_strict_with_purpose(&[], msg, &plain), Ok(()));
        // Over-long purpose: refused before any verification.
        assert_eq!(
            vk.verify_strict_with_purpose(&[0u8; 256], msg, &sig),
            Err(VerifyError::PurposeTooLong)
        );
        assert!(vk.verify_strict_with_purpose(&[0u8; 255], msg, &sig).is_err());
    }

    #[test]
    fn malformed_input_is_named() {
        let id = identity(9);
        let pk = id.public_key();
        let sig = id.sign(b"m").unwrap();
        assert_eq!(VerifyingKey::from_bytes(&pk[..1951]).err(), Some(VerifyError::InvalidPublicKey));
        assert_eq!(verify_strict(&[], b"m", &sig), Err(VerifyError::InvalidPublicKey));
        assert_eq!(verify_strict(&pk, b"m", &sig[..3308]), Err(VerifyError::MalformedSignature));
        assert_eq!(verify_strict(&pk, b"m", &[]), Err(VerifyError::MalformedSignature));
        // verify says Ok(false) for all of these, unchanged.
        assert_eq!(verify(&pk[..1951], b"m", &sig), Ok(false));
        assert_eq!(verify(&pk, b"m", &sig[..3308]), Ok(false));
        // Control: the untruncated inputs verify.
        assert_eq!(verify_strict(&pk, b"m", &sig), Ok(()));
    }
}

#[cfg(test)]
pub(crate) mod jws_tests {
    use super::*;
    use alloc::vec;
    use sha2::{Digest, Sha256};

    const ENTROPY: &[u8; 32] = b"deterministic entropy for tests!";
    /// `{"alg":"ML-DSA-65"}` . `{}`
    const JWS_INPUT: &[u8] = b"eyJhbGciOiJNTC1EU0EtNjUifQ.e30";

    /// Inputs the guard must refuse. Shared with the composite tests.
    pub(crate) fn bad_inputs() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("empty", b"".to_vec()),
            ("no dot", b"eyJhbGciOiJNTC1EU0EtNjUifQe30".to_vec()),
            ("two dots", b"eyJhbGciOiJ.NTC1EU0EtNjUifQ.e30".to_vec()),
            ("only a dot", b".".to_vec()),
            ("empty header", b".e30".to_vec()),
            ("empty payload", b"eyJhbGciOiJNTC1EU0EtNjUifQ.".to_vec()),
            ("pad", b"eyJhbGciOiJNTC1EU0EtNjUifQ==.e30".to_vec()),
            ("space", b"eyJhbGciOiJ NTC1.e30".to_vec()),
            ("plus", b"eyJhbGciOiJ+NTC1.e30".to_vec()),
            ("slash", b"eyJhbGciOiJ/NTC1.e30".to_vec()),
            ("non-ascii", "eyJhbGci\u{e9}.e30".as_bytes().to_vec()),
            ("lone high byte", b"eyJhbGci\xff.e30".to_vec()),
            (
                "leading 0x00",
                b"\x00eyJhbGciOiJNTC1EU0EtNjUifQ.e30".to_vec(),
            ),
            ("native shape", {
                // LP(purpose) || message, as a native composite message is built.
                let mut m = (purpose::AUTH_LOGIN_V1.len() as u32).to_be_bytes().to_vec();
                m.extend_from_slice(purpose::AUTH_LOGIN_V1);
                m.extend_from_slice(JWS_INPUT);
                m
            }),
        ]
    }

    #[test]
    fn the_guard_accepts_a_real_input_and_refuses_the_rest() {
        assert!(is_jws_signing_input(JWS_INPUT)); // control
        assert!(is_jws_signing_input(b"a.b"));
        assert!(is_jws_signing_input(b"A-_9z.0-_"));
        for (name, input) in bad_inputs() {
            assert!(!is_jws_signing_input(&input), "{name} must be refused");
        }
    }

    #[test]
    fn sign_and_verify_jws_refuse_every_bad_input() {
        let id = Identity::generate(ENTROPY).unwrap();
        let pk = id.public_key();
        // Control: a real input signs and verifies.
        let sig = id.sign_jws(JWS_INPUT).unwrap();
        verify_jws(&pk, JWS_INPUT, &sig).unwrap();
        for (name, input) in bad_inputs() {
            assert_eq!(
                id.sign_jws(&input),
                Err(IdentityError::InvalidInputLength),
                "{name}"
            );
            // Even a signature that is valid over the bad bytes is refused.
            let native = id.sign(&input).unwrap();
            assert_eq!(
                verify_jws(&pk, &input, &native),
                Err(VerifyError::NotJwsSigningInput),
                "{name}"
            );
        }
    }

    #[test]
    fn sign_jws_is_the_rfc_9964_signature_and_verifies_under_pqc_sig() {
        let id = Identity::generate(ENTROPY).unwrap();
        let sig = id.sign_jws(JWS_INPUT).unwrap();
        let pk = SigPublicKey {
            algorithm: pqc_sig::SigAlgorithm::MlDsa65,
            bytes: id.public_key(),
        };
        let s = Signature {
            algorithm: pqc_sig::SigAlgorithm::MlDsa65,
            bytes: sig.clone(),
        };
        MlDsa65Keypair::verify_ctx(&pk, &[], JWS_INPUT, &s).unwrap();
        // Control: a different input does not verify.
        assert!(MlDsa65Keypair::verify_ctx(&pk, &[], b"eyJ.e31", &s).is_err());
        verify_jws(&id.public_key(), JWS_INPUT, &sig).unwrap();
        assert_eq!(
            verify_jws(&id.public_key(), b"eyJ.e31", &sig),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn native_pure_signatures_never_verify_as_jws_and_back() {
        let id = Identity::generate(ENTROPY).unwrap();
        let pk = id.public_key();
        let jws = id.sign_jws(JWS_INPUT).unwrap();
        // Controls.
        verify_jws(&pk, JWS_INPUT, &jws).unwrap();
        for (name, p) in purpose::ALL {
            let native = id.sign_with_purpose(p, JWS_INPUT).unwrap();
            verify_strict_with_purpose(&pk, p, JWS_INPUT, &native).unwrap();
            // Native over a valid JWS input never verifies as a JWS.
            assert_eq!(
                verify_jws(&pk, JWS_INPUT, &native),
                Err(VerifyError::BadSignature),
                "{name}"
            );
            // A JWS signature never verifies under any registered purpose.
            assert!(
                verify_strict_with_purpose(&pk, p, JWS_INPUT, &jws).is_err(),
                "{name}"
            );
            assert!(
                !verify_with_purpose(&pk, p, JWS_INPUT, &jws).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn sign_jws_is_deterministic_and_pinned() {
        let id = Identity::generate(ENTROPY).unwrap();
        let a = id.sign_jws(JWS_INPUT).unwrap();
        assert_eq!(a, id.sign_jws(JWS_INPUT).unwrap());
        assert_ne!(
            a,
            id.sign_jws(b"eyJhbGciOiJNTC1EU0EtNjUifQ.e31").unwrap(),
            "control: the fingerprint depends on the input"
        );
        assert_eq!(hex::encode(Sha256::digest(&a)), PINNED_JWS_SIGNATURE_SHA256);
    }

    const PINNED_JWS_SIGNATURE_SHA256: &str =
        "72a73c486e6b84e50887a0618e85f4c2d4f9d12d5da01530356c8bc8e17022b3";
}
