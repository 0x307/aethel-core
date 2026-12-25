//! Fixed fixtures and input helpers shared by the fuzz targets and the seed
//! generator. Everything here is deterministic: constant seeds, no OS RNG.

use std::sync::OnceLock;

use aethel_core::signing::{purpose, Identity};

/// Entropy for the one identity every target uses.
pub const IDENTITY_ENTROPY: [u8; 32] = [0xA7; 32];

/// The context the fixed projection and proof were made for. 28 bytes, no
/// trailing zero byte, so it is not equal under `pad_tau` to anything shorter.
pub const PLP_CONTEXT: &[u8] = b"fuzz/verify-wrong-context/v1";

/// Message signed under each purpose.
pub const SIGNED_MESSAGE: &[u8] = b"aethel-core fuzz fixture message";

/// A well-formed JWS signing input (base64url header, dot, base64url payload).
pub const JWS_INPUT: &[u8] = b"eyJhbGciOiJNTC1EU0EtNjUifQ.eyJzdWIiOiJmdXp6In0";

pub fn identity() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| Identity::generate(&IDENTITY_ENTROPY).expect("fixed identity"))
}

/// An `aethel-plp-1` projection and proof for [`PLP_CONTEXT`].
pub struct PlpFixture {
    pub projection: Vec<u8>,
    pub proof: Vec<u8>,
}

pub fn plp() -> &'static PlpFixture {
    static F: OnceLock<PlpFixture> = OnceLock::new();
    F.get_or_init(|| {
        let id = identity();
        // Proving can reject a sample; a different fixed rho gives a fresh one.
        for attempt in 0u8..64 {
            let rho = [attempt.wrapping_add(0x31); 32];
            let Ok(proj) = id.project_at_context(PLP_CONTEXT, &rho) else {
                continue;
            };
            let Ok(proof) = id.prove(PLP_CONTEXT, &rho) else {
                continue;
            };
            let projection = aethel_core::wire::encode_projection(&proj);
            let proof = aethel_core::wire::encode_proof(&proof);
            assert_eq!(
                aethel_core::wire::verify_projection(&projection, &proof, PLP_CONTEXT),
                Ok(true),
                "the fixed projection and proof must verify under their own context"
            );
            return PlpFixture { projection, proof };
        }
        panic!("no fixed rho produced a proof");
    })
}

/// A public key and one signature per registered purpose (plus one under the
/// empty context) over [`SIGNED_MESSAGE`].
pub struct SigFixture {
    pub public_key: Vec<u8>,
    /// `(purpose bytes, signature)`. The last entry has an empty purpose.
    pub signed: Vec<(Vec<u8>, Vec<u8>)>,
}

pub fn sigs() -> &'static SigFixture {
    static F: OnceLock<SigFixture> = OnceLock::new();
    F.get_or_init(|| {
        let id = identity();
        let mut signed = Vec::new();
        for (_, bytes) in purpose::ALL {
            let sig = id.sign_with_purpose(bytes, SIGNED_MESSAGE).expect("sign");
            signed.push((bytes.to_vec(), sig));
        }
        let sig = id.sign_with_purpose(&[], SIGNED_MESSAGE).expect("sign");
        signed.push((Vec::new(), sig));
        SigFixture {
            public_key: id.public_key(),
            signed,
        }
    })
}

pub struct JwsFixture {
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

pub fn jws() -> &'static JwsFixture {
    static F: OnceLock<JwsFixture> = OnceLock::new();
    F.get_or_init(|| {
        let id = identity();
        JwsFixture {
            public_key: id.public_key(),
            signature: id.sign_jws(JWS_INPUT).expect("sign_jws"),
        }
    })
}

/// Read one chunk: a little-endian `u16` length, then that many bytes (clamped
/// to what is left). Advances `data` past the chunk.
pub fn take_chunk<'a>(data: &mut &'a [u8]) -> &'a [u8] {
    if data.len() < 2 {
        let all = *data;
        *data = &[];
        return all;
    }
    let want = u16::from_le_bytes([data[0], data[1]]) as usize;
    let rest = &data[2..];
    let n = want.min(rest.len());
    let (chunk, tail) = rest.split_at(n);
    *data = tail;
    chunk
}

/// Write one chunk in the format [`take_chunk`] reads.
pub fn put_chunk(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Apply byte edits to a copy of `base`. Each edit is three bytes: a
/// little-endian `u16` position (taken modulo the length) and an XOR mask.
pub fn apply_edits(base: &[u8], edits: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    if out.is_empty() {
        return out;
    }
    for e in edits.chunks_exact(3) {
        let pos = u16::from_le_bytes([e[0], e[1]]) as usize % out.len();
        out[pos] ^= e[2];
    }
    out
}
