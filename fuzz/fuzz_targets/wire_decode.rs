#![no_main]
//! `aethel-plp-1` decoders on arbitrary bytes: never a panic.
//!
//! The format is canonical (fixed-width fields, little-endian, every
//! coefficient range-checked, exact lengths, the matrix derived rather than
//! carried), so a successful decode must re-encode to the same bytes. That is
//! asserted for the envelopes and for the raw bodies.
//!
//! The input is also read as `len(2) ‖ projection ‖ len(2) ‖ proof ‖ context`
//! and handed to `verify_projection`, which must not panic either.

use aethel_core::plp::{EphemeralProjection, ZkIdentityProof};
use aethel_core::wire::{decode_proof, decode_projection, encode_proof, encode_projection, verify_projection};
use aethel_core_fuzz::take_chunk;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = decode_projection(data) {
        assert_eq!(encode_projection(&p), data, "projection envelope is not canonical");
    }
    if let Ok(p) = decode_proof(data) {
        assert_eq!(encode_proof(&p), data, "proof envelope is not canonical");
    }
    if let Ok(p) = EphemeralProjection::from_bytes(data) {
        assert_eq!(p.to_bytes(), data, "projection body is not canonical");
    }
    if let Ok(p) = ZkIdentityProof::from_bytes(data) {
        assert_eq!(p.to_bytes(), data, "proof body is not canonical");
    }

    let mut rest = data;
    let projection = take_chunk(&mut rest);
    let proof = take_chunk(&mut rest);
    let _ = verify_projection(projection, proof, rest);
});
