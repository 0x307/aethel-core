//! Writes the seed corpus under `fuzz/seeds/<target>/`, deterministically, from
//! the same fixtures the targets use. Run from the `fuzz` directory:
//! `cargo run --bin gen_seeds`.

use std::fs;
use std::path::Path;

use aethel_core_fuzz::{jws, plp, put_chunk, sigs, JWS_INPUT, PLP_CONTEXT};

fn write(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new("seeds").join(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

fn with_mode(mode: u8, rest: &[u8]) -> Vec<u8> {
    let mut v = vec![mode];
    v.extend_from_slice(rest);
    v
}

fn main() {
    let px = plp();

    // wire_decode
    write("wire_decode", "projection-envelope", &px.projection);
    write("wire_decode", "proof-envelope", &px.proof);
    write("wire_decode", "projection-body", &px.projection[10..]);
    write("wire_decode", "proof-body", &px.proof[10..]);
    write("wire_decode", "header-only", &px.projection[..10]);
    let mut pair = Vec::new();
    put_chunk(&mut pair, &px.projection);
    put_chunk(&mut pair, &px.proof);
    pair.extend_from_slice(PLP_CONTEXT);
    write("wire_decode", "verify-pair", &pair);
    let mut bad = px.projection.clone();
    bad[4] = 2;
    write("wire_decode", "bad-version", &bad);

    // verify_wrong_context
    write("verify_wrong_context", "own-context", &with_mode(0, PLP_CONTEXT));
    write("verify_wrong_context", "other-context", &with_mode(0, b"another-context"));
    write("verify_wrong_context", "empty-context", &with_mode(0, b""));
    write("verify_wrong_context", "proof-edit", &with_mode(1, &[0x10, 0x00, 0x01]));
    write("verify_wrong_context", "projection-edit", &with_mode(2, &[0x50, 0x00, 0x80]));

    // verify_with_purpose
    let sg = sigs();
    let (p0, s0) = &sg.signed[0];
    let mut m0 = Vec::new();
    put_chunk(&mut m0, &sg.public_key);
    put_chunk(&mut m0, p0);
    put_chunk(&mut m0, aethel_core_fuzz::SIGNED_MESSAGE);
    put_chunk(&mut m0, s0);
    write("verify_with_purpose", "valid-tuple", &with_mode(0, &m0));
    write("verify_with_purpose", "own-purpose", &with_mode(1, &[[0u8].as_slice(), p0].concat()));
    write("verify_with_purpose", "other-purpose", &with_mode(1, &[[0u8].as_slice(), &sg.signed[1].0].concat()));
    write("verify_with_purpose", "empty-purpose", &with_mode(1, &[0u8]));
    write("verify_with_purpose", "long-purpose", &with_mode(1, &[vec![0u8], vec![b'x'; 300]].concat()));
    let mut m2 = vec![1u8];
    put_chunk(&mut m2, aethel_core_fuzz::SIGNED_MESSAGE);
    put_chunk(&mut m2, &sg.signed[1].1);
    write("verify_with_purpose", "message-signature", &with_mode(2, &m2));

    // verify_jws
    let jx = jws();
    let mut j0 = Vec::new();
    put_chunk(&mut j0, &jx.public_key);
    put_chunk(&mut j0, JWS_INPUT);
    put_chunk(&mut j0, &jx.signature);
    write("verify_jws", "valid-tuple", &with_mode(0, &j0));
    write("verify_jws", "valid-input", &with_mode(1, JWS_INPUT));
    write("verify_jws", "other-input", &with_mode(1, b"aGVhZGVy.cGF5bG9hZA"));
    write("verify_jws", "not-jws-shape", &with_mode(1, b"no-dot-here"));
    let mut j2 = Vec::new();
    put_chunk(&mut j2, JWS_INPUT);
    j2.extend_from_slice(&[0x20, 0x00, 0x01]);
    write("verify_jws", "signature-edit", &with_mode(2, &j2));
}
