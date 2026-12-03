#![no_main]
//! `verify_jws` on arbitrary compact JWS text. Input is `mode(1) ‖ rest`:
//!
//! * mode 0: `rest` is `pk ‖ signing_input ‖ signature`, each as
//!   `len(2) ‖ bytes`, all fuzzer-chosen. It must not panic and may succeed
//!   only for the one fixed (key, input, signature).
//! * mode 1: the fixed key and signature, `rest` is the signing input. It
//!   must succeed for the fixed input and no other.
//! * mode 2: the fixed key, `rest` is `signing_input ‖ edits`, where the
//!   edits are `(pos u16, xor u8)` applied to the fixed signature.

use aethel_core::signing::verify_jws;
use aethel_core_fuzz::{apply_edits, jws, take_chunk, JWS_INPUT};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let fx = jws();

    match mode % 3 {
        0 => {
            let mut r = rest;
            let pk = take_chunk(&mut r);
            let input = take_chunk(&mut r);
            let sig = take_chunk(&mut r);
            if verify_jws(pk, input, sig).is_ok() {
                assert!(
                    pk == fx.public_key.as_slice() && input == JWS_INPUT && sig == fx.signature.as_slice(),
                    "verified a JWS nobody signed"
                );
            }
        }
        1 => {
            let ok = verify_jws(&fx.public_key, rest, &fx.signature).is_ok();
            assert_eq!(ok, rest == JWS_INPUT, "the fixed signature verified for the wrong input");
        }
        _ => {
            let mut r = rest;
            let input = take_chunk(&mut r);
            let sig = apply_edits(&fx.signature, r);
            let ok = verify_jws(&fx.public_key, input, &sig).is_ok();
            assert_eq!(
                ok,
                input == JWS_INPUT && sig == fx.signature,
                "verify_jws disagrees with the fixture"
            );
        }
    }
});
