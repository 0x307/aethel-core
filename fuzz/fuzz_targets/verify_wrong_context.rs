#![no_main]
//! K3: a valid projection and proof for one context must verify under that
//! context and no other, and must stop verifying once any byte changes.
//!
//! The fixture is built once from a constant seed. Input is `mode(1) ‖ rest`:
//!
//! * mode 0: `rest` is the context handed to `verify_projection`.
//! * mode 1: `rest` is a list of `(pos u16, xor u8)` edits applied to the proof.
//! * mode 2: the same, applied to the projection.
//!
//! `verify_projection` must never panic, and may return `Ok(true)` only when
//! the bytes are unchanged and the context is the original one. The context
//! comparison is the documented one: `pad_tau` truncates to 32 bytes and
//! right-pads with zeros (docs/WIRE-FORMAT.md), so contexts that agree after
//! `pad_tau` are the same context to the verifier. That equivalence is
//! reported as a finding, not treated as a crash here.

use aethel_core::plp::pad_tau;
use aethel_core::wire::verify_projection;
use aethel_core_fuzz::{apply_edits, plp, PLP_CONTEXT};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let fx = plp();

    let (projection, proof, context): (Vec<u8>, Vec<u8>, &[u8]) = match mode % 3 {
        0 => (fx.projection.clone(), fx.proof.clone(), rest),
        1 => (fx.projection.clone(), apply_edits(&fx.proof, rest), PLP_CONTEXT),
        _ => (apply_edits(&fx.projection, rest), fx.proof.clone(), PLP_CONTEXT),
    };

    let verdict = verify_projection(&projection, &proof, context);

    if verdict == Ok(true) {
        assert_eq!(projection, fx.projection, "accepted a changed projection");
        assert_eq!(proof, fx.proof, "accepted a changed proof");
        assert_eq!(
            pad_tau(context),
            pad_tau(PLP_CONTEXT),
            "accepted under a different context"
        );
    }
    if projection == fx.projection && proof == fx.proof && pad_tau(context) == pad_tau(PLP_CONTEXT) {
        assert_eq!(verdict, Ok(true), "rejected the original pair under its own context");
    }
});
