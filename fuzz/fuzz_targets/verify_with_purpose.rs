#![no_main]
//! `verify_with_purpose` on arbitrary input, and purpose separation against a
//! fixed valid signature. Input is `mode(1) ‖ rest`:
//!
//! * mode 0: `rest` is `pk ‖ purpose ‖ message ‖ signature`, each as
//!   `len(2) ‖ bytes`. Anything goes; it must not panic, and with the fixed
//!   public key it may return `Ok(true)` only for a (purpose, message,
//!   signature) triple the fixture signed.
//! * mode 1: `rest[0]` picks one of the fixed signatures, the remainder is the
//!   purpose to check it against. It must verify under its own purpose and
//!   under no other.
//! * mode 2: `rest[0]` picks a fixed purpose, then `message ‖ signature` as
//!   chunks. It may verify only for the fixture's own message and signature.
//!
//! A purpose over 255 bytes must be an error.

use aethel_core::signing::verify_with_purpose;
use aethel_core::IdentityError;
use aethel_core_fuzz::{sigs, take_chunk, SIGNED_MESSAGE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let fx = sigs();

    match mode % 3 {
        0 => {
            let mut r = rest;
            let pk = take_chunk(&mut r);
            let purpose = take_chunk(&mut r);
            let message = take_chunk(&mut r);
            let signature = take_chunk(&mut r);
            let verdict = verify_with_purpose(pk, purpose, message, signature);
            if purpose.len() > 255 {
                assert_eq!(verdict, Err(IdentityError::InvalidInputLength));
            }
            if verdict == Ok(true) {
                assert_eq!(pk, fx.public_key.as_slice(), "verified under a key nobody signed with");
                assert!(
                    message == SIGNED_MESSAGE
                        && fx.signed.iter().any(|(p, s)| p == purpose && s == signature),
                    "verified a signature nobody made"
                );
            }
        }
        1 => {
            let Some((&pick, purpose)) = rest.split_first() else {
                return;
            };
            let (own, signature) = &fx.signed[pick as usize % fx.signed.len()];
            let verdict = verify_with_purpose(&fx.public_key, purpose, SIGNED_MESSAGE, signature);
            if purpose.len() > 255 {
                assert_eq!(verdict, Err(IdentityError::InvalidInputLength));
            } else if purpose == own.as_slice() {
                assert_eq!(verdict, Ok(true), "a signature does not verify under its own purpose");
            } else {
                assert_eq!(verdict, Ok(false), "a signature verified under another purpose");
            }
        }
        _ => {
            let Some((&pick, rest)) = rest.split_first() else {
                return;
            };
            let (own, own_sig) = &fx.signed[pick as usize % fx.signed.len()];
            let mut r = rest;
            let message = take_chunk(&mut r);
            let signature = take_chunk(&mut r);
            let verdict = verify_with_purpose(&fx.public_key, own, message, signature);
            if verdict == Ok(true) {
                assert!(
                    message == SIGNED_MESSAGE && signature == own_sig.as_slice(),
                    "verified a message or signature nobody made"
                );
            }
        }
    }
});
