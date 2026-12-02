---
title: "Purpose Bytes — Domain-Separated Signing Contexts (A-1 / X-2)"
version: "0.1.0"
date: "2026-09-10"
project: "aethel-core"
---

# Purpose Bytes

> Gap this closes (SAGP-PG-001 X-2, verbatim): "Three ways to hold a secret (pqc-sig
> keypair, aethel MasterIdentity, vault ServerKey) — Integrators pick wrong; SAGP already
> has this pain with witan/erand — Document purpose bytes. Vault and fabric consume
> aethel-core. pqc-sig is the algorithm crate underneath signing."

## Which type do I hold?

| Role | Type | Notes |
|---|---|---|
| **Agent** | one [`signing::Identity`](../src/signing.rs) | Sealed at rest with `export_sealed`/`import_sealed`. Holds an ML-DSA-65 keypair and a PLP master seed, derived together from one entropy input. This is the type an agent creates once and keeps. |
| **Verifier** | nothing — bytes only | A verifier holds a public key and calls [`verify`](../src/signing.rs)/[`verify_with_purpose`](../src/signing.rs)/[`wire::verify_projection`](../src/wire.rs). No secret of any kind. |
| **Internal derivation** | [`plp::MasterIdentity`](../src/plp.rs) | Derived from `Identity`'s seed on demand (`Identity::project_at_context`/`prove` do this internally). Prefer `Identity`; do not construct a bare `MasterIdentity` in application code unless you are inside `aethel-core` itself or its component adapter. |
| **aethel-vault** (separate crate) | a settlement signer key, and — in `fhe-state` mode only — a TFHE `ClientKey`/`ServerKey` | Neither leaves the agent. See `aethel-vault`'s own README for its custody rule. |

`pqc-sig` is the algorithm crate underneath `signing::Identity::sign`/`sign_with_purpose`; nothing
in this crate or its consumers should depend on `pqc-sig` directly for signing an application
message — go through `Identity`.

## Purpose separation: the mechanism

[`signing::Identity::sign_with_purpose`](../src/signing.rs) and
[`signing::verify_with_purpose`](../src/signing.rs) use FIPS 204's native context
mechanism — `pqc_sig::MlDsa65Keypair::sign_ctx_deterministic`/`verify_ctx` — rather than a
crate-defined prefix construction. `pqc-sig` exposes this directly (since 0.4), so a signature
made under one context provably does not verify under another (the underlying `ml-dsa`
crate enforces the context string as part of the signed message structure per FIPS 204
§5.2). An empty context (`&[]`) is byte-identical to plain `sign`/`verify`; a non-empty
context is not interchangeable with any other context, empty or not.

**The rule: a key must never sign under a purpose other than the one it was invoked for.**
An identity that signs attach challenges must not be asked to sign settlement receipts
under the same purpose bytes, and a caller must not reuse one purpose's signature as
though it were another's. This is what makes cross-purpose replay structurally impossible
rather than a convention callers must remember.

## Reading the registry from the component

The registry below is also exported by the component, so a binding that is not written in
Rust, or that must not link aethel-core, reads it instead of copying it. The WIT function
`registered-purposes` returns each purpose's `name` and `bytes` in declaration order (native
side: `signing::purpose::ALL`). The constants and that list come from one declaration, and a
test in `tests/component_execution.rs` compares the component's list against the native one,
so the function is the authoritative form of this table.

## The registry

Defined as constants in [`signing::purpose`](../src/signing.rs), pinned by a unit test
(`the_registry_is_pinned`) that asserts every constant is non-empty and pairwise distinct
from every other — a rename or a collision is a visible, reviewed diff, not a silent drift.

| Constant | Bytes | Who signs under it | For |
|---|---|---|---|
| `PLP_PRESENT_V1` | `aethel-core/plp-present/v1` | The agent's `Identity` | Presenting a PLP projection + proof + attach signature to a verifier (A-1's "present to a verifier" flow). |
| `CREDENTIAL_V1` | `aethel-core/credential/v1` | The credential holder's `Identity` | Signing over an issued or presented credential (`credential` module). |
| `SAAP_V1` | `aethel-core/saap/v1` | The identity presenting a SAAP disclosure | Signing adjacent to a SAAP selective-disclosure presentation. |
| `VAULT_SPEND_INTENT_V1` | `aethel-vault/spend-intent/v1` | aethel-vault's settlement/identity signer | A signed spend intent / pre-authorization (V-1). Reserved here so aethel-vault imports rather than redefines. |
| `VAULT_SETTLEMENT_RECEIPT_V1` | `aethel-vault/settlement-receipt/v1` | aethel-vault's identity signer | A signed settlement receipt (V-5). |
| `VAULT_WALLET_BIND_V1` | `aethel-vault/wallet-bind/v1` | The agent's `Identity` | Binding a spend-rail (`did:pkh:eip155`) address to an aethel identity — see [`IDENTITY-AND-SPEND-BINDING.md`](./IDENTITY-AND-SPEND-BINDING.md) if present, or A-2 in the gap-remediation plan. |
| `VAULT_HITL_APPROVAL_V1` | `aethel-vault/hitl-approval/v1` | The principal's `Identity` | A human-in-the-loop approval signature (V-4's `hitl_above` gate). |
| `AUTH_LOGIN_V1` | `aethel-auth/login/v1` | The holder's `Identity` | A response to a login challenge. The signed message binds the challenge's audience, so a signature made for one relying party does not authenticate at another. |
| `AUTH_STEP_UP_V1` | `aethel-auth/step-up/v1` | The holder's `Identity` | Re-proving control for a sensitive action. Covers a fresh challenge *and* an action digest, so a step-up for one action cannot be replayed for another. |
| `AUTH_ENROL_V1` | `aethel-auth/enrol/v1` | The holder's `Identity` | Proof of possession at registration, bound to an invite. Separate from login because login proves control of a key the directory already knows, and enrolment is how it comes to know it. |
| `AUTH_SUCCESSION_V1` | `aethel-auth/succession/v1` | The **old** `Identity` | Naming a successor key. **Service identities only**: the record is a permanent public link between two identities, so it forfeits unlinkability by design. Never for a person. |
| `AUTH_REVOCATION_V1` | `aethel-auth/revocation/v1` | The `Identity`, or an authority | Self-revocation or authority revocation. The statement only; enforcement is the relying party's own directory. |
| `AUTH_DELEGATION_V1` | `aethel-auth/delegation/v1` | The principal's `Identity` | Granting a delegate scoped, time-bounded authority to act. The generalisation of the vault's spend-policy gate beyond money. |
| `AGENT_RECEIPT_V1` | `aethel-core/agent-receipt/v1` | The agent's `Identity` | A receipt for an action the agent took. Binds the signature to being a receipt; the statement layout is the application's. Not a settlement receipt. See [Agent receipts](#agent-receipts). |
| `OWNER_STORE_V1` | `aethel-owner/store/v1` | The owner's store signing key | A store copy, signed over its `scheme_ver ‖ store_ver ‖ body`. See [Owner store and recovery index](#owner-store-and-recovery-index). |
| `OWNER_RECOVERY_INDEX_V1` | `aethel-owner/recovery-index/v1` | The owner's store signing key | An on-chain recovery index copy, signed over the same layout. A separate purpose, so a store signature never passes as an index signature. See [Owner store and recovery index](#owner-store-and-recovery-index). |

### Agent receipts

`AGENT_RECEIPT_V1` is for an agent saying what it did. A receipt signed with plain `sign`
uses the empty context, so the same signature could be presented as any other statement the
agent signs that way. Signing under this purpose binds it to being a receipt: it verifies
under `AGENT_RECEIPT_V1` and under no other purpose, nor the empty context.

What it covers:

- That the signer meant the message as a receipt for an action.

What it leaves to the application:

- **The statement layout.** A receipt usually says what was done, for whom, and when, and
  should name the relying party it is for, so it cannot be shown to a different one as if it
  were theirs. The registry does not fix these fields or their encoding.
- **Correlation.** The signature verifies under the agent's public key, so every verifier
  holding receipts from one key can link them. That is the same as any other `sign` output.
  An agent that must stay unlinkable across relying parties needs a separate identity per
  relying party, or a PLP presentation instead of a signed receipt.

What it is not:

- **Not a settlement receipt.** `VAULT_SETTLEMENT_RECEIPT_V1` is aethel-vault's settlement
  signer's and records a settled payment. A receipt for a general action is a different
  statement, so it has its own purpose. Never sign one under the other's bytes.
- **Not an authorisation.** A receipt records what already happened. Granting authority to
  act is `AUTH_DELEGATION_V1`.

It is registered under `aethel-core` because no other crate owns agent receipts: any crate
that signs with an `Identity` can use it.

### Owner store and recovery index

`OWNER_STORE_V1` and `OWNER_RECOVERY_INDEX_V1` are for the owner's recovery data: the store
copy an owner keeps, and the recovery index copy published on chain. Both are signed by the
owner's store signing key over `scheme_ver ‖ store_ver ‖ body`. The two copies share a key
and a layout, so without separate purposes a signature on one would verify as a signature on
the other. Each purpose binds the signature to being that copy: a store signature verifies
under `OWNER_STORE_V1` and under no other purpose, nor the empty context, and the same holds
for `OWNER_RECOVERY_INDEX_V1`.

What it covers:

- That the store signing key meant the bytes as a store copy, or as a recovery index copy.

What it leaves to the application:

- **The layout inside `body`**, and what `scheme_ver` and `store_ver` mean. The registry
  fixes only which bytes are signed and under which purpose.
- **Freshness.** A signature does not say a copy is current. Rollback to an older, validly
  signed copy is for the caller to check against `store_ver`.

What it is not:

- **Not an agent's signature.** The signer is the owner's store signing key, not an agent's
  `Identity` acting on its own behalf.

It is registered under `aethel-owner`, the owner-keys design's own namespace, and defined in
aethel-core for the same reason as the `VAULT_*` constants: one registry.

### Why these are defined in aethel-core, not aethel-vault

Defining the `VAULT_*` constants here rather than letting `aethel-vault` define its own
means there is exactly one registry to keep in sync rather than two copies that can drift
apart. `aethel-vault` imports these:

```rust
use aethel_core::signing::purpose::{
    VAULT_SPEND_INTENT_V1,
    VAULT_SETTLEMENT_RECEIPT_V1,
    VAULT_WALLET_BIND_V1,
    VAULT_HITL_APPROVAL_V1,
};
```

### The naming convention

Purpose bytes are **`<crate>/<thing>/v<n>`**: the crate that owns the operation, the
operation, and a version. `aethel-core/plp-present/v1`, `aethel-vault/spend-intent/v1`.

The first segment names the *crate* whose code signs or verifies under it, not the product
the crate is deployed in. A crate is a stable thing with one registry entry; a product name
is a decision that can change without any code changing. Scoping by crate means a rename at
the product level never invalidates a signature, and it keeps the first segment matching the
`use` path a reader is already looking at.

A consumer crate outside this repository follows the same rule and registers here, the way
`aethel-vault` does. See the section above for why the registry is central.

> **Superseded alternative.** An earlier convention proposed product-scoped strings
> (`8gentz-agent-v1`, `8gentz-fabric-v1`) applied by prefixing the message before signing,
> rather than as FIPS 204 context bytes. It was written when `pqc-sig` 0.3.0 had no
> context-taking API and manual prefixing was the only thing available. `pqc-sig` 0.4
> exposes `sign_ctx_deterministic`/`verify_ctx`, which is what `sign_with_purpose` is built
> on, so the workaround is no longer necessary and the prefix form should not be used in new
> code. Prefixing is also the weaker construction: a prefix is part of the message, so a
> caller can omit it or get the delimiter wrong and the signature still verifies, whereas a
> context is a separate argument the signature scheme itself binds, and a signature made
> under one context provably does not verify under another.

### Adding a new purpose

1. Add the constant to [`signing::purpose`](../src/signing.rs), named
   `<crate>/<thing>/v<n>` per the convention above.
2. Add a row to the table above.
3. The pinning test (`the_registry_is_pinned`) will fail until the new constant is added
   to its list — that is deliberate, so a new purpose is always a reviewed, visible change.
4. Never reuse an existing purpose's bytes for a new meaning. If a purpose's meaning must
   change, mint `v2` and keep `v1` reserved (do not repurpose it).

## Composite signatures (feature `composite`)

With the non-default `composite` feature, an `Identity` also signs as `ML-DSA-65-ES256`
(`draft-ietf-jose-pq-composite-sigs-07` over RFC 10073, through pqc-sig's `jose-composite`):
the identity's own ML-DSA-65 key plus a P-256 key the caller holds. The calls are
`Identity::composite_public_key`, `Identity::sign_composite_with_purpose` and
`signing::verify_composite_with_purpose`. The ML-DSA half of the composite public key is
byte-for-byte `Identity::public_key()`, and the ML-DSA seed is read inside aethel-core and never
exposed.

The purpose cannot ride in the ML-DSA context the way it does above: the draft requires the
composite's own context to stay empty, and RFC 10073 fixes the ML-DSA context to the composite
label. So the purpose is bound into the message:

```text
M         = LP(purpose) || message         LP(x) = len(x) as u32 big-endian || x
signature = ML-DSA-65-ES256.Sign(M)        (pqc-sig CompositeKeypair::sign)
```

The length prefix is the same as aethel-auth's `push_len_prefixed`, so `(purpose, message)`
splits one way only. An empty purpose is refused (`IdentityError::InvalidInputLength` on sign,
`VerifyError::EmptyPurpose` on verify), and so is one over `MAX_CONTEXT_LEN` (below). A
composite signature and a pure `sign_with_purpose` signature are different lengths and
constructions, and neither verifies as the other.

Every composite signature is low-S, and `verify_composite_with_purpose` uses pqc-sig's
`verify_strict`, which refuses high-S, so a signature has one accepted encoding. Hash a
signature to make an identifier only if it passed that verifier. The rule above still holds: a
key must never sign under a purpose other than the one it was invoked for.

## JWS signatures

These are for JOSE only: they let an identity sign a JWS (RFC 9964 for `ML-DSA-65`,
`draft-ietf-jose-pq-composite-sigs-07` for `ML-DSA-65-ES256`) that a standard verifier
accepts, such as the SD-JWTs in Aethel JOSE profile v0. The calls are `Identity::sign_jws` and
`signing::verify_jws` (always available), and `Identity::sign_composite_jws` and
`signing::verify_composite_jws` (feature `composite`).

Each signs exactly the JWS signing input, `BASE64URL(header) || '.' || BASE64URL(payload)`,
with an empty ML-DSA context (and, for the composite, an empty composite context and no
purpose prefix). There is no purpose. Statement types are told apart by the protected header's
`typ`, which the signature covers, so **a caller must check `typ` exactly** after verifying,
the same as it would check a purpose.

**The guard.** All four functions refuse any input that is not shaped like a JWS signing input:
non-empty, every byte in the base64url alphabet (`A-Z a-z 0-9 - _`) except exactly one `.`, and
neither side of the `.` empty. Sign returns `IdentityError::InvalidInputLength`; verify returns
`VerifyError::NotJwsSigningInput`, before any key is parsed. The guard is what keeps a JWS
signature from ever being a native statement signature, and the reverse:

- a native composite message is `LP(purpose) || message`, and `LP` starts with a `0x00` byte
  (the purpose is at most 255 bytes, so its `u32` length has a zero high byte), which is not in
  the alphabet;
- a native pure signature uses a non-empty ML-DSA context, and a JWS uses the empty one, so the
  signatures do not verify as each other even over the same bytes.

So a signature from `sign_with_purpose` or `sign_composite_with_purpose` never verifies as a
JWS, and a JWS signature never verifies under a registered purpose. The tests cover both
directions for both algorithms. `Identity::sign` also signs with the empty context, so it
produces the same bytes as `sign_jws` for a JWS-shaped input; use `sign_jws`, which refuses
anything else.

Both signers are deterministic, and every composite JWS signature is low-S.
`verify_composite_jws` uses pqc-sig's `verify_strict` and refuses a high-S signature, so each
JWS has one accepted encoding; `verify_jws` is likewise strict (it returns an `Err` for every
refusal).

## Bound: `MAX_CONTEXT_LEN`

`pqc_sig::MAX_CONTEXT_LEN` is 255 bytes. `Identity::sign_with_purpose` and
`verify_with_purpose` enforce this for any caller-supplied purpose (returning
`IdentityError::InvalidInputLength` if exceeded), not just the registry constants above —
every registry entry is well under the limit.
