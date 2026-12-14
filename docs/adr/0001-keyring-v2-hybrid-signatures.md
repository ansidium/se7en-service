# ADR 0001 — Hybrid signatures for maintenance keyring v2

**Status** Proposed. Owner approval is pending.

## Context

The [v1 verifier](../../crates/se7en-service-trust/src/lib.rs) authenticates a replaceable keyring against one embedded Ed25519 public key, `OFFLINE_ROOT_PUBLIC_KEY`. The keyring has a monotonic `version` and no expiry. An older version yields `E_KEYRING_ROLLBACK`. Different bytes at the accepted version yield `E_KEYRING_CONFLICT`.

Since service 1.0.5, the signed FileSet binds each executable to its SHA-256 digest. A new launcher needs hybrid authorization while existing Delphi clients must keep working offline.

## Proposed decision

Add `7launcher-maintenance-keyring-v2` alongside v1. The document carries `kind` equal to `7launcher-maintenance-keyring`, `schema` equal to 2, a positive `version` and `targetsKeys`. Reject an envelope larger than 512 KiB, including signatures, before JSON parsing. The IPC request carries a manifest path. The message bound remains 64 KiB.

Embed a separate set of hybrid public roots and a threshold in `OFFLINE_ROOT_V2`. Take the threshold from the trusted anchor. A candidate keyring cannot choose its own quorum. The initial production policy requires two of three independent roots. Count a key ID once and only after both algorithms verify for that key. Ignore signatures from unauthorized keys.

Use the catalog `targets` public keys as release keys. Each entry binds a key ID and both public keys to explicit roles drawn from `file-set`, `registry-set` and `recipe`. Verify the key ID, the role and both signatures before accepting a document. The service never needs private signing material.

| Payload | Domain constant | Domain bytes in ASCII |
| --- | --- | --- |
| Keyring v2 | `MAINTENANCE_KEYRING_V2` | `7launcher-maintenance-keyring-v2` |
| FileSet v2 | `FILE_SET_V2` | `7launcher-file-set-v2` |
| RegistrySet v2 | `REGISTRY_SET_V2` | `7launcher-registry-set-v2` |
| Recipe v1 | `RECIPE_V1` | `7launcher-recipe-v1` |

Use the [service canonical JSON format](../../crates/se7en-service-core/src/lib.rs). Both signatures cover the domain bytes, one zero byte and the canonical payload without its signatures. Use strict Ed25519 verification and pure ML-DSA-65 with the domain bytes as its context. Reject missing or malformed halves and signatures from different key pairs.

The proposed dependency versions are `ed25519-dalek 3.0.0`, `curve25519-dalek 5.1.0` and RustCrypto `ml-dsa 0.1.3`. ML-DSA-65 uses a 1,952-byte public key and a 3,309-byte signature. Both verification paths must build and run on i686 and x86_64 Windows MSVC.

## Installation and compatibility

Keep protocol major 1. Advertise `keyring-v2` in `GetStatus` only when implemented. Negotiate each operation separately, including `file-set-v2`. Keep v1 available for Delphi. A v2 request without a v2 keyring fails with `E_KEYRING_MISSING`. Never retry a rejected v2 operation as v1.

Persist the accepted v2 version and SHA-256 digest independently from v1. Reject rollback and accept a retry only for identical bytes. A conflicting v2 installation at the same version returns `E_GENERATION_CONFLICT`. Atomically replace the keyring and its acceptance record so recovery sees one complete version.

Keep keyrings free of wall-clock expiry. The catalog client enforces freshness through its signed timestamp before initiating a new release. The service may need to recover an accepted transaction offline. Version checks prevent rollback but cannot detect a withheld newer keyring.

A certificate renewal can change the Authenticode thumbprint. The publisher signs the final executable, computes its new digest and publishes a new authorized FileSet. The service checks that digest without pinning a certificate name or thumbprint. The launcher's separate Authenticode policy still applies.

## Implementation and acceptance

Phase 3 uses synthetic roots and shared verification vectors. Check both architectures, corrupt each signature independently, change the domain and context, exercise insufficient and repeated signatures, reject unauthorized roles and test interrupted installation. Keep v1 response bytes and existing contract tests unchanged. Store the public test vectors under `tests/vectors/trust-v1/` and compare their bytes with the catalog verifier's copies.

The owner generates production keys in the Phase 6 key ceremony after storage, backup and quorum recovery have been verified. Phase 7 embeds the approved public anchor in the service. Test anchors must never authorize production builds.
