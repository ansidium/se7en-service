# Security

## Report a potential vulnerability

Use [GitHub private vulnerability reporting](https://github.com/ansidium/se7en-service/security/advisories/new)
or email **info@se7en.ws** with the subject `SE7EN Service security report`.
Please keep exploit details out of public issues while a report is being assessed.

Include the source commit or binary version and SHA-256, Windows version,
required privileges, reproduction steps, and the expected and observed result.
Remove personal data and credentials from any supporting logs.

We assess reports against the latest source on the default branch. If the
report concerns a distributed binary, include its hash so it can be matched
to the appropriate release.

## Review entry points

| Boundary | Implementation |
| --- | --- |
| Strict IPC parsing and request limits | `crates/se7en-service-protocol/src/lib.rs` |
| Canonical encoding, limits and signature domains | `crates/se7en-service-core/src/lib.rs` |
| Caller identity, authorization and named pipe | `src/windows.rs`, `src/windows_pipe.rs` |
| Launcher update without the service (user token) | `src/windows/direct_update.rs` |
| Signed keyrings, file sets and registry sets | `crates/se7en-service-trust/src/lib.rs`, `crates/se7en-service-file-set/src/lib.rs`, `crates/se7en-service-registry-set/src/lib.rs` |
| Registered paths and registry scopes | `crates/se7en-service-transaction/src/roots.rs`, `crates/se7en-service-registry-set/src/registry_scopes.rs` |
| Transactions and recovery | `crates/se7en-service-transaction/src/lib.rs` |
| Protected data directory and system folder lookup | `src/windows_data_directory.rs` |
| Service installation, upgrade and removal | `src/service_upgrade.rs`, `src/windows_upgrade.rs`, `installer/SE7ENService.iss` |
| Manager commands and launcher restart | `src/bin/client.rs` |

Automated tests cover these contracts using temporary files and synthetic
identities. The test signing keys are fixtures, distinct from the production
trust anchor. Passing tests are evidence for the tested cases, not a security
certification or antivirus verdict.
