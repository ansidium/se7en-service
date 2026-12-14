# SE7EN Service

Source code for the Windows maintenance service used by 7Launcher, published
by SE7EN Solutions for inspection by users and security researchers.

The service performs authorized file and registry maintenance that requires
administrator privileges. It lets the launcher run normal tasks without
elevation. This repository contains the service, its command-line manager,
the service installer, and automated tests.

## What runs on Windows

| Component | Role |
| --- | --- |
| `Se7enService.exe` | Demand-start Windows service, registered as `SE7ENService` and displayed as `SE7EN Service`. Runs as `LocalSystem`. |
| `Se7enServiceManager.exe` | Client and lifecycle helper. Installation and removal require elevation. Its update helper can restart the validated launcher using the manager's own process token. |
| `se7en-service-setup.exe` | Installer for the shared service, with its own uninstall entry. |

The installed executable is `%ProgramFiles%\7Launcher\Service\Se7enService.exe`.
Protected state is stored under `%ProgramData%\SE7EN\Service`.

The service uses a local named pipe, `\\.\pipe\SE7ENService-v1`. Its typed
protocol supports registered installation roots, signed file sets, bounded
registry changes, and transaction status. The privileged service has no command
for executing arbitrary programs, shell commands, or scripts. Downloads,
network transports, the launcher UI, and ordinary game launches are outside
the service.

## Security design

[ADR 0001](docs/adr/0001-keyring-v2-hybrid-signatures.md) proposes hybrid
signatures for a future keyring v2. The current service implements v1.

- Windows pipe impersonation supplies the caller's identity. Root and registry
  scope registration require an elevated administrator token; jobs enforce
  their ownership and access rules.
- An embedded Ed25519 public key authenticates replaceable keyrings. Signed
  manifests bind product identifiers, generations, file sizes, and SHA-256
  digests. Rollback and conflicting-generation checks reject stale or
  inconsistent jobs.
- File operations are confined to registered roots, with checks for path
  traversal, reparse points, hard links, and changed filesystem identities.
  Registry operations use registered scopes and explicit value allowlists.
- Transactions journal their progress and support recovery. Service upgrades
  validate the local bundle, check health, and support rollback.
- Executables are trusted by those signed digests, not by their Authenticode
  signature: since 1.0.5 an unsigned launcher or service release installs like
  a signed one, and a new code-signing certificate needs no keyring change.
  Authenticode remains for Windows and antivirus reputation. The only signer
  check left compares the legacy CDN service setup with the manager, using local
  trust information without online revocation retrieval.

The implementation is in [`src/`](src/); the wire contract is in
[`se7en-service-protocol`](crates/se7en-service-protocol/src/lib.rs). See [SECURITY.md](SECURITY.md) for reporting
and review entry points.

## Build and check

Use Windows 10 or later, Visual Studio Build Tools with the C++ toolchain and
Windows SDK, and [Rustup](https://rustup.rs/). The `rust-toolchain.toml` file
pins Rust and lists both Windows targets. `Cargo.lock` pins the dependencies.

Run the following checks from the repository root. Start with the shipping
target, `i686-pc-windows-msvc`. Repeat with `$target = 'x86_64-pc-windows-msvc'`
to check x64. CI runs both targets. The x64 binaries are for verification only.

```powershell
$target = 'i686-pc-windows-msvc'
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --target $target -- -D warnings
cargo test --locked --workspace --target $target
cargo build --release --locked --target $target

$previous = $env:SE7EN_RELEASE_BINARIES
try {
    $build = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $env:SE7EN_RELEASE_BINARIES = "$build/$target/release/service.exe;$build/$target/release/client.exe"
    cargo test --locked --target $target --test pe_imports -- `
        --ignored --exact release_binaries_from_environment_run_without_the_visual_cpp_redistributable
} finally {
    $env:SE7EN_RELEASE_BINARIES = $previous
}
```

If a restricted local session cannot create the test pipe servers, use
`cargo test --locked --workspace --target $target -- --skip windows::pipe::`
for a partial check. Run the full tests for both targets in an elevated console
to include the named pipe tests.

`.cargo/config.toml` links the C runtime statically so both executables run
without the Visual C++ Redistributable. Avoid overriding the flags with
`RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS`. The build script rejects an MSVC
build without `crt-static`. The PE tests check runtime imports, System32-only
DLL loading (`/DEPENDENTLOADFLAG:0x800`), Control Flow Guard and the application
manifest for both executables.

Cargo produces `target/i686-pc-windows-msvc/release/service.exe` and `client.exe`.
The distribution names are `Se7enService.exe` and `Se7enServiceManager.exe`.
These local outputs are unsigned. Tests use synthetic data and test keys;
production signing keys are not needed to build or run the default tests.
The explicitly ignored release-bundle test requires a separately supplied,
production-signed bundle and is not part of the default test run.

The Inno Setup source is in [`installer/`](installer/). Compile it with
`/DMaintenanceBundleDir=<verified-bundle-directory>` and the publisher's signing
configuration. An unsigned local build is not a production installation bundle.

## Source and releases

Download the signed distribution files from the
[latest release](https://github.com/ansidium/se7en-service/releases/latest).
Each release includes the service, manager, signed bundle manifests, and
`SHA256SUMS.txt`. Earlier releases keep their original bytes and signatures.

The source starts with a standalone snapshot and contains no launcher application
source or private repository history. Release notes identify the verification
performed. Since 1.0.3 every build has its own version; for an antivirus report,
still use the exact affected file and its SHA-256, because releases up to 1.0.2
shared one version string across several builds.

Copyright (c) 2026 SE7EN Solutions. All rights reserved. The source is available
for review under [LICENSE.txt](LICENSE.txt); it is not distributed under an
open-source license. Dependencies retain their own licenses.
