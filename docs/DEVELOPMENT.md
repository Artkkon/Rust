# Development guide

## Workspace layout

The repository root is a Cargo package with a shared library and two thin binaries:

- `decentralhost_core` (`src/lib.rs`) — all shared implementation modules. Keeping the
  modules in one library prevents the node and owner binaries from compiling and testing
  separate copies of the same code.
- `rust` (`src/main.rs` → `node_cli`) — node, laboratory, and local check commands.
- `dh-owner` (`src/owner.rs` → `owner_cli`) — owner recovery and key-management commands.
- `tools/relay-lab` — standalone workspace member for the relay laboratory.
- `desktop/src-tauri` — separate Tauri crate (kept outside the root workspace because its
  Tauri dependency tree has an independent resolver/lockfile lifecycle).

Normal source changes should go into the shared library, not back into the binaries.
Experimental surfaces are public modules of `decentralhost_core`; their status is tracked
in [STATUS.md](STATUS.md).

## Required local checks

From the repository root:

```sh
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo test --locked --all-targets --no-fail-fast
```

Feature-gated transport code is not covered by a default build. Run it explicitly:

```sh
cargo test --locked --all-targets --features demo-quic-fixture --no-fail-fast
cargo check --locked --all-targets --features demo-quic
```

Desktop checks (Tauri prerequisites are required):

```sh
cargo fmt --manifest-path desktop/src-tauri/Cargo.toml -- --check
cargo check --manifest-path desktop/src-tauri/Cargo.toml
```

The relay laboratory is a workspace member and is formatted/checked with the root
commands. To build it directly:

```sh
cargo check --locked -p dh-relay-lab --all-targets
```

JavaScript syntax checks used by CI:

```sh
node --check desktop/ui/app.js
# repeat for every desktop/ui/*.js file
```

## Windows tests and `DH_TEST_PRIVATE_ROOT`

Many owner-file, vault, journal, and replica tests exercise the same strict private
filesystem policy as production. They need a Windows base directory whose ownership and
ancestor DACL satisfy that policy. The test helper tries `%LOCALAPPDATA%`, `%USERPROFILE%`,
then the OS temporary directory. In constrained runners, sandboxes, or accounts where all
three fail policy, set:

```powershell
$env:DH_TEST_PRIVATE_ROOT = 'C:\path\to\existing\trusted\local\directory'
cargo test --locked --all-targets --no-fail-fast
```

Rules:

- The override is validated by the production policy; it never relaxes ACL checks.
- An invalid override fails closed and does not fall back to other locations.
- Do not point it at a network share, a symlink/reparse point, or an untrusted ancestor.
- A failure saying “No trusted private Windows test base” is an environment/setup failure,
  not permission to edit or weaken ACL validation.
- Tests create and normally clean up their own exclusive child fixtures. Abrupt process
  termination can leave private test directories behind; inspect them before removal.

Linux tests do not use this Windows-only override.

## CI coverage

`.github/workflows/ci.yml` runs on pushes to `main`, `feat/**`, and `fix/**`, and on pull
requests targeting `main` or `feat/**`. Both operating-system jobs check:

1. Rust formatting for the root workspace and desktop crate.
2. Syntax of all `desktop/ui/*.js` files.
3. Default-feature tests across all targets with `--no-fail-fast`.
4. `demo-quic-fixture` tests across all targets with `--no-fail-fast`.
5. `demo-quic` compilation across all targets.
6. Desktop crate checking and (on Windows) the installer build.

The feature steps are required; do not hide a failing laboratory test behind
`continue-on-error`. If a physical/manual test needs hardware, it must be ignored with an
explicit reason in the test itself, not silently removed from CI.

## Current CI caveat

The public history before branch `fix/review-followups` shows the Windows “Run core tests”
step failing for many commits while the Linux job succeeds. GitHub requires authenticated
access to download Actions logs, so the exact failing test could not be confirmed from
the historical logs. Diagnostic runs on this branch found one concrete Windows problem:
creation relative to the checked parent handle requested only traversal rights, not
`FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY`, and failed with `STATUS_ACCESS_DENIED`. Commit
`b451f5d` opens only the immediate parent with those extra rights; a fresh CI run is still
required to confirm the fix on a normal Windows account. The new workflow keeps the
failure visible, runs all test binaries with `--no-fail-fast`, and expands coverage;
maintainers should not mark the job non-blocking.

## Working with secrets and test data

- Use disposable test identities and private directories outside the repository for any
  laboratory or vault command.
- Never paste recovery phrases, passphrases, private keys, recovery codes, decrypted
  payloads, or raw personal addresses into source, issues, or chat.
- Do not commit generated state, `.owner-*.pending.dhwe`, `.dhnb`, `.dhti`, `.dhws`,
  `.dhdr`, logs, or `target/` directories.
- `docs/STATUS.md` must be updated before calling an experimental path production-ready.
