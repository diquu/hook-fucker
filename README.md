# HOOK FUCKER

Windows process and hook inspection, built in Rust.

## Run

Launch `hook-fucker.exe`. There are no command-line arguments. Windows requests administrator elevation through the executable manifest.

The startup animation procedurally builds the HOOK FUCKER wordmark from ASCII particles, with a rotating field, glitch frames, a light sweep and an expanding ring. Press any key or the left mouse button to skip it. Mouse movement does not skip the animation. After the scan, press any key to close the console.

## What is inspected

- Running process inventory and executable image names.
- Windows services associated with their host process and PID.
- Committed executable memory regions and read-coverage counters.
- The entry bytes of six configured NTDLL file APIs: `NtCreateFile`, `NtOpenFile`, `NtQueryAttributesFile`, `NtQueryDirectoryFile`, `NtReadFile`, and `NtWriteFile`.
- IAT imports for those APIs, compared with the corresponding exports in the same process's loaded `ntdll.dll`.

The executable-region walker does **not** label an `E9`, `FF 25`, or other jump opcode at an arbitrary page boundary as a hook. Those patterns commonly occur in JIT code, runtime dispatch, and padding. Redirect findings are limited to the configured NTDLL entrypoints and matching IAT slots.

## Results

The summary groups redirects into:

- **Process-local**: the destination is inside the process executable.
- **Application-bundled**: the destination module is in the same installation directory as the process image.
- **Runtime**: the destination is in a known Windows or managed-runtime module.
- **External**: the destination belongs to another loaded module.
- **Unattributed**: the destination could not be mapped to a loaded module.

Process-local, application-bundled, and runtime redirects are shown as context; they are not automatically called malicious. External or unattributed destinations require review, but a redirection alone is not proof of malware.

The verdict is **INCONCLUSIVE** whenever process access, architecture support, NTDLL coverage, or memory reads are incomplete. It does not print a per-process wall of access-denied messages; access failures are summarized by count and Win32 error code. The process and service inventories are shown separately.

This scanner checks six NTDLL APIs and their IAT imports. It is not a full malware scanner and does not inspect every process API, kernel callback, driver, or persistence location.

## Build and test

Use a 64-bit Windows Rust toolchain:

```powershell
cargo build --release
cargo test --all-targets -- --test-threads=1
cargo clippy --all-targets --all-features -- -D warnings
```

GitHub Actions verifies formatting, compilation, the embedded `requireAdministrator` manifest, unit tests, the 50-case Windows dynamic integration suite, artifact upload, and Clippy.

The package version remains `0.1.0` and the public release tag is `v0.1`.
