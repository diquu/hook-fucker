# HOOK FUCKER

Read-only Windows API-hook inspection focused on components that maintain execution, file, and diagnostic artifacts.

## Run

Launch `hook-fucker.exe`. The executable requests administrator elevation through its embedded manifest. The startup wordmark is rendered in-place in the terminal; press any key or left-click to skip it. Mouse movement does not skip the animation.

## Artifact checks

The summary reports each target independently:

```text
SYSMAIN:     CLEAN / HOOKED / UNKNOWN
BAM:         CLEAN / HOOKED / UNKNOWN
USERASSIST:  CLEAN / HOOKED / UNKNOWN
USN JOURNAL: CLEAN / HOOKED / UNKNOWN
AMCACHE:     CLEAN / HOOKED / UNKNOWN
SRUM:        CLEAN / HOOKED / UNKNOWN
DPS:         CLEAN / HOOKED / UNKNOWN
DIAGTRACK:   CLEAN / HOOKED / UNKNOWN
```

The scanner maps service-backed artifacts to their active service host process, UserAssist to Explorer, and USN/BAM checks to the broader user-mode process set. It then examines relevant NTDLL API entrypoints and NTDLL import-address-table slots in each mapped process.

The monitored API families cover file access, registry access, volume control, and ETW event emission. Entry-point signatures include relative and short jumps, RIP-relative indirect jumps, absolute-register trampolines, push/return trampolines, and zero-return stubs. A finding is attributed to the process, API name, and destination module when the destination can be resolved.

## Status meanings

- **HOOKED** — a configured API redirection or import-table change was found in a process mapped to that artifact. This is evidence of interception, not proof that a particular file was hidden or that the hook is malicious. This version does not trace live API arguments, so it cannot yet identify the exact filename or path a hook suppresses.
- **CLEAN** — the mapped user-mode process/API scope was inspected and no configured hook indicator was found.
- **UNKNOWN** — the mapped service or process was unavailable, access or API coverage was incomplete, or kernel-mode visibility is required but unavailable.

BAM and USN Journal cannot be declared clean from this user-mode scan alone. Their relevant surfaces can include kernel drivers, filesystem minifilters, and kernel callbacks, which this version does not inspect. The same limitation applies to kernel SSDT/inline hooks, direct syscalls, and activity hidden below NTDLL.

The IAT comparison covers configured named imports from the process's loaded `ntdll.dll`, `kernelbase.dll`, and `advapi32.dll`. It does not resolve all API-set contract names or compare every import from every DLL. High-level KernelBase/Advapi32 entrypoints are inspected directly when their exports are available. WOW64 processes are not decoded by this x64 build. Protected or inaccessible processes remain unknown rather than clean.

## Important interpretation

A service being stopped does not mean its artifact is clean. A loaded module or an API redirection is not automatically malicious. In particular, legitimate security, compatibility, accessibility, and instrumentation software can install hooks. Review the target module, its path, signature, process owner, and the API affected before drawing a conclusion.

This is a focused user-mode hook inspection tool, not a complete malware scanner or a complete forensic integrity verifier.

## Build and test

Use a 64-bit Windows Rust toolchain:

```powershell
cargo fmt --all -- --check
cargo check --all-targets
cargo build --release
cargo test --all-targets -- --test-threads=1
cargo clippy --all-targets --all-features -- -D warnings
```

The package version remains `0.1.0` and the public release line remains `v0.1`.
