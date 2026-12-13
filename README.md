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

The scan maps SysMain, SRUM, DPS, and DiagTrack to their active service host processes; UserAssist to Explorer; Amcache to the InventorySvc/AeLookupSvc hosts and the Compatibility Appraiser process when present; and BAM/USN to the broader user-mode process set. The report shows each artifact's mapped process or service scope rather than dumping every process and service on the machine.

Amcache is an application-inventory/presence artifact; an entry is not proof that a program executed. Its data can be created by the compatibility-appraisal task and by the shim engine during process launch. The scanner maps those known user-mode sources but does not parse or verify the Amcache hive itself.

## Hook inspection

The monitored API families cover file access, registry access, volume control, and ETW event emission. The scanner checks configured entrypoints exported by NTDLL, KernelBase, and Advapi32, including relative and short jumps, RIP-relative indirect jumps, absolute-register trampolines, push/return trampolines, and zero-return stubs. Detours immediately following an x64 `ENDBR64` prefix are also checked.

The IAT scanner compares configured named imports from loaded `ntdll.dll`, `kernelbase.dll`, and `advapi32.dll` against the matching exports in the same process. It does not resolve every API-set contract name or compare every import from every DLL. Known OS forwarding paths such as Advapi32-to-KernelBase are not reported as third-party hooks.

A finding is attributed to the process, exporting DLL, API name, and destination module/path when the destination can be resolved. For external and application-bundled destinations, the scanner also extracts path-like ASCII/UTF-16 literals from the DLL on disk. These are static clues only: a literal is not proof that a hook filters that exact path, and paths assembled or decrypted at runtime will not be found. This version does not trace live API arguments, so it cannot yet identify the exact filename or path a hook suppresses.

## Status meanings

- **HOOKED** — a configured API redirection or IAT mismatch was found in a process mapped to that artifact.
- **CLEAN** — the mapped user-mode process/API scope was inspected and no configured hook indicator was found.
- **UNKNOWN** — the mapped service or process was unavailable, access or API coverage was incomplete, or kernel-mode visibility is required but unavailable.

The scanner inventories kernel-driver services and Filter Manager filters, including filter type, altitude, and instance count where available. This is inventory, not code-integrity verification: BAM and USN Journal remain UNKNOWN unless their relevant kernel callback/dispatch surfaces can actually be inspected. This version does not inspect kernel driver code, registered callback pointers, or filesystem minifilter callback routines. The same limitation applies to kernel SSDT/inline hooks and direct syscalls. WOW64 processes are not decoded by this x64 build. Protected or inaccessible processes remain unknown rather than clean.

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
