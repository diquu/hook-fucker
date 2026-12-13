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

The scan retains stopped services in the service inventory. It maps SysMain, SRUM, DPS, and DiagTrack to their active service host processes when running; UserAssist to Explorer; and Amcache to the InventorySvc/AeLookupSvc hosts and the Compatibility Appraiser process when present. A registered but stopped service is shown as inactive, and its detail explains that no live service process was available for memory inspection. A service missing from the inventory is described as unavailable in that snapshot; this alone does not establish whether it is disabled, uninstalled, or otherwise absent. If a service is running but its host process cannot be mapped or fully inspected, the result remains UNKNOWN.

BAM and USN Journal are kernel-owned scopes: arbitrary redirects in unrelated user-mode processes are not attributed to them, so they remain UNKNOWN until their relevant kernel callback, dispatch, or filesystem-filter code can be inspected. Shared svchost processes are identified in the scope label; a process-level redirect in a shared host is not attributed to one service.

Amcache is an application-inventory/presence artifact; an entry is not proof that a program executed. Its data can be created by the compatibility-appraisal task and by the shim engine during process launch. The scanner maps those known user-mode sources but does not parse or verify the Amcache hive itself.

## Hook inspection

The monitored API families cover file access, registry access, volume control, and ETW event emission. The scanner checks configured entrypoints exported by NTDLL, KernelBase, and Advapi32, including relative and short jumps, RIP-relative indirect jumps, absolute-register trampolines, push/return trampolines, and zero-return stubs. Detours immediately following an x64 `ENDBR64` prefix are also checked.

The IAT scanner compares configured named imports from loaded `ntdll.dll`, `kernelbase.dll`, and `advapi32.dll` against the matching exports in the same process. It does not resolve every API-set contract name or compare every import from every DLL. Known OS forwarding paths such as Advapi32-to-KernelBase are not reported as third-party hooks.

A finding is attributed to the process, exporting DLL, API name, and destination module/path when the destination can be resolved. For external and application-bundled destinations, the scanner also extracts path-like ASCII/UTF-16 literals from the DLL on disk. These are static clues only: a literal is not proof that a hook filters that exact path, and paths assembled or decrypted at runtime will not be found. This version does not trace live API arguments, so it cannot yet identify the exact filename or path a hook suppresses.

## Status meanings

- **HOOKED** — an attributable configured API redirection was found in the mapped process scope. This does not prove that the redirect filters a particular filename.
- **CLEAN** — the mapped user-mode process/API scope was inspected and no configured redirect candidate was found.
- **UNKNOWN** — the target was unavailable, coverage was incomplete, a target service was stopped or could not be mapped to an inspected process, a redirect was found in a shared service host and could not be tied to one service, or kernel visibility is required.

The scanner inventories kernel-driver services and Filter Manager filters, including filter type, altitude, and instance count where available. This is inventory, not code-integrity verification: BAM and USN Journal remain UNKNOWN unless their relevant kernel callback/dispatch surfaces can actually be inspected. This version does not inspect kernel driver code, registered callback pointers, or filesystem minifilter callback routines. The same limitation applies to kernel SSDT/inline hooks and direct syscalls. WOW64 processes are not decoded by this x64 build. Protected or inaccessible processes remain unknown rather than clean.

## Report layout

The default report presents individual **ARTIFACT CHECKS**, followed by one **OVERALL VERDICT** with the HOOKED/CLEAN/UNKNOWN totals. When present, process-level redirect candidates and static module string clues are shown in their own sections. The **KERNEL INVENTORY** is grouped into driver services, loaded driver images, and Filter Manager details. Per-process scan counters are omitted.

Use `hook-fucker.exe --verbose` to print running driver-service details, all resolved loaded-driver image paths, inactive filters, and full filter image paths. Use `hook-fucker.exe --help` to list the available options.

## Important interpretation

A process-level redirect candidate is reported separately and is not automatically an artifact hook. App-local redirects into the process executable are excluded from the artifact verdict; known Windows forwarding paths are also filtered. A service being stopped does not mean its artifact is clean. A loaded module or an API redirection is not automatically malicious. Legitimate security, compatibility, sandboxing, accessibility, and instrumentation software can install hooks. Review the target module, its path, signature, process owner, and API affected before drawing a conclusion.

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
