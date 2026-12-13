# HOOK FUCKER

Yeah, hook fucker for Windows services and artifacts: Prefetch, USN Journal, Amcache, DPS, DiagTrack and related system components.

## v0.3 — process and memory inspection

This release adds a read-only Windows process scanner:

- Enumerates processes with the Toolhelp API.
- Attempts read-only process access using `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`.
- Walks committed memory regions with `VirtualQueryEx`.
- Reads executable regions with `ReadProcessMemory`.
- Checks region prefixes for a small set of jump and trampoline signatures.
- Enumerates loaded modules and inspects PE import tables for redirected `ntdll!NtCreateFile` IAT entries, matching the Prefetch-hook technique found in the supplied sample. It covers `NtCreateFile`, `NtOpenFile`, `NtQueryAttributesFile`, `NtQueryDirectoryFile`, `NtReadFile` and `NtWriteFile` imports from `ntdll.dll.
- Displays results directly in the CLI. There is no JSON output mode.

## Build

Use a 64-bit Windows Rust toolchain:

```powershell
cargo build --release
```

Run from an elevated terminal for broader process visibility:

```powershell
.\target\release\hook-fucker.exe
```

Options:

- `--no-intro`: skip the startup banner.
- `--all`: include processes that could not be opened.

## Interpretation and limitations

A jump instruction at the beginning of an executable memory region is a heuristic, not proof of a hook. JIT runtimes, packers, instrumentation, compatibility layers and legitimate security products can produce similar patterns.

The IAT check resolves the loaded `ntdll!NtCreateFile` export and compares matching import slots in loaded PE modules. A redirection is reported for review, not automatically classified as malicious: security products, instrumentation and compatibility software can legitimately intercept this API. The check currently targets this one API and PE32+ modules; it does not yet inspect every file API, parse Prefetch artifacts, compare clean on-disk images with loaded images, disassemble full functions, or attribute every jump target to a known module. Regions larger than 1 MiB are sampled from their beginning. Protected or elevated processes may be inaccessible, and cross-bitness inspection is not implemented.

The scanner is read-only. It does not inject code, alter process memory, suspend processes or bypass protected-process restrictions. Windows 64-bit is the intended target.
