# HOOK FUCKER

A Windows-only, read-only process and memory inspection tool focused on hook detection and forensic context.

## Running

Run the executable directly:

```powershell
.\hook-fucker.exe
```

There are no command-line options or arguments. Windows displays a UAC administrator prompt when the executable starts. After elevation, an animated, multi-line HOOK FUCKER ASCII boot sequence appears; the process scan does not begin until it finishes. Press a key or click to skip the intro (mouse movement alone does not skip it). After the scan, press any key to close the console; the program reads directly from the Windows console input buffer so redirected stdin or EOF cannot silently close the results window.

The tool writes findings and the scan summary to the console only. It does not generate JSON, CSV, HTML, or other report export files.

## Current implementation

- Enumerates processes with the Windows Toolhelp API.
- Opens processes with query and read-only memory rights.
- Walks committed executable memory regions with `VirtualQueryEx`.
- Samples up to 1 MiB from the beginning of each executable region.
- Reports sampled, truncated, partially readable, and unreadable region counts.
- Recognizes a small set of jump/trampoline signatures at executable-region starts.
- Resolves RIP-relative `FF 25` pointer slots to their current pointer value when readable.
- Inspects selected `ntdll.dll` IAT imports: `NtCreateFile`, `NtOpenFile`, `NtQueryAttributesFile`, `NtQueryDirectoryFile`, `NtReadFile`, and `NtWriteFile`.
- Captures loaded module names, paths, base addresses, and sizes for IAT analysis.
- Attributes inline and IAT redirection destinations to a loaded module when the address falls within a known module range.
- Reads the entrypoint bytes of resolved `ntdll` file APIs and checks for known inline branch/trampoline signatures.
- Reports inaccessible processes separately from inspected processes.
- Detects WOW64 processes and skips them explicitly because x86 memory decoding is not implemented yet.
- Reports whether the IAT module snapshot, PE module parsing, selected ntdll exports, and import tables were fully inspected; incomplete collection is not reported as a clean result.
- Keeps process and module snapshot handles under RAII ownership.
- Exposes scanner modules as a library so Windows integration tests can exercise the live process APIs.

## Build

Use a 64-bit Windows Rust toolchain:

```powershell
cargo build --release
```

Run tests:

```powershell
cargo test --all-targets -- --test-threads=1
cargo clippy --all-targets --all-features
```

GitHub Actions runs formatting, static analysis, a release build, unit tests, a 50-case read-only Windows dynamic integration suite, artifact upload, and Clippy. Pushing a version tag such as `v0.1.1` triggers a validated Windows release build and publishes `hook-fucker.exe` plus its SHA-256 checksum and formatted release changelog. The release workflow can also be started manually from GitHub Actions with a release tag.

## Interpretation and limitations

A signature match is a heuristic, not proof of a malicious hook. The current inline scanner checks the beginning of sampled executable regions and the first bytes of six resolved `ntdll` file APIs; it does not yet disassemble complete functions or compare loaded code with a trusted on-disk image. Regions larger than 1 MiB are sampled from their beginning and are counted as truncated.

The IAT check compares selected import slots with exports resolved from the process's loaded `ntdll.dll`. Module snapshot failures, unparsed modules, import-table read failures, and unresolved API exports are surfaced as incomplete coverage. The parser rejects malformed or out-of-image ranges rather than treating them as clean. Redirection targets are attributed to a loaded module when possible; an unattributed target is not automatically malicious and may be private executable memory, JIT code, or another mapping. The scanner does not yet model every legitimate API wrapper, support every import-table variant, or inspect every API. A redirection is a review item, not a maliciousness verdict.

Protected processes, access controls, process bitness differences, transient process exit, and unreadable pages can limit coverage. WOW64 processes are identified and skipped instead of being decoded with x64 assumptions. An inaccessible or partially inspected process must never be interpreted as clean.

The scanner is read-only. It does not inject code, modify remote memory, suspend processes, or bypass protected-process restrictions. Prefetch, USN Journal, Amcache, UserAssist, BAM, DPS, DiagTrack, and SearchIndexer parsers are not yet implemented in this repository.
