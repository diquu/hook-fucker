# Implementation Roadmap

This document is the implementation checklist for HOOK FUCKER. Detection changes must be backed by fixtures or Windows integration tests. A heuristic match is evidence to review, never an automatic maliciousness verdict.

## Product constraints

- [x] Windows-only executable.
- [x] No command-line arguments or option parser.
- [x] Console output only; no JSON, CSV, HTML, or report-file exports.
- [x] English-only source-facing strings, documentation, and CLI output.
- [x] ASCII startup intro with keyboard and mouse-click skip.
- [x] Process scan progress bar.
- [x] Read-only process inspection.
- [ ] Keep all scanning read-only as new collectors are added.
- [ ] Never bypass protected-process restrictions.
- [ ] Never classify an inaccessible process as clean.

## Milestone 0 — Build and repository integrity

- [x] Declare the IAT module through the library crate to fix the missing `crate::iat` compile error.
- [x] Remove the argument parser and its dependency.
- [x] Add a reusable library target for scanner modules.
- [x] Add Windows self-inspection integration tests.
- [x] Expand Windows CI to build, test, and run Clippy.
- [x] Confirm the post-fix Windows CI run passes (Windows build, 11 unit tests, 2 dynamic tests, and warning-free Clippy).
- [x] Add a Windows formatting check with `cargo fmt --all -- --check`.
- [ ] Add dependency advisory checks.
- [ ] Add reproducible release metadata and a changelog.

## Milestone 1 — Process lifecycle and access context

- [x] Enumerate processes with Toolhelp.
- [x] Own the process snapshot handle with RAII.
- [x] Report inaccessible processes distinctly.
- [ ] Capture executable path and image identity.
- [x] Detect WOW64 processes and skip x86 memory decoding until a separate x86 scanner is implemented.
- [ ] Capture native machine architecture and full process architecture metadata.
- [ ] Capture process creation time and session.
- [ ] Detect process exit between enumeration and inspection.
- [ ] Record per-process access failures and Win32 error codes.
- [x] Add RAII ownership for every opened process handle.
- [ ] Add integration cases for short-lived and inaccessible processes.
- [ ] Add PID reuse protection using creation-time identity.

## Milestone 2 — Scan coverage and memory classification

- [x] Walk committed virtual-memory regions with `VirtualQueryEx`.
- [x] Restrict inspection to executable page protections.
- [x] Count visited executable regions.
- [x] Count regions sampled only partially because of the 1 MiB limit.
- [x] Count partial and unreadable memory reads.
- [x] Count bytes successfully read.
- [ ] Record region base, size, type, state, and protection.
- [ ] Distinguish image-backed, mapped, and private memory.
- [ ] Record executable-writable memory as a separate indicator.
- [ ] Read full regions in bounded chunks rather than only their prefixes.
- [ ] Record page-level read failures without aborting the process scan.
- [ ] Add explicit scan budgets and cancellation.
- [ ] Resolve each address to a memory region and owning module.
- [x] Avoid applying x64 pointer and branch decoding to detected WOW64 processes.
- [ ] Add architecture-aware address-space limits and x86 support.
- [ ] Add tests for guard pages, inaccessible pages, and partial reads.

## Milestone 3 — PE parser

- [ ] Create a shared PE parser independent of IAT detection.
- [ ] Validate DOS and NT signatures.
- [ ] Validate machine type and optional-header magic.
- [ ] Validate `e_lfanew`, header lengths, and section count.
- [ ] Validate `SizeOfImage` and `SizeOfHeaders`.
- [ ] Validate every RVA, file offset, and size range.
- [ ] Use checked arithmetic for all address and offset calculations.
- [ ] Validate section boundaries and overlapping sections.
- [ ] Validate import and export directory boundaries.
- [ ] Validate thunk and name-table bounds.
- [ ] Support ordinal imports.
- [ ] Support `OriginalFirstThunk == 0` where safely resolvable.
- [ ] Handle forwarded exports.
- [ ] Handle malformed, truncated, and partially readable images.
- [ ] Add malformed-PE fixtures and parser fuzz tests.
- [x] Bound the remote IAT PE parser and surface failed module/import-table inspection as incomplete coverage.
- [ ] Ensure invalid metadata returns a typed error, not an empty success result.

## Milestone 4 — Module inventory and attribution

- [x] Enumerate loaded modules per process with Toolhelp snapshots.
- [x] Capture module name, full path, base address, and size.
- [ ] Capture module architecture.
- [ ] Validate module image headers in remote memory.
- [ ] Detect modules with inaccessible or inconsistent headers.
- [x] Attribute a target address to a loaded module when it falls within the module's base/size range.
- [ ] Resolve an address to a PE section.
- [ ] Resolve an address to an export when applicable.
- [ ] Resolve a target to executable image, mapped memory, or private memory.
- [ ] Record missing on-disk reference images as coverage limitations.
- [ ] Avoid treating unknown module names as proof of maliciousness.
- [ ] Add tests for module unload races and snapshot failures.

## Milestone 5 — Instruction-aware inline analysis

- [ ] Add a maintained x86/x64 instruction decoder.
- [ ] Decode on instruction boundaries rather than searching arbitrary bytes.
- [ ] Identify function entry points from validated metadata and symbols where available.
- [x] Inspect the entrypoint bytes of six selected ntdll file APIs.
- [ ] Expand entrypoint inspection to validated exports and complete function analysis.
- [ ] Detect direct and indirect branch redirections.
- [ ] Resolve indirect pointer slots.
- [ ] Follow bounded trampoline chains.
- [ ] Detect loops and invalid trampoline destinations.
- [ ] Attribute destinations to modules, image sections, or private executable memory.
- [ ] Distinguish ordinary control-flow branches from entry-point redirections.
- [ ] Preserve a bounded byte and instruction window as evidence.
- [ ] Add positive and negative disassembly fixtures.

## Milestone 6 — Trusted image comparison

- [ ] Locate the backing file for each loaded module.
- [ ] Verify that the backing file matches the loaded module identity.
- [ ] Record file version, architecture, timestamp, and signature state.
- [ ] Map executable sections by RVA.
- [ ] Compare executable bytes in bounded chunks.
- [ ] Normalize relocation-dependent values.
- [ ] Exclude or separately model IAT and loader-mutated data.
- [ ] Distinguish executable-code changes from data-section changes.
- [ ] Identify changed function entry bytes.
- [ ] Correlate changed bytes with branch destinations.
- [ ] Do not treat every difference as a hook.
- [ ] Add fixtures with relocations, hotpatches, and known loader changes.

## Milestone 7 — IAT and export-table analysis

- [x] Detect selected `ntdll.dll` IAT redirections.
- [x] Resolve the expected addresses from the loaded `ntdll.dll`.
- [x] Resolve RIP-relative indirect jump pointer slots separately from their destinations.
- [ ] Make IAT parsing consume the shared validated PE parser.
- [x] Attribute actual IAT and inline jump destinations to known loaded-module ranges.
- [ ] Distinguish private executable memory from other unlisted mappings.
- [ ] Model legitimate wrappers, forwarders, and security instrumentation.
- [ ] Expand API coverage through rule sets instead of hard-coded ad hoc checks.
- [ ] Detect export address table anomalies where supported by validated metadata.
- [ ] Correlate IAT, export-table, and inline evidence.
- [ ] Add fixtures for normal, forwarded, ordinal, and redirected imports.

## Milestone 8 — Evidence model and false-positive reduction

- [ ] Introduce typed findings and evidence records.
- [ ] Separate observation, interpretation, severity, and confidence.
- [x] Track IAT snapshot failures, parsed/unparsed modules, unreadable import tables, and unresolved API exports as coverage limitations.
- [ ] Track why a detector ran or did not run.
- [ ] Track why a rule was suppressed or confidence was reduced.
- [ ] Attribute findings to process, module, region, function, API, and target.
- [ ] Correlate repeated redirections to the same destination.
- [ ] Correlate inline and IAT evidence.
- [ ] Correlate changed executable bytes with trampoline destinations.
- [ ] Avoid double-counting duplicate evidence.
- [ ] Build a baseline of clean Windows installations.
- [ ] Test common EDR, antivirus, JIT, overlay, instrumentation, profiling, and compatibility scenarios.
- [ ] Use module identity and behavior context rather than filename-only allowlists.
- [ ] Ensure strong evidence is not hidden by broad allowlist entries.
- [ ] Measure precision and recall on a labelled test corpus.
- [ ] Report uncertainty and coverage gaps honestly.

## Milestone 9 — Forensic artifact collectors

### Prefetch
- [ ] Parse supported Prefetch format versions.
- [ ] Validate headers, file sizes, offsets, and structures.
- [ ] Extract executable identity, timestamps, run metadata, and referenced paths.
- [ ] Correlate Prefetch with process and module observations.
- [ ] Treat missing Prefetch as incomplete evidence, not proof of non-execution.

### USN Journal
- [ ] Implement read-only journal acquisition.
- [ ] Parse supported USN record versions.
- [ ] Validate record lengths and offsets.
- [ ] Extract file IDs, parent IDs, reasons, and timestamps.
- [ ] Track journal truncation and rollover.
- [ ] Correlate file changes with observed process activity.

### Amcache, UserAssist, and BAM
- [ ] Implement independent parsers for each data source.
- [ ] Validate registry value types and supported structures.
- [ ] Normalize timestamps and paths.
- [ ] Correlate records across sources.
- [ ] Preserve source provenance and parser limitations.

### DPS, DiagTrack, and SearchIndexer
- [ ] Identify documented and stable data sources first.
- [ ] Define read-only acquisition boundaries.
- [ ] Implement version-aware parsers only where formats are validated.
- [ ] Track unavailable or unsupported data sources explicitly.
- [ ] Correlate events with process and memory observations.

## Milestone 10 — Runtime testing and performance

- [x] Add Windows dynamic self-process inspection tests.
- [x] Validate live reads of resolved ntdll API entrypoints in the Windows dynamic self-inspection test.
- [ ] Add a Windows test fixture process with known benign code and memory layouts.
- [ ] Add controlled synthetic hook fixtures for detector validation.
- [ ] Add tests that verify no remote memory writes occur.
- [ ] Add tests for process termination during scans.
- [ ] Add tests for protected and inaccessible processes.
- [ ] Add performance baselines by process count and memory size.
- [ ] Cache validated module metadata and export resolution.
- [ ] Bound parallelism and memory usage.
- [ ] Add per-process and global scan budgets.
- [ ] Add cancellation without leaking handles.
- [ ] Keep long-running scans responsive.

## Milestone 11 — Console quality and release

- [x] Display the ASCII art at startup.
- [x] Animate the intro and support keyboard or mouse-click skip.
- [x] Display a scan progress bar.
- [x] Keep all user-facing text in English.
- [x] Remove command-line argument handling.
- [x] Keep results in the console; do not generate report exports.
- [ ] Group evidence by process and module.
- [ ] Add concise severity and confidence explanations.
- [x] Show inspected, inaccessible, unsupported-WOW64, failed, partial-memory, unreadable-memory, and incomplete-IAT coverage counts.
- [ ] Show per-detector coverage and elapsed time.
- [ ] Add stable release builds and checksum publication.
- [ ] Document every detector's coverage and known false positives.
