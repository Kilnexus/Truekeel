# Truekeel native status (local candidate)

This file documents the native C11 product. It is a local engineering candidate, not a release or a claim of full legacy parity. The legacy Python implementation remains historical reference only.

## Build

Use the recorded Zig 0.17.1 executable. The product is written in C11. Zig provides the build driver and parser adapter.

```powershell
$zig = (Get-Command zig).Source
& $zig build
& $zig build test
```

The CLI at `zig-out/bin/truekeel.exe` links the native `truekeel.dll` (six core exports). No command forwards to Python.

## Native commands

- `check workspace --root DIR [--policy FILE] [--report FILE] [--zig FILE]`
  - Read-only C/Zig workspace analysis. No product compilation.
- `check col6forge|quirewise|all ...`
  - Bounded native read-only input audit only. These profiles currently return `INCOMPLETE` (`TK.PROFILE.NOT_MIGRATED`); full legacy policy rules and 269-key comparison are not migrated. Supply `--col6forge DIR` / `--quirewise DIR`.
- `safety --root DIR [--report FILE] [--cache DIR]`
  - Bounded local abstract interpretation over target-derived functions. Contracts may model acquire/release/borrow/conditional transfer/retain/callback/thread sequential protocols; recursion SCC fixed points are bounded by `verification.safety.recursion_rounds`.
  - It is not a whole-program memory/type/numeric/lifetime proof and not a real concurrency/scheduling proof. Unsupported loops/goto/errdefer/try, unknown effects/calls, unresolved recursion/budget, close-failure fallback/mapping and full callback queue/save/cancel races stay `INCOMPLETE`, never a pass.
- `abi --root DIR ...`
  - Native ABI probes/data-contract checks for the supported subset; unknown layouts/variadic/bitfields/non-C callbacks remain gaps. Probe execution is not a proof of memory safety.
- `project create|plan|check|lock|restore|test ...`
  - Project graph/lock/restore are native. `project test` runs the managed executor: static gate, preflight, real `zig cc`/`zig build-obj`, link, smoke/export/test assertions, process/authority/snapshot records. A failed or stale run never leaves qualified artifacts.
- `build workspace --root DIR [--report FILE] [--zig FILE]`
  - Same managed executor for build-only targets/smoke. Static failure performs zero compile/link. Static success with `PASSED` here is a build/smoke result, not a blanket safety claim.
- `deliver install --root DIR --into EMPTY_DIR [--report FILE]`
  - Native install of explicitly listed `verification.delivery.files` and qualified final artifacts with `truekeel.install/1` manifest and digest. Only the declared `managed-build` claim can be bound; any other claim is refused. Valid install/reinstall into an existing tree is refused.
- `deliver verify --dir INSTALL_DIR [--report FILE]`
  - Verifies manifest digest, clean relative paths/internal path rejection, duplicates, missing/unexpected files, content hash/size.
- `deliver consume --dir INSTALL_DIR --work EMPTY_DIR [--report FILE]`
  - Native C and Zig consumer clients use only the install include tree and installed DLL (worked example: `examples/delivery/queue`).
- `deliver benchmark --root DIR --work DIR --samples N [--report FILE]`
  - Real managed-build samples, cold-observed/warm-observed timing/status; no threshold means observation only. Process-tree and peak-memory sampling are `not_sampled` in this candidate.
- `deliver core-dll --dll FILE --work EMPTY_DIR [--report FILE]`
  - Compiles a fresh native C probe, loads the DLL, checks six exports and exercises five `tk_reconcile` cases.

## Linked calls and field effects

The safety checker can consume a unique provider in the current target or an explicitly linked target. A C file-local definition and a Zig function without an export cannot serve as cross-target providers. The call graph records the provider file, target, language and line. Link visibility alone does not verify ABI compatibility.

The C analyzer derives a bounded set of guarded field operations from definitions and exit conditions. These cover allocation of an integer buffer, checked append and read, and release through one forwarding layer. It tracks concrete capacities, counts, read cursors, output writes and both allocation outcomes. This requires recognizable guards, integer arguments, an identifiable owner, and an immediately checked initializer result. General aliasing, equivalent rewrites and deeper forwarding chains may still produce incomplete results.

## Read-only Col6Forge frontend

Run the following commands from the Truekeel checkout with a sibling Col6Forge source tree and PowerShell 7. The first command builds the local CLI. The last command includes the external source regression in the native test run.

```powershell
zig build
$col = (Resolve-Path -LiteralPath ../Col6Forge).Path
./zig-out/bin/truekeel.exe safety --root $col --report ./col6forge-safety.json
zig build test "-Dcol6forge-root=$col"
```

When there is no `truekeel.json`, the CLI can discover a named Zig module with a literal C source list referenced by `addCSourceFiles`. It reads the module root, importing executable roots under `src/`, and local Zig imports under the directory containing the C frontend. It records quoted headers, declared flags, input hashes and excluded paths under `scope.build_zig`. An existing malformed manifest is an error. The scanner never executes the project's build script.

This mode returns `INCOMPLETE` (exit 2). Header expansion, flag semantics, the selected target and the complete Zig graph remain unverified. Findings require review. The regression checks inventory and analyzer behavior, including the incomplete verdict. It grants no build authorization. Without the root option, `zig build test` runs the standalone native suite.

## Verification limits

The native CLI has been exercised locally on Windows. Independent review, a clean machine without Python, and other platforms remain unverified. The profile inventory and bounded analyzer do not establish compliance, general termination or whole-program safety.
