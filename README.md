# Truekeel

Truekeel checks C and Zig projects and can gate compilation, linking and tests on the results. Its native C11 command-line tool uses Zig for builds and language parsing. This is a development version for Windows x86-64.

## Try the examples

Install Zig 0.17.1 and put it on your PATH. From the repository root in PowerShell, run the following commands.

```powershell
zig build
zig build test
$tk = './zig-out/bin/truekeel.exe'
& $tk safety --root examples/projects/queue --report queue-report.json
& $tk build workspace --root examples/managed/mixed
& $tk project test --root examples/projects/queue
```

The safety command checks the queue example without compiling its products. The mixed example builds C and Zig targets. The project test runs two queue programs and checks their output. Run managed builds and tests only on trusted projects.

## Interpret a report

| Exit | Verdict | Meaning |
| --- | --- | --- |
| 0 | `PASSED` | Required checks passed within the reported scope. |
| 1 | `VIOLATED` | A check reported a rule violation. |
| 2 | `INCOMPLETE` | Required evidence is missing or an operation could not be verified. |

Only a passing result authorizes the corresponding managed step. A report can contain both violations and gaps. In that case the overall verdict is `INCOMPLETE`. Check the individual findings and the source inventory before interpreting a result.

The analyzer covers a bounded set of memory, type, arithmetic and lifetime operations. It does not establish whole-program safety. See the [native command guide](NATIVE.md) for the supported inputs, read-only Zig build discovery and current limits.
