#Requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Col6ForgeRoot,
    [string]$Engine
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = Split-Path -Parent $PSScriptRoot
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$col = (Resolve-Path -LiteralPath $Col6ForgeRoot).Path
if ($Engine) {
    $env:Path = (Split-Path -Parent (Resolve-Path -LiteralPath $Engine).Path) + ';' + $env:Path
}
$work = Join-Path $repo ('.tmp/frontend-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
Write-Host "Regression reports in $work"
$rows = [Collections.Generic.List[object]]::new()

function Assert-Condition($Condition, $Message) {
    if (!$Condition) { throw $Message }
}

function Invoke-SafetyCase($Name, $Root, $Expected) {
    $report = Join-Path $work "$Name.json"
    & $Exe safety --root $Root --report $report > "$work/$Name.log" 2> "$work/$Name.err"
    $rc = $LASTEXITCODE
    $doc = Get-Content -LiteralPath $report -Raw -Encoding utf8 | ConvertFrom-Json -Depth 100
    Assert-Condition (($Expected -contains $rc) -and ($doc.status -ceq @('PASSED','VIOLATED','INCOMPLETE')[$rc])) "$Name exit $rc ($($doc.status))"
    $rows.Add([ordered]@{case=$Name; exit=$rc; functions=$doc.analysis_summary.functions; findings=$doc.findings.Count})
    return $doc
}

function Copy-Fixture($Name, $Source) {
    $from = Join-Path $repo "examples/$Source"
    $dest = Join-Path $work $Name
    foreach ($f in Get-ChildItem -LiteralPath $from -File -Recurse) {
        $rel = [IO.Path]::GetRelativePath($from, $f.FullName)
        if ($rel -match '(^|[\\/])(\.|zig-out)' -or $f.Extension -notin '.h','.c','.json','.zig','.lock') { continue }
        $file = Join-Path $dest $rel
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $file))
        [IO.File]::Copy($f.FullName,$file)
    }
    return $dest
}

function Edit-Fixture($File,$Old,$New) {
    $text = [IO.File]::ReadAllText($File).Replace("`r`n","`n")
    Assert-Condition ($text.Contains($Old)) "Missing fixture fragment in $File"
    [IO.File]::WriteAllText($File,$text.Replace($Old,$New),[Text.UTF8Encoding]::new($false))
}

foreach ($lang in 'c','mixed','zig') {
    $r = Invoke-SafetyCase $lang "$repo/examples/managed/$lang" 0
    if ($lang -eq 'zig') { continue }
    $provider = if ($lang -eq 'c') { 'math' } else { 'ziglib' }
    $edge = @($r.analysis_summary.callgraph.edges | Where-Object provider_target -eq $provider)
    Assert-Condition ($edge.Count -eq 1 -and $edge[0].resolution -eq 'UNIQUE_PROVIDER') "$lang link resolution"
    $d = Copy-Fixture "unlinked-$lang" "managed/$lang"
    Edit-Fixture "$d/truekeel.json" ('["' + $provider + '"]') '[]'
    $r = Invoke-SafetyCase "unlinked-$lang" $d 2
    Assert-Condition ($r.findings.rule -contains 'TK.ANALYSIS.UNSUPPORTED_CALL') 'Unlinked provider used'
}
$d = Copy-Fixture private managed/c
Edit-Fixture "$d/src/math.c" 'int tk_add' 'static int tk_add'
$null = Invoke-SafetyCase private $d 2
$d = Copy-Fixture hidden managed/mixed
Edit-Fixture "$d/src/lib.zig" 'export fn' 'pub fn'
$null = Invoke-SafetyCase hidden $d 2
$d = Copy-Fixture ambiguous managed/c
$cfg = Get-Content "$d/truekeel.json" -Raw | ConvertFrom-Json
$cfg.targets | Add-Member -NotePropertyName second -NotePropertyValue $cfg.targets.math
$cfg.targets.app.links += 'second'
$cfg | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath "$d/truekeel.json" -Encoding utf8NoBOM
$r = Invoke-SafetyCase ambiguous $d 2
Assert-Condition ($r.analysis_summary.callgraph.edges.resolution -contains 'AMBIGUOUS_PROVIDER') 'Ambiguous binding lost'

$r = Invoke-SafetyCase queue "$repo/examples/projects/queue" 0
Assert-Condition ($r.analysis_summary.passed_functions -eq 18 -and !$r.findings.Count) 'Queue coverage changed'
foreach ($op in 'allocate','initialize','append','forward','read','advance','release','reset') {
    Assert-Condition (@($r.analysis_summary.function_summaries.field_effect | Where-Object op -eq $op).Count -eq 2) "Missing $op"
}
$d = Copy-Fixture renamed projects/queue
foreach ($file in Get-ChildItem -LiteralPath $d -Recurse -File -Include *.c,*.h) {
    if ($file.Extension -notin '.c','.h') { continue }
    $text = [IO.File]::ReadAllText($file.FullName).Replace('TkQueue','Pipe').Replace('TkStore','Buffer').Replace('tk_store_','buf_').Replace('tk_queue_','pipe_').Replace('values','cells').Replace('count','used').Replace('capacity','limit').Replace('next_read','position').Replace('->store','->storage').Replace('*store;','*storage;')
    [IO.File]::WriteAllText($file.FullName,$text,[Text.UTF8Encoding]::new($false))
}
$null = Invoke-SafetyCase renamed $d 0

# Require the successful read to restore the written integer. A wrong value,
# lost output fact or a skipped write would leave a live allocation on return.
$d = Copy-Fixture readback projects/queue

Edit-Fixture "$d/src/main.c" "    tk_queue_clear(&queue);
    printf(" "    if (value != 42) { return 9; }
    tk_queue_clear(&queue);
    printf("
$null = Invoke-SafetyCase readback $d 0
Edit-Fixture "$d/src/main.c" 'value != 42' 'value != 41'
$r = Invoke-SafetyCase wrong-readback $d 1
Assert-Condition ($r.findings.rule -contains 'TK.LIFETIME.LEAK') 'Unexpected readback value was ignored'

# The same append fails at capacity and succeeds with a free slot.
$d = Copy-Fixture capacity projects/queue
Edit-Fixture "$d/src/main.c" 'init(&queue, 4)' 'init(&queue, 1)'
Edit-Fixture "$d/src/main.c" '    tk_queue_clear(&queue);
    printf(' '    if (tk_queue_push(&queue, 2) == 0) { return 9; }
    tk_queue_clear(&queue);
    printf('
$null = Invoke-SafetyCase capacity $d 0
Edit-Fixture "$d/src/main.c" 'init(&queue, 1)' 'init(&queue, 2)'
$null = Invoke-SafetyCase remaining-capacity $d 1

foreach ($case in @(
    @('weak-bound','vendor/store/src/store.c','count >=','count >'),
    @('bad-index','vendor/store/src/store.c','values[index]','values[index+1]'),
    @('wrong-size','vendor/store/src/store.c','(size_t)capacity','(size_t)1'),
    @('no-cleanup','src/main.c','tk_queue_clear(&queue);',''),
    @('early-output','src/main.c','&value','&queue'),
    @('unchecked-init','src/main.c','if (tk_queue_init(&queue, 4) != 0)','tk_queue_init(&queue, 4); if (0)'),
    @('child-leak','vendor/store/src/store.c','free(store->values);','')
)) {
    $d = Copy-Fixture $case[0] projects/queue
    Edit-Fixture "$d/$($case[1])" $case[2] $case[3]
    $r = Invoke-SafetyCase $case[0] $d @(1,2)
    if ($case[0] -eq 'no-cleanup') { Assert-Condition ($r.findings.rule -contains 'TK.LIFETIME.LEAK') 'Lost leak detection' }
}

$d = Join-Path $work 'mini'
[void][IO.Directory]::CreateDirectory("$d/src/front")
$fixture = @'
const opts = .{ .files = &.{ "src/front/x.c" }, .flags = &.{ "-std=c11" } };
pub fn build(b: *std.Build) void {
    const lib = b.addModule("example", .{ .root_source_file = b.path("src/root.zig") });
    lib.addCSourceFiles(opts);
}
'@
$fixture | Set-Content -LiteralPath "$d/build.zig" -Encoding utf8NoBOM
'int f(void) { return 42; }' | Set-Content -LiteralPath "$d/src/front/x.c" -Encoding utf8NoBOM
'const dep = @import("front/dep.zig");' | Set-Content -LiteralPath "$d/src/root.zig" -Encoding utf8NoBOM
'pub fn g() i32 { return 42; }' | Set-Content -LiteralPath "$d/src/front/dep.zig" -Encoding utf8NoBOM
$r = Invoke-SafetyCase mini $d 2
Assert-Condition ($r.scope.source_count -eq 3 -and $r.analysis_summary.passed_functions -eq 2) 'Mini import closure'
foreach ($test in @(@('missing','"src/front/lost.c"'),@('escape','"../other.c"'),@('dynamic','source_path'))) {
    $fixture.Replace('"src/front/x.c"',$test[1]) | Set-Content -LiteralPath "$d/build.zig" -Encoding utf8NoBOM
    $r = Invoke-SafetyCase $test[0] $d 2
    Assert-Condition ($r.scope.build_zig.inputs.kind -notcontains 'C') 'Unexpected C input'
}
'{' | Set-Content -LiteralPath "$d/truekeel.json" -Encoding utf8NoBOM
$r = Invoke-SafetyCase malformed $d 2
Assert-Condition (!$r.scope.build_zig) 'Malformed explicit configuration bypassed'

$script = Get-Content -LiteralPath "$col/build.zig" -Raw -Encoding utf8
$block = [regex]::Match($script,'(?s)const\s+c_frontend\b.*?\.files\s*=\s*&\.\{(.*?)\}').Groups[1].Value
$expected = @([regex]::Matches($block,'"([^"]+\.c)"') | ForEach-Object { $_.Groups[1].Value })
Assert-Condition ($expected.Count -ge 8) 'Review the changed Col6Forge frontend declaration'
$r = Invoke-SafetyCase col6forge $col 2
$inventory = $r.scope.build_zig
Assert-Condition ($inventory.literal_options -and !$inventory.executed -and !$r.scope.trusted_auto_derivation) 'Build discovery mode changed'
Assert-Condition ($r.findings.rule -contains 'TK.ANALYSIS.BUILD_ZIG') 'Missing scope limitation'
$actual = @($inventory.inputs | Where-Object kind -eq C | ForEach-Object file)
foreach ($unit in $expected) {
    $header = [IO.Path]::ChangeExtension($unit,'.h')
    Assert-Condition ($inventory.inputs.file -contains $header) "Missing quoted header $header"
}
Assert-Condition (!(Compare-Object $expected $actual)) 'C frontend coverage changed'
foreach ($f in $inventory.inputs) {
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $col $f.file)).Hash
    Assert-Condition ($hash -eq $f.sha256) "Input drift in $($f.file)"
}
$frontDir = Join-Path $col 'src/frontend'
foreach ($file in Get-ChildItem -LiteralPath $frontDir -Recurse -File -Filter *.zig) {
    $path = [IO.Path]::GetRelativePath($col,$file.FullName).Replace('\','/')
    Assert-Condition ($inventory.inputs.file -contains $path) "Missing Zig frontend input $path"
}
foreach ($path in ($expected + @('src/root.zig' ,'src/main.zig','src/frontend/mod.zig','src/frontend/lexer.zig','src/frontend/parser/mod.zig','src/frontend/free_form.zig'))) {
    Assert-Condition ($inventory.inputs.file -contains $path) "Missing $path"
}
foreach ($path in ($expected + @('src/frontend/lexer.zig','src/frontend/free_form/mod.zig','src/frontend/free_form/scan.zig','src/frontend/fixed_form.zig'))) {
    Assert-Condition ($r.functions.file -contains $path) "No checked functions in $path"
}
Assert-Condition ($r.scope.required_count -eq $r.functions.Count -and $r.functions.Count -gt 0) 'Coverage accounting mismatch'
Assert-Condition (($inventory.declared_flags -join ' ') -eq '-std=c11 -pedantic-errors -Wall -Wextra') 'Review changed C flags'
$rows | ConvertTo-Json | Set-Content -LiteralPath "$work/results.json" -Encoding utf8NoBOM
Write-Host "$($rows.Count) frontend regression cases passed. Col6Forge safety remains INCOMPLETE."
