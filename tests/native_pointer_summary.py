#!/usr/bin/env python3
"""Native safety regression for function summaries over pointer parameters.

This driver only talks to the native `truekeel safety` CLI.  It builds clean
fixtures, runs the product binary and checks exit code, verdict, findings and
the generated function-summary evidence.  It is deliberately independent of
the historical Python implementation.
"""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EXE = ROOT / "zig-out" / "bin" / "truekeel.exe"
CC_ROW = [{"directory": ".", "file": "main.c",
           "arguments": ["zig", "clang", "-std=c11", "-c", "main.c"]}]
CFG = {"targets": {"app": {"kind": "c-object", "compile_commands": "compile_commands.json"}}}


def finding_tuples(report):
    return {(f.get("target"), f.get("rule"), f.get("path"), f.get("line")) for f in report.get("findings", [])}


def cases():
    out = {}

    def add(name, source, status, rc, *, rules=(), absent_rules=(), files=None,
            config=None, compile_rows=None, check=None):
        out[name] = dict(source=source, status=status, rc=rc, rules=set(rules),
                         absent_rules=set(absent_rules), files=files or {},
                         config=config, compile_rows=compile_rows, check=check)

    # Positive controls: ignored scalar and ignored pointer parameters.
    add("plain-ignored-scalar",
        "int field(int p){return 3;}\nint entry(void){int n=1; return field(n);}\n",
        "PASSED", 0)
    add("pointer-ignored",
        "int field(int *p){return 3;}\nint entry(void){int n=1; return field(&n);}\n",
        "PASSED", 0,
        check=lambda r: summary_check(r, "field", pointer_effects={0: (False, False, False, False)}))

    def null_compare(r):
        summary_check(r, "field", pointer_effects={0: (False, False, False, False)})
    add("pointer-null-compare-only",
        "int field(int *p){ if (p == 0) return 1; return 3; }\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "PASSED", 0, check=null_compare)
    add("pointer-local-alias-unused",
        "int field(int *p){ int *q = p; return 3; }\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "PASSED", 0,
        check=lambda r: summary_check(r, "field", pointer_effects={0: (False, False, False, False)}))
    add("pointer-scalar-defined-unknown-range",
        "int field(int p){return 3;}\nint entry(int x){return field(x);}\n",
        "PASSED", 0)

    # Negative controls: the moment a pointer parameter has an observable
    # effect, the caller must not consume an effect-free summary.
    add("pointer-write-effect",
        "int field(int *p){ *p = 3; return 0; }\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", pointer_effects={0: (False, True, False, False)}))
    add("pointer-read-effect",
        "int field(int *p){return *p;}\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "PASSED", 0,
        check=lambda r: (summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                       read_extent={0: (0, 4)}),
                         precondition_check(r, "field", "p", 0, 4)))
    add("pointer-free-effect",
        "void free(void *p);\n"
        "int field(int *p){ free(p); return 3; }\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", pointer_effects={0: (False, False, True, False)}))
    add("pointer-return-escape",
        "int *field(int *p){ return p; }\n"
        "int entry(void){int n=1; int *q = field(&n); return q != 0; }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", require_return_pointer=True))
    add("pointer-store-escape",
        "int field(int *p, int **out){ *out = p; return 0; }\n"
        "int entry(void){int n=1; int *out=0; return field(&n, &out); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", pointer_effects={0: (False, False, False, True)}))
    add("pointer-partial-read",
        "int field(int *p, int c){ if (c) { return *p; } return 3; }\n"
        "int entry(void){int n=1; return field(&n, 1); }\n",
        "PASSED", 0,
        check=lambda r: summary_check(r, "field", pointer_effects={0: "read_on_some_exit"}))

    # Phase 2: explicit read premises, discharged only by a proven actual.
    add("read-minimal",
        "int field(const int *p){if(p==0)return 0; return *p;}\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "PASSED", 0,
        check=lambda r: (summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                       read_extent={0: (0, 4)}),
                         precondition_check(r, "field", "p", 0, 4)))
    add("read-from-calloc",
        "void *calloc(unsigned long long n, unsigned long long s);\n"
        "void free(void *p);\n"
        "int field(const int *p){if(p==0)return 0; return *p;}\n"
        "int entry(void){int *p=calloc(1, sizeof(int)); if(p==0)return 1; int r=field(p); free(p); return r;}\n",
        "PASSED", 0,
        check=lambda r: summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                      read_extent={0: (0, 4)}))
    add("read-from-local-array",
        "int field(const int *p){if(p==0)return 0; return *p;}\n"
        "int entry(void){int a[2]={3,4}; return field(a);}\n",
        "PASSED", 0,
        check=lambda r: summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                      read_extent={0: (0, 4)}))
    add("read-struct-field-initialized",
        "struct Box { int n; };\n"
        "int field(struct Box *p){if(p==0)return 0; return p->n;}\n"
        "int entry(void){struct Box b={0};return field(&b);}\n",
        "PASSED", 0,
        check=lambda r: (summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                       read_extent={0: (0, 4)}),
                         precondition_check(r, "field", "p", 0, 4)))
    add("read-pair-field-initialized",
        "struct Pair { int a; int b; };\n"
        "int field(const struct Pair *p){if(p==0)return 0; return p->b;}\n"
        "int entry(void){struct Pair q; q.a=1; q.b=2; return field(&q);}\n",
        "PASSED", 0,
        check=lambda r: (summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                       read_extent={0: (4, 8)}),
                         precondition_check(r, "field", "p", 4, 8)))
    add("read-unknown-actual-not-discharged",
        "int field(const int *p){if(p==0)return 0; return *p;}\n"
        "int entry(const int *q){return field(q);}\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                      read_extent={0: (0, 4)}))
    add("read-uninitialized-actual-not-discharged",
        "int field(const int *p){if(p==0)return 0; return *p;}\n"
        "int entry(void){int n; return field(&n);}\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})
    add("read-insufficient-actual-extent",
        "int field(const int *p){if(p==0)return 0; return p[1];}\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                      read_extent={0: (4, 8)}))
    add("read-wrong-pointee-type",
        "struct Box { int n; };\n"
        "int field(const struct Box *p){if(p==0)return 0; return p->n;}\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                      read_extent={0: (0, 4)}))
    add("read-partial-struct-initialization",
        "struct Pair { int a; int b; };\n"
        "int field(const struct Pair *p){if(p==0)return 0; return p->b;}\n"
        "int entry(void){struct Pair q; q.a=1; return field(&q);}\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", pointer_effects={0: (True, False, False, False)},
                                      read_extent={0: (4, 8)}))
    add("read-plus-write-not-discharged",
        "int field(int *p){int x=*p; *p=x+1; return x;}\n"
        "int entry(void){int n=1; return field(&n);}\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        check=lambda r: summary_check(r, "field", pointer_effects={0: (True, True, False, False)}))

    # Phase 3 continued: parameter struct field shadow state, explicit write
    # premises, read-after-write, and source-line identity through includes.
    add("param-field-write-then-read",
        "struct S { int n; };\n"
        "int f(struct S *p){ p->n=7; return p->n; }\n",
        "PASSED", 0,
        check=lambda r: (precondition_check(r, "f", "p", 0, 4, kind="write"),
                         not any(p.get("kind") == "read" for p in fn_preconditions(r, "f"))))
    add("param-field-read-then-write",
        "struct S { int n; };\n"
        "int f(struct S *p){ int x=p->n; p->n=x+1; return p->n; }\n",
        "PASSED", 0,
        check=lambda r: (precondition_check(r, "f", "p", 0, 4, kind="read"),
                         precondition_check(r, "f", "p", 0, 4, kind="write")))
    add("scalar-param-write-precondition",
        "void set(int *p){ *p=7; }\n",
        "PASSED", 0,
        check=lambda r: precondition_check(r, "set", "p", 0, 4, kind="write"))
    add("summary-line-map-with-include",
        "#include <stdlib.h>\n"
        "int field(int *p){return 3;}\n"
        "int entry(void){int n=1;return field(&n);}\n",
        "PASSED", 0,
        check=lambda r: next(s for s in r["analysis_summary"]["function_summaries"]
                             if s["symbol"] == "field").get("line") == 2)
    add("write-through-uninit-local",
        "int f(void){ int *q; *q=7; return 0; }\n",
        "VIOLATED", 1, rules={"TK.MEMORY.UNINITIALIZED"})

    # Phase 3 continued: caller-owned buffer fields, explicit field-buffer
    # premises and ownership release of pointer parameters/fields.
    add("field-buffer-write-premise",
        "struct Buf { int *v; int n; };\n"
        "int put(struct Buf *b, int x){ b->v[0]=x; return 0; }\n",
        "PASSED", 0,
        check=lambda r: field_buffer_check(r, "put", "field_buffer_write", "b", "v"))
    add("field-buffer-read-premise",
        "struct Buf { int *v; int n; };\n"
        "int get(struct Buf *b){ return b->v[0]; }\n",
        "PASSED", 0,
        check=lambda r: field_buffer_check(r, "get", "field_buffer_read", "b", "v"))
    add("field-buffer-unknown-index-premise",
        "struct Buf { int *v; int n; };\n"
        "int put(struct Buf *b, int i){ b->v[i]=1; return 0; }\n",
        "PASSED", 0,
        check=lambda r: field_buffer_check(r, "put", "field_buffer_write", "b", "v"))
    add("param-release-premise",
        "void free(void *p);\n"
        "void drop(int *p){ free(p); }\n",
        "PASSED", 0,
        check=lambda r: precondition_check(r, "drop", "p", None, None, kind="release"))
    add("param-double-release-violation",
        "void free(void *p);\n"
        "void bad(int *p){ free(p); free(p); }\n",
        "VIOLATED", 1, rules={"TK.LIFETIME.DOUBLE_FREE"})
    add("param-use-after-release-violation",
        "void free(void *p);\n"
        "int uaf(int *p){ free(p); return *p; }\n",
        "VIOLATED", 1, rules={"TK.LIFETIME.USE_AFTER_FREE"})
    add("field-buffer-release-premise",
        "struct Buf { int *v; int n; };\n"
        "void free(void *p);\n"
        "void drop(struct Buf *b){ free(b->v); }\n",
        "PASSED", 0)
    add("member-postincrement-updates-field",
        "struct S { int n; };\n"
        "int inc(struct S *p){ p->n++; return p->n; }\n",
        "PASSED", 0,
        check=lambda r: precondition_check(r, "inc", "p", 0, 4, kind="write"))
    add("summary-release-all-exits-consumed",
        "void *calloc(unsigned long long n, unsigned long long s);\n"
        "void free(void *p);\n"
        "void drop(int *p){ free(p); }\n"
        "int use(void){ int *p=calloc(1,4); if(p==0)return 1; drop(p); return 0; }\n",
        "PASSED", 0)
    add("summary-partial-release-not-consumed",
        "void free(void *p);\n"
        "void maybe_drop(int *p, int c){ if(c) free(p); }\n"
        "int use(int c){ int x=0; maybe_drop(&x,c); return 0; }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})

    # Unknown callee calls are never summarized.
    add("callee-unknown-call",
        "int helper(int);\n"
        "int field(int *p){ return helper(1); }\n"
        "int entry(void){int n=1; return field(&n); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})

    # Untrusted / unproven actual arguments must not be discharged.
    add("actual-unknown-pointer-param",
        "int field(int *p){return 3;}\n"
        "int entry(int *q){ return field(q); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})
    add("actual-uninitialized-pointer",
        "int field(int *p){return 3;}\n"
        "int entry(void){ int *q; return field(q); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})
    add("actual-uninitialized-scalar",
        "int field(int p){return 3;}\n"
        "int entry(void){ int n; return field(n); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})
    add("actual-pointer-for-scalar-formal",
        "int field(int p){return 3;}\n"
        "int entry(void){ int n=1; return field(&n); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})
    add("actual-scalar-for-pointer-formal",
        "int field(int *p){return 3;}\n"
        "int entry(void){ return field(7); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})
    add("call-argument-count-mismatch",
        "int field(int *p){return 3;}\n"
        "int entry(void){int n=1; return field(&n, 7); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"})

    # Ambiguous providers in the same target: no summary may be chosen.
    add("ambiguous-provider",
        "int field(int *p){return 3;}\n"
        "int entry(void){int n=1; return field(&n); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.AMBIGUOUS_CALL", "TK.ANALYSIS.UNSUPPORTED_CALL"},
        files={"dup.c": "int field(int *q){return 4;}\n"},
        compile_rows=CC_ROW + [{"directory": ".", "file": "dup.c",
                                "arguments": ["zig", "clang", "-std=c11", "-c", "dup.c"]}])

    # A summary generated for another target is not a provider for `app`.
    add("target-mismatch",
        "int field(int *p);\n"
        "int entry(void){int n=1; return field(&n); }\n",
        "INCOMPLETE", 2, rules={"TK.ANALYSIS.UNSUPPORTED_CALL"},
        files={
            "lib.c": "int field(int *p){ return 3; }\n",
            "app.json": json.dumps(CC_ROW),
            "lib.json": json.dumps([{"directory": ".", "file": "lib.c",
                                     "arguments": ["zig", "clang", "-std=c11", "-c", "lib.c"]}]),
        },
        config={"targets": {
            "app": {"kind": "c-object", "compile_commands": "app.json"},
            "lib": {"kind": "c-object", "compile_commands": "lib.json"},
        }})

    # Phase 3: newly allocated object returns, struct field relations and
    # child-resource ownership propagated through summaries.
    add("object-new-return-freed",
        "void *calloc(unsigned long long n, unsigned long long s);\n"
        "void free(void *p);\n"
        "int *make(void){ int *p = calloc(1, sizeof(int)); if(p==0) return 0; return p; }\n"
        "int use(void){ int *p = make(); if(p==0) return 1; p[0]=7; free(p); return 0; }\n",
        "PASSED", 0,
        check=lambda r: object_summary_check(r, "make", null_exits=False, fields=False))
    add("object-new-null-and-success",
        "void *calloc(unsigned long long n, unsigned long long s);\n"
        "void free(void *p);\n"
        "int *make(int n){ if(n<=0) return 0; int *p = calloc(1, sizeof(int)); if(p==0) return 0; return p; }\n"
        "int use(void){ int *p = make(1); if(p==0) return 1; p[0]=7; free(p); return 0; }\n",
        "PASSED", 0,
        check=lambda r: object_summary_check(r, "make", null_exits=True, fields=False))
    add("object-new-leak-negative",
        "void *calloc(unsigned long long n, unsigned long long s);\n"
        "void free(void *p);\n"
        "int *make(void){ int *p = calloc(1, sizeof(int)); if(p==0) return 0; return p; }\n"
        "int leak(void){ int *p = make(); if(p==0) return 1; p[0]=7; return 0; }\n",
        "VIOLATED", 1, rules={"TK.LIFETIME.LEAK"},
        check=lambda r: object_summary_check(r, "make", null_exits=False, fields=False))
    add("object-child-relation-released-first",
        "struct Box { int *values; int count; };\n"
        "void *calloc(unsigned long long n, unsigned long long s);\n"
        "void free(void *p);\n"
        "struct Box *make(void){ struct Box *s=calloc(1,sizeof(*s)); if(s==0)return 0; "
        "s->values=calloc(1,sizeof(int)); if(s->values==0){free(s);return 0;} s->count=0; return s; }\n"
        "int use(void){ struct Box *s=make(); if(s==0)return 1; s->values[0]=7; free(s->values); free(s); return 0; }\n",
        "PASSED", 0,
        check=lambda r: object_summary_check(r, "make", null_exits=False, fields=True))
    add("object-child-leak-parent-first",
        "struct Box { int *values; int count; };\n"
        "void *calloc(unsigned long long n, unsigned long long s);\n"
        "void free(void *p);\n"
        "struct Box *make(void){ struct Box *s=calloc(1,sizeof(*s)); if(s==0)return 0; "
        "s->values=calloc(1,sizeof(int)); if(s->values==0){free(s);return 0;} s->count=0; return s; }\n"
        "int use(void){ struct Box *s=make(); if(s==0)return 1; s->values[0]=7; free(s); return 0; }\n",
        "VIOLATED", 1, rules={"TK.LIFETIME.LEAK"},
        check=lambda r: (object_summary_check(r, "make", null_exits=False, fields=True),
                         any("owned child" in f.get("detail", "") for f in r["findings"])))
    return out


def fn_preconditions(report, function):
    fn = next(f for f in report.get("functions", []) if f.get("function") == function)
    return fn.get("pointer_preconditions") or []


def precondition_check(report, function, param, lo, hi, kind="read"):
    fn = next(f for f in report.get("functions", []) if f.get("function") == function)
    pps = fn.get("pointer_preconditions") or []
    if kind == "release":
        assert any(p.get("kind") == "release" and p.get("param") == param for p in pps), (function, param, pps)
    else:
        lo_key, hi_key = ("read_lo", "read_hi") if kind == "read" else ("write_lo", "write_hi")
        assert any(p.get("kind") == kind and p.get("param") == param and
                   p.get(lo_key) == lo and p.get(hi_key) == hi for p in pps), (function, param, kind, lo, hi, pps)
    assert any("pointer parameter reads/writes are verified per call site" in s
               for s in fn.get("preconditions", [])), fn.get("preconditions")


def field_buffer_check(report, function, kind, param, field):
    pps = fn_preconditions(report, function)
    assert any(p.get("kind") == kind and p.get("param") == param and p.get("field") == field
               for p in pps), (function, kind, param, field, pps)


def object_summary_check(report, symbol, null_exits, fields):
    hits = [s for s in report.get("analysis_summary", {}).get("function_summaries", [])
            if s.get("symbol") == symbol]
    assert len(hits) == 1, (symbol, len(hits))
    s = hits[0]
    assert s.get("status") == "PASSED", (symbol, s.get("status"))
    assert s["signature"]["return_pointer"] is True, s["signature"]
    kinds = [e.get("return_kind") for e in s.get("exits", [])]
    assert "new_resource" in kinds, kinds
    assert (("null" in kinds) == null_exits), kinds
    for e in s["exits"]:
        if e.get("return_kind") != "new_resource":
            continue
        desc = e.get("return_resource")
        assert isinstance(desc, dict) and desc.get("zeroed") is True, desc
        if fields:
            fs = {f.get("name"): f for f in desc.get("fields", [])}
            assert fs["values"].get("kind") == "resource", fs
            child = fs["values"].get("child", {})
            assert child.get("zeroed") is True and child.get("capacity", 0) > 0, child
            assert child.get("type") == "int32", child
            assert fs["count"].get("kind") == "int" and fs["count"].get("lo") == 0 and fs["count"].get("hi") == 0, fs
    return s


def summary_check(report, symbol, pointer_effects=None, require_return_pointer=False, read_extent=None):
    hits = [s for s in report.get("analysis_summary", {}).get("function_summaries", [])
            if s.get("symbol") == symbol]
    assert len(hits) == 1, (symbol, [s.get("status") for s in hits])
    s = hits[0]
    assert s.get("status") == "PASSED", (symbol, s.get("status"))
    sig = s.get("signature")
    assert isinstance(sig, dict), (symbol, "missing signature")
    if require_return_pointer:
        assert sig.get("return_pointer") is True, sig
        return
    assert sig.get("return_pointer") is False, sig
    assert sig.get("variadic") is False, sig
    exits = s.get("exits") or []
    assert exits, (symbol, "no exits")
    params = sig.get("params") or []
    for idx, want in (pointer_effects or {}).items():
        formal = next((p for p in params if p.get("index") == idx), None)
        assert formal and formal.get("is_pointer") is True, (symbol, idx, params)
        if want == "read_on_some_exit":
            seen = []
            for e in exits:
                pp = next((p for p in e.get("pointer_params", []) if p.get("index") == idx), None)
                assert pp is not None, (symbol, idx, "exit lacks pointer effect record")
                seen.append(pp.get("may_read"))
            assert True in seen and False in seen, (symbol, idx, seen)
            continue
        for e in exits:
            pp = next((p for p in e.get("pointer_params", []) if p.get("index") == idx), None)
            assert pp is not None, (symbol, idx, "exit lacks pointer effect record")
            got = (pp.get("may_read"), pp.get("may_write"), pp.get("may_release"), pp.get("escaped"))
            assert got == want, (symbol, idx, got, want)
            assert pp.get("may_retain") is False, pp
        if read_extent and idx in read_extent:
            lo, hi = read_extent[idx]
            for e in exits:
                pp = next((p for p in e.get("pointer_params", []) if p.get("index") == idx), None)
                assert pp is not None and pp.get("has_read") is True, (symbol, idx, pp)
                assert (pp.get("read_lo"), pp.get("read_hi")) == (lo, hi), (symbol, idx, pp)
    return s


def run_case(exe, work, name, spec):
    d = work / "cases" / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "main.c").write_text(spec["source"], encoding="utf-8", newline="\n")
    for rel, text in spec["files"].items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    (d / "compile_commands.json").write_text(
        json.dumps(spec["compile_rows"] or CC_ROW), encoding="utf-8", newline="\n")
    (d / "truekeel.json").write_text(
        json.dumps(spec["config"] or CFG), encoding="utf-8", newline="\n")
    rep = work / "reports" / (name + ".json")
    rep.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run([str(exe), "safety", "--root", str(d), "--report", str(rep)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    (work / "logs").mkdir(parents=True, exist_ok=True)
    (work / "logs" / (name + ".log")).write_bytes(proc.stdout + proc.stderr)
    report = json.loads(rep.read_text(encoding="utf-8"))
    assert (proc.returncode, report.get("status")) == (spec["rc"], spec["status"]), (
        name, proc.returncode, report.get("status"),
        [(f.get("target"), f.get("rule"), f.get("detail")) for f in report.get("findings", [])][:8])
    rules = {f.get("rule") for f in report.get("findings", [])}
    assert spec["rules"] <= rules, (name, "missing expected findings", spec["rules"] - rules, rules)
    assert not (spec["absent_rules"] & rules), (name, "unexpected findings", spec["absent_rules"] & rules)
    if spec["check"]:
        spec["check"](report)
    return {"case": name, "exit": proc.returncode, "status": report["status"],
            "findings": [{"target": f.get("target"), "rule": f.get("rule"),
                          "path": f.get("path"), "line": f.get("line")} for f in report.get("findings", [])]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=str(DEFAULT_EXE))
    ap.add_argument("--workdir", default=str(ROOT / ".tmp" / "n06a-pointer-summary"))
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    exe = Path(args.exe).resolve()
    if not exe.is_file():
        print(f"missing executable: {exe}", file=sys.stderr)
        return 2
    work = Path(args.workdir).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    rows = []
    for name, spec in cases().items():
        rows.append(run_case(exe, work, name, spec))
        print(f"ok  {name:42s} exit={rows[-1]['exit']} status={rows[-1]['status']}")
    summary = {"executable": str(exe), "count": len(rows), "cases": rows}
    if args.out:
        Path(args.out).write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(rows)} native pointer-summary cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
