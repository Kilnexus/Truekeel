#include "proj_internal.h"
#include "delivery_native_internal.h"

static int core_write(const char *path, const char *text, char *err, size_t cap) {
    return tk_write_atomic(path, text, strlen(text), err, cap);
}

int dl_core_main(const char *dll_in, const char *work_in, const char *zig_in, const char *report) {
    char *dll = tk_proj_full_path(dll_in), *work = tk_proj_full_path(work_in);
    if (!dll || !work || !tk_path_is_file(dll)) { free(dll); free(work); return pj_emit_failure("TK.DELIVERY.CORE_DLL", "core DLL or work directory is invalid"); }
    if (!tk_path_is_dir(work)) tk_path_ensure_dir(work);
    const char *zig = zig_in && *zig_in ? zig_in : getenv("TRUEKEEL_ZIG"); if (!zig || !*zig) zig = "zig";
    TkBuf b; char err[512] = "";
    char digest[65] = ""; long long bytes = 0;
    if (tk_read_file(dll, &b, 320U * 1024U * 1024U, err, sizeof(err))) { tk_sha256_hex(b.data ? b.data : "", b.len, digest); bytes = (long long)b.len; tk_buf_free(&b); }
    char *src = tk_path_join(work, "core_probe.c"), *exe = tk_path_join(work, "core_probe.exe");
    const char *probe =
        "#include <windows.h>\n#include <stdio.h>\n#include <stddef.h>\n"
        "typedef struct { const char *key; int status; unsigned issue; } E;\n"
        "typedef int (*Fn)(E*, size_t, E*, size_t, size_t, size_t);\n"
        "static int run(Fn f, E* p, size_t pn, E* o, size_t on) { return f(p, pn, o, on, 0, 0); }\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc < 2) return 2; HMODULE h = LoadLibraryA(argv[1]); if (!h) { printf(\"{\\\"load\\\":0}\\n\"); return 3; }\n"
        "  const char *syms[] = {\"tk_budget\",\"tk_includes\",\"tk_parse_zig\",\"tk_reconcile\",\"tk_zig\",\"tk_zig_nodes\"};\n"
        "  int exports = 1; for (int i=0;i<6;++i) if (!GetProcAddress(h, syms[i])) exports = 0;\n"
        "  Fn f = (Fn)GetProcAddress(h, \"tk_reconcile\"); if (!f) return 4;\n"
        "  E a[] = {{\"a\",0,0}}, b[] = {{\"a\",0,0},{\"b\",0,0}}, v[] = {{\"a\",1,0}}, dup[] = {{\"a\",0,0},{\"a\",0,0}};\n"
        "  int positive = run(f, a, 1, a, 1); int missing = run(f, b, 2, a, 1);\n"
        "  int violated = run(f, a, 1, v, 1); int unexpected = run(f, a, 1, b, 2);\n"
        "  int duplicate = run(f, dup, 2, a, 1);\n"
        "  printf(\"{\\\"exports\\\":%d,\\\"positive\\\":%d,\\\"missing\\\":%d,\\\"violated\\\":%d,\\\"unexpected\\\":%d,\\\"duplicate\\\":%d}\\n\", exports, positive, missing, violated, unexpected, duplicate);\n"
        "  FreeLibrary(h); return 0;\n}\n";
    int built = core_write(src, probe, err, sizeof(err));
    const char *ba[8]; size_t bn = 0; ba[bn++] = zig; ba[bn++] = "cc"; ba[bn++] = "-std=c11"; ba[bn++] = src; ba[bn++] = "-o"; ba[bn++] = exe;
    TkProcessResult bc; tk_process_result_init(&bc); int bran = built && tk_run_process(ba, bn, work, NULL, NULL, 0, 120000, &bc, err, sizeof(err));
    TkProcessResult r; tk_process_result_init(&r); int ran = 0; const char *stdout_text = "";
    if (bran && bc.exit_code == 0) { const char *ra[2] = {exe, dll}; ran = tk_run_process(ra, 2, work, NULL, NULL, 0, 120000, &r, err, sizeof(err)); if (ran && r.stdout_text.data) stdout_text = r.stdout_text.data; }
    int matched = ran && r.exit_code == 0 && strstr(stdout_text, "\"exports\":1") && strstr(stdout_text, "\"positive\":0") &&
                  strstr(stdout_text, "\"missing\":2") && strstr(stdout_text, "\"violated\":1") && strstr(stdout_text, "\"unexpected\":2") && strstr(stdout_text, "\"duplicate\":2");
    int status = matched ? TK_PASSED : (ran && r.exit_code == 0 ? TK_VIOLATED : TK_INCOMPLETE);
    TkJson *fs = tk_json_new_array(0);
    if (!matched) {
        TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", tk_status_name(status));
        tk_json_object_set_z(f, "rule", "TK.DELIVERY.CORE_DLL"); tk_json_object_set_z(f, "path", "truekeel.dll");
        tk_json_object_set_z(f, "detail", status == TK_VIOLATED ? "core DLL reconcile cases disagree" : "fresh native probe could not exercise the DLL");
        tk_json_array_push(fs, f);
    }
    TkJson *out = tk_json_new_object(12); tk_json_object_set_z(out, "status", tk_status_name(status)); tk_json_object_set(out, "findings", fs);
    tk_json_object_set_z(out, "dll", dll); tk_json_object_set_z(out, "dll_sha256", digest); tk_json_object_set_int(out, "dll_bytes", bytes);
    tk_json_object_set_z(out, "workdir", work); tk_json_object_set_int(out, "process_exit", ran ? r.exit_code : -1);
    tk_json_object_set_z(out, "process_stdout", stdout_text);
    tk_json_object_set_z(out, "verifier", "fresh native C subprocess compiled by zig cc; LoadLibraryW/GetProcAddress; no Python");
    tk_json_object_set_bool(out, "matched", matched ? 1 : 0);
    TkJson *exp = tk_json_new_object(5); tk_json_object_set_int(exp, "positive", 0); tk_json_object_set_int(exp, "missing", 2);
    tk_json_object_set_int(exp, "violated", 1); tk_json_object_set_int(exp, "unexpected", 2); tk_json_object_set_int(exp, "duplicate", 2);
    tk_json_object_set(out, "expected", exp);
    char *rp = report ? tk_proj_full_path(report) : NULL;
    if (rp) { tk_proj_write_json(rp, out, err, sizeof(err)); free(rp); }
    printf("Delivery core-dll  %s  dll=%s\n", tk_status_name(status), dll);
    tk_process_result_free(&bc); tk_process_result_free(&r); tk_json_free(out); free(src); free(exe); free(dll); free(work); return status;
}
