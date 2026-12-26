#include "proj_internal.h"
#include "delivery_native_internal.h"

static void dc_finding(TkJson *fs, const char *status, const char *rule, const char *path, const char *detail) {
    TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", status); tk_json_object_set_z(f, "rule", rule);
    tk_json_object_set_z(f, "path", path); tk_json_object_set_z(f, "detail", detail); tk_json_array_push(fs, f);
}

static int dc_write(const char *path, const char *text, char *err, size_t errcap) {
    return tk_write_atomic(path, text, strlen(text), err, errcap);
}

static void dc_process_record(TkJson *c, const char *name, TkProcessResult *r, int ran) {
    tk_json_object_set_int(c, name, ran ? r->exit_code : -1);
    if (!ran) tk_json_object_set_z(c, "launch_error", "process could not start");
}

static int dc_run(const char *zig, const char *dir, const char *work, const char *dll,
                  const char *report, const char *work_report, TkJson *consumers, TkJson *findings, int *status) {
    (void)dir;
    char *cfile = tk_path_join(work, "consumer.c"), *cexe = tk_path_join(work, "consumer-c.exe");
    char *zfile = tk_path_join(work, "consumer.zig"), *zexe = tk_path_join(work, "consumer-zig.exe"), *zbin = tk_path_join(work, "bindings.zig");
    TkBuf cs; tk_buf_init(&cs);
    tk_buf_puts(&cs, "#include <stdio.h>\n#include <delivery/delivery.h>\nint main(void) {\n"
        "    int32_t a = tk_lib_add(40, 2);\n    int32_t b = tk_lib_mul(6, 7);\n"
        "    printf(\"delivery-ok:%d:%d\\n\", (int)a, (int)b);\n    return (a == 42 && b == 42) ? 0 : 1;\n}\n");
    char err[512] = ""; (void)dc_write(cfile, cs.data ? cs.data : "", err, sizeof(err)); tk_buf_free(&cs);
    const char *argv[16]; size_t argc = 0;
    argv[argc++] = zig; argv[argc++] = "cc"; argv[argc++] = "-std=c17";
    char *inc = (char *)malloc(strlen(dir) + 16); sprintf(inc, "-I%s\\include", dir); argv[argc++] = inc;
    argv[argc++] = cfile; argv[argc++] = dll; argv[argc++] = "-o"; argv[argc++] = cexe;
    TkProcessResult b; tk_process_result_init(&b); int bran = tk_run_process(argv, argc, work, NULL, NULL, 0, 120000, &b, err, sizeof(err));
    TkJson *jc = tk_json_new_object(9); tk_json_object_set_z(jc, "language", "C"); tk_json_object_set_z(jc, "status", "FAILED");
    dc_process_record(jc, "build_exit", &b, bran);
    TkProcessResult r; tk_process_result_init(&r); int rran = 0;
    if (bran && b.exit_code == 0) {
        char *dp = (char *)malloc(strlen(dll)); strcpy(dp, dll); char *bs = strrchr(dp, '\\'), *fs = strrchr(dp, '/'); char *slash = (bs && fs) ? (bs > fs ? bs : fs) : (bs ? bs : fs); if (slash) *slash = 0;
        char *path = (char *)malloc(strlen(dp) + strlen(getenv("PATH") ? getenv("PATH") : "") + 3);
        sprintf(path, "%s;%s", dp, getenv("PATH") ? getenv("PATH") : "");
        const char *ra[1] = {cexe}; char *oldpath = getenv("PATH") ? tk_strdup(getenv("PATH")) : NULL;
        SetEnvironmentVariableA("PATH", path);
        rran = tk_run_process(ra, 1, work, NULL, NULL, 0, 30000, &r, err, sizeof(err));
        if (oldpath) SetEnvironmentVariableA("PATH", oldpath); free(oldpath); free(path); free(dp);
        if (rran) dc_process_record(jc, "run_exit", &r, 1); else dc_process_record(jc, "run_exit", &r, 0);
        int good = rran && r.exit_code == 0 && r.stdout_text.data && !strncmp(r.stdout_text.data, "delivery-ok:42:42", r.stdout_text.len < 17 ? r.stdout_text.len : 17) && r.stdout_text.len >= 17;
        if (good) tk_json_object_set_z(jc, "status", "PASSED");
    }
    if (strlen(err) && (!bran || b.exit_code != 0)) dc_finding(findings, "VIOLATED", "TK.DELIVERY.CONSUMER", "consumer.c", err);
    if (!strcmp(tk_json_get_str(jc, "status", ""), "FAILED")) dc_finding(findings, "VIOLATED", "TK.DELIVERY.CONSUMER", "consumer.c", "independent C consumer failed");
    tk_json_object_set_z(jc, "header", "include/delivery/delivery.h");
    tk_json_object_set_z(jc, "library", "lib/queue.dll");
    tk_json_object_set_z(jc, "library_sha256", "");
    tk_json_array_push(consumers, jc);
    tk_process_result_free(&b); tk_process_result_free(&r); free(inc);

    const char *ta[8]; size_t tac = 0; ta[tac++] = zig; ta[tac++] = "translate-c";
    char *inc2 = (char *)malloc(strlen(dir) + 16); sprintf(inc2, "-I%s\\include", dir); ta[tac++] = inc2;
    char *hp = tk_path_join(dir, "include\\delivery\\delivery.h"); ta[tac++] = hp;
    TkProcessResult tr; tk_process_result_init(&tr); int tran = tk_run_process(ta, tac, work, NULL, NULL, 0, 120000, &tr, err, sizeof(err));
    TkJson *jz = tk_json_new_object(9); tk_json_object_set_z(jz, "language", "Zig"); tk_json_object_set_z(jz, "status", "FAILED");
    dc_process_record(jz, "translate_exit", &tr, tran);
    if (tran && tr.exit_code == 0 && tr.stdout_text.len > 0) {
        tk_write_atomic(zbin, tr.stdout_text.data, tr.stdout_text.len, err, sizeof(err));
        dc_write(zfile, "const c = @import(\"bindings.zig\");\npub fn main() u8 {\n"
            "    const a = c.tk_lib_add(40, 2);\n    const b = c.tk_lib_mul(6, 7);\n"
            "    if (a == 42 and b == 42) return 0;\n    return 1;\n}\n", err, sizeof(err));
        const char *za[10]; size_t zac = 0; za[zac++] = zig; za[zac++] = "build-exe"; za[zac++] = "-lc";
        char *inc3 = (char *)malloc(strlen(dir) + 16); sprintf(inc3, "-I%s\\include", dir); za[zac++] = inc3;
        char *emit = (char *)malloc(strlen(zexe) + 16); sprintf(emit, "-femit-bin=%s", zexe); za[zac++] = emit;
        za[zac++] = zfile; za[zac++] = dll;
        TkProcessResult zb; tk_process_result_init(&zb); int zbran = tk_run_process(za, zac, work, NULL, NULL, 0, 120000, &zb, err, sizeof(err));
        dc_process_record(jz, "build_exit", &zb, zbran);
        TkProcessResult zr; tk_process_result_init(&zr); int zrran = 0;
        if (zbran && zb.exit_code == 0) {
            char *dp = (char *)malloc(strlen(dll)); strcpy(dp, dll); char *bs = strrchr(dp, '\\'), *fs = strrchr(dp, '/'); char *slash = (bs && fs) ? (bs > fs ? bs : fs) : (bs ? bs : fs); if (slash) *slash = 0;
            char *path = (char *)malloc(strlen(dp) + strlen(getenv("PATH") ? getenv("PATH") : "") + 3); sprintf(path, "%s;%s", dp, getenv("PATH") ? getenv("PATH") : "");
            const char *ra[1] = {zexe}; char *oldpath = getenv("PATH") ? tk_strdup(getenv("PATH")) : NULL;
            SetEnvironmentVariableA("PATH", path);
            zrran = tk_run_process(ra, 1, work, NULL, NULL, 0, 30000, &zr, err, sizeof(err));
            if (oldpath) SetEnvironmentVariableA("PATH", oldpath); free(oldpath); free(path); free(dp);
            dc_process_record(jz, "run_exit", &zr, zrran);
            if (zrran && zr.exit_code == 0) tk_json_object_set_z(jz, "status", "PASSED");
        }
        if (zbran && zb.exit_code != 0) dc_finding(findings, "VIOLATED", "TK.DELIVERY.CONSUMER", "consumer.zig", err);
        tk_process_result_free(&zb); tk_process_result_free(&zr); free(inc3); free(emit);
    }
    if (!tran || tr.exit_code != 0) dc_finding(findings, "VIOLATED", "TK.DELIVERY.ZIG", "consumer.zig", "translate-c of installed header failed");
    if (!strcmp(tk_json_get_str(jz, "status", ""), "FAILED")) dc_finding(findings, "VIOLATED", "TK.DELIVERY.CONSUMER", "consumer.zig", "independent Zig consumer failed");
    tk_json_object_set_z(jz, "header", "include/delivery/delivery.h"); tk_json_object_set_z(jz, "library", "lib/queue.dll"); tk_json_object_set_z(jz, "library_sha256", "");
    tk_json_array_push(consumers, jz);
    tk_process_result_free(&tr); free(inc2); free(hp);
    int failed = 0; for (size_t i = 0; i < findings->as.array.len; ++i) if (!strcmp(tk_json_get_str(findings->as.array.items[i], "status", ""), "VIOLATED")) failed = 1;
    *status = failed ? TK_VIOLATED : TK_PASSED;
    if (report || work_report) {
        TkJson *out = tk_json_new_object(4); tk_json_object_set_z(out, "status", tk_status_name(*status)); tk_json_object_set(out, "consumers", consumers); tk_json_object_set(out, "findings", findings);
        tk_json_object_set_bool(out, "isolated", 1); const char *rp = report ? report : work_report; tk_proj_write_json(rp, out, err, sizeof(err)); tk_json_free(out);
    }
    printf("Delivery consume  %s  C %s  Zig %s\n", tk_status_name(*status), tk_json_get_str(jc, "status", ""), tk_json_get_str(jz, "status", ""));
    free(cfile); free(cexe); free(zfile); free(zexe); free(zbin); return *status;
}

int dl_consume_main(const char *dir, const char *work_in, const char *zig_in, const char *report) {
    char *dir_abs = tk_proj_full_path(dir); if (!dir_abs) return pj_emit_failure("TK.DELIVERY.SOURCE", "cannot resolve install directory");
    TkJson *m = NULL, *vf = NULL; int st = TK_INCOMPLETE;
    dl_verify_tree(dir_abs, &m, &vf, &st);
    if (st != TK_PASSED) {
        TkJson *out = tk_json_new_object(4); tk_json_object_set_z(out, "status", tk_status_name(st)); tk_json_object_set(out, "findings", vf);
        tk_json_object_set(out, "consumers", tk_json_new_array(0)); tk_json_object_set_bool(out, "isolated", 1); free(dir_abs);
        char err[256] = ""; if (report) tk_proj_write_json(report, out, err, sizeof(err)); tk_json_free(out); if (m) tk_json_free(m); return st;
    }
    const TkJson *arts = tk_json_get(m, "artifacts"), *files = tk_json_get(m, "files");
    const char *dllrel = NULL;
    for (size_t i = 0; arts && arts->kind == TK_JSON_ARRAY && i < arts->as.array.len; ++i) {
        const char *p = tk_json_get_str(arts->as.array.items[i], "path", ""); if (strstr(p, ".dll")) { dllrel = p; break; }
    }
    const char *hrel = NULL;
    for (size_t i = 0; files && files->kind == TK_JSON_ARRAY && i < files->as.array.len; ++i) {
        const char *p = tk_json_get_str(files->as.array.items[i], "path", ""); if (strstr(p, ".h")) { hrel = p; break; }
    }
    TkJson *findings = tk_json_new_array(0);
    if (!dllrel || !hrel) {
        dc_finding(findings, "INCOMPLETE", "TK.DELIVERY.CONSUME", "install.json", "install tree needs a DLL and at least one public header");
        TkJson *out = tk_json_new_object(4); tk_json_object_set_z(out, "status", "INCOMPLETE"); tk_json_object_set(out, "findings", findings); tk_json_object_set(out, "consumers", tk_json_new_array(0)); tk_json_object_set_bool(out, "isolated", 1);
        char err[256] = ""; if (report) tk_proj_write_json(report, out, err, sizeof(err)); tk_json_free(out); tk_json_free(vf); if (m) tk_json_free(m); free(dir_abs); return TK_INCOMPLETE;
    }
    char *work = tk_proj_full_path(work_in); if (!work) { tk_json_free(findings); tk_json_free(vf); if (m) tk_json_free(m); free(dir_abs); return pj_emit_failure("TK.DELIVERY.WORK", "cannot resolve consumer workdir"); }
    if (!tk_path_is_dir(work)) tk_path_ensure_dir(work);
    const char *zig = zig_in && *zig_in ? zig_in : getenv("TRUEKEEL_ZIG"); if (!zig || !*zig) zig = "zig";
    char *dll = tk_path_join(dir_abs, dllrel);
    TkJson *consumers = tk_json_new_array(0); int status = TK_PASSED;
    dc_run(zig, dir_abs, work, dll, report, NULL, consumers, findings, &status);
    free(dll); free(work); tk_json_free(vf); if (m) tk_json_free(m); free(dir_abs); return status;
}
