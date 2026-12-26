#include "proj_internal.h"
#include "managed_exec.h"
#include "delivery_native_internal.h"

static char *dl_temp_report(const char *tag) {
    wchar_t tw[MAX_PATH]; char *tmp = NULL; DWORD n = GetTempPathW(MAX_PATH, tw);
    if (n > 0 && n < MAX_PATH) tmp = tk_wide_to_utf8(tw);
    if (!tmp) return NULL;
    char *p = (char *)malloc(strlen(tmp) + strlen(tag) + 80);
    if (p) sprintf(p, "%s\\truekeel-delivery-%s-%lu.json", tmp, tag, (unsigned long)GetCurrentProcessId());
    free(tmp); return p;
}

static void dl_json_set_clean(TkJson *o, const char *k, const char *v) { tk_json_object_set_z(o, k, v ? v : ""); }

static int dl_fault_point(const char *name) {
    const char *v = getenv("TK_DELIVERY_FAULT");
    return v && !strcmp(v, name);
}

static int dl_is_clean_rel(const char *s) {
    if (!s || !*s || s[0] == '/' || s[0] == '\\' || strstr(s, ":") || strstr(s, "..")) return 0;
    if (!strncmp(s, ".agent", 6) || !strncmp(s, ".tmp", 4) || !strncmp(s, ".to_delete", 10) || !strncmp(s, ".git", 4)) return 0;
    return 1;
}

static int dl_collect(const char *dir, const char *prefix, TkStringList *out, char *err, size_t errcap) {
    char *pat = tk_path_join(dir, "*"); wchar_t *pw = NULL;
    if (!pat || !tk_utf8_to_wide(pat, &pw)) { free(pat); snprintf(err, errcap, "allocation/path failed"); return 0; }
    free(pat); WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pw, &fd); free(pw);
    if (h == INVALID_HANDLE_VALUE) return 1;
    int ok = 1;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        char *name = tk_wide_to_utf8(fd.cFileName), *full = name ? tk_path_join(dir, name) : NULL;
        char *rel = name ? ((prefix && *prefix) ? (char *)malloc(strlen(prefix) + strlen(name) + 2) : tk_strdup(name)) : NULL;
        if (rel) { if (prefix && *prefix) sprintf(rel, "%s/%s", prefix, name); }
        if (!name || !full || !rel) { ok = 0; }
        else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { ok = dl_collect(full, rel, out, err, errcap); }
        else tk_string_list_add(out, rel);
        free(rel); free(name); free(full);
        if (!ok) break;
    } while (FindNextFileW(h, &fd));
    FindClose(h); return ok;
}

static int dl_cmp(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

static TkJson *dl_manifest_digest(const TkJson *manifest) {
    TkJson *copy = tk_json_deep_copy(manifest);
    tk_json_object_set(copy, "manifest_digest", tk_json_new_string_z(""));
    char *text = NULL; TkBuf b; tk_buf_init(&b);
    tk_json_write(&b, copy, 0, 0); text = b.data ? tk_strdup(b.data) : tk_strdup("");
    tk_buf_free(&b); tk_json_free(copy);
    char hex[65] = ""; tk_sha256_hex(text ? text : "", strlen(text ? text : ""), hex); free(text);
    return tk_json_new_string_z(hex);
}

static int dl_ensure_parent(const char *path) {
    char buf[1400]; snprintf(buf, sizeof(buf), "%s", path);
    for (size_t i = strlen(buf); i > 0; --i) if (buf[i - 1] == '\\' || buf[i - 1] == '/') { buf[i - 1] = 0; break; }
    return buf[0] ? tk_path_ensure_dir(buf) : 1;
}

static int dl_copy_file(const char *src, const char *dst, char *err, size_t errcap) {
    TkBuf b;
    if (!tk_read_file(src, &b, 128U * 1024U * 1024U, err, errcap)) return 0;
    int ok = dl_ensure_parent(dst) && tk_write_atomic(dst, b.data ? b.data : "", b.len, err, errcap);
    tk_buf_free(&b); return ok;
}

static void dl_finding(TkJson *findings, const char *status, const char *rule, const char *path, const char *detail) {
    TkJson *f = tk_json_new_object(5); dl_json_set_clean(f, "status", status); dl_json_set_clean(f, "rule", rule);
    dl_json_set_clean(f, "path", path); dl_json_set_clean(f, "detail", detail); tk_json_array_push(findings, f);
}

int dl_verify_tree(const char *dir, TkJson **manifest_out, TkJson **findings_out, int *status_out) {
    *manifest_out = NULL; TkJson *findings = tk_json_new_array(0); *findings_out = findings;
    int status = TK_PASSED;
    char *mp = tk_path_join(dir, "install.json"), err[512] = "";
    TkJson *m = tk_proj_read_json(mp, err, sizeof(err)); free(mp);
    if (!m || m->kind != TK_JSON_OBJECT) { if (m) tk_json_free(m); dl_finding(findings, "VIOLATED", "TK.DELIVERY.MANIFEST", "install.json", err[0] ? err : "install manifest missing or invalid"); *status_out = TK_VIOLATED; return 0; }
    *manifest_out = m;
    const char *fmt = tk_json_get_str(m, "format", ""); const char *want = "truekeel.install/1";
    if (strcmp(fmt, want)) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.MANIFEST", "install.json", "unsupported install manifest format"); status = TK_INCOMPLETE; }
    const TkJson *dig = tk_json_get(m, "manifest_digest");
    TkJson *exp = dl_manifest_digest(m);
    if (!dig || dig->kind != TK_JSON_STRING || strcmp(dig->as.string.data, exp->as.string.data)) {
        dl_finding(findings, "VIOLATED", "TK.DELIVERY.MANIFEST_DIGEST", "install.json", "manifest digest mismatch"); status = TK_VIOLATED;
    }
    tk_json_free(exp);
    if (!dl_verify_proof(m, findings)) status = TK_VIOLATED;
    const TkJson *files = tk_json_get(m, "files"), *arts = tk_json_get(m, "artifacts");
    TkStringList allowed; memset(&allowed, 0, sizeof(allowed)); tk_string_list_add(&allowed, "install.json");
    for (int pass = 0; pass < 2; ++pass) {
        const TkJson *arr = pass ? arts : files;
        if (!arr || arr->kind != TK_JSON_ARRAY) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.MANIFEST", "install.json", "missing files or artifacts list"); status = TK_INCOMPLETE; continue; }
        for (size_t i = 0; i < arr->as.array.len; ++i) {
            const TkJson *e = arr->as.array.items[i];
            const char *rel = tk_json_get_str(e, "path", ""), *sha = tk_json_get_str(e, "sha256", "");
            long long bytes = tk_json_get_int(e, "bytes", -1);
            if (!dl_is_clean_rel(rel)) { dl_finding(findings, "VIOLATED", "TK.DELIVERY.INTERNAL", rel, "install path is not clean/relative or names an internal directory"); status = TK_VIOLATED; continue; }
            int dup = 0; for (size_t k = 0; k < allowed.len; ++k) if (!strcmp(allowed.items[k], rel)) dup = 1;
            if (dup) { dl_finding(findings, "VIOLATED", "TK.DELIVERY.DUPLICATE", rel, "duplicate install path"); status = TK_VIOLATED; continue; }
            tk_string_list_add(&allowed, rel);
            char *full = tk_path_join(dir, rel);
            if (!tk_path_is_file(full)) { dl_finding(findings, "VIOLATED", "TK.DELIVERY.MISSING", rel, "installed file is missing"); status = TK_VIOLATED; free(full); continue; }
            TkBuf b; char e2[256] = "";
            if (!tk_read_file(full, &b, 128U * 1024U * 1024U, e2, sizeof(e2))) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.CONTENT", rel, e2); status = TK_INCOMPLETE; free(full); continue; }
            char got[65]; tk_sha256_hex(b.data ? b.data : "", b.len, got);
            if (strcmp(got, sha) || (bytes >= 0 && (long long)b.len != bytes)) { dl_finding(findings, "VIOLATED", "TK.DELIVERY.CONTENT", rel, "installed file digest/size does not match manifest"); status = TK_VIOLATED; }
            tk_buf_free(&b); free(full);
        }
    }
    TkStringList actual; memset(&actual, 0, sizeof(actual));
    if (!dl_collect(dir, "", &actual, err, sizeof(err))) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.TREE", dir, err); status = TK_INCOMPLETE; }
    qsort(actual.items, actual.len, sizeof(char *), dl_cmp);
    for (size_t i = 0; i < actual.len; ++i) {
        int found = 0; for (size_t k = 0; k < allowed.len; ++k) if (!strcmp(actual.items[i], allowed.items[k])) found = 1;
        if (!found) { dl_finding(findings, "VIOLATED", "TK.DELIVERY.UNEXPECTED", actual.items[i], "file is not in the allowed install set"); status = TK_VIOLATED; }
    }
    for (size_t k = 0; k < allowed.len; ++k) {
        int found = 0; for (size_t i = 0; i < actual.len; ++i) if (!strcmp(actual.items[i], allowed.items[k])) found = 1;
        if (!found) { dl_finding(findings, "VIOLATED", "TK.DELIVERY.MISSING", allowed.items[k], "manifest-listed file is absent from install tree"); status = TK_VIOLATED; }
    }
    tk_string_list_free(&actual); tk_string_list_free(&allowed);
    *status_out = status; return status == TK_PASSED;
}

int dl_install(int argc, char **argv, const char *root, const char *into, const char *zig, const char *report_path, const char *policy) {
    (void)argc; (void)argv;
    char *root_abs = tk_proj_full_path(root); if (!root_abs) return pj_emit_failure("TK.DELIVERY.SOURCE", "cannot resolve root");
    if (tk_path_is_file(into) || tk_path_is_dir(into)) { free(root_abs); return pj_emit_failure("TK.DELIVERY.CONFLICT", "install destination must not already exist"); }
    char *tmp = dl_temp_report("build"); if (!tmp) { free(root_abs); return pj_emit_failure("TK.DELIVERY.INTERNAL", "cannot allocate temporary report path"); }
    int rc = tk_managed_execute(root_abs, zig, 0, tmp, NULL, policy);
    char err[512] = ""; TkJson *rep = tk_proj_read_json(tmp, err, sizeof(err)); remove(tmp); free(tmp);
    if (rc != TK_PASSED || !rep) {
        if (rc != TK_PASSED && rep && report_path) { char we[256] = ""; tk_proj_write_json(report_path, rep, we, sizeof(we)); }
        if (rep) tk_json_free(rep); free(root_abs); return rc == TK_PASSED ? TK_INCOMPLETE : rc;
    }
    char *cfg_path = tk_path_join(root_abs, "truekeel.json"); TkJson *cfg = tk_proj_read_json(cfg_path, err, sizeof(err)); free(cfg_path);
    const TkJson *project = cfg ? tk_json_get(cfg, "project") : NULL;
    const TkJson *delivery = cfg ? tk_json_get(tk_json_get(cfg, "verification"), "delivery") : NULL;
    if (!cfg || !delivery || delivery->kind != TK_JSON_OBJECT) { if (cfg) tk_json_free(cfg); tk_json_free(rep); free(root_abs); return pj_emit_failure("TK.DELIVERY.MANIFEST", "verification.delivery object missing"); }
    char *stage = (char *)malloc(strlen(into) + 80); if (!stage) { tk_json_free(cfg); tk_json_free(rep); free(root_abs); return pj_emit_failure("TK.DELIVERY.INTERNAL", "allocation failed"); }
    sprintf(stage, "%s.staging-%lu", into, (unsigned long)GetCurrentProcessId());
    tk_path_ensure_dir(stage);
    TkJson *files_json = tk_json_new_array(0), *arts_json = tk_json_new_array(0), *findings = tk_json_new_array(0);
    const TkJson *files = tk_json_get(delivery, "files");
    int ok = 1;
    for (size_t i = 0; files && files->kind == TK_JSON_ARRAY && i < files->as.array.len; ++i) {
        const char *src = tk_json_get_str(files->as.array.items[i], "source", ""), *dst = tk_json_get_str(files->as.array.items[i], "target", "");
        if (!dl_is_clean_rel(dst)) { dl_finding(findings, "VIOLATED", "TK.DELIVERY.PRIVATE", dst, "install target is not a clean relative path"); ok = 0; continue; }
        char *sp = tk_path_join(root_abs, src), *dp = tk_path_join(stage, dst);
        TkBuf b; if (!tk_read_file(sp, &b, 64U * 1024U * 1024U, err, sizeof(err))) { dl_finding(findings, "VIOLATED", "TK.DELIVERY.MISSING", src, err); ok = 0; }
        else { if (dl_fault_point("write_file")) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.WRITE", dst, "injected staged file write failure"); ok = 0; }
            else if (!dl_ensure_parent(dp) || !tk_write_atomic(dp, b.data ? b.data : "", b.len, err, sizeof(err))) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.WRITE", dst, err); ok = 0; }
            else { TkJson *e = tk_json_new_object(3); dl_json_set_clean(e, "path", dst); char h[65]; tk_sha256_hex(b.data ? b.data : "", b.len, h); dl_json_set_clean(e, "sha256", h); tk_json_object_set_int(e, "bytes", (long long)b.len); tk_json_array_push(files_json, e); }
            tk_buf_free(&b); }
        free(sp); free(dp);
    }
    const TkJson *arts = tk_json_get(rep, "artifacts");
    for (size_t i = 0; arts && arts->kind == TK_JSON_ARRAY && i < arts->as.array.len; ++i) {
        const TkJson *a = arts->as.array.items[i];
        if (strcmp(tk_json_get_str(a, "role", ""), "final") || !tk_json_get_bool(a, "qualified", 0)) continue;
        const char *ap = tk_json_get_str(a, "path", ""); const char *base = strrchr(ap, '\\'); if (!base) base = strrchr(ap, '/'); base = base ? base + 1 : ap;
        const char *sub = strstr(base, ".dll") ? "lib" : "bin"; char rel[600]; snprintf(rel, sizeof(rel), "%s/%s", sub, base);
        char *dp = tk_path_join(stage, rel);
        if (dl_fault_point("write_artifact")) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.ARTIFACT", rel, "injected staged artifact write failure"); ok = 0; }
        else if (!dl_copy_file(ap, dp, err, sizeof(err))) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.ARTIFACT", rel, err); ok = 0; }
        else { TkJson *e = tk_json_new_object(4); dl_json_set_clean(e, "target", tk_json_get_str(a, "target", "")); dl_json_set_clean(e, "path", rel);
            char h[65]; tk_sha256_hex("", 0, h); TkBuf b; if (tk_read_file(dp, &b, 128U * 1024U * 1024U, err, sizeof(err))) { tk_sha256_hex(b.data ? b.data : "", b.len, h); tk_json_object_set_int(e, "bytes", (long long)b.len); tk_buf_free(&b); }
            dl_json_set_clean(e, "sha256", h); tk_json_array_push(arts_json, e); }
        free(dp);
    }
    if (!arts_json->as.array.len) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.ARTIFACT", "artifacts", "managed build produced no installable final artifact"); ok = 0; }
    TkJson *manifest = tk_json_new_object(13);
    dl_json_set_clean(manifest, "format", "truekeel.install/1");
    TkJson *proj = tk_json_new_object(2); dl_json_set_clean(proj, "name", project ? tk_json_get_str(project, "name", "") : ""); dl_json_set_clean(proj, "version", project ? tk_json_get_str(project, "version", "") : "");
    tk_json_object_set(manifest, "project", proj); dl_json_set_clean(manifest, "target", "x86_64-windows-gnu"); dl_json_set_clean(manifest, "run_id", tk_json_get_str(rep, "run_id", ""));
    TkJson *inp = tk_json_new_object(5); TkBuf cb; tk_buf_init(&cb); char *cp2 = tk_path_join(root_abs, "truekeel.json"); TkBuf cfgbytes;
    if (tk_read_file(cp2, &cfgbytes, 16U * 1024U * 1024U, err, sizeof(err))) { char ch[65]; tk_sha256_hex(cfgbytes.data ? cfgbytes.data : "", cfgbytes.len, ch); dl_json_set_clean(inp, "manifest_sha256", ch); tk_buf_free(&cfgbytes); }
    free(cp2); tk_buf_free(&cb); const TkJson *m_auth = tk_json_get(rep, "authorization"), *m_tool = tk_json_get(rep, "tool");
    dl_json_set_clean(inp, "snapshot", tk_json_get_str(m_auth, "snapshot_before_sha256", ""));
    dl_json_set_clean(inp, "authorization_id", tk_json_get_str(m_auth, "id", ""));
    dl_json_set_clean(inp, "tool_sha256", tk_json_get_str(m_tool, "sha256", ""));
    dl_json_set_clean(inp, "rules", "truekeel-native");
    tk_json_object_set(manifest, "inputs", inp); tk_json_object_set(manifest, "artifacts", arts_json); tk_json_object_set(manifest, "files", files_json);
    tk_json_object_set(manifest, "claims", tk_json_get(delivery, "claims") ? tk_json_deep_copy(tk_json_get(delivery, "claims")) : tk_json_new_array(0));
    TkJson *build = tk_json_new_object(3); dl_json_set_clean(build, "status", tk_json_get_str(rep, "status", "")); tk_json_object_set(build, "calls", tk_json_deep_copy(tk_json_get(rep, "calls"))); tk_json_object_set(manifest, "build", build);
    TkJson *proof = dl_build_proof(rep, delivery, findings); tk_json_object_set(manifest, "proof", proof);
    dl_json_set_clean(proof, "target", "x86_64-windows-gnu");
    TkJson *proof_proj = tk_json_new_object(2); dl_json_set_clean(proof_proj, "name", tk_json_get_str(project, "name", "")); dl_json_set_clean(proof_proj, "version", tk_json_get_str(project, "version", "")); tk_json_object_set(proof, "project", proof_proj);
    { char ad[65] = ""; dl_proof_artifact_digest(manifest, ad); dl_json_set_clean(proof, "artifact_set_sha256", ad); }
    if (strcmp(tk_json_get_str(proof, "status", ""), "PASSED")) ok = 0;
    tk_json_object_set(manifest, "tests", tk_json_new_object(0)); tk_json_object_set(manifest, "performance", tk_json_new_object(0));
    tk_json_object_set(manifest, "manifest_digest", tk_json_new_array(0));
    tk_json_object_set(manifest, "manifest_digest", dl_manifest_digest(manifest));
    char *mpath = tk_path_join(stage, "install.json");
    if (ok) { if (dl_fault_point("write_manifest")) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.WRITE", "install.json", "injected staged manifest write failure"); ok = 0; }
        else if (!tk_proj_write_json(mpath, manifest, err, sizeof(err))) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.WRITE", "install.json", err); ok = 0; } }
    free(mpath);
    TkJson *vm = NULL, *vf = NULL; int vs = TK_INCOMPLETE;
    if (ok && dl_fault_point("verify")) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.VERIFY", "install.json", "injected staged verification failure"); vs = TK_INCOMPLETE; ok = 0; }
    if (ok) ok = dl_verify_tree(stage, &vm, &vf, &vs);
    if (!ok) {
        for (size_t i = 0; vf && i < vf->as.array.len; ++i) tk_json_array_push(findings, tk_json_deep_copy(vf->as.array.items[i]));
        if (!findings->as.array.len) dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.INSTALL", "install", "staged install verification failed");
        int outstat = vs == TK_VIOLATED ? TK_VIOLATED : TK_INCOMPLETE;
        TkJson *out = tk_json_new_object(4); dl_json_set_clean(out, "status", tk_status_name(outstat)); tk_json_object_set(out, "findings", findings); tk_json_object_set_bool(out, "installed", 0);
        if (report_path) tk_proj_write_json(report_path, out, err, sizeof(err));
        printf("Delivery install  %s  %s\n", tk_status_name(outstat), into); tk_json_free(out); tk_json_free(vf); if (vm) tk_json_free(vm);
        if (tk_path_exists(stage)) tk_proj_remove_tree(stage);
        tk_json_free(manifest); tk_json_free(rep); tk_json_free(cfg); free(stage); free(root_abs); return outstat;
    }
    wchar_t *sw = NULL, *dw = NULL; int moved = 0;
    if (!dl_fault_point("publish") && tk_utf8_to_wide(stage, &sw) && tk_utf8_to_wide(into, &dw)) moved = MoveFileExW(sw, dw, MOVEFILE_WRITE_THROUGH) ? 1 : 0;
    free(sw); free(dw);
    if (!moved) { dl_finding(findings, "INCOMPLETE", "TK.DELIVERY.PUBLISH", into, dl_fault_point("publish") ? "injected atomic publish failure" : "cannot atomically publish staged install tree"); ok = 0; if (tk_path_exists(stage)) tk_proj_remove_tree(stage); }
    int out_stat = moved ? TK_PASSED : TK_INCOMPLETE;
    TkJson *out = tk_json_new_object(5); dl_json_set_clean(out, "status", tk_status_name(out_stat)); tk_json_object_set(out, "findings", findings);
    tk_json_object_set_bool(out, "installed", moved ? 1 : 0); dl_json_set_clean(out, "installed_path", into);
    if (report_path) tk_proj_write_json(report_path, out, err, sizeof(err));
    printf("Delivery install  %s  %s\n", tk_status_name(out_stat), into);
    tk_json_free(out); tk_json_free(vf); if (vm) tk_json_free(vm); tk_json_free(manifest); tk_json_free(rep); tk_json_free(cfg); free(stage); free(root_abs);
    (void)dl_json_set_clean; return out_stat;
}
