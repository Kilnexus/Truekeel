#include "managed_exec_internal.h"

int mx_discover_order(const TkJson *config, char names[][128], int *n, int *state, const char *name) {
    const TkJson *targets = tk_json_get(config, "targets");
    if (!targets || targets->kind != TK_JSON_OBJECT) return 0;
    for (int i = 0; i < *n; ++i) if (!strcmp(names[i], name)) return 1;
    if (*n >= 128) return 0;
    int idx = *n; snprintf(names[idx], 128, "%s", name); (*n)++;
    (void)state;
    const TkJson *t = tk_json_get(targets, name);
    const TkJson *links = t ? tk_json_get(t, "links") : NULL;
    for (size_t i = 0; links && links->kind == TK_JSON_ARRAY && i < links->as.array.len; ++i) {
        if (links->as.array.items[i]->kind != TK_JSON_STRING) continue;
        if (!mx_discover_order(config, names, n, state, links->as.array.items[i]->as.string.data)) return 0;
    }
    return 1;
}

int mx_build_order(const TkJson *config, char names[][128], int *n) {
    const TkJson *targets = tk_json_get(config, "targets"); *n = 0;
    for (size_t i = 0; targets && targets->kind == TK_JSON_OBJECT && i < targets->as.object.len; ++i) {
        const char *name = targets->as.object.members[i].key;
        if (!mx_discover_order(config, names, n, NULL, name)) return 0;
    }
    return 1;
}

int mx_compile_c(MExec *m, const TkJson *config, const char *name, const TkJson *t, int *abort) {
    (void)config;
    const char *cc = tk_json_get_str(t, "compile_commands", "");
    if (!*cc) return 1;
    char *clean = tk_proj_clean_relative(cc); char *path = mx_join(m->root, clean ? clean : cc); free(clean);
    char err[512] = ""; TkJson *rows = tk_proj_read_json(path, err, sizeof(err)); free(path);
    if (!rows || rows->kind != TK_JSON_ARRAY) { if (rows) tk_json_free(rows); mx_finding(m, TK_INCOMPLETE, "TK.COMPILE_DB", cc, err[0] ? err : "invalid compile database"); *abort = 1; return 0; }
    int idx = 0;
    for (size_t r = 0; r < rows->as.array.len && !*abort; ++r) {
        const TkJson *row = rows->as.array.items[r]; ++idx;
        const char *dir = tk_json_get_str(row, "directory", "."), *file = tk_json_get_str(row, "file", "");
        const TkJson *args = tk_json_get(row, "arguments");
        char *cwd = mx_join(m->root, dir); char *source = mx_join(cwd, file);
        char objdir[1200]; snprintf(objdir, sizeof(objdir), "%s\\objects\\%s", m->out_dir, name); tk_path_ensure_dir(objdir);
        char obj[1400]; snprintf(obj, sizeof(obj), "%s\\%02d.obj", objdir, idx);
        char *argv[350]; size_t argc = 0;
        int invalid = !args || args->kind != TK_JSON_ARRAY || args->as.array.len < 3 ||
                      args->as.array.items[0]->kind != TK_JSON_STRING || args->as.array.items[1]->kind != TK_JSON_STRING ||
                      strcmp(args->as.array.items[0]->as.string.data, "zig") || strcmp(args->as.array.items[1]->as.string.data, "clang");
        mx_argv_add(argv, &argc, m->zig); mx_argv_add(argv, &argc, "cc"); mx_argv_add(argv, &argc, "-target"); mx_argv_add(argv, &argc, "x86_64-windows-gnu");
        for (size_t a = 2; !invalid && args && args->kind == TK_JSON_ARRAY && a < args->as.array.len; ++a) {
            if (args->as.array.items[a]->kind != TK_JSON_STRING) { invalid = 1; break; }
            const char *arg = args->as.array.items[a]->as.string.data;
            if (!strcmp(arg, "-c")) continue;
            if (!strcmp(arg, "-o")) { ++a; continue; }
            if (!strcmp(arg, "-I") || !strcmp(arg, "-D") || !strcmp(arg, "-U")) {
                if (a + 1 >= args->as.array.len || args->as.array.items[a + 1]->kind != TK_JSON_STRING) { invalid = 1; break; }
                const char *val = args->as.array.items[++a]->as.string.data;
                if (!strcmp(arg, "-I") && val[0] && val[1] != ':') { char *ip = mx_join(cwd, val); mx_argv_add(argv, &argc, "-I"); mx_argv_add(argv, &argc, ip); free(ip); }
                else { mx_argv_add(argv, &argc, arg); mx_argv_add(argv, &argc, val); }
                continue;
            }
            if (!strncmp(arg, "-I", 2) && arg[2]) {
                char *ip = (arg[2] && arg[3] != ':') ? mx_join(cwd, arg + 2) : tk_strdup(arg + 2);
                char *joined = (char *)malloc(strlen(ip) + 3); sprintf(joined, "-I%s", ip); mx_argv_add(argv, &argc, joined); free(joined); free(ip); continue;
            }
            if (!strcmp(arg, "-std=c11") || !strcmp(arg, "-std=c17") || !strncmp(arg, "-D", 2) || !strncmp(arg, "-U", 2)) { mx_argv_add(argv, &argc, arg); continue; }
            if (!strcmp(arg, "-target") || !strcmp(arg, "--target")) { if (a + 1 >= args->as.array.len || strcmp(args->as.array.items[++a]->as.string.data, "x86_64-windows-gnu")) { invalid = 1; break; } continue; }
            if (arg[0] == '-' || arg[0] == '@') { invalid = 1; break; }
        }
        if (invalid || !file || !*file) {
            mx_argv_free(argv, argc); free(cwd); free(source);
            mx_finding(m, TK_INCOMPLETE, "TK.COMPILE_DB", cc, "unsupported or malformed compile database arguments"); *abort = 1; break;
        }
        mx_argv_add(argv, &argc, "-c"); mx_argv_add(argv, &argc, source); mx_argv_add(argv, &argc, "-o"); mx_argv_add(argv, &argc, obj);
        char key[400]; snprintf(key, sizeof(key), "%s:c:%s", name, file);
        TkProcessResult res; tk_process_result_init(&res);
        int ran = mx_run(m, "target_compile", key, argv, argc, 180000, &res);
        if (!ran || res.exit_code != 0) {
            if (ran && !res.timed_out) m->execution_failed = 1;
            mx_finding(m, res.timed_out || !ran ? TK_INCOMPLETE : TK_VIOLATED, "TK.BUILD.COMPILE", file,
                       ran ? (res.stderr_text.data && res.stderr_text.len ? res.stderr_text.data : "C compile failed") : "compile process could not run");
            *abort = 1;
        } else mx_artifact(m, "object", name, obj);
        tk_process_result_free(&res);
        mx_argv_free(argv, argc); free(cwd); free(source);
    }
    tk_json_free(rows); return !*abort;
}

int mx_compile_zig(MExec *m, const char *name, const TkJson *t, int *abort) {
    const char *kind = tk_json_get_str(t, "kind", ""), *zs = tk_json_get_str(t, "zig", "");
    if (!*zs) return 1;
    char *source = mx_join(m->root, zs);
    char objdir[1200]; snprintf(objdir, sizeof(objdir), "%s\\objects\\%s", m->out_dir, name); tk_path_ensure_dir(objdir);
    char obj[1400]; snprintf(obj, sizeof(obj), "%s\\%s.zig.obj", objdir, name);
    char *argv[350]; size_t argc = 0;
    mx_argv_add(argv, &argc, m->zig); mx_argv_add(argv, &argc, "build-obj"); mx_argv_add(argv, &argc, "-target");
    mx_argv_add(argv, &argc, "x86_64-windows-gnu"); mx_argv_add(argv, &argc, "-O"); mx_argv_add(argv, &argc, "ReleaseSafe");
    mx_argv_add(argv, &argc, "-lc"); { char *e = (char *)malloc(strlen(obj) + 20); snprintf(e, strlen(obj) + 20, "-femit-bin=%s", obj); mx_argv_add(argv, &argc, e); free(e); }
    if (!strcmp(kind, "zig-library")) mx_argv_add(argv, &argc, "-fdll-export-fns");
    const TkJson *mods = tk_json_get(t, "modules");
    for (size_t i = 0; mods && mods->kind == TK_JSON_OBJECT && i < mods->as.object.len; ++i) {
        mx_argv_add(argv, &argc, "--dep"); mx_argv_add(argv, &argc, mods->as.object.members[i].key);
    }
    { char *r = (char *)malloc(strlen(source) + 12); snprintf(r, strlen(source) + 12, "-Mroot=%s", source); mx_argv_add(argv, &argc, r); free(r); }
    for (size_t i = 0; mods && mods->kind == TK_JSON_OBJECT && i < mods->as.object.len; ++i) {
        if (mods->as.object.members[i].value->kind != TK_JSON_STRING) continue;
        char *mp = mx_join(m->root, mods->as.object.members[i].value->as.string.data);
        char *mm = (char *)malloc(strlen(mp) + strlen(mods->as.object.members[i].key) + 4);
        sprintf(mm, "-M%s=%s", mods->as.object.members[i].key, mp); mx_argv_add(argv, &argc, mm); free(mm); free(mp);
    }
    char key[400]; snprintf(key, sizeof(key), "%s:zig:%s", name, zs);
    TkProcessResult res; tk_process_result_init(&res);
    int ran = mx_run(m, "target_compile", key, argv, argc, 180000, &res);
    if (!ran || res.exit_code != 0) {
        if (ran && !res.timed_out) m->execution_failed = 1;
        mx_finding(m, res.timed_out || !ran ? TK_INCOMPLETE : TK_VIOLATED, "TK.BUILD.COMPILE", zs,
                   ran ? (res.stderr_text.data && res.stderr_text.len ? res.stderr_text.data : "Zig compile failed") : "Zig compile process could not run");
        *abort = 1;
    } else mx_artifact(m, "object", name, obj);
    tk_process_result_free(&res); mx_argv_free(argv, argc); free(source); return !*abort;
}

int mx_smoke(MExec *m, const char *name, const TkJson *t, const char *artifact, int *abort) {
    const TkJson *smoke = tk_json_get(t, "smoke");
    if (!smoke || smoke->kind != TK_JSON_OBJECT) return 1;
    const TkJson *exports = tk_json_get(smoke, "exports");
    if (exports && exports->kind == TK_JSON_ARRAY) {
        wchar_t *wide = NULL; tk_utf8_to_wide(artifact, &wide);
        HMODULE h = wide ? LoadLibraryW(wide) : NULL; free(wide);
        TkJson *missing = tk_json_new_array(0);
        if (h) {
            for (size_t i = 0; i < exports->as.array.len; ++i) if (exports->as.array.items[i]->kind == TK_JSON_STRING) {
                const char *sym = exports->as.array.items[i]->as.string.data;
                if (!GetProcAddress(h, sym)) tk_json_array_push(missing, tk_json_new_string_z(sym));
            }
            FreeLibrary(h);
        } else {
            TkJson *f = tk_json_new_object(6); tk_json_object_set_z(f, "status", "INCOMPLETE");
            tk_json_object_set_z(f, "rule", "TK.SMOKE.LOAD"); tk_json_object_set_z(f, "path", artifact);
            tk_json_object_set_z(f, "detail", "LoadLibraryW failed for managed artifact"); tk_json_object_set_z(f, "target", name);
            tk_json_array_push(m->findings, f); m->overall = TK_INCOMPLETE; tk_json_array_push(missing, tk_json_new_string_z("*load*"));
        }
        TkJson *a = tk_json_new_object(5); tk_json_object_set_z(a, "stage", "assertion");
        tk_json_object_set_z(a, "key", name); tk_json_object_set_z(a, "artifact", artifact);
        tk_json_object_set(a, "missing", missing);
        tk_json_object_set_bool(a, "passed", missing->as.array.len == 0 ? 1 : 0);
        if (missing->as.array.len) { m->execution_failed = 1; mx_finding(m, TK_VIOLATED, "TK.SMOKE.EXPORTS", name, "managed library artifact is missing declared exports"); *abort = 1; }
        return !*abort;
    }
    if (!tk_json_get(smoke, "expect_exit") && !tk_json_get(smoke, "expect_stdout") && !tk_json_get(smoke, "args")) return 1;
    char *argv[16]; size_t argc = 0;
    mx_argv_add(argv, &argc, artifact);
    const TkJson *args = tk_json_get(smoke, "args");
    for (size_t i = 0; args && args->kind == TK_JSON_ARRAY && i < args->as.array.len; ++i)
        if (args->as.array.items[i]->kind == TK_JSON_STRING) mx_argv_add(argv, &argc, args->as.array.items[i]->as.string.data);
    char key[300]; snprintf(key, sizeof(key), "%s:smoke", name);
    TkProcessResult res; tk_process_result_init(&res);
    int ran = mx_run(m, "assertion", key, argv, argc, 30000, &res);
    int expect = (int)tk_json_get_int(smoke, "expect_exit", 0);
    int ok = ran && !res.timed_out && res.exit_code == expect;
    if (ok && tk_json_get(smoke, "expect_stdout")) {
        const char *exp = tk_json_get_str(smoke, "expect_stdout", "");
        TkBuf norm; tk_buf_init(&norm);
        for (size_t i = 0; i < res.stdout_text.len; ++i) if (!(res.stdout_text.data[i] == '\r' && i + 1 < res.stdout_text.len && res.stdout_text.data[i + 1] == '\n')) tk_buf_putc(&norm, res.stdout_text.data[i]);
        ok = norm.len == strlen(exp) && !memcmp(norm.data ? norm.data : "", exp, norm.len); tk_buf_free(&norm);
    }
    if (!ok && ran && !res.timed_out) { m->execution_failed = 1; mx_finding(m, TK_VIOLATED, "TK.SMOKE", name, "target smoke exit/stdout assertion failed"); *abort = 1; }
    tk_process_result_free(&res); mx_argv_free(argv, argc); return !*abort;
}

int mx_build_target(MExec *m, const TkJson *config, const char *name, int *abort) {
    const TkJson *targets = tk_json_get(config, "targets"); const TkJson *t = tk_json_get(targets, name);
    if (!t) { mx_finding(m, TK_INCOMPLETE, "TK.BUILD.TARGET", name, "target definition missing"); *abort = 1; return 0; }
    const char *kind = tk_json_get_str(t, "kind", "");
    TkJson *st = (TkJson *)tk_json_get(m->targets, name);
    if (!st) { st = tk_json_new_object(8); tk_json_object_set_z(st, "kind", kind); tk_json_object_set_z(st, "status", "NOT_STARTED"); tk_json_object_set(st, "compile_exits", tk_json_new_array(0)); tk_json_object_set(st, "link_exits", tk_json_new_array(0)); tk_json_object_set(m->targets, name, st); }
    if (!mx_compile_c(m, config, name, t, abort) || *abort) return 0;
    int is_zig = !strcmp(kind, "zig-object") || !strcmp(kind, "zig-executable") || !strcmp(kind, "zig-library");
    if (is_zig && (!mx_compile_zig(m, name, t, abort) || *abort)) return 0;
    if (!strcmp(kind, "c-object") || !strcmp(kind, "zig-object")) { tk_json_object_set_z(st, "status", "COMPILED"); return 1; }
    char artdir[1200]; snprintf(artdir, sizeof(artdir), "%s\\artifacts", m->out_dir); tk_path_ensure_dir(artdir);
    char artifact[1400]; const char *ext = !strcmp(kind, "c-executable") || !strcmp(kind, "zig-executable") ? ".exe" : ".dll";
    snprintf(artifact, sizeof(artifact), "%s\\%s%s", artdir, name, ext);
    char *argv[350]; size_t argc = 0;
    mx_argv_add(argv, &argc, m->zig); mx_argv_add(argv, &argc, "cc"); mx_argv_add(argv, &argc, "-target"); mx_argv_add(argv, &argc, "x86_64-windows-gnu");
    if (!strcmp(kind, "zig-library")) { mx_argv_add(argv, &argc, "-shared"); mx_argv_add(argv, &argc, "-Wl,--export-all-symbols"); }
    mx_argv_add(argv, &argc, "-o"); mx_argv_add(argv, &argc, artifact);
    for (size_t i = 0; i < m->artifacts->as.array.len; ++i) {
        TkJson *a = m->artifacts->as.array.items[i];
        if (strcmp(tk_json_get_str(a, "role", ""), "object")) continue;
        const char *at = tk_json_get_str(a, "target", ""); int use = !strcmp(at, name);
        const TkJson *links = tk_json_get(t, "links");
        for (size_t k = 0; !use && links && links->kind == TK_JSON_ARRAY && k < links->as.array.len; ++k)
            if (links->as.array.items[k]->kind == TK_JSON_STRING && !strcmp(links->as.array.items[k]->as.string.data, at)) use = 1;
        if (use) mx_argv_add(argv, &argc, tk_json_get_str(a, "path", ""));
    }
    if (!strcmp(kind, "zig-library") || !strcmp(kind, "zig-executable")) mx_argv_add(argv, &argc, "-lc");
    char key[300]; snprintf(key, sizeof(key), "%s:%s", name, kind);
    TkProcessResult res; tk_process_result_init(&res);
    int ran = mx_run(m, "target_link", key, argv, argc, 180000, &res);
    if (!ran || res.exit_code != 0) {
        if (ran && !res.timed_out) m->execution_failed = 1;
        mx_finding(m, res.timed_out || !ran ? TK_INCOMPLETE : TK_VIOLATED, "TK.BUILD.LINK", name,
                   ran ? (res.stderr_text.data && res.stderr_text.len ? res.stderr_text.data : "link failed") : "link process could not run");
        *abort = 1;
    } else {
        TkJson *a = mx_artifact(m, "final", name, artifact);
        tk_json_object_set(st, "artifact", tk_json_deep_copy(a)); tk_json_object_set_z(st, "status", "LINKED");
        if (!mx_smoke(m, name, t, artifact, abort) || *abort) return 0;
    }
    tk_process_result_free(&res); mx_argv_free(argv, argc); return !*abort;
}
