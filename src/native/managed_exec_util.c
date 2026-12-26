#include "managed_exec_internal.h"

char *mx_join(const char *a, const char *b) { return tk_path_join(a, b); }

void mx_finding(MExec *m, int status, const char *rule, const char *path, const char *detail) {
    TkJson *f = tk_json_new_object(6);
    tk_json_object_set_z(f, "status", tk_status_name(status));
    tk_json_object_set_z(f, "rule", rule); tk_json_object_set_z(f, "path", path ? path : "");
    tk_json_object_set_z(f, "detail", detail ? detail : "");
    tk_json_object_set_z(f, "authorization_id", m->plan_id);
    tk_json_array_push(m->findings, f);
    if (status == TK_INCOMPLETE) m->overall = TK_INCOMPLETE;
    else if (status == TK_VIOLATED && m->overall != TK_INCOMPLETE) m->overall = TK_VIOLATED;
}

int mx_digest_file(const char *path, char hex[65]) {
    TkBuf b; char err[256] = "";
    if (!tk_read_file(path, &b, 320U * 1024U * 1024U, err, sizeof(err))) return 0;
    tk_sha256_hex(b.data ? b.data : "", b.len, hex); tk_buf_free(&b); return 1;
}

static int mx_cmp_str(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

static void mx_add_unique(TkStringList *l, const char *p) {
    if (!p || !*p) return;
    for (size_t i = 0; i < l->len; ++i) if (!strcmp(l->items[i], p)) return;
    tk_string_list_add(l, p);
}

int mx_snapshot(const char *root, const TkJson *config, char hex[65], long long *count) {
    TkStringList files; memset(&files, 0, sizeof(files));
    char err[512] = ""; int ok = 1;
    if (!tk_collect_budget_files(root, &files, err, sizeof(err))) ok = 0;
    char *cfg = mx_join(root, "truekeel.json"); mx_add_unique(&files, cfg); free(cfg);
    const TkJson *targets = tk_json_get(config, "targets");
    for (size_t i = 0; targets && targets->kind == TK_JSON_OBJECT && i < targets->as.object.len; ++i) {
        const char *cc = tk_json_get_str(targets->as.object.members[i].value, "compile_commands", "");
        if (*cc) { char *clean = tk_proj_clean_relative(cc); char *p = mx_join(root, clean ? clean : cc); mx_add_unique(&files, p); free(p); free(clean); }
    }
    const char *lock = tk_json_get_str(config, "dependency_lock", "");
    if (*lock) { char *clean = tk_proj_clean_relative(lock); char *p = mx_join(root, clean ? clean : lock); mx_add_unique(&files, p); free(p); free(clean); }
    qsort(files.items, files.len, sizeof(char *), mx_cmp_str);
    TkSha256 h; tk_sha256_init(&h);
    for (size_t i = 0; ok && i < files.len; ++i) {
        TkBuf b; char e[256] = "";
        if (!tk_read_file(files.items[i], &b, 64U * 1024U * 1024U, e, sizeof(e))) { ok = 0; break; }
        unsigned long long n = (unsigned long long)b.len;
        tk_sha256_update(&h, files.items[i], strlen(files.items[i]));
        tk_sha256_update(&h, &n, sizeof(n)); tk_sha256_update(&h, b.data ? b.data : "", b.len);
        tk_buf_free(&b);
    }
    if (count) *count = (long long)files.len;
    tk_string_list_free(&files);
    if (!ok) return 0;
    unsigned char d[32]; tk_sha256_final(&h, d);
    static const char *x = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) { hex[i * 2] = x[d[i] >> 4]; hex[i * 2 + 1] = x[d[i] & 15]; }
    hex[64] = 0; return 1;
}

void mx_plan_id(MExec *m, const char *test_plan) {
    TkSha256 h; tk_sha256_init(&h);
    tk_sha256_update(&h, m->snapshot_before, 64); tk_sha256_update(&h, m->zig_sha, 64);
    tk_sha256_update(&h, test_plan ? test_plan : "", strlen(test_plan ? test_plan : ""));
    tk_sha256_update(&h, m->mode, strlen(m->mode));
    unsigned char d[32]; tk_sha256_final(&h, d);
    static const char *x = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) { m->plan_id[i * 2] = x[d[i] >> 4]; m->plan_id[i * 2 + 1] = x[d[i] & 15]; }
    m->plan_id[64] = 0;
}

void mx_argv_add(char **argv, size_t *argc, const char *s) {
    if (*argc < 350) argv[(*argc)++] = tk_strdup(s ? s : "");
}
void mx_argv_free(char **argv, size_t argc) { for (size_t i = 0; i < argc; ++i) free(argv[i]); }

int mx_run(MExec *m, const char *stage, const char *key, char **argv, size_t argc,
                  int timeout_ms, TkProcessResult *res) {
    char err[512] = "";
    int ok = tk_run_process((const char *const *)argv, argc, m->root, NULL, NULL, 0, timeout_ms, res, err, sizeof(err));
    TkJson *p = tk_json_new_object(12);
    tk_json_object_set_z(p, "stage", stage); tk_json_object_set_z(p, "key", key);
    tk_json_object_set_z(p, "authorization_id", m->plan_id);
    TkJson *cmds = tk_json_new_array(argc);
    for (size_t i = 0; i < argc; ++i) tk_json_array_push(cmds, tk_json_new_string_z(argv[i]));
    tk_json_object_set(p, "command", cmds);
    tk_json_object_set_z(p, "cwd", m->root);
    tk_json_object_set_bool(p, "launch_error", ok ? 0 : 1);
    tk_json_object_set_z(p, "error", ok ? "" : err);
    if (ok) {
        char oh[65], eh[65]; tk_sha256_hex(res->stdout_text.data ? res->stdout_text.data : "", res->stdout_text.len, oh);
        tk_sha256_hex(res->stderr_text.data ? res->stderr_text.data : "", res->stderr_text.len, eh);
        tk_json_object_set_int(p, "exit_code", res->exit_code);
        tk_json_object_set_bool(p, "timed_out", res->timed_out);
        tk_json_object_set_int(p, "timeout_ms", timeout_ms);
        tk_json_object_set_int(p, "seconds_ms", (long long)(res->seconds * 1000.0));
        tk_json_object_set_z(p, "stdout_sha256", oh); tk_json_object_set_z(p, "stderr_sha256", eh);
        size_t so = res->stdout_text.len > 2000 ? res->stdout_text.len - 2000 : 0;
        size_t se = res->stderr_text.len > 2000 ? res->stderr_text.len - 2000 : 0;
        tk_json_object_set_z(p, "stdout_tail", res->stdout_text.data ? res->stdout_text.data + so : "");
        tk_json_object_set_z(p, "stderr_tail", res->stderr_text.data ? res->stderr_text.data + se : "");
    } else {
        tk_json_object_set_int(p, "exit_code", -1);
        tk_json_object_set_bool(p, "timed_out", 0);
    }
    if (!strcmp(stage, "target_compile")) ++m->compile_calls;
    else if (!strcmp(stage, "target_link")) ++m->link_calls;
    else if (!strcmp(stage, "assertion")) ++m->assertion_calls;
    tk_json_array_push(m->processes, p);
    if (!ok) { mx_finding(m, TK_INCOMPLETE, "TK.EXEC", key, err); return 0; }
    if (res->timed_out) { mx_finding(m, TK_INCOMPLETE, "TK.TIMEOUT", key, err[0] ? err : "process timed out"); return 0; }
    return 1;
}

TkJson *mx_artifact(MExec *m, const char *role, const char *target, const char *path) {
    char h[65] = ""; mx_digest_file(path, h);
    TkJson *a = tk_json_new_object(8);
    tk_json_object_set_z(a, "role", role); tk_json_object_set_z(a, "target", target);
    tk_json_object_set_z(a, "path", path); tk_json_object_set_z(a, "sha256", h);
    tk_json_object_set_z(a, "authorization_id", m->plan_id); tk_json_object_set_bool(a, "qualified", 1);
    tk_json_array_push(m->artifacts, a);
    return a;
}

TkJson *mx_find_artifact(const MExec *m, const char *role, const char *target) {
    for (size_t i = 0; i < m->artifacts->as.array.len; ++i) {
        TkJson *a = m->artifacts->as.array.items[i];
        if (!strcmp(tk_json_get_str(a, "role", ""), role) && !strcmp(tk_json_get_str(a, "target", ""), target)) return a;
    }
    return NULL;
}
