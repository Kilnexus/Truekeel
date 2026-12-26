#include "managed_exec_internal.h"

int mx_runs_test_artifact(MExec *m, const char *target, TkJson **artifact_out) {
    for (size_t i = 0; i < m->artifacts->as.array.len; ++i) {
        TkJson *a = m->artifacts->as.array.items[i];
        if (!strcmp(tk_json_get_str(a, "role", ""), "final") && !strcmp(tk_json_get_str(a, "target", ""), target)) { *artifact_out = a; return 1; }
    }
    return 0;
}

void mx_run_tests(MExec *m, const TkJson *eval, int *abort) {
    const TkJson *plan = tk_json_get(eval, "tests");
    if (!plan || plan->kind != TK_JSON_ARRAY) return;
    for (size_t i = 0; i < plan->as.array.len; ++i) {
        const TkJson *t = plan->as.array.items[i];
        const char *id = tk_json_get_str(t, "id", ""), *target = tk_json_get_str(t, "target", "");
        tk_json_array_push(m->expected_ids, tk_json_new_string_z(id));
        TkJson *r = tk_json_new_object(12); tk_json_object_set_z(r, "id", id); tk_json_object_set_z(r, "target", target);
        const char *action = tk_json_get_str(t, "action", "run"); tk_json_object_set_z(r, "action", action);
        if (!strcmp(action, "skip")) { tk_json_object_set_z(r, "status", "SKIPPED"); tk_json_object_set_z(r, "detail", "condition is false"); tk_json_array_push(m->results, r); tk_json_array_push(m->observed_ids, tk_json_new_string_z(id)); continue; }
        TkJson *artifact = NULL;
        if (!mx_runs_test_artifact(m, target, &artifact)) {
            tk_json_object_set_z(r, "status", "INCOMPLETE"); tk_json_object_set_z(r, "detail", "target produced no executable artifact");
            mx_finding(m, TK_INCOMPLETE, "TK.TEST.ARTIFACT", id, "target produced no executable artifact");
            tk_json_array_push(m->results, r); tk_json_array_push(m->observed_ids, tk_json_new_string_z(id)); continue;
        }
        const char *ap = tk_json_get_str(artifact, "path", ""); char now[65] = "";
        if (!mx_digest_file(ap, now) || strcmp(now, tk_json_get_str(artifact, "sha256", ""))) {
            tk_json_object_set_z(r, "status", "INCOMPLETE"); tk_json_object_set_z(r, "detail", "test artifact digest no longer matches build record");
            mx_finding(m, TK_INCOMPLETE, "TK.TEST.ARTIFACT", id, "test artifact digest no longer matches build record");
            tk_json_array_push(m->results, r); tk_json_array_push(m->observed_ids, tk_json_new_string_z(id)); continue;
        }
        char *argv[32]; size_t argc = 0; mx_argv_add(argv, &argc, ap);
        const TkJson *args = tk_json_get(t, "args");
        for (size_t k = 0; args && args->kind == TK_JSON_ARRAY && k < args->as.array.len; ++k) if (args->as.array.items[k]->kind == TK_JSON_STRING) mx_argv_add(argv, &argc, args->as.array.items[k]->as.string.data);
        int timeout = (int)tk_json_get_int(t, "timeout", 30) * 1000;
        char key[300]; snprintf(key, sizeof(key), "test:%s", id);
        TkProcessResult res; tk_process_result_init(&res);
        int ran = mx_run(m, "assertion", key, argv, argc, timeout, &res);
        int expect = (int)tk_json_get_int(t, "expect_exit", 0);
        int ok = ran && !res.timed_out && res.exit_code == expect; TkBuf norm; tk_buf_init(&norm);
        for (size_t k = 0; k < res.stdout_text.len; ++k) if (!(res.stdout_text.data[k] == '\r' && k + 1 < res.stdout_text.len && res.stdout_text.data[k + 1] == '\n')) tk_buf_putc(&norm, res.stdout_text.data[k]);
        const TkJson *es = tk_json_get(t, "expect_stdout");
        if (ok && es && es->kind == TK_JSON_STRING) ok = norm.len == es->as.string.len && !memcmp(norm.data ? norm.data : "", es->as.string.data, norm.len);
        const char *st = !ran || res.timed_out ? "INCOMPLETE" : ok ? "PASSED" : "FAILED";
        tk_json_object_set_z(r, "status", st); tk_json_object_set_z(r, "artifact_sha256", now);
        if (ran) { tk_json_object_set_int(r, "exit", res.exit_code); tk_json_object_set_int(r, "expect_exit", expect); }
        tk_json_object_set_z(r, "stdout", res.stdout_text.data ? res.stdout_text.data : "");
        if (es && es->kind == TK_JSON_STRING) tk_json_object_set_z(r, "expect_stdout", es->as.string.data);
        tk_json_object_set_z(r, "detail", ok ? "" : (res.timed_out ? "test timed out" : (!ran ? "test could not start" : "test exit or stdout assertion failed")));
        tk_buf_free(&norm); tk_process_result_free(&res); mx_argv_free(argv, argc);
        tk_json_array_push(m->results, r); tk_json_array_push(m->observed_ids, tk_json_new_string_z(id));
        if (!strcmp(st, "FAILED")) { m->execution_failed = 1; mx_finding(m, TK_VIOLATED, "TK.TEST", id, "declared test failed"); }
        else if (!strcmp(st, "INCOMPLETE")) mx_finding(m, TK_INCOMPLETE, "TK.TEST", id, "declared test incomplete");
    }
    for (size_t i = 0; i < m->expected_ids->as.array.len; ++i) {
        const char *id = m->expected_ids->as.array.items[i]->as.string.data; int seen = 0;
        for (size_t k = 0; k < m->observed_ids->as.array.len; ++k) if (!strcmp(id, m->observed_ids->as.array.items[k]->as.string.data)) ++seen;
        if (seen == 0) mx_finding(m, TK_INCOMPLETE, "TK.TEST.MISSING", "tests", "planned test was not executed");
        else if (seen > 1) mx_finding(m, TK_INCOMPLETE, "TK.TEST.DUPLICATE", "tests", "test was executed more than once");
    }
    (void)abort;
}

static int mx_tool_version(const char *zig, char out[80]) {
    const char *argv[2] = {zig, "version"};
    TkProcessResult r; tk_process_result_init(&r); char err[256] = "";
    int ok = tk_run_process(argv, 2, NULL, NULL, NULL, 0, 20000, &r, err, sizeof(err));
    int good = 0;
    if (ok && !r.timed_out && r.exit_code == 0 && r.stdout_text.data) {
        size_t n = r.stdout_text.len > 79 ? 79 : r.stdout_text.len;
        memcpy(out, r.stdout_text.data, n); out[n] = 0;
        while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) out[--n] = 0;
        good = !strncmp(out, "0.17.", 5);
    }
    tk_process_result_free(&r); return good;
}

static int mx_preflight(MExec *m, const TkJson *config) {
    const TkJson *targets = tk_json_get(config, "targets"); int ok = 1;
    for (size_t i = 0; targets && targets->kind == TK_JSON_OBJECT && i < targets->as.object.len; ++i) {
        const TkJson *t = targets->as.object.members[i].value;
        const char *zs = tk_json_get_str(t, "zig", "");
        if (*zs) { char *p = mx_join(m->root, zs); if (!tk_path_is_file(p)) { mx_finding(m, TK_INCOMPLETE, "TK.INPUT", zs, "declared Zig source is missing"); ok = 0; } free(p); }
        const char *cc = tk_json_get_str(t, "compile_commands", "");
        if (!*cc) continue;
        char *clean = tk_proj_clean_relative(cc); char *cp = mx_join(m->root, clean ? clean : cc); free(clean);
        char err[256] = ""; TkJson *rows = tk_proj_read_json(cp, err, sizeof(err)); free(cp);
        if (!rows || rows->kind != TK_JSON_ARRAY) { if (rows) tk_json_free(rows); mx_finding(m, TK_INCOMPLETE, "TK.COMPILE_DB", cc, "compile database cannot be read during preflight"); ok = 0; continue; }
        for (size_t r = 0; r < rows->as.array.len; ++r) {
            const char *dir = tk_json_get_str(rows->as.array.items[r], "directory", ".");
            const char *file = tk_json_get_str(rows->as.array.items[r], "file", "");
            char *d = mx_join(m->root, dir), *f = mx_join(d, file);
            if (!tk_path_is_file(f)) { mx_finding(m, TK_INCOMPLETE, "TK.INPUT", file, "declared C translation unit is missing"); ok = 0; }
            free(d); free(f);
        }
        tk_json_free(rows);
    }
    return ok;
}

static void mx_merge_gate(MExec *m, const TkJson *fs) {
    if (!fs || fs->kind != TK_JSON_ARRAY) return;
    for (size_t i = 0; i < fs->as.array.len; ++i) {
        const TkJson *f = fs->as.array.items[i];
        int s = pj_status_from_text(tk_json_get_str(f, "status", "INCOMPLETE")); if (s < 0) s = TK_INCOMPLETE;
        m->overall = tk_status_combine(m->overall, s);
        tk_json_array_push(m->findings, tk_json_deep_copy(f));
    }
}

static void mx_bind_policy(MExec *m, const TkJson *gate) {
    const char *psha = gate ? tk_json_get_str(gate, "policy_sha256", "") : "";
    TkSha256 h; tk_sha256_init(&h);
    tk_sha256_update(&h, m->plan_id, strlen(m->plan_id));
    tk_sha256_update(&h, "|policy|", 8);
    tk_sha256_update(&h, psha ? psha : "", strlen(psha ? psha : ""));
    tk_sha256_update(&h, gate ? tk_json_get_str(gate, "status", "") : "", gate ? strlen(tk_json_get_str(gate, "status", "")) : 0);
    unsigned char d[32]; tk_sha256_final(&h, d);
    static const char *x = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) { m->plan_id[i * 2] = x[d[i] >> 4]; m->plan_id[i * 2 + 1] = x[d[i] & 15]; }
    m->plan_id[64] = 0;
}

int tk_managed_execute(const char *root_in, const char *zig_in, int run_tests,
                       const char *report_path, const char *json_out, const char *policy_path) {
    MExec m; memset(&m, 0, sizeof(m)); m.mode = run_tests ? "project-test" : "build-workspace";
    tk_run_id(m.run_id); tk_utc_now(m.started, sizeof(m.started));
    char *root = tk_proj_full_path(root_in); if (!root) return pj_emit_failure("TK.MANAGED", "cannot resolve project root");
    m.root = root;
    const char *zig = zig_in && *zig_in ? zig_in : getenv("TRUEKEEL_ZIG");
    if (!zig || !*zig) zig = "zig";
    m.zig = zig; if (!tk_path_is_file(zig)) {
        TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "managed build tool not found: %s (use --zig or TRUEKEEL_ZIG)", zig);
        int rc = pj_emit_failure("TK.MANAGED", d.data); tk_buf_free(&d); free(root); return rc;
    }
    if (!mx_digest_file(zig, m.zig_sha)) { free(root); return pj_emit_failure("TK.MANAGED", "cannot hash managed compiler tool"); }
    char tool_version[80] = "";
    if (!mx_tool_version(zig, tool_version)) { free(root); return pj_emit_failure("TK.TOOL", "managed compiler tool is not the supported Zig 0.17.x distribution"); }
    wchar_t tw[MAX_PATH]; char *tmp = NULL; DWORD tn = GetTempPathW(MAX_PATH, tw);
    if (tn > 0 && tn < MAX_PATH) tmp = tk_wide_to_utf8(tw);
    if (!tmp) { wchar_t cwdw[MAX_PATH]; if (GetCurrentDirectoryW(MAX_PATH, cwdw)) tmp = tk_wide_to_utf8(cwdw); }
    if (!tmp) { free(root); return pj_emit_failure("TK.MANAGED", "cannot locate managed output directory"); }
    snprintf(m.out_dir, sizeof(m.out_dir), "%s\\truekeel-managed\\%s", tmp, m.run_id); free(tmp);
    tk_path_ensure_dir(m.out_dir);
    m.processes = tk_json_new_array(0); m.artifacts = tk_json_new_array(0); m.findings = tk_json_new_array(0);
    m.targets = tk_json_new_object(0); m.results = tk_json_new_array(0);
    m.expected_ids = tk_json_new_array(0); m.observed_ids = tk_json_new_array(0);
    m.overall = TK_PASSED;
    char *cfg_path = mx_join(root, "truekeel.json"); char err[512] = "";
    TkJson *config = tk_proj_read_json(cfg_path, err, sizeof(err)); free(cfg_path);
    if (!config) { mx_finding(&m, TK_INCOMPLETE, "TK.INPUT", "truekeel.json", err); }
    const TkJson *eval = NULL; TkJson *eval_owned = NULL;
    if (config) {
        if (!mx_snapshot(root, config, m.snapshot_before, NULL)) mx_finding(&m, TK_INCOMPLETE, "TK.SNAPSHOT", "truekeel.json", "cannot snapshot managed inputs");
        eval_owned = tk_proj_evaluate(root, config); eval = eval_owned;
    }
    if (eval) {
        const char *st = tk_json_get_str(eval, "status", "INCOMPLETE");
        mx_plan_id(&m, tk_json_get_str(eval, "test_plan_sha256", ""));
        (void)st;
        TkJson *gate_findings = NULL, *gate_details = NULL;
        int gate_status = config ? mx_gate_run(root, config, eval, policy_path, zig, &gate_findings, &gate_details) : TK_INCOMPLETE;
        m.gate = gate_details;
        if (gate_details) mx_bind_policy(&m, gate_details);
        mx_merge_gate(&m, gate_findings);
        if (gate_findings) tk_json_free(gate_findings);
        if (gate_status != TK_PASSED) {
            /* Static full-evidence gate rejection: zero target compile/link/run. */
        } else if (config && mx_preflight(&m, config)) {
            char names[128][128]; int n = 0, abort = 0;
            if (!mx_build_order(config, names, &n)) {
                mx_finding(&m, TK_INCOMPLETE, "TK.BUILD.GRAPH", "targets", "cannot build target order (cycle or too many targets)");
                abort = 1;
            }
            for (int i = 0; i < n && !abort; ++i) {
                if (!mx_build_target(&m, config, names[i], &abort)) break;
            }
            if (!abort) {
                long long count = 0; char now_snap[65] = "", now_tool[65] = "";
                int snap_ok = mx_snapshot(root, config, now_snap, &count);
                int tool_ok = mx_digest_file(zig, now_tool);
                if (!tool_ok || strcmp(now_tool, m.zig_sha)) { mx_finding(&m, TK_INCOMPLETE, "TK.STALE.TOOL", zig, "managed compiler tool identity changed after authorization"); m.revoked = 1; }
                if (!snap_ok || strcmp(now_snap, m.snapshot_before)) { mx_finding(&m, TK_INCOMPLETE, "TK.STALE", "snapshot", "managed project inputs changed after authorization"); m.revoked = 1; }
                if (m.revoked) {
                    for (size_t i = 0; i < m.artifacts->as.array.len; ++i) tk_json_object_set_bool(m.artifacts->as.array.items[i], "qualified", 0);
                } else if (run_tests) {
                    mx_run_tests(&m, eval, &abort);
                }
            } else {
                m.revoked = 1;
                for (size_t i = 0; i < m.artifacts->as.array.len; ++i) tk_json_object_set_bool(m.artifacts->as.array.items[i], "qualified", 0);
            }
            if (!m.revoked) {
                long long count = 0; char now_snap[65] = "", now_tool[65] = "";
                int snap_ok = mx_snapshot(root, config, now_snap, &count);
                int tool_ok = mx_digest_file(zig, now_tool);
                if (!tool_ok || strcmp(now_tool, m.zig_sha)) { mx_finding(&m, TK_INCOMPLETE, "TK.STALE.TOOL", zig, "managed compiler tool identity changed before final qualification"); m.revoked = 1; }
                if (!snap_ok || strcmp(now_snap, m.snapshot_before)) { mx_finding(&m, TK_INCOMPLETE, "TK.STALE", "snapshot", "managed project inputs changed before final qualification"); m.revoked = 1; }
                if (m.revoked) for (size_t i = 0; i < m.artifacts->as.array.len; ++i) tk_json_object_set_bool(m.artifacts->as.array.items[i], "qualified", 0);
            }
        } else { m.revoked = 1; }
    }
    else if (config) mx_finding(&m, TK_INCOMPLETE, "TK.GATE.PROJECT", "truekeel.json", "project evaluator produced no report");
    int status = m.overall;
    if (m.execution_failed && m.compile_calls > 0) m.revoked = 1;
    const char *status_label = (status == TK_VIOLATED && m.execution_failed) ? "FAILED" : tk_status_name(status);
    if (status != TK_PASSED) for (size_t i = 0; i < m.artifacts->as.array.len; ++i) tk_json_object_set_bool(m.artifacts->as.array.items[i], "qualified", 0);
    TkJson *report = tk_json_new_object(18);
    tk_json_object_set_z(report, "format", "truekeel.managed-build/1");
    tk_json_object_set_z(report, "mode", m.mode); tk_json_object_set_z(report, "run_id", m.run_id);
    tk_json_object_set_z(report, "started", m.started); tk_json_object_set_z(report, "root", root);
    tk_json_object_set_z(report, "status", status_label);
    tk_json_object_set_z(report, "static_status", eval ? tk_json_get_str(eval, "status", "INCOMPLETE") : "NOT_RUN");
    TkJson *tool = tk_json_new_object(3); tk_json_object_set_z(tool, "path", zig); tk_json_object_set_z(tool, "sha256", m.zig_sha);
    tk_json_object_set_z(tool, "abi", "x86_64-windows-gnu"); tk_json_object_set(report, "tool", tool);
    tk_json_object_set_z(tool, "version", tool_version);
    TkJson *auth = tk_json_new_object(10);
    tk_json_object_set_z(auth, "id", m.plan_id); tk_json_object_set_z(auth, "status", status_label);
    tk_json_object_set_bool(auth, "issued", (status == TK_PASSED || m.compile_calls > 0) ? 1 : 0);
    tk_json_object_set_z(auth, "state", m.revoked ? "REVOKED" : ((status == TK_PASSED || m.compile_calls > 0) ? "ISSUED" : "NOT_ISSUED"));
    tk_json_object_set_bool(auth, "revoked", m.revoked ? 1 : 0);
    tk_json_object_set_z(auth, "snapshot_before_sha256", m.snapshot_before); tk_json_object_set_z(auth, "tool_sha256", m.zig_sha);
    tk_json_object_set(auth, "expected_tests", tk_json_deep_copy(m.expected_ids));
    tk_json_object_set_z(auth, "plan_sha256", eval ? tk_json_get_str(eval, "test_plan_sha256", "") : "");
    tk_json_object_set_bool(auth, "compile_link_authorized", status == TK_PASSED || m.compile_calls > 0 ? 1 : 0);
    tk_json_object_set(auth, "observed_tests", tk_json_deep_copy(m.observed_ids));
    tk_json_object_set(report, "authorization", auth);
    TkJson *build = tk_json_new_object(3); tk_json_object_set_z(build, "status", m.compile_calls + m.link_calls ? status_label : "NOT_STARTED");
    tk_json_object_set(build, "targets", m.targets); tk_json_object_set(report, "build", build);
    tk_json_object_set(report, "artifacts", m.artifacts); tk_json_object_set(report, "processes", m.processes);
    TkJson *tests = tk_json_new_object(6); tk_json_object_set_z(tests, "status", run_tests && m.results->as.array.len ? status_label : (run_tests ? "NOT_RUN" : "NOT_REQUESTED"));
    tk_json_object_set_z(tests, "plan_sha256", eval ? tk_json_get_str(eval, "test_plan_sha256", "") : "");
    tk_json_object_set(tests, "expected_ids", m.expected_ids); tk_json_object_set(tests, "observed_ids", m.observed_ids);
    tk_json_object_set(tests, "results", m.results); tk_json_object_set(report, "tests", tests);
    tk_json_object_set(report, "findings", m.findings);
    tk_json_object_set_bool(report, "execution_failed", m.execution_failed ? 1 : 0);
    if (m.gate) tk_json_object_set(report, "static_gate", m.gate);
    TkJson *calls = tk_json_new_object(7); tk_json_object_set_int(calls, "compile", m.compile_calls); tk_json_object_set_int(calls, "link", m.link_calls);
    tk_json_object_set_int(calls, "assertion", m.assertion_calls);
    TkJson *roles = tk_json_new_object(5); tk_json_object_set_int(roles, "target_compile", m.compile_calls);
    tk_json_object_set_int(roles, "target_link", m.link_calls); tk_json_object_set_int(roles, "assertion", m.assertion_calls);
    tk_json_object_set_int(roles, "compile", m.compile_calls); tk_json_object_set(calls, "roles", roles);
    tk_json_object_set(report, "calls", calls);
    if (report_path || json_out) {
        char werr[512] = ""; const char *dest = report_path ? report_path : json_out;
        if (!tk_proj_write_json(dest, report, werr, sizeof(werr))) { fprintf(stderr, "INCOMPLETE TK.REPORT.WRITE: %s\n", werr); status = TK_INCOMPLETE; }
    }
    printf("Managed %s  %s  compile=%d link=%d assertion=%d  authorization=%s\n",
           m.mode, status_label, m.compile_calls, m.link_calls, m.assertion_calls, m.plan_id);
    tk_json_free(report); tk_json_free(eval_owned); if (config) tk_json_free(config); free(root);
    return status;
}
