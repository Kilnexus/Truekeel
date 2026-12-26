#include "managed_exec_internal.h"
#include "safe_internal.h"

static const char *mg_status(int s) { return tk_status_name(s); }

static void mg_append_findings(TkJson *dst, const TkJson *src, const char *source) {
    if (!src || src->kind != TK_JSON_ARRAY) return;
    for (size_t i = 0; i < src->as.array.len; ++i) {
        const TkJson *f = src->as.array.items[i];
        TkJson *c = tk_json_deep_copy(f);
        if (source && !tk_json_get(c, "source")) tk_json_object_set_z(c, "source", source);
        tk_json_array_push(dst, c);
    }
}

static int mg_combine_findings(int status, const TkJson *fs) {
    for (size_t i = 0; fs && fs->kind == TK_JSON_ARRAY && i < fs->as.array.len; ++i) {
        int s = pj_status_from_text(tk_json_get_str(fs->as.array.items[i], "status", "INCOMPLETE"));
        status = tk_status_combine(status, s < 0 ? TK_INCOMPLETE : s);
    }
    return status;
}

static int mg_safety(const char *root, TkJson *findings, TkJson **details_out) {
    TkFindings sf; tk_findings_init(&sf);
    TkJson *checked = tk_json_new_array(0);
    TkJson *functions = NULL, *scope = NULL, *summary = NULL, *contracts = NULL;
    int ok = safe_run_analysis(root, &sf, checked, &functions, &scope, &summary, &contracts);
    int status = TK_PASSED;
    if (!ok) status = TK_INCOMPLETE;
    size_t checked_n = checked && checked->kind == TK_JSON_ARRAY ? checked->as.array.len : 0;
    for (size_t i = 0; i < checked_n; ++i) {
        int s = pj_status_from_text(tk_json_get_str(checked->as.array.items[i], "status", "INCOMPLETE"));
        status = tk_status_combine(status, s < 0 ? TK_INCOMPLETE : s);
    }
    if (ok && checked_n == 0) status = TK_INCOMPLETE;
    const TkJson *sfj = tk_findings_to_json(&sf);
    mg_append_findings(findings, sfj, "safety");
    status = mg_combine_findings(status, sfj);
    if (status != TK_PASSED && (!sfj || sfj->as.array.len == 0) && checked_n > 0) {
        TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", mg_status(status));
        tk_json_object_set_z(f, "rule", "TK.SAFETY.INCOMPLETE"); tk_json_object_set_z(f, "path", root);
        tk_json_object_set_z(f, "detail", "safety checked items are not all PASSED"); tk_json_array_push(findings, f);
    }
    TkJson *d = tk_json_new_object(8);
    tk_json_object_set_z(d, "status", mg_status(status)); tk_json_object_set_bool(d, "analysis_ran", ok ? 1 : 0);
    tk_json_object_set_int(d, "checked_items", (long long)checked_n);
    tk_json_object_set_int(d, "functions", functions && functions->kind == TK_JSON_ARRAY ? (long long)functions->as.array.len : -1);
    tk_json_object_set_z(d, "scope_rule", scope ? tk_json_get_str(scope, "scope_rule", "") : "");
    tk_json_object_set(d, "recursion", summary ? tk_json_get(tk_json_get(summary, "recursion"), "status") ? tk_json_deep_copy(tk_json_get(tk_json_get(summary, "recursion"), "status")) : tk_json_new_string_z("not_recorded") : tk_json_new_string_z("not_recorded"));
    tk_json_object_set(d, "checked", checked);
    *details_out = d;
    tk_findings_free(&sf);
    return status;
}

static int mg_policy_sha(const char *path, char hex[65], int *exists) {
    *exists = 0; hex[0] = 0;
    if (!path || !*path) return 1;
    char err[256] = ""; TkBuf b;
    if (!tk_read_file(path, &b, 4U * 1024U * 1024U, err, sizeof(err))) return 0;
    tk_sha256_hex(b.data ? b.data : "", b.len, hex); *exists = 1; tk_buf_free(&b); return 1;
}

int mx_gate_run(const char *root, const TkJson *config, const TkJson *eval,
                const char *policy_path, const char *zig, TkJson **findings_out,
                TkJson **details_out) {
    TkJson *findings = tk_json_new_array(0); int status = TK_PASSED;
    /* 1. Trusted project policy + workspace rules + actual header/file checks. */
    TkJson *ws = tk_workspace_check(root, policy_path, zig);
    int ws_status = ws ? pj_status_from_text(tk_json_get_str(ws, "status", "INCOMPLETE")) : TK_INCOMPLETE;
    const TkJson *wf = ws ? tk_json_get(ws, "findings") : NULL;
    if (!ws) {
        TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", "INCOMPLETE");
        tk_json_object_set_z(f, "rule", "TK.GATE.STATIC"); tk_json_object_set_z(f, "path", "truekeel.json");
        tk_json_object_set_z(f, "detail", "workspace/static checker produced no report"); tk_json_array_push(findings, f);
        ws_status = TK_INCOMPLETE;
    } else mg_append_findings(findings, wf, "workspace-check");
    status = tk_status_combine(status, ws_status < 0 ? TK_INCOMPLETE : ws_status);
    /* 2. Project graph/test-plan evaluation and header diagnostics. */
    int proj_status = eval ? pj_status_from_text(tk_json_get_str(eval, "status", "INCOMPLETE")) : TK_INCOMPLETE;
    if (eval) mg_append_findings(findings, tk_json_get(eval, "findings"), "project-eval");
    else {
        TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", "INCOMPLETE");
        tk_json_object_set_z(f, "rule", "TK.GATE.PROJECT"); tk_json_object_set_z(f, "path", "truekeel.json");
        tk_json_object_set_z(f, "detail", "project evaluator produced no report"); tk_json_array_push(findings, f);
    }
    TkJson *hdr = (ws && eval) ? tk_proj_header_diagnostics(root, config, eval, ws) : NULL;
    int hdr_status = TK_PASSED;
    if (hdr) { hdr_status = mg_combine_findings(TK_PASSED, hdr); mg_append_findings(findings, hdr, "header-diagnostics"); }
    status = tk_status_combine(status, proj_status < 0 ? TK_INCOMPLETE : proj_status);
    status = tk_status_combine(status, hdr_status);
    /* 3. Full safety analysis is mandatory evidence, never a standalone grant. */
    TkJson *safety_details = NULL; int safety_status = mg_safety(root, findings, &safety_details);
    status = tk_status_combine(status, safety_status);
    status = mg_combine_findings(status, findings);
    /* 4. Policy identity and strict option errors are part of gate evidence. */
    char psha[65] = ""; int pexists = 0;
    if (policy_path && *policy_path && !mg_policy_sha(policy_path, psha, &pexists)) {
        TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", "INCOMPLETE");
        tk_json_object_set_z(f, "rule", "TK.GATE.POLICY"); tk_json_object_set_z(f, "path", policy_path);
        tk_json_object_set_z(f, "detail", "trusted policy file could not be read/hashed"); tk_json_array_push(findings, f);
        status = TK_INCOMPLETE;
    }
    TkJson *d = tk_json_new_object(10);
    tk_json_object_set_z(d, "status", mg_status(status));
    tk_json_object_set_z(d, "workspace_status", mg_status(ws_status < 0 ? TK_INCOMPLETE : ws_status));
    tk_json_object_set_z(d, "project_status", mg_status(proj_status < 0 ? TK_INCOMPLETE : proj_status));
    tk_json_object_set_z(d, "header_status", mg_status(hdr_status));
    tk_json_object_set(d, "safety", safety_details);
    tk_json_object_set_bool(d, "policy_supplied", pexists ? 1 : 0);
    tk_json_object_set_z(d, "policy_path", policy_path ? policy_path : "");
    tk_json_object_set_z(d, "policy_sha256", psha);
    tk_json_object_set_bool(d, "requires_full_evidence", 1);
    tk_json_object_set_z(d, "rule", "full workspace/project/header/safety evidence required; partial command reports never authorize");
    tk_json_object_set_int(d, "findings_count", (long long)findings->as.array.len);
    if (findings_out) *findings_out = findings; else tk_json_free(findings);
    if (details_out) *details_out = d; else tk_json_free(d);
    if (ws) tk_json_free(ws);
    if (hdr) tk_json_free(hdr);
    return status;
}
