#include "workspace_run.h"

int tk_ws_ev_add(TkWs *ws, const char *object, const char *rule,
                        const char *target, const char *config, int observed_status) {
    if (ws->evidence_error) return 0;
    TkJson *key_obj = tk_json_new_object(8);
    char hex[65];
    int ok = key_obj &&
             tk_json_object_set_z(key_obj, "object", object) &&
             tk_json_object_set_z(key_obj, "rule", rule) &&
             tk_json_object_set_int(key_obj, "version", 1) &&
             tk_json_object_set_z(key_obj, "phase", "check") &&
             tk_json_object_set_z(key_obj, "target", target) &&
             tk_json_object_set_z(key_obj, "config", config) &&
             tk_json_object_set_z(key_obj, "snapshot", ws->initial.ok ? ws->initial.id : "unavailable") &&
             tk_json_object_set_z(key_obj, "producer", WS_PRODUCER) &&
             tk_json_digest(key_obj, hex);
    tk_json_free(key_obj);
    if (!ok) {
        ws->evidence_error = 1;
        return 0;
    }
    if (ws->evidence_count == ws->evidence_cap) {
        size_t cap = ws->evidence_cap ? ws->evidence_cap * 2 : 32;
        WsEvidence *next = (WsEvidence *)tk_realloc(ws->evidence, cap * sizeof(WsEvidence));
        if (!next) {
            ws->evidence_error = 1;
            return 0;
        }
        ws->evidence = next;
        ws->evidence_cap = cap;
    }
    char *key = tk_strdup(hex);
    if (!key) {
        ws->evidence_error = 1;
        return 0;
    }
    WsEvidence *row = &ws->evidence[ws->evidence_count++];
    memset(row, 0, sizeof(*row));
    row->key = key;
    row->plan.key = key;
    row->plan.status = TK_PASSED;
    row->plan.issue = TK_ISSUE_OK;
    row->observed.key = key;
    row->observed.status = observed_status;
    row->observed.issue = TK_ISSUE_OK;
    return 1;
}

static int tk_ws_ev_cmp(const void *left, const void *right) {
    const WsEvidence *a = (const WsEvidence *)left;
    const WsEvidence *b = (const WsEvidence *)right;
    return strcmp(a->key, b->key);
}

static TkJson *tk_ws_string_array(const char *const *items, size_t count) {
    TkJson *array = tk_json_new_array(count);
    if (!array) return NULL;
    for (size_t i = 0; i < count; ++i) {
        TkJson *item = tk_json_new_string_z(items[i] ? items[i] : "");
        if (!item || !tk_json_array_push(array, item)) {
            tk_json_free(item);
            tk_json_free(array);
            return NULL;
        }
    }
    return array;
}

static TkJson *tk_ws_unit_json(TkCUnit *unit) {
    TkJson *obj = tk_json_new_object(10);
    if (!obj || !tk_json_object_set_z(obj, "target", unit->target ? unit->target : "") ||
        !tk_json_object_set_z(obj, "language", "C") ||
        !tk_json_object_set_z(obj, "file", unit->file ? unit->file : "") ||
        !tk_json_object_set_z(obj, "status", tk_status_name(unit->status))) {
        tk_json_free(obj);
        return NULL;
    }
    TkJson *flags = tk_ws_string_array((const char *const *)unit->flags, unit->flag_count);
    if (!flags || !tk_json_object_set(obj, "flags", flags)) {
        tk_json_free(flags);
        tk_json_free(obj);
        return NULL;
    }
    TkJson *headers = tk_json_new_array(unit->header_count);
    if (!headers) {
        tk_json_free(obj);
        return NULL;
    }
    for (size_t i = 0; i < unit->header_count; ++i) {
        const TkHeader *h = &unit->headers[i];
        TkJson *item = tk_json_new_object(4);
        if (!item || !tk_json_object_set_int(item, "depth", h->depth) ||
            !tk_json_object_set_z(item, "file", h->file) ||
            !tk_json_object_set_z(item, "sha256", h->sha) ||
            (h->provider && !tk_json_object_set_z(item, "provider", h->provider)) ||
            !tk_json_array_push(headers, item)) {
            tk_json_free(item);
            tk_json_free(headers);
            tk_json_free(obj);
            return NULL;
        }
    }
    if (!tk_json_object_set(obj, "headers", headers)) {
        tk_json_free(headers);
        tk_json_free(obj);
        return NULL;
    }
    TkJson *decls = tk_json_new_array(unit->decl_count);
    if (!decls) {
        tk_json_free(obj);
        return NULL;
    }
    for (size_t i = 0; i < unit->decl_count; ++i) {
        const TkCDecl *d = &unit->decls[i];
        TkJson *item = tk_json_new_object(8);
        if (!item || !tk_json_object_set_z(item, "kind", d->kind) ||
            !tk_json_object_set_z(item, "name", d->name) ||
            !tk_json_object_set_z(item, "type", d->type) ||
            !tk_json_object_set_z(item, "file", d->file ? d->file : "") ||
            (d->line >= 0 ? !tk_json_object_set_int(item, "line", d->line) : !tk_json_object_set_null(item, "line")) ||
            !tk_json_object_set_bool(item, "definition", d->is_definition) ||
            !tk_json_object_set_bool(item, "static", d->is_static) ||
            !tk_json_object_set_bool(item, "variadic", d->variadic) ||
            !tk_json_array_push(decls, item)) {
            tk_json_free(item);
            tk_json_free(decls);
            tk_json_free(obj);
            return NULL;
        }
    }
    if (!tk_json_object_set(obj, "declarations", decls)) {
        tk_json_free(decls);
        tk_json_free(obj);
        return NULL;
    }
    TkJson *calls = tk_json_new_array(unit->call_count);
    if (!calls) {
        tk_json_free(obj);
        return NULL;
    }
    for (size_t i = 0; i < unit->call_count; ++i) {
        const TkCCall *c = &unit->calls[i];
        TkJson *item = tk_json_new_object(4);
        if (!item || !tk_json_object_set_z(item, "caller", c->caller) ||
            !tk_json_object_set_z(item, "callee", c->callee) ||
            !tk_json_object_set_z(item, "file", c->file) ||
            !tk_json_object_set_int(item, "line", c->line) ||
            !tk_json_array_push(calls, item)) {
            tk_json_free(item);
            tk_json_free(calls);
            tk_json_free(obj);
            return NULL;
        }
    }
    if (!tk_json_object_set(obj, "calls", calls)) {
        tk_json_free(calls);
        tk_json_free(obj);
        return NULL;
    }
    int layout_owned = unit->layout == NULL;
    TkJson *layout = layout_owned ? tk_json_new_null() : unit->layout;
    if (!layout || !tk_json_object_set(obj, "layout", layout)) {
        if (layout_owned) tk_json_free(layout);
        tk_json_free(obj);
        return NULL;
    }
    if (unit->layout) unit->layout = NULL;
    if (unit->detail && !tk_json_object_set_z(obj, "detail", unit->detail)) {
        tk_json_free(obj);
        return NULL;
    }
    return obj;
}

static const char *tk_ws_zig_kind(int kind) {
    switch (kind) {
        case 0: return "syntax";
        case 1: return "function";
        case 2: return "binding";
        case 3: return "import";
        case 4: return "dynamic-import";
        default: return "unknown";
    }
}

static TkJson *tk_ws_zig_unit_json(const TkZigUnit *unit) {
    TkJson *obj = tk_json_new_object(10);
    if (!obj || !tk_json_object_set_z(obj, "target", unit->target ? unit->target : "") ||
        !tk_json_object_set_z(obj, "language", "Zig") ||
        !tk_json_object_set_z(obj, "file", unit->root_rel ? unit->root_rel : "") ||
        !tk_json_object_set_z(obj, "status", tk_status_name(unit->status))) {
        tk_json_free(obj);
        return NULL;
    }
    TkJson *files = tk_ws_string_array((const char *const *)unit->files, unit->file_count);
    TkJson *nodes = tk_json_new_array(unit->node_count);
    TkJson *imports = tk_json_new_array(unit->import_count);
    if (!files || !nodes || !imports ||
        !tk_json_object_set(obj, "files", files) ||
        !tk_json_object_set(obj, "nodes", nodes) ||
        !tk_json_object_set(obj, "imports", imports)) {
        tk_json_free(files);
        tk_json_free(nodes);
        tk_json_free(imports);
        tk_json_free(obj);
        return NULL;
    }
    files = nodes = imports = NULL;
    TkJson *node_array = (TkJson *)tk_json_get(obj, "nodes");
    for (size_t i = 0; i < unit->node_count; ++i) {
        const TkZigNode *n = &unit->nodes[i];
        TkJson *item = tk_json_new_object(6);
        if (!item || !tk_json_object_set_z(item, "kind", tk_ws_zig_kind(n->kind)) ||
            !tk_json_object_set_z(item, "name", n->name ? n->name : "") ||
            !tk_json_object_set_z(item, "file", n->file ? n->file : "") ||
            !tk_json_object_set_int(item, "line", n->line) ||
            !tk_json_object_set_int(item, "flags", (long long)n->flags) ||
            (n->signature && !tk_json_object_set_z(item, "signature", n->signature)) ||
            !tk_json_array_push(node_array, item)) {
            tk_json_free(item);
            tk_json_free(obj);
            return NULL;
        }
    }
    TkJson *import_array = (TkJson *)tk_json_get(obj, "imports");
    for (size_t i = 0; i < unit->import_count; ++i) {
        const TkZigImport *im = &unit->imports[i];
        TkJson *item = tk_json_new_object(4);
        if (!item || !tk_json_object_set_z(item, "file", im->file) ||
            !tk_json_object_set_int(item, "line", im->line) ||
            !tk_json_object_set_z(item, "module", im->module) ||
            !tk_json_object_set_z(item, "provider", im->provider) ||
            !tk_json_array_push(import_array, item)) {
            tk_json_free(item);
            tk_json_free(obj);
            return NULL;
        }
    }
    if (unit->detail && !tk_json_object_set_z(obj, "detail", unit->detail)) {
        tk_json_free(obj);
        return NULL;
    }
    return obj;
}

static TkJson *tk_ws_findings_to_json(const TkFindings *findings) {
    return tk_findings_to_json(findings);
}

static TkJson *tk_ws_evidence_rows(const WsEvidence *ev, size_t count, int observed) {
    TkJson *array = tk_json_new_array(count);
    if (!array) return NULL;
    for (size_t i = 0; i < count; ++i) {
        TkJson *item = tk_json_new_object(observed ? 4 : 3);
        if (!item || !tk_json_object_set_z(item, "key", ev[i].key) ||
            !tk_json_object_set_z(item, "issue", tk_issue_name(observed ? ev[i].observed.issue : ev[i].plan.issue)) ||
            (observed && !tk_json_object_set_z(item, "status", tk_status_name(ev[i].observed.status))) ||
            !tk_json_array_push(array, item)) {
            tk_json_free(item);
            tk_json_free(array);
            return NULL;
        }
    }
    return array;
}

int tk_ws_finish(TkWs *ws, TkJson **out) {
    if (!ws->evidence_count) {
        tk_ws_ev_add(ws, "workspace", "TK.INPUT", "workspace", "workspace", TK_INCOMPLETE);
        if (!ws->findings.len) {
            tk_ws_add_finding(&ws->findings, TK_INCOMPLETE, "TK.INPUT", "workspace", -1, "workspace",
                              "empty workspace analysis scope; no checks ran");
        }
    }
    tk_findings_sort(&ws->findings);
    size_t n = ws->evidence_count;
    if (n > 1) qsort(ws->evidence, n, sizeof(WsEvidence), tk_ws_ev_cmp);
    struct tk_evidence *plan = (struct tk_evidence *)tk_calloc(n ? n : 1, sizeof(struct tk_evidence));
    struct tk_evidence *observed = (struct tk_evidence *)tk_calloc(n ? n : 1, sizeof(struct tk_evidence));
    struct tk_evidence *lp = (struct tk_evidence *)tk_calloc(n ? n : 1, sizeof(struct tk_evidence));
    struct tk_evidence *lo = (struct tk_evidence *)tk_calloc(n ? n : 1, sizeof(struct tk_evidence));
    int verdict = TK_INCOMPLETE;
    TkLedger ledger;
    memset(&ledger, 0, sizeof(ledger));
    if (plan && observed && lp && lo) {
        for (size_t i = 0; i < n; ++i) {
            plan[i] = ws->evidence[i].plan;
            observed[i] = ws->evidence[i].observed;
            if (n > 1) {
                /* ws->evidence is sorted by key; tk_reconcile also expects that order */
            }
        }
        verdict = tk_reconcile(plan, n, observed, n, 0, 0);
        for (size_t i = 0; i < n; ++i) {
            lp[i] = plan[i];
            lo[i] = observed[i];
            lp[i].issue = TK_ISSUE_OK;
            lo[i].issue = TK_ISSUE_OK;
        }
        tk_ledger_run(&ledger, lp, n, lo, n);
    }
    int finding_verdict = tk_findings_status(&ws->findings, TK_PASSED);
    int final_status = verdict;
    if (verdict != finding_verdict || ledger.verdict != verdict || ws->evidence_error) {
        tk_ws_add_finding(&ws->findings, TK_INCOMPLETE, "TK.EVIDENCE", "workspace", -1, "workspace",
                          "trusted evidence verdict and finding/ledger verdict disagree; refusing to pass");
        tk_findings_sort(&ws->findings);
        final_status = TK_INCOMPLETE;
        finding_verdict = tk_findings_status(&ws->findings, TK_PASSED);
    }
    TkJson *report = tk_json_new_object(20);
    TkJson *findings_json = tk_ws_findings_to_json(&ws->findings);
    TkJson *evidence_json = tk_json_new_object(8);
    TkJson *expected_json = tk_ws_evidence_rows(ws->evidence, n, 0);
    TkJson *observed_json = tk_ws_evidence_rows(ws->evidence, n, 1);
    TkJson *claims = tk_json_new_array(0);
    TkJson *units_json = tk_json_new_object(ws->cunit_count + ws->zunit_count);
    TkJson *scope_json = tk_json_new_object(8);
    TkJson *snapshot_scope = tk_json_new_object(3);
    TkJson *metrics_json = tk_json_new_object(8);
    int built = report && findings_json && evidence_json && expected_json && observed_json &&
                claims && units_json && scope_json && snapshot_scope && metrics_json;
    if (built) built = tk_json_object_set_z(evidence_json, "verdict", tk_status_name(verdict));
    if (built) built = tk_json_object_set_z(evidence_json, "ledger_verdict", tk_status_name(ledger.verdict));
    if (built) built = tk_json_object_set_int(evidence_json, "gaps", (long long)ledger.gaps);
    if (built) built = tk_json_object_set_int(evidence_json, "violations", (long long)ledger.violations);
    if (built) {
        built = tk_json_object_set(evidence_json, "expected", expected_json);
        if (built) expected_json = NULL;
    }
    if (built) {
        built = tk_json_object_set(evidence_json, "observed", observed_json);
        if (built) observed_json = NULL;
    }
    if (built) built = tk_json_object_set_z(evidence_json, "summary",
                                            "workspace run admitted to tk_reconcile in truekeel.dll; planned rows are built from targets, rules and sources before observations");
    if (built) built = tk_json_object_set_int(snapshot_scope, "files", (long long)ws->initial.len);
    if (built) built = tk_json_object_set_z(snapshot_scope, "id", ws->initial.ok ? ws->initial.id : "unavailable");
    if (built) built = tk_json_object_set_bool(snapshot_scope, "sealed", 0);
    if (built) built = tk_json_object_set(scope_json, "snapshot", snapshot_scope);
    if (built) snapshot_scope = NULL;
    if (built) built = tk_json_object_set_int(scope_json, "targets", (long long)ws->config.target_count);
    if (built) built = tk_json_object_set_z(scope_json, "tool_version", ws->tool.version ? ws->tool.version : "");
    if (built) built = tk_json_object_set_z(scope_json, "zig_executable_sha256", ws->tool.executable_sha256 ? ws->tool.executable_sha256 : "");
    if (built) built = tk_json_object_set_int(metrics_json, "targets", (long long)ws->config.target_count);
    if (built) built = tk_json_object_set_int(metrics_json, "c_units", (long long)ws->cunit_count);
    if (built) built = tk_json_object_set_int(metrics_json, "zig_units", (long long)ws->zunit_count);
    if (built) built = tk_json_object_set_int(metrics_json, "files", (long long)ws->initial.len);
    if (built) built = tk_json_object_set_int(metrics_json, "findings", (long long)ws->findings.len);
    for (size_t i = 0; i < ws->cunit_count && built; ++i) {
        TkJson *unit = tk_ws_unit_json(&ws->cunits[i]);
        if (!unit || !tk_json_object_set(units_json, ws->cunits[i].key, unit)) {
            tk_json_free(unit);
            built = 0;
        }
    }
    for (size_t i = 0; i < ws->zunit_count && built; ++i) {
        TkJson *unit = tk_ws_zig_unit_json(&ws->zunits[i]);
        if (!unit || !tk_json_object_set(units_json, ws->zunits[i].key, unit)) {
            tk_json_free(unit);
            built = 0;
        }
    }
    if (built) built = tk_json_object_set_int(report, "schema", 2);
    if (built) built = tk_json_object_set_z(report, "command", "check");
    if (built) built = tk_json_object_set_z(report, "mode", "native");
    if (built) built = tk_json_object_set_z(report, "project", "workspace");
    if (built) built = tk_json_object_set_z(report, "profile", "engineering-preview");
    if (built) built = tk_json_object_set_z(report, "run_id", ws->run_id);
    if (built) built = tk_json_object_set_z(report, "started", ws->started);
    if (built) built = tk_json_object_set_z(report, "target", "x86_64-windows-gnu");
    if (built) built = tk_json_object_set_z(report, "tool", WS_PRODUCER);
    if (built) built = tk_json_object_set_z(report, "root", ws->root_abs ? ws->root_abs : "");
    if (built) built = tk_json_object_set_z(report, "status", tk_status_name(final_status));
    if (built) built = tk_json_object_set(report, "metrics", metrics_json);
    if (built) { metrics_json = NULL; }
    if (built) built = tk_json_object_set(report, "scope", scope_json);
    if (built) { scope_json = NULL; }
    if (built) built = tk_json_object_set(report, "units", units_json);
    if (built) { units_json = NULL; }
    if (built) built = tk_json_object_set(report, "findings", findings_json);
    if (built) { findings_json = NULL; }
    if (built) built = tk_json_object_set(report, "evidence", evidence_json);
    if (built) { evidence_json = NULL; }
    if (built) built = tk_json_object_set(report, "claims", claims);
    if (built) { claims = NULL; }
    if (built) built = tk_json_object_set_bool(report, "authorizes_build", 0);
    if (built) built = tk_json_object_set_bool(report, "local_only", 1);
    const char *limits[] = {
        "read-only native workspace analysis; never compiles or links a product",
        "C facts come from zig clang AST JSON and compile database flags; Zig facts use tk_zig_nodes and zig build-obj -fno-emit-bin",
        "only declared targets, literal imports and recorded headers are covered; unlisted semantics are gaps",
        "this report is local self-check evidence and never grants build authority"
    };
    TkJson *limits_json = built ? tk_ws_string_array(limits, TK_ARRAY_LEN(limits)) : NULL;
    if (built) built = limits_json && tk_json_object_set(report, "limits", limits_json);
    if (built) limits_json = NULL;
    if (limits_json) tk_json_free(limits_json);
    if (metrics_json) tk_json_free(metrics_json);
    if (scope_json) tk_json_free(scope_json);
    if (snapshot_scope) tk_json_free(snapshot_scope);
    if (units_json) tk_json_free(units_json);
    if (findings_json) tk_json_free(findings_json);
    if (evidence_json) tk_json_free(evidence_json);
    if (expected_json) tk_json_free(expected_json);
    if (observed_json) tk_json_free(observed_json);
    if (claims) tk_json_free(claims);
    free(plan);
    free(observed);
    free(lp);
    free(lo);
    if (!built || !report) {
        tk_json_free(report);
        return 0;
    }
    *out = report;
    return 1;
}
