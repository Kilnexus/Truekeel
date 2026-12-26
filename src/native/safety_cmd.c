#include "cli_util.h"
#include "safe_internal.h"
#include "safety_cache.h"

int tk_cmd_safety(int argc, char **argv) {
    const char *root = NULL;
    const char *report_path = NULL;
    const char *rule = NULL;
    const char *cache_dir = NULL;
    unsigned long long max_lines = 0;
    int seen_max_lines = 0;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("Usage: truekeel safety --root <dir> [--report <file>] [--cache <dir>]\n"
                   "       truekeel safety --root <dir-or-file> --rule line-budget --max-lines <n> [--report <file>]\n");
            return TK_PASSED;
        } else if (!strcmp(argv[i], "--root") && i + 1 < argc) {
            root = argv[++i];
        } else if (!strcmp(argv[i], "--report") && i + 1 < argc) {
            report_path = argv[++i];
        } else if (!strcmp(argv[i], "--cache") && i + 1 < argc) {
            cache_dir = argv[++i];
        } else if (!strcmp(argv[i], "--rule") && i + 1 < argc) {
            rule = argv[++i];
        } else if (!strcmp(argv[i], "--max-lines") && i + 1 < argc) {
            if (!tk_parse_positive_int(argv[++i], &max_lines)) {
                fprintf(stderr, "INCOMPLETE TK.CLI: --max-lines requires a positive integer\n");
                return TK_INCOMPLETE;
            }
            seen_max_lines = 1;
        } else {
            fprintf(stderr, "INCOMPLETE TK.CLI: invalid or incomplete safety option '%s'\n", argv[i]);
            return TK_INCOMPLETE;
        }
    }
    if (!root || !*root) {
        fprintf(stderr, "INCOMPLETE TK.CLI: safety requires --root <directory>\n");
        return TK_INCOMPLETE;
    }
    if (rule && strcmp(rule, "line-budget")) {
        fprintf(stderr, "INCOMPLETE TK.CLI: unknown builtin rule '%s'\n", rule);
        return TK_INCOMPLETE;
    }
    if (rule && !seen_max_lines) {
        fprintf(stderr, "INCOMPLETE TK.CLI: --rule line-budget requires --max-lines\n");
        return TK_INCOMPLETE;
    }
    if (!rule && seen_max_lines) {
        fprintf(stderr, "INCOMPLETE TK.CLI: --max-lines is only accepted with --rule line-budget\n");
        return TK_INCOMPLETE;
    }
    if (rule && cache_dir) {
        fprintf(stderr, "INCOMPLETE TK.CLI: --cache is only accepted for full safety analysis, not --rule\n");
        return TK_INCOMPLETE;
    }

    int default_report = 0;
    if (!report_path) {
        report_path = ".tmp/native-report-safety.json";
        default_report = 1;
    }
    TkFindings findings;
    tk_findings_init(&findings);
    TkJson *checked = tk_json_new_array(8);
    if (!checked) {
        fprintf(stderr, "INCOMPLETE TK.MEMORY: allocation failed\n");
        return TK_INCOMPLETE;
    }
    const char *scope = NULL;
    char *detail_owned = NULL;
    int full_safety = 0;
    TkJson *safety_functions = NULL;
    TkJson *safety_scope = NULL;
    TkJson *safety_summary = NULL;
    TkJson *safety_contracts = NULL;
    int status = TK_INCOMPLETE;
    int root_is_dir = tk_path_is_dir(root);
    int root_is_file = tk_path_is_file(root);
    char cache_key[65] = "";
    int cache_enabled = 0;
    if (!rule && cache_dir && root_is_dir) {
        char cerr[512] = "";
        if (safety_cache_key(root, cache_key, sizeof(cache_key), cerr, sizeof(cerr))) {
            cache_enabled = 1;
            TkJson *cached = NULL;
            if (safety_cache_load(cache_dir, cache_key, &cached)) {
                char new_run[33], new_started[40];
                tk_run_id(new_run); tk_utc_now(new_started, sizeof(new_started));
                tk_json_object_set_z(cached, "run_id", new_run);
                tk_json_object_set_z(cached, "started", new_started);
                TkJson *meta = tk_json_new_object(5);
                tk_json_object_set_bool(meta, "enabled", 1);
                tk_json_object_set_bool(meta, "hit", 1);
                tk_json_object_set_z(meta, "key", cache_key);
                tk_json_object_set_z(meta, "role", "canonical dependency-digest cache");
                tk_json_object_set_z(meta, "note", "cached analysis replayed only after complete config/contract/compile-db/source digest matched; timings are those of the cached run");
                tk_json_object_set(meta, "dependency_classes", tk_new_json_string_array(
                    (const char *[]) {"truekeel.json", "verification.contracts[]", "targets[].compile_commands", "root **/*.c|h|zig sorted"}, 4));
                tk_json_object_set(cached, "cache", meta);
                const char *st = tk_json_get_str(cached, "status", "INCOMPLETE");
                const TkJson *fj = tk_json_get(cached, "findings");
                size_t fcount = fj && fj->kind == TK_JSON_ARRAY ? fj->as.array.len : 0;
                const char *scope_s = tk_json_get_str(cached, "rule_scope", "bounded-local-automatic");
                char perr[512] = "";
                int published = tk_publish_report(report_path, cached, default_report, perr, sizeof(perr));
                if (published) {
                    printf("Safety analysis  %s  findings=%zu  scope=%s  %s  (cache hit)\n",
                           st, fcount, scope_s, report_path);
                    for (size_t fi = 0; fi < fcount; ++fi) {
                        const TkJson *f = fj->as.array.items[fi];
                        printf("  %s [%s] %s  %s\n", tk_json_get_str(f, "status", "INCOMPLETE"),
                               tk_json_get_str(f, "rule", "?"), tk_json_get_str(f, "path", "?"),
                               tk_json_get_str(f, "detail", ""));
                    }
                } else {
                    fprintf(stderr, "INCOMPLETE TK.REPORT.WRITE: %s\n", perr);
                }
                int rc = tk_status_from_name(st);
                tk_json_free(cached);
                tk_json_free(checked);
                tk_findings_free(&findings);
                return published ? (rc < 0 ? TK_INCOMPLETE : rc) : TK_INCOMPLETE;
            }
        }
    }

    if (rule) {
        scope = "builtin-line-budget-only";
        tk_safety_builtin_scan(root, root_is_dir, root_is_file, max_lines, &findings, checked);
    } else {
        full_safety = 1;
        if (!root_is_dir) {
            tk_findings_addf(&findings, TK_INCOMPLETE, "TK.ANALYSIS.SOURCE", root, -1, NULL,
                             "expected an existing safety directory");
        } else {
            if (!safe_run_analysis(root, &findings, checked, &safety_functions, &safety_scope,
                                   &safety_summary, &safety_contracts)) {
                tk_findings_add(&findings, TK_INCOMPLETE, "TK.ANALYSIS.SCOPE", root, -1, NULL,
                                "cannot enumerate safety targets");
            }
        }
    }
    if (full_safety) scope = safety_scope && tk_json_get(safety_scope,"build_zig") ? "bounded-static-frontend" : "bounded-local-automatic";
    size_t evidence_count = (checked && checked->kind == TK_JSON_ARRAY)
        ? checked->as.array.len : 0;
    struct tk_evidence *evidence_plan = NULL;
    struct tk_evidence *evidence_observed = NULL;
    struct tk_evidence *ledger_plan = NULL;
    struct tk_evidence *ledger_observed = NULL;
    char (*evidence_keys)[65] = NULL;
    TkJson *evidence_json = NULL;
    TkLedger ledger;
    memset(&ledger, 0, sizeof(ledger));
    int evidence_built = 1;
    int verdict = TK_INCOMPLETE;
    if (evidence_count) {
        evidence_plan = (struct tk_evidence *)tk_calloc(evidence_count, sizeof(struct tk_evidence));
        evidence_observed = (struct tk_evidence *)tk_calloc(evidence_count, sizeof(struct tk_evidence));
        ledger_plan = (struct tk_evidence *)tk_calloc(evidence_count, sizeof(struct tk_evidence));
        ledger_observed = (struct tk_evidence *)tk_calloc(evidence_count, sizeof(struct tk_evidence));
        evidence_keys = (char (*)[65])tk_calloc(evidence_count, 65);
        if (!evidence_plan || !evidence_observed || !ledger_plan || !ledger_observed || !evidence_keys) {
            evidence_built = 0;
        }
    }
    if (evidence_built && evidence_count) {
        char config_label[64];
        snprintf(config_label, sizeof(config_label), "builtin-line-budget:max-lines=%llu", max_lines);
        for (size_t i = 0; i < evidence_count; ++i) {
            const TkJson *item = checked->as.array.items[i];
            const char *file = tk_json_get_str(item, "file", "unknown");
            const char *observed_status = tk_json_get_str(item, "status", "INCOMPLETE");
            int status_value = tk_status_from_name(observed_status);
            if (status_value < 0) status_value = TK_INCOMPLETE;
            TkJson *key = tk_json_new_object(8);
            int is_safety_item = tk_json_get(item, "object") != NULL;
            if (!key ||
                !tk_json_object_set_z(key, "object", is_safety_item ? tk_json_get_str(item, "object", file) : file) ||
                !tk_json_object_set_z(key, "rule", is_safety_item ? tk_json_get_str(item, "rule", "TK.SAFETY.UNKNOWN") : "TK.BUILTIN.LINE_BUDGET") ||
                !tk_json_object_set_int(key, "version", is_safety_item ? tk_json_get_int(item, "version", 1) : 1) ||
                !tk_json_object_set_z(key, "phase", is_safety_item ? tk_json_get_str(item, "phase", "check") : "check") ||
                !tk_json_object_set_z(key, "target", is_safety_item ? tk_json_get_str(item, "target", "workspace") : "line-budget") ||
                !tk_json_object_set_z(key, "config", is_safety_item ? tk_json_get_str(item, "config", "auto") : config_label) ||
                !tk_json_object_set_z(key, "snapshot", is_safety_item ? tk_json_get_str(item, "snapshot", "target-graph") : "root-input-list") ||
                !tk_json_object_set_z(key, "producer", is_safety_item ? tk_json_get_str(item, "producer", "truekeel-native/" TK_NATIVE_VERSION) : "truekeel-native/" TK_NATIVE_VERSION) ||
                !tk_json_digest(key, evidence_keys[i])) {
                tk_json_free(key);
                evidence_built = 0;
                break;
            }
            tk_json_free(key);
            evidence_plan[i].key = evidence_keys[i];
            evidence_plan[i].status = TK_PASSED;
            evidence_plan[i].issue = TK_ISSUE_OK;
            evidence_observed[i].key = evidence_keys[i];
            evidence_observed[i].status = status_value;
            evidence_observed[i].issue = TK_ISSUE_OK;
            ledger_plan[i] = evidence_plan[i];
            ledger_observed[i] = evidence_observed[i];
        }
        if (evidence_built) {
            qsort(evidence_plan, evidence_count, sizeof(struct tk_evidence), tk_evidence_cmp);
            qsort(evidence_observed, evidence_count, sizeof(struct tk_evidence), tk_evidence_cmp);
            qsort(ledger_plan, evidence_count, sizeof(struct tk_evidence), tk_evidence_cmp);
            qsort(ledger_observed, evidence_count, sizeof(struct tk_evidence), tk_evidence_cmp);
        }
    }
    if (evidence_built) {
        verdict = tk_reconcile(evidence_plan, evidence_count, evidence_observed, evidence_count, 0, 0);
        tk_ledger_run(&ledger, ledger_plan, evidence_count, ledger_observed, evidence_count);
        TkJson *expected_json = tk_evidence_rows_json(evidence_plan, evidence_count, 0);
        TkJson *observed_json = tk_evidence_rows_json(evidence_observed, evidence_count, 1);
        evidence_json = tk_json_new_object(8);
        int made = evidence_json && expected_json && observed_json &&
                   tk_json_object_set_z(evidence_json, "verdict", tk_status_name(verdict)) &&
                   tk_json_object_set_z(evidence_json, "ledger_verdict", tk_status_name(ledger.verdict)) &&
                   tk_json_object_set_int(evidence_json, "gaps", (long long)ledger.gaps) &&
                   tk_json_object_set_int(evidence_json, "violations", (long long)ledger.violations);
        if (made) {
            made = tk_json_object_set(evidence_json, "expected", expected_json);
            if (made) expected_json = NULL;
        }
        if (made) {
            made = tk_json_object_set(evidence_json, "observed", observed_json);
            if (made) observed_json = NULL;
        }
        if (made) {
            made = tk_json_object_set_z(evidence_json, "summary",
                                        "adjudication delegated to tk_reconcile in truekeel.dll; issue counters retained from the same merge rules");
        }
        if (!made) {
            tk_json_free(evidence_json);
            tk_json_free(expected_json);
            tk_json_free(observed_json);
            evidence_json = NULL;
            evidence_built = 0;
        }
    }
    if (!evidence_built) {
        tk_findings_add(&findings, TK_INCOMPLETE, "TK.EVIDENCE", root, -1, NULL,
                        "cannot construct or reconcile trusted evidence; refusing to pass");
    }
    tk_findings_sort(&findings);
    int finding_verdict = tk_findings_status(&findings, TK_PASSED);
    if (evidence_built && ledger.verdict == verdict && finding_verdict == verdict) {
        status = verdict;
    } else {
        if (evidence_built) {
            tk_findings_addf(&findings, TK_INCOMPLETE, "TK.EVIDENCE", root, -1, NULL,
                             "finding verdict %s, ledger verdict %s and DLL verdict %s disagree; refusing to pass",
                             tk_status_name(finding_verdict), tk_status_name(ledger.verdict),
                             tk_status_name(verdict));
            tk_findings_sort(&findings);
        }
        status = TK_INCOMPLETE;
    }
    if (!evidence_json) {
        evidence_json = tk_json_new_object(1);
    }
    if (!safety_functions) safety_functions = tk_json_new_array(0);
    if (!safety_scope) safety_scope = tk_json_new_object(0);
    if (!safety_summary) safety_summary = tk_json_new_object(0);
    if (!safety_contracts) safety_contracts = tk_json_new_array(0);
    char run_id[33];
    char started[40];
    tk_run_id(run_id);
    tk_utc_now(started, sizeof(started));

    TkJson *report = tk_json_new_object(18);
    TkJson *findings_json = tk_findings_to_json(&findings);
    TkJson *claims = tk_json_new_array(0);
    const char *limits_full[] = {
        "bounded local safety analysis over an automatically derived target/source scope; loops, goto, errdefer/try and unknown calls remain explicit INCOMPLETE gaps",
        "this report never authorizes a build or installs an artifact",
        "this report never replaces managed authorization evidence"
    };
    const char *limits_budget[] = {
        "builtin line-budget rule only; no memory, type, numeric or lifetime property is checked",
        "the report covers only enumerated regular .c/.h/.zig files in the supplied root",
        "this local report never authorizes a build or installs an artifact"
    };
    const char *const *limits = rule ? limits_budget : limits_full;
    size_t limits_count = rule ? TK_ARRAY_LEN(limits_budget) : TK_ARRAY_LEN(limits_full);
    TkJson *limits_json = tk_new_json_string_array(limits, limits_count);
    int built = report && findings_json && claims && limits_json && evidence_json;
    if (built) {
        built = tk_json_object_set_int(report, "schema", 2);
    }
    if (built) built = tk_json_object_set_z(report, "command", "safety");
    if (built) built = tk_json_object_set_z(report, "mode", "native");
    if (built) built = tk_json_object_set_z(report, "run_id", run_id);
    if (built) built = tk_json_object_set_z(report, "started", started);
    if (built) built = tk_json_object_set_z(report, "status", tk_status_name(status));
    if (built) built = tk_json_object_set_z(report, "target", "x86_64-windows-gnu");
    if (built) built = tk_json_object_set_z(report, "tool", "truekeel-native/" TK_NATIVE_VERSION);
    if (built) built = tk_json_object_set_z(report, "rule_scope", scope);
    if (built) built = tk_json_object_set_bool(report, "full_safety_analysis", 0);
    if (built) built = tk_json_object_set_bool(report, "local_safety_analysis", full_safety);
    if (built) built = tk_json_object_set_bool(report, "local_only", 1);
    if (built) built = tk_json_object_set_bool(report, "authorizes_build", 0);
    if (built) built = tk_json_take(report, "claims", &claims);
    if (built) built = tk_json_take(report, "checked", &checked);
    if (built) built = tk_json_take(report, "findings", &findings_json);
    if (built) built = tk_json_take(report, "evidence", &evidence_json);
    if (built) built = tk_json_take(report, "limits", &limits_json);
    if (built) built = tk_json_take(report, "functions", &safety_functions);
    if (built) built = tk_json_take(report, "scope", &safety_scope);
    if (built) built = tk_json_object_set(report, "cost", tk_json_get(safety_summary, "cost") ? tk_json_deep_copy(tk_json_get(safety_summary, "cost")) : tk_json_new_object(0));
    if (built) built = tk_json_take(report, "analysis_summary", &safety_summary);
    if (built) built = tk_json_take(report, "contracts_used", &safety_contracts);
    if (built) built = tk_json_object_set_z(report, "root", root);
    if (built && rule) {
        built = tk_json_object_set_int(report, "max_lines", (long long)max_lines);
    }
    if (claims) tk_json_free(claims);
    if (checked) tk_json_free(checked);
    if (findings_json) tk_json_free(findings_json);
    if (evidence_json) tk_json_free(evidence_json);
    if (limits_json) tk_json_free(limits_json);
    if (safety_functions) tk_json_free(safety_functions);
    if (safety_scope) tk_json_free(safety_scope);
    if (safety_summary) tk_json_free(safety_summary);
    if (safety_contracts) tk_json_free(safety_contracts);
    free(evidence_plan);
    free(evidence_observed);
    free(ledger_plan);
    free(ledger_observed);
    free(evidence_keys);
    if (!built || !report) {
        tk_json_free(report);
        free(detail_owned);
        tk_findings_free(&findings);
        fprintf(stderr, "INCOMPLETE TK.MEMORY: cannot build report\n");
        return TK_INCOMPLETE;
    }
    {
        TkJson *meta = tk_json_new_object(6);
        if (meta) {
            tk_json_object_set_bool(meta, "enabled", cache_enabled ? 1 : 0);
            tk_json_object_set_bool(meta, "hit", 0);
            if (cache_enabled) {
                tk_json_object_set_z(meta, "key", cache_key);
                tk_json_object_set_z(meta, "role", "canonical dependency-digest cache");
                tk_json_object_set_z(meta, "note", "key covers tool/analyzer version, truekeel.json, contracts, compile DBs and every .c/.h/.zig under root; any change recomputes");
                tk_json_object_set(meta, "dependency_classes", tk_new_json_string_array(
                    (const char *[]) {"truekeel.json", "verification.contracts[]", "targets[].compile_commands", "root **/*.c|h|zig sorted"}, 4));
                tk_json_object_set(report, "cache", meta);
                char cerr[512] = "";
                int stored = safety_cache_store(cache_dir, cache_key, report, cerr, sizeof(cerr));
                tk_json_object_set_bool(meta, "stored", stored);
                if (!stored) tk_json_object_set_z(meta, "store_error", cerr);
            } else {
                tk_json_object_set_z(meta, "role", "disabled (no --cache directory supplied)");
                tk_json_object_set(report, "cache", meta);
            }
        }
    }
    char write_err[512] = "";
    int published = tk_publish_report(report_path, report, default_report,
                                      write_err, sizeof(write_err));
    tk_json_free(report);
    free(detail_owned);
    if (published) {
        printf("Safety analysis  %s  findings=%zu  scope=%s  %s\n",
               tk_status_name(status), findings.len, scope, report_path);
        tk_print_findings(&findings);
    } else {
        tk_print_findings(&findings);
        fprintf(stderr, "INCOMPLETE TK.REPORT.WRITE: %s\n", write_err);
    }
    tk_findings_free(&findings);
    if (!published) return TK_INCOMPLETE;
    return status;
}
