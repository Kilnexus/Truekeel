#include "proj_internal.h"

static int pj_rule_status(const char *rule) {
    if (!rule) return TK_INCOMPLETE;
    const char *violations[] = {"TK.CREATE.CONFLICT", "TK.RESTORE.CONFLICT",
                                "TK.DEP.CONFLICT", "TK.DEP.AMBIGUOUS", "TK.DEP.CYCLE",
                                "TK.DEP.UNDECLARED", "TK.GEN.CYCLE", "TK.GEN.DUPLICATE",
                                "TK.LINK.CYCLE", "TK.LOCK.STALE"};
    for (size_t i = 0; i < sizeof(violations) / sizeof(violations[0]); ++i)
        if (!strcmp(rule, violations[i])) return TK_VIOLATED;
    return TK_INCOMPLETE;
}

int pj_usage(const char *detail) {
    fprintf(stderr, "INCOMPLETE [TK.CLI] %s\n", detail);
    return TK_INCOMPLETE;
}

int pj_emit_failure(const char *rule, const char *detail) {
    int status = pj_rule_status(rule);
    fprintf(stderr, "%s [%s] %s\n", tk_status_name(status), rule ? rule : "TK.PROJECT",
            detail ? detail : "project operation failed");
    return status;
}

int pj_write_json_option(const char *path, const TkJson *value) {
    if (!path) return 1;
    char err[256] = "";
    if (tk_proj_write_json(path, value, err, sizeof(err))) return 1;
    fprintf(stderr, "INCOMPLETE [TK.REPORT.WRITE] %s\n", err);
    return 0;
}

TkJson *pj_load_config(const char *root_abs, char *err, size_t errcap) {
    char *path = tk_path_join(root_abs, "truekeel.json");
    if (!path) return NULL;
    TkJson *config = tk_proj_read_json(path, err, errcap);
    free(path);
    return config;
}

static TkJson *pj_findings_combined(const TkJson *a, const TkJson *b) {
    TkJson *out = tk_json_new_array(0);
    if (!out) return NULL;
    for (int pass = 0; pass < 2; ++pass) {
        const TkJson *src = pass ? b : a;
        for (size_t i = 0; src && src->kind == TK_JSON_ARRAY && i < src->as.array.len; ++i) {
            TkJson *copy = tk_json_deep_copy(src->as.array.items[i]);
            if (!copy || !tk_json_array_push(out, copy)) { tk_json_free(copy); tk_json_free(out); return NULL; }
        }
    }
    return out;
}

int pj_status_from_text(const char *name) {
    return tk_status_from_name(name ? name : "INCOMPLETE");
}

static int pj_cmd_create(int argc, char **argv) {
    const char *root = NULL, *template_name = NULL, *json_out = NULL;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) root = argv[++i];
        else if (!strcmp(argv[i], "--template") && i + 1 < argc) template_name = argv[++i];
        else if (!strcmp(argv[i], "--json") && i + 1 < argc) json_out = argv[++i];
        else return pj_usage("project create options: --root DIR --template c|zig|mixed [--json FILE]");
    }
    if (!root || !template_name) return pj_usage("project create requires --root and --template");
    const char *rule = NULL;
    char err[512] = "";
    TkJson *report = tk_proj_create_template(root, template_name, &rule, err, sizeof(err));
    if (!report) return pj_emit_failure(rule, err);
    if (json_out && !pj_write_json_option(json_out, report)) { tk_json_free(report); return TK_INCOMPLETE; }
    printf("Created %s project at %s  files=%zu\n", template_name,
           tk_json_get_str(report, "root", ""),
           (size_t)tk_json_get(report, "files")->as.array.len);
    tk_json_free(report);
    return TK_PASSED;
}

static int pj_cmd_plan(int argc, char **argv) {
    const char *root = NULL, *lock_arg = NULL, *json_out = NULL;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) root = argv[++i];
        else if (!strcmp(argv[i], "--lock") && i + 1 < argc) lock_arg = argv[++i];
        else if (!strcmp(argv[i], "--json") && i + 1 < argc) json_out = argv[++i];
        else return pj_usage("project plan options: --root DIR [--lock FILE] [--json FILE]");
    }
    if (!root) return pj_usage("project plan requires --root");
    char *root_abs = tk_proj_full_path(root);
    if (!root_abs) return pj_emit_failure("TK.PROJECT", "cannot resolve project root");
    char err[512] = "";
    TkJson *config = pj_load_config(root_abs, err, sizeof(err));
    if (!config) { free(root_abs); return pj_emit_failure("TK.PROJECT", err); }
    TkJson *eval = tk_proj_evaluate(root_abs, config);
    free(root_abs);
    tk_json_free(config);
    if (!eval) return pj_emit_failure("TK.PROJECT", "cannot evaluate project");
    TkJson *result = tk_json_new_object(8);
    TkJson *packages = tk_json_new_array(0);
    const TkJson *epkgs = tk_json_get(eval, "packages");
    for (size_t i = 0; epkgs && i < epkgs->as.array.len; ++i) {
        const TkJson *p = epkgs->as.array.items[i];
        TkJson *item = tk_json_new_object(5);
        tk_json_object_set_z(item, "name", tk_json_get_str(p, "name", ""));
        tk_json_object_set_z(item, "version", tk_json_get_str(p, "version", ""));
        tk_json_object_set_z(item, "path", tk_json_get_str(p, "path", ""));
        tk_json_object_set_z(item, "content_sha256", tk_json_get_str(p, "content_sha256", ""));
        tk_json_object_set(item, "depends", tk_json_deep_copy(tk_json_get(p, "depends")));
        tk_json_array_push(packages, item);
    }
    tk_json_object_set_z(result, "status", tk_json_get_str(eval, "status", "INCOMPLETE"));
    tk_json_object_set(result, "findings", tk_json_deep_copy(tk_json_get(eval, "findings")));
    tk_json_object_set(result, "graph", tk_json_deep_copy(tk_json_get(eval, "graph")));
    tk_json_object_set(result, "packages", packages);
    tk_json_object_set(result, "tests", tk_json_deep_copy(tk_json_get(eval, "tests")));
    tk_json_object_set_z(result, "test_plan_sha256", tk_json_get_str(eval, "test_plan_sha256", ""));
    if (lock_arg) {
        char lerr[256] = "";
        TkJson *old = tk_proj_read_json(lock_arg, lerr, sizeof(lerr));
        if (old) {
            TkJson *impact = tk_proj_lock_diff(old, eval, NULL);
            tk_json_object_set(result, "impact", impact ? impact : tk_json_new_null());
            tk_json_free(old);
        }
    }
    if (json_out && !pj_write_json_option(json_out, result)) {
        tk_json_free(result); tk_json_free(eval); return TK_INCOMPLETE;
    }
    int status = pj_status_from_text(tk_json_get_str(eval, "status", "INCOMPLETE"));
    printf("Project plan  %s  packages=%zu nodes=%zu edges=%zu tests=%zu\n",
           tk_status_name(status), tk_json_get(eval, "packages")->as.array.len,
           tk_json_get(tk_json_get(eval, "graph"), "nodes")->as.array.len,
           tk_json_get(tk_json_get(eval, "graph"), "edges")->as.array.len,
           tk_json_get(eval, "tests")->as.array.len);
    const TkJson *fs = tk_json_get(eval, "findings");
    for (size_t i = 0; fs && i < fs->as.array.len; ++i) {
        const TkJson *f = fs->as.array.items[i];
        printf("  %s [%s] %s  %s\n", tk_json_get_str(f, "status", ""),
               tk_json_get_str(f, "rule", ""), tk_json_get_str(f, "path", ""),
               tk_json_get_str(f, "detail", ""));
    }
    tk_json_free(result);
    tk_json_free(eval);
    return status;
}

static int pj_cmd_check(int argc, char **argv) {
    const char *root = NULL, *policy = NULL, *report_path = NULL, *json_out = NULL;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) root = argv[++i];
        else if (!strcmp(argv[i], "--policy") && i + 1 < argc) policy = argv[++i];
        else if (!strcmp(argv[i], "--report") && i + 1 < argc) report_path = argv[++i];
        else if (!strcmp(argv[i], "--json") && i + 1 < argc) json_out = argv[++i];
        else return pj_usage("project check options: --root DIR [--policy FILE] [--report FILE] [--json FILE]");
    }
    if (!root) return pj_usage("project check requires --root");
    char *root_abs = tk_proj_full_path(root);
    if (!root_abs) return pj_emit_failure("TK.PROJECT", "cannot resolve project root");
    char err[512] = "";
    TkJson *config = pj_load_config(root_abs, err, sizeof(err));
    if (!config) { free(root_abs); return pj_emit_failure("TK.PROJECT", err); }
    TkJson *eval = tk_proj_evaluate(root_abs, config);
    const char *zig = getenv("TRUEKEEL_ZIG");
    TkJson *static_report = tk_workspace_check(root, policy, zig && *zig ? zig : NULL);
    if (!eval) {
        tk_json_free(config);
        tk_json_free(static_report);
        free(root_abs);
        return pj_emit_failure("TK.PROJECT", "cannot evaluate project");
    }
    TkJson *header_findings = static_report
        ? tk_proj_header_diagnostics(root_abs, config, eval, static_report) : NULL;
    tk_json_free(config);
    free(root_abs);
    const char *est = tk_json_get_str(eval, "status", "INCOMPLETE");
    int project_status = pj_status_from_text(est);
    int static_status = static_report ? pj_status_from_text(tk_json_get_str(static_report, "status", "INCOMPLETE")) : TK_INCOMPLETE;
    int header_status = TK_PASSED;
    for (size_t i = 0; header_findings && header_findings->kind == TK_JSON_ARRAY &&
                       i < header_findings->as.array.len; ++i) {
        header_status = tk_status_combine(header_status,
            pj_status_from_text(tk_json_get_str(header_findings->as.array.items[i], "status", "INCOMPLETE")));
    }
    project_status = tk_status_combine(project_status, header_status);
    int overall = tk_status_combine(project_status, static_status);
    TkJson *combined_findings = static_report
        ? pj_findings_combined(tk_json_get(eval, "findings"), tk_json_get(static_report, "findings"))
        : tk_json_deep_copy(tk_json_get(eval, "findings"));
    if (header_findings) {
        TkJson *merged = pj_findings_combined(combined_findings, header_findings);
        tk_json_free(combined_findings);
        combined_findings = merged;
        tk_json_free(header_findings);
    }
    TkJson *result = tk_json_new_object(9);
    tk_json_object_set_z(result, "status", tk_status_name(overall));
    tk_json_object_set_z(result, "static_status", tk_status_name(static_status));
    tk_json_object_set_z(result, "project_status", tk_status_name(project_status));
    tk_json_object_set(result, "findings", combined_findings ? combined_findings : tk_json_new_array(0));
    tk_json_object_set(result, "graph", tk_json_deep_copy(tk_json_get(eval, "graph")));
    tk_json_object_set(result, "tests", tk_json_deep_copy(tk_json_get(eval, "tests")));
    tk_json_object_set(result, "packages", tk_json_deep_copy(tk_json_get(eval, "packages")));
    tk_json_object_set_z(result, "test_plan_sha256", tk_json_get_str(eval, "test_plan_sha256", ""));
    if (static_report) tk_json_object_set(result, "static", static_report);
    if (report_path && !pj_write_json_option(report_path, result)) { tk_json_free(result); tk_json_free(eval); return TK_INCOMPLETE; }
    if (json_out && !pj_write_json_option(json_out, result)) { tk_json_free(result); tk_json_free(eval); return TK_INCOMPLETE; }
    printf("Project check  %s  static=%s  project=%s  tests=%zu\n", tk_status_name(overall),
           tk_status_name(static_status), tk_status_name(project_status),
           tk_json_get(eval, "tests")->as.array.len);
    tk_json_free(result);
    tk_json_free(eval);
    return overall;
}

static int pj_cmd_lock(int argc, char **argv) {
    const char *root = NULL, *output = NULL, *json_out = NULL;
    int update = 0;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) root = argv[++i];
        else if (!strcmp(argv[i], "--output") && i + 1 < argc) output = argv[++i];
        else if (!strcmp(argv[i], "--update")) update = 1;
        else if (!strcmp(argv[i], "--json") && i + 1 < argc) json_out = argv[++i];
        else return pj_usage("project lock options: --root DIR [--output FILE] [--update] [--json FILE]");
    }
    if (!root) return pj_usage("project lock requires --root");
    char *root_abs = tk_proj_full_path(root);
    if (!root_abs) return pj_emit_failure("TK.PROJECT", "cannot resolve project root");
    char err[512] = "";
    TkJson *config = pj_load_config(root_abs, err, sizeof(err));
    if (!config) { free(root_abs); return pj_emit_failure("TK.PROJECT", err); }
    char lock_path_buf[1024];
    const char *lock_path = output;
    if (!lock_path) {
        const char *rel = tk_json_get_str(config, "dependency_lock", "truekeel.lock.json");
        snprintf(lock_path_buf, sizeof(lock_path_buf), "%s/%s", root_abs, rel);
        lock_path = lock_path_buf;
    }
    TkJson *existing = NULL;
    int legacy = 0;
    if (tk_path_is_file(lock_path)) {
        char lerr[256] = "";
        TkJson *old = tk_proj_read_json(lock_path, lerr, sizeof(lerr));
        if (!old) {
            tk_json_free(config); free(root_abs);
            return pj_emit_failure("TK.LOCK.FORMAT", lerr);
        }
        ProjBlobList pf = {0}, pd = {0};
        TkJson *graph = NULL, *tests = NULL;
        const char *rule = NULL;
        char verr[512] = "";
        int valid = tk_proj_validate_lock(old, NULL, NULL, &pf, &pd, &graph, &tests,
                                          &rule, verr, sizeof(verr));
        tk_proj_blobs_free(&pf);
        tk_proj_blobs_free(&pd);
        tk_json_free(graph);
        tk_json_free(tests);
        if (valid) existing = old;
        else {
            tk_json_free(old);
            if (!strcmp(rule, "TK.LOCK.LEGACY")) legacy = 1;
            else {
                tk_json_free(config); free(root_abs);
                return pj_emit_failure(rule, verr);
            }
        }
    }
    if (legacy && !update) {
        TkJson *result = tk_json_new_object(5);
        tk_json_object_set_z(result, "status", "INCOMPLETE");
        tk_json_object_set_bool(result, "written", 0);
        TkJson *fs = tk_json_new_array(1);
        TkJson *f = tk_json_new_object(5);
        tk_json_object_set_z(f, "status", "INCOMPLETE");
        tk_json_object_set_z(f, "rule", "TK.LOCK.LEGACY");
        tk_json_object_set_z(f, "path", lock_path);
        tk_json_object_set_z(f, "detail", "legacy dependency_lock remains untouched and digest-only; rerun `project lock --update` to migrate");
        tk_json_array_push(fs, f);
        tk_json_object_set(result, "findings", fs);
        tk_json_object_set_z(result, "lock_path", lock_path);
        tk_json_object_set_bool(result, "migrated", 0);
        if (json_out) pj_write_json_option(json_out, result);
        printf("Project lock  INCOMPLETE  written=false  path=%s\n", lock_path);
        printf("  INCOMPLETE [TK.LOCK.LEGACY] %s  legacy dependency_lock remains untouched and digest-only; rerun `project lock --update` to migrate\n", lock_path);
        tk_json_free(result); tk_json_free(config); free(root_abs);
        return TK_INCOMPLETE;
    }
    TkJson *eval = NULL;
    TkJson *candidate = tk_proj_build_lock(root_abs, config, lock_path, &eval);
    if (!candidate) {
        int status = eval ? pj_status_from_text(tk_json_get_str(eval, "status", "INCOMPLETE")) : TK_INCOMPLETE;
        TkJson *result = tk_json_new_object(6);
        tk_json_object_set_z(result, "status", tk_status_name(status));
        tk_json_object_set_bool(result, "written", 0);
        tk_json_object_set_z(result, "lock_path", lock_path);
        tk_json_object_set(result, "findings", eval ? tk_json_deep_copy(tk_json_get(eval, "findings")) : tk_json_new_array(0));
        tk_json_object_set_bool(result, "lock_sha256_present", 0);
        if (json_out) pj_write_json_option(json_out, result);
        printf("Project lock  %s  written=false  path=%s\n", tk_status_name(status), lock_path);
        {
            const TkJson *fs = tk_json_get(result, "findings");
            for (size_t i = 0; fs && i < fs->as.array.len; ++i) {
                const TkJson *f = fs->as.array.items[i];
                printf("  %s [%s] %s  %s\n", tk_json_get_str(f, "status", ""),
                       tk_json_get_str(f, "rule", ""), tk_json_get_str(f, "path", ""),
                       tk_json_get_str(f, "detail", ""));
            }
        }
        tk_json_free(result); tk_json_free(eval); tk_json_free(existing); tk_json_free(config); free(root_abs);
        return status;
    }
    const char *new_sha = tk_json_get_str(candidate, "lock_sha256", "");
    int same = existing && !strcmp(new_sha, tk_json_get_str(existing, "lock_sha256", ""));
    int status = TK_PASSED;
    int written = 0;
    TkJson *impact = NULL;
    TkJson *stale_finding = NULL;
    if (existing) impact = tk_proj_lock_diff(existing, eval, candidate);
    if (!existing || !same) {
        if (existing && !update) {
            status = TK_VIOLATED;
            stale_finding = tk_json_new_object(5);
            tk_json_object_set_z(stale_finding, "status", "VIOLATED");
            tk_json_object_set_z(stale_finding, "rule", "TK.LOCK.STALE");
            tk_json_object_set_z(stale_finding, "path", lock_path);
            tk_json_object_set_z(stale_finding, "detail",
                                 "lock differs from the current resolved inputs; review the impact and rerun with --update");
        } else {
            char werr[512] = "";
            if (!tk_proj_write_json(lock_path, candidate, werr, sizeof(werr))) {
                status = TK_INCOMPLETE;
                fprintf(stderr, "INCOMPLETE [TK.LOCK.WRITE] %s\n", werr);
            } else {
                written = 1;
            }
        }
    }
    TkJson *findings = tk_json_new_array(0);
    if (stale_finding) tk_json_array_push(findings, stale_finding);
    TkJson *result = tk_json_new_object(7);
    tk_json_object_set_z(result, "status", tk_status_name(status));
    tk_json_object_set_bool(result, "written", written);
    tk_json_object_set_z(result, "lock_path", lock_path);
    tk_json_object_set_z(result, "lock_sha256", new_sha);
    tk_json_object_set(result, "findings", findings);
    if (impact) tk_json_object_set(result, "impact", impact);
    if (json_out) pj_write_json_option(json_out, result);
    printf("Project lock  %s  written=%s  path=%s  sha256=%s\n", tk_status_name(status),
           written ? "true" : "false", lock_path, new_sha);
    {
        const TkJson *fs = tk_json_get(result, "findings");
        for (size_t i = 0; fs && i < fs->as.array.len; ++i) {
            const TkJson *f = fs->as.array.items[i];
            printf("  %s [%s] %s  %s\n", tk_json_get_str(f, "status", ""),
                   tk_json_get_str(f, "rule", ""), tk_json_get_str(f, "path", ""),
                   tk_json_get_str(f, "detail", ""));
        }
    }
    if (impact) {
        TkBuf ib;
        tk_buf_init(&ib);
        if (tk_json_write(&ib, impact, 0, 0))
            printf("impact %s\n", ib.data ? ib.data : "{}");
        tk_buf_free(&ib);
    }
    tk_json_free(result); tk_json_free(candidate); tk_json_free(existing); tk_json_free(eval);
    tk_json_free(config); free(root_abs);
    return status;
}

int tk_cmd_project(int argc, char **argv) {
    if (argc < 1) return pj_usage("project requires a subcommand: create|plan|check|lock|restore|test");
    const char *sub = argv[0];
    if (!strcmp(sub, "create")) return pj_cmd_create(argc - 1, argv + 1);
    if (!strcmp(sub, "plan")) return pj_cmd_plan(argc - 1, argv + 1);
    if (!strcmp(sub, "check")) return pj_cmd_check(argc - 1, argv + 1);
    if (!strcmp(sub, "lock")) return pj_cmd_lock(argc - 1, argv + 1);
    if (!strcmp(sub, "restore")) return tk_cmd_project_restore(argc - 1, argv + 1);
    if (!strcmp(sub, "test")) return tk_cmd_project_test(argc - 1, argv + 1);
    return pj_usage("unknown project subcommand");
}
