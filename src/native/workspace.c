#include "workspace.h"

#include "workspace_run.h"

void tk_ws_debug(const char *message) {
    const char *debug = getenv("TK_DEBUG");
    if (debug && *debug) fprintf(stderr, "[tk-debug] %s\n", message);
}

static char *tk_ws_full_path(const char *path) {
    wchar_t *wide = NULL;
    if (!path || !tk_utf8_to_wide(path, &wide)) return NULL;
    DWORD needed = GetFullPathNameW(wide, 0, NULL, NULL);
    wchar_t *full = needed ? (wchar_t *)tk_malloc((size_t)needed * sizeof(wchar_t)) : NULL;
    if (full && !GetFullPathNameW(wide, needed, full, NULL)) {
        free(full);
        full = NULL;
    }
    free(wide);
    if (!full) return NULL;
    char *utf8 = tk_wide_to_utf8(full);
    free(full);
    return utf8;
}

static const char *tk_ws_header_provider(const TkWorkspaceConfig *config, const char *file) {
    const TkProviderRef *best = NULL;
    size_t best_len = 0;
    for (size_t i = 0; i < config->provider_count; ++i) {
        const char *dir = config->providers[i].dir;
        size_t dlen = strlen(dir);
        while (dlen > 0 && dir[dlen - 1] == '/') --dlen;
        if (!dlen) continue;
        if (!_strnicmp(file, dir, dlen) && (file[dlen] == '/' || file[dlen] == '\0') &&
            dlen > best_len) {
            best = &config->providers[i];
            best_len = dlen;
        }
    }
    return best ? best->name : NULL;
}

int tk_ws_add_finding(TkFindings *findings, int status, const char *rule,
                             const char *path, long line, const char *target,
                             const char *detail) {
    return tk_findings_add(findings, status, rule, path, line, target, detail);
}

static int tk_ws_add_unit_findings(TkWs *ws, TkCUnit *unit) {
    if (unit->status == TK_PASSED) return 1;
    const char *rule = unit->status == TK_VIOLATED ? "TK.C.SYNTAX" : "TK.C.ANALYSIS";
    const char *path = unit->error_path ? unit->error_path : (unit->file ? unit->file : "<compile_commands>");
    return tk_ws_add_finding(&ws->findings, unit->status, rule, path, unit->error_line,
                             unit->target, unit->detail ? unit->detail : "C analysis incomplete");
}

static int tk_ws_run_units(TkWs *ws) {
    for (size_t t = 0; t < ws->config.target_count; ++t) {
        TkTargetRef *target = &ws->config.targets[t];
        if (target->compile_rows) {
            size_t rows = target->compile_rows->as.array.len;
            for (size_t r = 0; r < rows; ++r) {
                TkCUnit *next = (TkCUnit *)tk_realloc(ws->cunits, (ws->cunit_count + 1) * sizeof(TkCUnit));
                if (!next) {
                    ws->evidence_error = 1;
                    return 0;
                }
                ws->cunits = next;
                TkCUnit *unit = &ws->cunits[ws->cunit_count];
                if (!tk_c_unit_analyze(ws->root_abs, target->name, target->compile_rows->as.array.items[r],
                                       &ws->initial, &ws->tool, &ws->env, unit)) {
                    memset(unit, 0, sizeof(*unit));
                    unit->status = TK_INCOMPLETE;
                    unit->detail = tk_strdup("C unit analysis failed to initialize");
                    unit->target = tk_strdup(target->name);
                }
                ++ws->cunit_count;
                tk_ws_ev_add(ws, unit->key ? unit->key : "invalid-c-unit", "TK.C.AST",
                             target->name, "workspace", unit->status);
                tk_ws_add_unit_findings(ws, unit);
                if (unit->status == TK_INCOMPLETE || unit->status == TK_VIOLATED) {
                    /* continue: other units and known violations must be preserved */
                }
                if (unit->headers) {
                    for (size_t h = 0; h < unit->header_count; ++h) {
                        const char *prov = tk_ws_header_provider(&ws->config, unit->headers[h].file);
                        if (prov) {
                            free(unit->headers[h].provider);
                            unit->headers[h].provider = tk_strdup(prov);
                        }
                    }
                }
            }
        }
        if (target->zig) {
            TkZigUnit *next = (TkZigUnit *)tk_realloc(ws->zunits, (ws->zunit_count + 1) * sizeof(TkZigUnit));
            if (!next) {
                ws->evidence_error = 1;
                return 0;
            }
            ws->zunits = next;
            TkZigUnit *unit = &ws->zunits[ws->zunit_count];
            tk_zig_unit_analyze(ws->root_abs, target->name, target->zig, target->modules,
                                &ws->tool, &ws->env, unit);
            ++ws->zunit_count;
            tk_ws_ev_add(ws, unit->key ? unit->key : "invalid-zig-unit", "TK.ZIG.ROOT",
                         target->name, "workspace", unit->status);
            if (unit->status != TK_PASSED) {
                tk_ws_add_finding(&ws->findings, unit->status, "TK.ZIG.ROOT",
                                  unit->error_path ? unit->error_path : (unit->root_rel ? unit->root_rel : "workspace"),
                                  unit->error_line, target->name,
                                  unit->detail ? unit->detail : "Zig analysis incomplete");
            }
        }
    }
    return 1;
}

TkJson *tk_workspace_check(const char *root_arg, const char *policy_path, const char *zig_override) {
    TkWs ws;
    memset(&ws, 0, sizeof(ws));
    tk_findings_init(&ws.findings);
    tk_workspace_config_init(&ws.config);
    tk_tool_init(&ws.tool);
    tk_child_env_init(&ws.env);
    tk_run_id(ws.run_id);
    tk_utc_now(ws.started, sizeof(ws.started));
    ws.root_arg = tk_strdup(root_arg ? root_arg : "");
    ws.root_abs = tk_ws_full_path(root_arg);
    TkJson *report = NULL;
    if (!root_arg || !*root_arg || !ws.root_abs || !tk_path_is_dir(ws.root_abs)) {
        tk_ws_add_finding(&ws.findings, TK_INCOMPLETE, "TK.INPUT", "workspace", -1, "workspace",
                          "workspace root does not exist or is not a directory");
        goto finish;
    }
    if (!tk_snapshot_take(ws.root_abs, &ws.initial)) {
        tk_ws_add_finding(&ws.findings, TK_INCOMPLETE, "TK.INPUT", "workspace", -1, "workspace",
                          ws.initial.error[0] ? ws.initial.error : "snapshot failed");
        goto finish;
    }
    if (!tk_workspace_config_load(ws.root_abs, policy_path, &ws.initial, &ws.config)) {
        tk_ws_add_finding(&ws.findings, TK_INCOMPLETE, "TK.INPUT",
                          "truekeel.json", -1, "workspace",
                          ws.config.error[0] ? ws.config.error : "invalid workspace manifest or policy");
        goto finish;
    }
    if (!tk_tool_discover(zig_override, &ws.tool)) {
        tk_ws_add_finding(&ws.findings, TK_INCOMPLETE, "TK.TOOL", "tools", -1, "workspace",
                          ws.tool.error[0] ? ws.tool.error : "Zig 0.17.1 toolchain unavailable");
        goto finish;
    }
    char *local_cache = tk_ws_full_path(".tmp/native-zig-local");
    char *global_cache = tk_ws_full_path(".tmp/native-zig-global");
    int env_ok = local_cache && global_cache &&
                 tk_make_zig_env(local_cache, global_cache, &ws.env);
    free(local_cache);
    free(global_cache);
    if (!env_ok) {
        tk_ws_add_finding(&ws.findings, TK_INCOMPLETE, "TK.EXEC", "tools", -1, "workspace",
                          "cannot prepare controlled compiler cache environment");
        goto finish;
    }
    ws.env_ready = 1;
    if (!tk_ws_run_units(&ws)) {
        tk_ws_add_finding(&ws.findings, TK_INCOMPLETE, "TK.EXEC", "workspace", -1, "workspace",
                          "workspace unit execution could not complete");
        goto finish;
    }
    tk_ws_debug("units complete");
    TkSemanticResult semantic;
    tk_workspace_semantic_rules(&ws.config, ws.cunits, ws.cunit_count,
                                ws.zunits, ws.zunit_count, &ws.findings, &semantic);
    tk_ws_ev_add(&ws, "semantics/duplicate", "TK.DUPLICATE", "workspace", "semantics",
                 semantic.duplicate_status);
    tk_ws_ev_add(&ws, "semantics/public", "TK.PUBLIC", "workspace", "semantics",
                 semantic.public_status);
    tk_ws_ev_add(&ws, "semantics/interface", "TK.INTERFACE", "workspace", "semantics",
                 semantic.interface_status);
    tk_ws_debug("semantic rules complete");
    char **reached = NULL;
    size_t reached_count = 0;
    tk_ws_size_and_link_rules(&ws, &reached, &reached_count);
    tk_ws_debug("size/link/coverage rules complete");
    for (size_t i = 0; i < reached_count; ++i) free(reached[i]);
    free(reached);
    tk_ws_final_check(&ws);
    tk_ws_debug("final check complete");
finish:
    tk_ws_debug("entering finish");
    if (!tk_ws_finish(&ws, &report)) {
        report = NULL;
    }
    tk_snapshot_free(&ws.initial);
    tk_snapshot_free(&ws.final);
    tk_workspace_config_free(&ws.config);
    tk_tool_free(&ws.tool);
    if (ws.env_ready) tk_child_env_free(&ws.env);
    for (size_t i = 0; i < ws.cunit_count; ++i) tk_c_unit_free(&ws.cunits[i]);
    free(ws.cunits);
    for (size_t i = 0; i < ws.zunit_count; ++i) tk_zig_unit_free(&ws.zunits[i]);
    free(ws.zunits);
    for (size_t i = 0; i < ws.evidence_count; ++i) free(ws.evidence[i].key);
    free(ws.evidence);
    tk_findings_free(&ws.findings);
    free(ws.root_arg);
    free(ws.root_abs);
    return report;
}
