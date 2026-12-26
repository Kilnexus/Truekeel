#include "workspace_run.h"

static int tk_ws_ext(const char *path, const char *ext) {
    size_t len = strlen(path), elen = strlen(ext);
    return len >= elen && !_stricmp(path + len - elen, ext);
}

static const TkTargetRef *tk_ws_target(const TkWorkspaceConfig *config, const char *name) {
    if (!name) return NULL;
    for (size_t i = 0; i < config->target_count; ++i) {
        if (!strcmp(config->targets[i].name, name)) return &config->targets[i];
    }
    return NULL;
}

static int tk_ws_target_links(const TkTargetRef *target, const char *provider) {
    if (!target || !provider) return 0;
    for (size_t i = 0; i < target->link_count; ++i) {
        if (!strcmp(target->links[i], provider)) return 1;
    }
    return 0;
}

static const char *tk_ws_role(const TkWorkspaceConfig *config, const char *path) {
    for (size_t i = 0; i < config->role_count; ++i) {
        if (!strcmp(config->roles[i].path, path)) return config->roles[i].role;
    }
    return NULL;
}

static int tk_ws_role_exempt(const char *role) {
    return role && (!strcmp(role, "test") || !strcmp(role, "generator") || !strcmp(role, "excluded"));
}

static int tk_ws_reached_contains(char **files, size_t count, const char *path) {
    for (size_t i = 0; i < count; ++i) {
        if (!strcmp(files[i], path)) return 1;
    }
    return 0;
}

static void tk_ws_reached_add(char ***files, size_t *count, const char *path) {
    if (tk_ws_reached_contains(*files, *count, path)) return;
    char **next = (char **)tk_realloc(*files, (*count + 1) * sizeof(char *));
    if (!next) return;
    *files = next;
    (*files)[*count] = tk_strdup(path);
    if ((*files)[*count]) ++*count;
}

int tk_ws_size_and_link_rules(TkWs *ws, char ***reached_out, size_t *reached_count) {
    char **reached = NULL;
    size_t reached_count_local = 0;
    for (size_t i = 0; i < ws->initial.len; ++i) {
        const TkSnapEntry *entry = &ws->initial.items[i];
        if (!tk_ws_ext(entry->path, ".c") && !tk_ws_ext(entry->path, ".h") &&
            !tk_ws_ext(entry->path, ".zig")) continue;
        if (ws->config.policy.has_max_lines || ws->config.policy.has_max_bytes) {
            int over_lines = ws->config.policy.has_max_lines && entry->lines > ws->config.policy.max_lines;
            int over_bytes = ws->config.policy.has_max_bytes && entry->bytes > ws->config.policy.max_bytes;
            TkBuf config;
            tk_buf_init(&config);
            tk_buf_printf(&config, "max_lines=%zu;max_bytes=%zu",
                          ws->config.policy.has_max_lines ? ws->config.policy.max_lines : 0,
                          ws->config.policy.has_max_bytes ? ws->config.policy.max_bytes : 0);
            char *obj = tk_strdup(entry->path);
            TkBuf object_key;
            tk_buf_init(&object_key);
            tk_buf_printf(&object_key, "file:%s", entry->path);
            tk_ws_ev_add(ws, object_key.data, "TK.SIZE", "workspace", config.data,
                         (over_lines || over_bytes) ? TK_VIOLATED : TK_PASSED);
            if (over_lines) {
                tk_ws_add_finding(&ws->findings, TK_VIOLATED, "TK.SIZE", entry->path, -1, "workspace",
                                  "line limit exceeded");
                TkFinding *last = &ws->findings.items[ws->findings.len - 1];
                free(last->detail);
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "%zu lines > %zu", entry->lines, ws->config.policy.max_lines);
                last->detail = tk_strdup(detail.data);
                tk_buf_free(&detail);
            }
            if (over_bytes) {
                tk_ws_add_finding(&ws->findings, TK_VIOLATED, "TK.SIZE", entry->path, -1, "workspace",
                                  "byte limit exceeded");
                TkFinding *last = &ws->findings.items[ws->findings.len - 1];
                free(last->detail);
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "%zu bytes > %zu", entry->bytes, ws->config.policy.max_bytes);
                last->detail = tk_strdup(detail.data);
                tk_buf_free(&detail);
            }
            free(obj);
            tk_buf_free(&config);
            tk_buf_free(&object_key);
        }
    }
    for (size_t i = 0; i < ws->cunit_count; ++i) {
        TkCUnit *unit = &ws->cunits[i];
        tk_ws_debug("cunit rule start");
        if (getenv("TK_DEBUG")) {
            fprintf(stderr, "[tk-debug] cunit file=%s headers=%zu unit=%p\n",
                    unit->file ? unit->file : "(null)", unit->header_count, (void *)unit);
        }
        tk_ws_reached_add(&reached, &reached_count_local, unit->file ? unit->file : "");
        tk_ws_debug("reached source added");
        for (size_t h = 0; h < unit->header_count; ++h) {
            if (tk_snapshot_find(&ws->initial, unit->headers[h].file)) {
                tk_ws_reached_add(&reached, &reached_count_local, unit->headers[h].file);
            }
        }
        const TkTargetRef *target = unit->target ? tk_ws_target(&ws->config, unit->target) : NULL;
        if (ws->config.provider_count) {
            tk_ws_debug("link rule start");
            TkBuf object_key;
            tk_buf_init(&object_key);
            tk_buf_printf(&object_key, "unit:%s", unit->key ? unit->key : "");
            int missing = 0;
            TkBuf missing_detail;
            tk_buf_init(&missing_detail);
            for (size_t h = 0; h < unit->header_count; ++h) {
                TkHeader *header = &unit->headers[h];
                if (header->depth != 1 || !header->provider) continue;
                if (!strcmp(header->provider, unit->target)) continue;
                if (tk_ws_target_links(target, header->provider)) continue;
                missing = 1;
                if (missing_detail.len) tk_buf_puts(&missing_detail, ", ");
                tk_buf_puts(&missing_detail, header->provider);
            }
            int link_status = missing ? TK_VIOLATED : TK_PASSED;
            tk_ws_ev_add(ws, object_key.data, "TK.LINK", unit->target, "providers", link_status);
            tk_ws_debug("link evidence added");
            if (missing) {
                tk_ws_add_finding(&ws->findings, TK_VIOLATED, "TK.LINK",
                                  unit->file ? unit->file : "<unknown>", -1, unit->target,
                                  "direct include from unlinked provider(s)");
                TkFinding *last = &ws->findings.items[ws->findings.len - 1];
                free(last->detail);
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "direct include from provider(s) not in target links: %s",
                              missing_detail.data ? missing_detail.data : "unknown");
                last->detail = tk_strdup(detail.data);
                tk_buf_free(&detail);
            }
            tk_ws_debug("link finding complete");
            tk_buf_free(&missing_detail);
            tk_buf_free(&object_key);
        }
        if (ws->config.policy.forbid_count) {
            tk_ws_debug("header rule start");
            TkBuf object_key;
            tk_buf_init(&object_key);
            tk_buf_printf(&object_key, "unit:%s", unit->key ? unit->key : "");
            int forbidden = 0;
            TkBuf names;
            tk_buf_init(&names);
            for (size_t h = 0; h < unit->header_count; ++h) {
                for (size_t f = 0; f < ws->config.policy.forbid_count; ++f) {
                    if (!strcmp(unit->headers[h].file, ws->config.policy.forbid[f])) {
                        forbidden = 1;
                        if (names.len) tk_buf_puts(&names, ", ");
                        tk_buf_puts(&names, unit->headers[h].file);
                    }
                }
            }
            tk_ws_ev_add(ws, object_key.data, "TK.HEADER", unit->target, "forbid_headers",
                         forbidden ? TK_VIOLATED : TK_PASSED);
            if (forbidden) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "forbidden header included: %s", names.data ? names.data : "");
                tk_ws_add_finding(&ws->findings, TK_VIOLATED, "TK.HEADER",
                                  unit->file ? unit->file : "<unknown>", -1, unit->target, detail.data);
                tk_buf_free(&detail);
            }
            tk_buf_free(&names);
            tk_buf_free(&object_key);
        }
        tk_ws_debug("cunit rule end");
    }
    for (size_t i = 0; i < ws->zunit_count; ++i) {
        for (size_t f = 0; f < ws->zunits[i].file_count; ++f) {
            tk_ws_reached_add(&reached, &reached_count_local, ws->zunits[i].files[f]);
        }
    }
    for (size_t i = 0; i < ws->initial.len; ++i) {
        const TkSnapEntry *entry = &ws->initial.items[i];
        if (!tk_ws_ext(entry->path, ".c") && !tk_ws_ext(entry->path, ".zig")) continue;
        tk_ws_debug("coverage row");
        const char *role = tk_ws_role(&ws->config, entry->path);
        int reached_here = tk_ws_reached_contains(reached, reached_count_local, entry->path);
        int status = (reached_here || tk_ws_role_exempt(role)) ? TK_PASSED : TK_VIOLATED;
        TkBuf object_key;
        tk_buf_init(&object_key);
        tk_buf_printf(&object_key, "file:%s", entry->path);
        tk_ws_ev_add(ws, object_key.data, "TK.COVERAGE", "workspace", "roles", status);
        if (status == TK_VIOLATED) {
            tk_ws_add_finding(&ws->findings, TK_VIOLATED, "TK.COVERAGE", entry->path, -1, "workspace",
                              "source file is not assigned to a target or reachable import/header");
        }
        tk_buf_free(&object_key);
    }
    *reached_out = reached;
    *reached_count = reached_count_local;
    return 1;
}

int tk_ws_final_check(TkWs *ws) {
    TkSnapshot final;
    int snapshot_ok = tk_snapshot_take(ws->root_abs, &final);
    int status = TK_PASSED;
    if (!snapshot_ok) {
        status = TK_INCOMPLETE;
        tk_ws_add_finding(&ws->findings, TK_INCOMPLETE, "TK.CHANGED", "workspace", -1, "workspace",
                          final.error[0] ? final.error : "final snapshot failed");
        final.ok = 0;
    } else if (!tk_snapshot_same(&ws->initial, &final)) {
        status = TK_INCOMPLETE;
        for (size_t i = 0; i < ws->initial.len; ++i) {
            const TkSnapEntry *before = &ws->initial.items[i];
            const TkSnapEntry *after = tk_snapshot_find(&final, before->path);
            if (!after || strcmp(before->sha, after->sha)) {
                tk_ws_add_finding(&ws->findings, TK_INCOMPLETE, "TK.CHANGED", before->path, -1, "workspace",
                                  "workspace input changed during analysis");
            }
        }
        for (size_t i = 0; i < final.len; ++i) {
            if (!tk_snapshot_find(&ws->initial, final.items[i].path)) {
                tk_ws_add_finding(&ws->findings, TK_INCOMPLETE, "TK.CHANGED", final.items[i].path, -1, "workspace",
                                  "workspace membership changed during analysis");
            }
        }
    }
    TkToolInfo again;
    tk_tool_init(&again);
    int tool_ok = tk_tool_discover(ws->tool.zig_input, &again);
    if (!tool_ok) {
        status = TK_INCOMPLETE;
        tk_ws_add_finding(&ws->findings, TK_INCOMPLETE, "TK.CHANGED", "tools", -1, "workspace",
                          again.error[0] ? again.error : "tool recheck failed");
    } else if (strcmp(ws->tool.version ? ws->tool.version : "", again.version ? again.version : "") ||
               strcmp(ws->tool.zig_exe ? ws->tool.zig_exe : "", again.zig_exe ? again.zig_exe : "") ||
               strcmp(ws->tool.executable_sha256 ? ws->tool.executable_sha256 : "",
                      again.executable_sha256 ? again.executable_sha256 : "")) {
        status = TK_INCOMPLETE;
        tk_ws_add_finding(&ws->findings, TK_INCOMPLETE, "TK.CHANGED", "tools", -1, "workspace",
                          "selected tool identity changed during analysis");
    }
    tk_ws_ev_add(ws, "workspace", "TK.CHANGED", "workspace", "snapshot-and-tool", status);
    tk_tool_free(&again);
    tk_snapshot_free(&final);
    return status;
}
