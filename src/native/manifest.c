#include "workspace.h"

static int tk_only_keys(const TkJson *obj, const char *const *allowed, size_t n,
                        const char **bad) {
    if (!obj || obj->kind != TK_JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->as.object.len; ++i) {
        const char *key = obj->as.object.members[i].key;
        int found = 0;
        for (size_t j = 0; j < n; ++j) {
            if (!strcmp(key, allowed[j])) {
                found = 1;
                break;
            }
        }
        if (!found) {
            if (bad) *bad = key;
            return 0;
        }
    }
    return 1;
}

static int tk_name_ok(const char *name) {
    if (!name || !*name) return 0;
    for (const char *p = name; *p; ++p) {
        if (!(isalnum((unsigned char)*p) || *p == '_' || *p == '.' || *p == '-')) return 0;
    }
    return 1;
}

static char *tk_fullpath_utf8(const char *path) {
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

void tk_workspace_config_init(TkWorkspaceConfig *config) {
    memset(config, 0, sizeof(*config));
    tk_policy_init(&config->policy);
}

void tk_workspace_config_free(TkWorkspaceConfig *config) {
    if (!config) return;
    for (size_t i = 0; i < config->target_count; ++i) {
        TkTargetRef *t = &config->targets[i];
        free(t->name);
        free(t->compile_commands);
        free(t->zig);
        tk_json_free(t->modules);
        tk_json_free(t->compile_rows);
        for (size_t j = 0; j < t->link_count; ++j) free(t->links[j]);
        free(t->links);
    }
    free(config->targets);
    for (size_t i = 0; i < config->provider_count; ++i) {
        free(config->providers[i].name);
        free(config->providers[i].dir);
        free(config->providers[i].abs);
    }
    free(config->providers);
    for (size_t i = 0; i < config->role_count; ++i) {
        free(config->roles[i].path);
        free(config->roles[i].role);
    }
    free(config->roles);
    tk_policy_free(&config->policy);
    tk_json_free(config->manifest);
    memset(config, 0, sizeof(*config));
    tk_policy_init(&config->policy);
}

static int tk_target_cmp(const void *left, const void *right) {
    const TkTargetRef *a = (const TkTargetRef *)left;
    const TkTargetRef *b = (const TkTargetRef *)right;
    return strcmp(a->name, b->name);
}

static int tk_read_json_file(const char *path, TkJson **out, char *err, size_t errcap) {
    TkBuf bytes;
    char read_err[256] = "";
    if (!tk_read_file(path, &bytes, 16U * 1024U * 1024U, read_err, sizeof(read_err))) {
        tk_set_error(err, errcap, "%s", read_err);
        return 0;
    }
    char parse_err[256] = "";
    TkJson *json = tk_json_parse(bytes.data, bytes.len, parse_err, sizeof(parse_err), 1);
    tk_buf_free(&bytes);
    if (!json) {
        tk_set_error(err, errcap, "%s", parse_err);
        return 0;
    }
    *out = json;
    return 1;
}

int tk_workspace_config_load(const char *root_abs, const char *policy_path,
                             const TkSnapshot *snap, TkWorkspaceConfig *config) {
    tk_workspace_config_init(config);
    char *manifest_path = tk_path_join(root_abs, "truekeel.json");
    if (!manifest_path)
        goto alloc_fail;
    if (tk_path_is_file(manifest_path)) {
        if (!tk_read_json_file(manifest_path, &config->manifest, config->error, sizeof(config->error))) {
            tk_set_error(config->error, sizeof(config->error), "truekeel.json: %s", config->error);
            free(manifest_path);
            return 0;
        }
    } else {
        char perr[128] = "";
        const char *default_manifest = "{\"targets\":{\"default\":{\"compile_commands\":\"compile_commands.json\"}}}";
        config->manifest = tk_json_parse(default_manifest, strlen(default_manifest),
                                         perr, sizeof(perr), 1);
        if (!config->manifest) {
            tk_set_error(config->error, sizeof(config->error), "cannot create default manifest");
            free(manifest_path);
            return 0;
        }
    }
    free(manifest_path);
    if (config->manifest->kind != TK_JSON_OBJECT) {
        tk_set_error(config->error, sizeof(config->error), "truekeel.json must be an object");
        return 0;
    }
    static const char *const top_allowed[] = {
        "targets", "providers", "policy", "roles", "generators", "dependency_lock",
        "compiler", "project", "verification"
    };
    const char *bad = NULL;
    if (!tk_only_keys(config->manifest, top_allowed, TK_ARRAY_LEN(top_allowed), &bad)) {
        tk_set_error(config->error, sizeof(config->error), "unsupported manifest field '%s'",
                     bad ? bad : "?");
        return 0;
    }
    const TkJson *targets = tk_json_get(config->manifest, "targets");
    if (!targets || targets->kind != TK_JSON_OBJECT || !targets->as.object.len) {
        tk_set_error(config->error, sizeof(config->error), "missing required targets");
        return 0;
    }
    config->targets = (TkTargetRef *)tk_calloc(targets->as.object.len, sizeof(TkTargetRef));
    if (!config->targets) goto alloc_fail;
    static const char *const target_allowed[] = {
        "compile_commands", "zig", "modules", "links", "kind", "smoke", "uses"
    };
    for (size_t i = 0; i < targets->as.object.len; ++i) {
        const char *name = targets->as.object.members[i].key;
        const TkJson *target = targets->as.object.members[i].value;
        if (!tk_name_ok(name) || !target || target->kind != TK_JSON_OBJECT) {
            tk_set_error(config->error, sizeof(config->error), "invalid target '%s'", name);
            return 0;
        }
        if (!tk_only_keys(target, target_allowed, TK_ARRAY_LEN(target_allowed), &bad)) {
            tk_set_error(config->error, sizeof(config->error), "%s: unsupported target field '%s'",
                         name, bad ? bad : "?");
            return 0;
        }
        TkTargetRef *out = &config->targets[config->target_count];
        out->name = tk_strdup(name);
        if (!out->name) goto alloc_fail;
        const char *cc = tk_json_get_str(target, "compile_commands", NULL);
        const char *zig = tk_json_get_str(target, "zig", NULL);
        if (!cc && !zig) {
            tk_set_error(config->error, sizeof(config->error), "%s: no analysis roots", name);
            return 0;
        }
        if (tk_json_get(target, "modules") && !zig) {
            tk_set_error(config->error, sizeof(config->error), "%s: missing Zig root", name);
            return 0;
        }
        const TkJson *modules = tk_json_get(target, "modules");
        if (modules) {
            if (modules->kind != TK_JSON_OBJECT) {
                tk_set_error(config->error, sizeof(config->error), "%s: expected module name to path mapping", name);
                return 0;
            }
            out->modules = tk_json_new_object(modules->as.object.len);
            if (!out->modules) goto alloc_fail;
            for (size_t m = 0; m < modules->as.object.len; ++m) {
                const TkJson *mv = modules->as.object.members[m].value;
                if (mv->kind != TK_JSON_STRING) {
                    tk_set_error(config->error, sizeof(config->error), "%s: invalid module mapping", name);
                    return 0;
                }
                char *copy = tk_strdup(mv->as.string.data);
                if (!copy) goto alloc_fail;
                for (char *p = copy; *p; ++p) if (*p == '\\') *p = '/';
                if (!tk_json_object_set_z(out->modules, modules->as.object.members[m].key, copy)) {
                    free(copy);
                    goto alloc_fail;
                }
                free(copy);
            }
        }
        const TkJson *links = tk_json_get(target, "links");
        if (links) {
            if (links->kind != TK_JSON_ARRAY) {
                tk_set_error(config->error, sizeof(config->error), "%s: invalid direct links", name);
                return 0;
            }
            out->links = (char **)tk_calloc(links->as.array.len ? links->as.array.len : 1, sizeof(char *));
            if (!out->links) goto alloc_fail;
            for (size_t l = 0; l < links->as.array.len; ++l) {
                const TkJson *lv = links->as.array.items[l];
                if (lv->kind != TK_JSON_STRING || !lv->as.string.len) {
                    tk_set_error(config->error, sizeof(config->error), "%s: invalid direct links", name);
                    return 0;
                }
                out->links[out->link_count] = tk_strdup(lv->as.string.data);
                if (!out->links[out->link_count]) goto alloc_fail;
                ++out->link_count;
            }
        }
        const TkJson *uses = tk_json_get(target, "uses");
        if (uses) {
            if (uses->kind != TK_JSON_ARRAY) {
                tk_set_error(config->error, sizeof(config->error), "%s: invalid direct dependency names", name);
                return 0;
            }
            for (size_t u = 0; u < uses->as.array.len; ++u) {
                const TkJson *uv = uses->as.array.items[u];
                if (uv->kind != TK_JSON_STRING || !tk_name_ok(uv->as.string.data)) {
                    tk_set_error(config->error, sizeof(config->error), "%s: invalid direct dependency names", name);
                    return 0;
                }
            }
        }
        if (zig) {
            out->zig = tk_strdup(zig);
            if (!out->zig) goto alloc_fail;
            for (char *p = out->zig; *p; ++p) if (*p == '\\') *p = '/';
            if (!tk_path_is_clean_relative(out->zig)) {
                tk_set_error(config->error, sizeof(config->error), "%s: invalid Zig root path", name);
                return 0;
            }
        }
        if (cc) {
            out->compile_commands = tk_strdup(cc);
            if (!out->compile_commands) goto alloc_fail;
            for (char *p = out->compile_commands; *p; ++p) if (*p == '\\') *p = '/';
            if (!tk_path_is_clean_relative(out->compile_commands)) {
                tk_set_error(config->error, sizeof(config->error), "%s: invalid compile database path", name);
                return 0;
            }
            char *db_path = tk_path_join(root_abs, out->compile_commands);
            if (!db_path) goto alloc_fail;
            TkJson *db = NULL;
            if (!tk_read_json_file(db_path, &db, config->error, sizeof(config->error))) {
                free(db_path);
                return 0;
            }
            free(db_path);
            if (db->kind != TK_JSON_ARRAY || !db->as.array.len) {
                tk_json_free(db);
                tk_set_error(config->error, sizeof(config->error), "%s: empty compile database", name);
                return 0;
            }
            static const char *const row_allowed[] = {"file", "arguments", "directory", "output"};
            for (size_t r = 0; r < db->as.array.len; ++r) {
                const TkJson *row = db->as.array.items[r];
                if (!row || row->kind != TK_JSON_OBJECT ||
                    !tk_only_keys(row, row_allowed, TK_ARRAY_LEN(row_allowed), &bad)) {
                    tk_set_error(config->error, sizeof(config->error), "%s: invalid compile database row field '%s'", name, bad ? bad : "?");
                    tk_json_free(db);
                    return 0;
                }
                const TkJson *f = tk_json_get(row, "file");
                const TkJson *args = tk_json_get(row, "arguments");
                const TkJson *dir = tk_json_get(row, "directory");
                if (!f || f->kind != TK_JSON_STRING || !f->as.string.len ||
                    !args || args->kind != TK_JSON_ARRAY ||
                    (dir && dir->kind != TK_JSON_STRING)) {
                    tk_set_error(config->error, sizeof(config->error), "%s: invalid compile database row", name);
                    tk_json_free(db);
                    return 0;
                }
                for (size_t a = 0; a < args->as.array.len; ++a) {
                    if (args->as.array.items[a]->kind != TK_JSON_STRING) {
                        tk_set_error(config->error, sizeof(config->error), "%s: expected compile argument array", name);
                        tk_json_free(db);
                        return 0;
                    }
                }
            }
            out->compile_rows = db;
        }
        ++config->target_count;
    }
    if (config->target_count > 1) qsort(config->targets, config->target_count, sizeof(TkTargetRef), tk_target_cmp);

    const TkJson *policy_obj = tk_json_get(config->manifest, "policy");
    if (policy_obj && policy_obj->kind != TK_JSON_OBJECT) {
        tk_set_error(config->error, sizeof(config->error), "policy must be an object");
        return 0;
    }
    if (!tk_policy_effective(policy_obj, policy_path, &config->policy, config->error,
                             sizeof(config->error))) return 0;

    const TkJson *providers = tk_json_get(config->manifest, "providers");
    if (providers) {
        if (providers->kind != TK_JSON_OBJECT) {
            tk_set_error(config->error, sizeof(config->error), "providers must be an object");
            return 0;
        }
        config->providers = (TkProviderRef *)tk_calloc(providers->as.object.len ? providers->as.object.len : 1,
                                                       sizeof(TkProviderRef));
        if (!config->providers) goto alloc_fail;
        for (size_t i = 0; i < providers->as.object.len; ++i) {
            const char *name = providers->as.object.members[i].key;
            const TkJson *value = providers->as.object.members[i].value;
            if (!tk_name_ok(name) || value->kind != TK_JSON_STRING ||
                !tk_path_is_clean_relative(value->as.string.data)) {
                tk_set_error(config->error, sizeof(config->error), "invalid provider '%s'", name);
                return 0;
            }
            char *dir = tk_strdup(value->as.string.data);
            if (!dir) goto alloc_fail;
            for (char *p = dir; *p; ++p) if (*p == '\\') *p = '/';
            char *abs = tk_path_join(root_abs, dir);
            char *full = abs ? tk_fullpath_utf8(abs) : NULL;
            free(abs);
            if (!full || !tk_path_is_dir(full)) {
                free(full);
                free(dir);
                tk_set_error(config->error, sizeof(config->error), "provider directory does not exist: %s", value->as.string.data);
                return 0;
            }
            for (size_t j = 0; j < config->provider_count; ++j) {
                if (!_stricmp(config->providers[j].abs, full)) {
                    free(full);
                    free(dir);
                    tk_set_error(config->error, sizeof(config->error), "providers use the same directory");
                    return 0;
                }
            }
            config->providers[config->provider_count].name = tk_strdup(name);
            config->providers[config->provider_count].dir = dir;
            config->providers[config->provider_count].abs = full;
            if (!config->providers[config->provider_count].name) goto alloc_fail;
            ++config->provider_count;
        }
    }
    const TkJson *roles = tk_json_get(config->manifest, "roles");
    if (roles) {
        if (roles->kind != TK_JSON_OBJECT) {
            tk_set_error(config->error, sizeof(config->error), "roles must be an object");
            return 0;
        }
        config->roles = (TkRoleRef *)tk_calloc(roles->as.object.len ? roles->as.object.len : 1,
                                               sizeof(TkRoleRef));
        if (!config->roles) goto alloc_fail;
        for (size_t i = 0; i < roles->as.object.len; ++i) {
            const char *path = roles->as.object.members[i].key;
            const TkJson *role = roles->as.object.members[i].value;
            if (role->kind != TK_JSON_STRING ||
                (strcmp(role->as.string.data, "test") && strcmp(role->as.string.data, "generated") &&
                 strcmp(role->as.string.data, "generator") && strcmp(role->as.string.data, "excluded")) ||
                (snap && !tk_snapshot_find(snap, path))) {
                tk_set_error(config->error, sizeof(config->error), "invalid input role %s: %s",
                             path, role->kind == TK_JSON_STRING ? role->as.string.data : "?");
                return 0;
            }
            config->roles[config->role_count].path = tk_strdup(path);
            config->roles[config->role_count].role = tk_strdup(role->as.string.data);
            if (!config->roles[config->role_count].path || !config->roles[config->role_count].role) goto alloc_fail;
            ++config->role_count;
        }
    }
    return 1;
alloc_fail:
    tk_set_error(config->error, sizeof(config->error), "allocation failed while loading workspace configuration");
    return 0;
}
