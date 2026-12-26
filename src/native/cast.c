#include "cunit_internal.h"

static const TkJson *tk_json_child_kind(const TkJson *node, const char *kind) {
    const TkJson *inner = tk_json_get(node, "inner");
    if (!inner || inner->kind != TK_JSON_ARRAY) return NULL;
    for (size_t i = 0; i < inner->as.array.len; ++i) {
        const TkJson *child = inner->as.array.items[i];
        const char *k = tk_json_get_str(child, "kind", "");
        if (!strcmp(k, kind)) return child;
    }
    return NULL;
}

static void tk_ast_find_loc(const TkJson *node, long *line, const char **file, int depth) {
    if (!node || depth > 6) return;
    if (node->kind == TK_JSON_OBJECT) {
        if (*line < 0) {
            long long value = tk_json_get_int(node, "line", -1);
            if (value > 0) *line = (long)value;
        }
        if (!*file) {
            const char *value = tk_json_get_str(node, "file", NULL);
            if (value && *value) *file = value;
        }
        const char *keys[] = {"expansionLoc", "spellingLoc", "begin", "loc"};
        for (size_t i = 0; i < TK_ARRAY_LEN(keys); ++i) {
            const TkJson *child = tk_json_get(node, keys[i]);
            if (child) tk_ast_find_loc(child, line, file, depth + 1);
        }
    }
}

static char *tk_decl_file_label(const char *root_full, const char *root_abs, const char *file) {
    if (!file || !*file) return NULL;
    char *full = NULL;
    if (file[1] == ':' || file[0] == '/' || file[0] == '\\') {
        full = tk_c_full_path(file);
    } else {
        char *joined = tk_path_join(root_abs, file);
        full = joined ? tk_c_full_path(joined) : NULL;
        free(joined);
    }
    if (!full) return tk_strdup(file);
    if (!tk_c_path_inside(root_full, full)) {
        free(full);
        return NULL;
    }
    char *rel = tk_c_rel_posix(root_full, full);
    free(full);
    return rel;
}

static const char *tk_ast_callee_name(const TkJson *node, int depth) {
    if (!node || depth > 24) return NULL;
    if (node->kind == TK_JSON_OBJECT) {
        const char *kind = tk_json_get_str(node, "kind", "");
        if (!strcmp(kind, "DeclRefExpr")) {
            const TkJson *ref = tk_json_get(node, "referencedDecl");
            if (ref && ref->kind == TK_JSON_OBJECT &&
                !strcmp(tk_json_get_str(ref, "kind", ""), "FunctionDecl")) {
                const char *name = tk_json_get_str(ref, "name", NULL);
                if (name && *name) return name;
            }
        }
        const TkJson *inner = tk_json_get(node, "inner");
        if (inner && inner->kind == TK_JSON_ARRAY) {
            for (size_t i = 0; i < inner->as.array.len; ++i) {
                const char *name = tk_ast_callee_name(inner->as.array.items[i], depth + 1);
                if (name) return name;
            }
        }
    } else if (node->kind == TK_JSON_ARRAY) {
        for (size_t i = 0; i < node->as.array.len; ++i) {
            const char *name = tk_ast_callee_name(node->as.array.items[i], depth + 1);
            if (name) return name;
        }
    }
    return NULL;
}

static int tk_add_call(TkCUnit *unit, const char *caller, const char *callee,
                       const char *file, long line) {
    if (!file || !*file) return 1;
    for (size_t i = 0; i < unit->call_count; ++i) {
        TkCCall *old = &unit->calls[i];
        if (!strcmp(old->caller, caller) && !strcmp(old->callee, callee) &&
            !strcmp(old->file, file) && old->line == line) return 1;
    }
    TkCCall *next = (TkCCall *)tk_realloc(unit->calls, (unit->call_count + 1) * sizeof(TkCCall));
    if (!next) return 0;
    unit->calls = next;
    TkCCall *call = &unit->calls[unit->call_count];
    memset(call, 0, sizeof(*call));
    call->caller = tk_strdup(caller);
    call->callee = tk_strdup(callee);
    call->file = tk_strdup(file);
    call->line = line;
    if (!call->caller || !call->callee || !call->file) {
        free(call->caller);
        free(call->callee);
        free(call->file);
        return 0;
    }
    ++unit->call_count;
    return 1;
}

static long tk_ast_offset(const TkJson *node, int depth) {
    if (!node || depth > 6) return -1;
    if (node->kind == TK_JSON_OBJECT) {
        long long offset = tk_json_get_int(node, "offset", -1);
        if (offset >= 0) return (long)offset;
        const char *keys[] = {"begin", "loc", "spellingLoc", "expansionLoc"};
        for (size_t i = 0; i < TK_ARRAY_LEN(keys); ++i) {
            const TkJson *child = tk_json_get(node, keys[i]);
            if (child) {
                long found = tk_ast_offset(child, depth + 1);
                if (found >= 0) return found;
            }
        }
    }
    return -1;
}

static void tk_ast_collect_calls(const TkJson *node, const char *caller, TkCUnit *unit,
                                 const char *root_full, const char *root_abs,
                                 const char *fallback_file, const char *source_text,
                                 size_t source_len) {
    if (!node) return;
    if (node->kind == TK_JSON_OBJECT) {
        const char *kind = tk_json_get_str(node, "kind", "");
        if (!strcmp(kind, "CallExpr")) {
            const TkJson *inner = tk_json_get(node, "inner");
            const char *callee = NULL;
            if (inner && inner->kind == TK_JSON_ARRAY && inner->as.array.len) {
                callee = tk_ast_callee_name(inner->as.array.items[0], 0);
            }
            if (callee) {
                long line = -1;
                const char *loc_file = NULL;
                const TkJson *loc = tk_json_get(node, "loc");
                if (loc) tk_ast_find_loc(loc, &line, &loc_file, 0);
                if (line < 0) {
                    const TkJson *range = tk_json_get(node, "range");
                    if (range) tk_ast_find_loc(range, &line, &loc_file, 0);
                    if (line < 0 && source_text) {
                        long offset = tk_ast_offset(range ? range : node, 0);
                        if (offset < 0) offset = tk_ast_offset(tk_json_get(node, "loc"), 0);
                        if (offset >= 0 && (size_t)offset <= source_len) {
                            long computed = 1;
                            for (long k = 0; k < offset; ++k) computed += source_text[k] == '\n';
                            line = computed;
                        }
                    }
                }
                char *label = tk_decl_file_label(root_full, root_abs,
                                                 loc_file ? loc_file : fallback_file);
                if (label) {
                    if (!tk_add_call(unit, caller, callee, label, line)) {
                        free(label);
                        return;
                    }
                    free(label);
                }
            }
        }
        const TkJson *inner = tk_json_get(node, "inner");
        if (inner && inner->kind == TK_JSON_ARRAY) {
            for (size_t i = 0; i < inner->as.array.len; ++i) {
                tk_ast_collect_calls(inner->as.array.items[i], caller, unit,
                                     root_full, root_abs, fallback_file, source_text, source_len);
            }
        }
    } else if (node->kind == TK_JSON_ARRAY) {
        for (size_t i = 0; i < node->as.array.len; ++i) {
            tk_ast_collect_calls(node->as.array.items[i], caller, unit,
                                 root_full, root_abs, fallback_file, source_text, source_len);
        }
    }
}

char *tk_c_ast_filter_project(const char *text, size_t len, const char *root_full);

int tk_c_parse_ast(TkCUnit *unit, const char *root_full, const char *root_abs,
                        const char *ast_text, const char *source_text, size_t source_len,
                        char *err, size_t errcap) {
    char *filtered = ast_text ? tk_c_ast_filter_project(ast_text, strlen(ast_text), root_full ? root_full : "") : NULL;
    TkJson *ast = tk_json_parse(filtered ? filtered : ast_text, filtered ? strlen(filtered) : 0, err, errcap, 0);
    free(filtered);
    if (!ast) return 0;
    if (!strcmp(tk_json_get_str(ast, "kind", ""), "") ||
        strcmp(tk_json_get_str(ast, "kind", ""), "TranslationUnitDecl")) {
        tk_json_free(ast);
        tk_set_error(err, errcap, "Clang AST does not have TranslationUnitDecl");
        return 0;
    }
    const TkJson *inner = tk_json_get(ast, "inner");
    if (!inner || inner->kind != TK_JSON_ARRAY) {
        tk_json_free(ast);
        tk_set_error(err, errcap, "Clang AST has no translation-unit declarations");
        return 0;
    }
    char *last_file = tk_strdup(unit->file);
    for (size_t i = 0; i < inner->as.array.len; ++i) {
        const TkJson *node = inner->as.array.items[i];
        const char *kind = tk_json_get_str(node, "kind", "");
        if (tk_json_get_bool(node, "isImplicit", 0)) continue;
        long line = -1;
        const char *loc_file = NULL;
        const TkJson *loc = tk_json_get(node, "loc");
        if (loc) tk_ast_find_loc(loc, &line, &loc_file, 0);
        if (line < 0) {
            const TkJson *range = tk_json_get(node, "range");
            if (range) tk_ast_find_loc(range, &line, &loc_file, 0);
        }
        char *label = tk_decl_file_label(root_full, root_abs, loc_file ? loc_file : last_file);
        if (loc_file && *loc_file) {
            free(last_file);
            last_file = tk_strdup(loc_file);
        }
        if (!label) continue;
        const char *name = tk_json_get_str(node, "name", NULL);
        const char *type = NULL;
        const TkJson *type_json = tk_json_get(node, "type");
        if (type_json) type = tk_json_get_str(type_json, "qualType", NULL);
        if (strcmp(kind, "FunctionDecl") && strcmp(kind, "VarDecl") &&
            strcmp(kind, "RecordDecl") && strcmp(kind, "EnumDecl") && strcmp(kind, "TypedefDecl")) {
            free(label);
            continue;
        }
        if (!name || !*name) {
            free(label);
            continue;
        }
        if (!type) type = strcmp(kind, "VarDecl") ? kind : "int";
        TkCDecl *next = (TkCDecl *)tk_realloc(unit->decls, (unit->decl_count + 1) * sizeof(TkCDecl));
        if (!next) {
            free(label);
            free(last_file);
            tk_json_free(ast);
            return 0;
        }
        unit->decls = next;
        TkCDecl *decl = &unit->decls[unit->decl_count];
        memset(decl, 0, sizeof(*decl));
        decl->kind = tk_strdup(kind);
        decl->name = tk_strdup(name);
        decl->type = tk_strdup(type);
        decl->file = label;
        decl->line = line;
        const char *storage = tk_json_get_str(node, "storageClass", "");
        decl->is_static = !strcmp(storage, "static");
        decl->is_definition = tk_json_child_kind(node, "CompoundStmt") != NULL ||
                              tk_json_get_bool(node, "completeDefinition", 0);
        decl->variadic = tk_json_get_bool(node, "variadic", 0);
        if (!decl->kind || !decl->name || !decl->type) {
            free(decl->kind);
            free(decl->name);
            free(decl->type);
            free(decl->file);
            free(last_file);
            tk_json_free(ast);
            return 0;
        }
        ++unit->decl_count;
        if (!strcmp(kind, "FunctionDecl") && decl->is_definition) {
            const TkJson *body = tk_json_child_kind(node, "CompoundStmt");
            if (body) tk_ast_collect_calls(body, name, unit, root_full, root_abs, label,
                                           source_text, source_len);
        }
    }
    free(last_file);
    tk_json_free(ast);
    return 1;
}
