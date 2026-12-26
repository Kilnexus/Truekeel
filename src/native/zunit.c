#include "workspace.h"
#include "zigresolve.h"

typedef struct ZigWalk {
    TkZigUnit *unit;
    const char *file;
    const char *text;
    size_t len;
    int failed;
} ZigWalk;

static ZigWalk g_zig_walk;

typedef int (*TkZigNodesExported)(const char *, size_t, tk_zig_node_fn);

static TkZigNodesExported tk_zig_nodes_export(void) {
    HMODULE module = GetModuleHandleW(L"truekeel.dll");
    if (!module) return NULL;
    FARPROC proc = GetProcAddress(module, "tk_zig_nodes");
    TkZigNodesExported fn = NULL;
    if (!proc) return NULL;
    memcpy(&fn, &proc, sizeof(fn) <= sizeof(proc) ? sizeof(fn) : sizeof(proc));
    return fn;
}

static size_t tk_zig_line_at(const char *text, size_t len, size_t pos) {
    if (pos > len) pos = len;
    size_t line = 1;
    for (size_t i = 0; i < pos; ++i) line += text[i] == '\n';
    return line;
}

static int tk_zig_add_node(ZigWalk *walk, int kind, size_t start, size_t end,
                           const char *name, long line, unsigned flags, const char *signature,
                           size_t signature_len) {
    (void)start;
    (void)end;
    TkZigUnit *unit = walk->unit;
    TkZigNode *next = (TkZigNode *)tk_realloc(unit->nodes, (unit->node_count + 1) * sizeof(TkZigNode));
    if (!next) return 0;
    unit->nodes = next;
    TkZigNode *node = &unit->nodes[unit->node_count];
    memset(node, 0, sizeof(*node));
    node->kind = kind;
    node->line = line;
    node->flags = flags;
    node->file = tk_strdup(walk->file);
    node->name = tk_strdup(name ? name : "");
    if (signature) {
        node->signature = tk_strndup(signature, signature_len);
    }
    if (!node->file || !node->name || (signature && !node->signature)) {
        free(node->signature);
        free(node->file);
        free(node->name);
        return 0;
    }
    ++unit->node_count;
    return 1;
}

static void tk_zig_node_cb(unsigned kind, size_t start, size_t end,
                           size_t name_pos, size_t name_len, unsigned flags) {
    ZigWalk *walk = &g_zig_walk;
    if (!walk->unit || !walk->text) return;
    if (start > end || end > walk->len || name_pos > walk->len || name_len > walk->len-name_pos) {
        walk->failed = 1; return;
    }
    char *name = tk_strndup(walk->text + name_pos, name_len);
    if (!name) { walk->failed = 1; return; }
    if (kind == 3) {
        size_t n = strlen(name);
        if (n >= 2 && name[0] == '"' && name[n - 1] == '"') {
            memmove(name, name + 1, n - 2);
            name[n - 2] = '\0';
        }
    }
    const char *sig = kind == 1 ? walk->text + start : NULL;
    size_t sig_len = kind == 1 ? end - start : 0;
    long line = (long)tk_zig_line_at(walk->text, walk->len, kind == 0 ? start : name_pos);
    if (!tk_zig_add_node(walk, (int)kind, start, end, name, line, flags, sig, sig_len)) {
        walk->failed = 1; free(name);
        return;
    }
    free(name);
}

int tk_zig_scan_bytes(TkZigUnit *out, const char *file, const TkBuf *bytes) {
    TkZigNodesExported parse = tk_zig_nodes_export();
    if (!parse || !out || !file || !bytes || !bytes->data || g_zig_walk.unit) return TK_INCOMPLETE;
    g_zig_walk = (ZigWalk){out,file,bytes->data,bytes->len,0};
    int status = parse(bytes->data,bytes->len,tk_zig_node_cb);
    if (g_zig_walk.failed) status = TK_INCOMPLETE;
    memset(&g_zig_walk,0,sizeof(g_zig_walk));
    return status;
}

static int tk_zig_file_seen(const TkZigUnit *unit, const char *rel) {
    for (size_t i = 0; i < unit->file_count; ++i) {
        if (!strcmp(unit->files[i], rel)) return 1;
    }
    return 0;
}

static int tk_zig_add_file(TkZigUnit *unit, const char *rel) {
    if (tk_zig_file_seen(unit, rel)) return 1;
    char **next = (char **)tk_realloc(unit->files, (unit->file_count + 1) * sizeof(char *));
    if (!next) return 0;
    unit->files = next;
    unit->files[unit->file_count] = tk_strdup(rel);
    if (!unit->files[unit->file_count]) return 0;
    ++unit->file_count;
    return 1;
}

static int tk_zig_add_import(TkZigUnit *unit, const char *file, long line,
                             const char *module, const char *provider) {
    TkZigImport *next = (TkZigImport *)tk_realloc(unit->imports,
                                                  (unit->import_count + 1) * sizeof(TkZigImport));
    if (!next) return 0;
    unit->imports = next;
    TkZigImport *item = &unit->imports[unit->import_count];
    memset(item, 0, sizeof(*item));
    item->file = tk_strdup(file);
    item->module = tk_strdup(module);
    item->provider = tk_strdup(provider);
    item->line = line;
    if (!item->file || !item->module || !item->provider) {
        free(item->file);
        free(item->module);
        free(item->provider);
        return 0;
    }
    ++unit->import_count;
    return 1;
}

static int tk_zig_node_cmp(const void *left, const void *right) {
    const TkZigNode *a = (const TkZigNode *)left;
    const TkZigNode *b = (const TkZigNode *)right;
    int c = strcmp(a->file ? a->file : "", b->file ? b->file : "");
    if (c) return c;
    if (a->line < b->line) return -1;
    if (a->line > b->line) return 1;
    if (a->kind != b->kind) return a->kind - b->kind;
    return strcmp(a->name ? a->name : "", b->name ? b->name : "");
}

static int tk_zig_import_cmp(const void *left, const void *right) {
    const TkZigImport *a = (const TkZigImport *)left;
    const TkZigImport *b = (const TkZigImport *)right;
    int c = strcmp(a->file, b->file);
    if (c) return c;
    if (a->line < b->line) return -1;
    if (a->line > b->line) return 1;
    return strcmp(a->module, b->module);
}

static int tk_zig_string_cmp(const void *left, const void *right) {
    const char *const *a = (const char *const *)left;
    const char *const *b = (const char *const *)right;
    return strcmp(*a, *b);
}

static long tk_zig_diagnostic_line(const char *line, const char **message) {
    const char *marker = strstr(line, ": error: ");
    if (!marker) return -1;
    *message = marker + strlen(": error: ");
    const char *p = marker;
    while (p > line && p[-1] != ':') --p;
    const char *num_end = p - 1;
    const char *num_start = num_end;
    while (num_start > line && isdigit((unsigned char)num_start[-1])) --num_start;
    if (num_start == num_end) return -1;
    return strtol(num_start, NULL, 10);
}

static void tk_zig_fail(TkZigUnit *unit, int status, const char *file, long line, const char *detail) {
    if (unit->status < 0) unit->status = status;
    else unit->status = tk_status_combine(unit->status, status);
    if (!unit->detail && detail) unit->detail = tk_strdup(detail);
    if (!unit->error_path && file) unit->error_path = tk_strdup(file);
    if (line >= 0) unit->error_line = line;
}

void tk_zig_unit_free(TkZigUnit *unit) {
    if (!unit) return;
    free(unit->key);
    free(unit->target);
    free(unit->root_rel);
    free(unit->root_abs);
    for (size_t i = 0; i < unit->file_count; ++i) free(unit->files[i]);
    free(unit->files);
    for (size_t i = 0; i < unit->node_count; ++i) {
        free(unit->nodes[i].name);
        free(unit->nodes[i].signature);
        free(unit->nodes[i].file);
    }
    free(unit->nodes);
    for (size_t i = 0; i < unit->import_count; ++i) {
        free(unit->imports[i].file);
        free(unit->imports[i].module);
        free(unit->imports[i].provider);
    }
    free(unit->imports);
    free(unit->error_path);
    free(unit->detail);
    memset(unit, 0, sizeof(*unit));
}

int tk_zig_unit_analyze(const char *root_abs, const char *target, const char *root_rel,
                        const TkJson *modules, const TkToolInfo *tool,
                        const TkChildEnv *env, TkZigUnit *out) {
    memset(out, 0, sizeof(*out));
    out->status = -1;
    out->error_line = -1;
    TkBuf key;
    tk_buf_init(&key);
    tk_buf_printf(&key, "%s/zig/%s", target, root_rel);
    out->target = tk_strdup(target);
    out->key = tk_strdup(key.data ? key.data : "");
    tk_buf_free(&key);
    out->root_rel = tk_zig_normalize_rel("", root_rel);
    if (!out->target || !out->key || !out->root_rel) {
        out->detail = tk_strdup("invalid Zig target root or allocation failure");
        return 1;
    }
    out->root_abs = tk_path_join(root_abs, out->root_rel);
    if (!out->root_abs || !tk_path_is_file(out->root_abs)) {
        out->detail = tk_strdup("Zig root source is missing");
        out->error_path = tk_strdup(out->root_rel);
        return 1;
    }
    if (!tk_zig_add_file(out, out->root_rel)) {
        out->detail = tk_strdup("allocation failed tracking Zig root file");
        return 1;
    }
    char **module_names = NULL;
    size_t module_count = 0;
    if (modules && modules->kind == TK_JSON_OBJECT) {
        for (size_t i = 0; i < modules->as.object.len; ++i) {
            const char *name = modules->as.object.members[i].key;
            const TkJson *value = modules->as.object.members[i].value;
            if (value->kind != TK_JSON_STRING || !tk_zig_module_name_ok(name)) {
                out->detail = tk_strdup("invalid Zig module mapping");
                goto cleanup;
            }
            char *rel = tk_zig_normalize_rel("", value->as.string.data);
            char *abs = rel ? tk_path_join(root_abs, rel) : NULL;
            int good = rel && abs && tk_path_is_file(abs);
            free(rel);
            free(abs);
            if (!good) {
                out->detail = tk_strdup("Zig module path is missing or escapes the project");
                goto cleanup;
            }
            char **next = (char **)tk_realloc(module_names, (module_count + 1) * sizeof(char *));
            if (!next) {
                out->detail = tk_strdup("allocation failed");
                goto cleanup;
            }
            module_names = next;
            module_names[module_count++] = tk_strdup(name);
            if (!module_names[module_count - 1]) {
                out->detail = tk_strdup("allocation failed");
                goto cleanup;
            }
        }
        if (module_count > 1) qsort(module_names, module_count, sizeof(char *), tk_zig_string_cmp);
    } else if (modules && modules->kind != TK_JSON_NULL) {
        out->detail = tk_strdup("Zig modules must be an object");
        goto cleanup;
    }
    size_t work_index = 0;
    int gap = 0;
    while (work_index < out->file_count) {
        const char *rel = out->files[work_index++];
        char *abs = tk_path_join(root_abs, rel);
        TkBuf bytes;
        char read_err[256] = "";
        if (!abs || !tk_read_file(abs, &bytes, 64U * 1024U * 1024U, read_err, sizeof(read_err))) {
            free(abs);
            tk_zig_fail(out, TK_INCOMPLETE, rel, -1, read_err[0] ? read_err : "Zig source is unreadable");
            gap = 1;
            continue;
        }
        free(abs);
        size_t before_nodes = out->node_count;
        int parsed = tk_zig_scan_bytes(out,rel,&bytes);
        if (parsed == 2 || parsed < 0 || !bytes.data) {
            tk_zig_fail(out, TK_INCOMPLETE, rel, -1, "Zig parser unavailable");
            tk_buf_free(&bytes);
            gap = 1;
            break;
        }
        if (parsed != 0) {
            long syntax_line = 1;
            for (size_t i = before_nodes; i < out->node_count; ++i) {
                if (out->nodes[i].kind == 0) syntax_line = out->nodes[i].line;
            }
            tk_zig_fail(out, TK_VIOLATED, rel, syntax_line, "Zig syntax error");
            tk_buf_free(&bytes);
            break;
        }
        for (size_t i = before_nodes; i < out->node_count; ++i) {
            TkZigNode *node = &out->nodes[i];
            if (node->kind == 4) {
                tk_zig_fail(out, TK_INCOMPLETE, rel, node->line, "dynamic @import is not resolvable by the bounded frontend");
                gap = 1;
                continue;
            }
            if (node->kind != 3) continue;
            char *provider = NULL, *detail = NULL;
            int resolved = tk_zig_resolve_import(root_abs, rel, node->name, modules,
                                                 &provider, &detail);
            if (!resolved) {
                tk_zig_fail(out, TK_INCOMPLETE, rel, node->line, detail ? detail : "unresolved Zig import");
                free(provider);
                free(detail);
                gap = 1;
                continue;
            }
            if (!tk_zig_add_import(out, rel, node->line, node->name, provider)) {
                tk_zig_fail(out, TK_INCOMPLETE, rel, node->line, "allocation failed recording Zig import");
                gap = 1;
            }
            if (strcmp(provider, "zig:std") && strcmp(provider, "zig:builtin")) {
                if (!tk_zig_add_file(out, provider)) {
                    tk_zig_fail(out, TK_INCOMPLETE, rel, node->line, "allocation failed tracking Zig import file");
                    gap = 1;
                }
            }
            free(provider);
            free(detail);
        }
        tk_buf_free(&bytes);
    }
    if (out->node_count > 1) qsort(out->nodes, out->node_count, sizeof(TkZigNode), tk_zig_node_cmp);
    if (out->import_count > 1) qsort(out->imports, out->import_count, sizeof(TkZigImport), tk_zig_import_cmp);
    if (out->file_count > 1) qsort(out->files, out->file_count, sizeof(char *), tk_zig_string_cmp);
    if (out->status == TK_VIOLATED) goto cleanup;

    size_t argc = 6 + module_count * 2 + 2 + module_count + 1;
    const char **argv = (const char **)tk_calloc(argc, sizeof(char *));
    char **owned_args = (char **)tk_calloc(argc, sizeof(char *));
    if (!argv || !owned_args) {
        free(argv);
        free(owned_args);
        out->detail = tk_strdup("allocation failed");
        goto cleanup;
    }
    size_t n = 0;
    argv[n++] = tool->zig_exe;
    argv[n++] = "build-obj";
    argv[n++] = "-fno-emit-bin";
    argv[n++] = "-target";
    argv[n++] = "x86_64-windows-gnu";
    argv[n++] = "-lc";
    for (size_t i = 0; i < module_count; ++i) {
        argv[n++] = "--dep";
        argv[n++] = module_names[i];
    }
    TkBuf root_arg;
    tk_buf_init(&root_arg);
    tk_buf_printf(&root_arg, "-Mroot=%s", out->root_abs);
    owned_args[n] = tk_strdup(root_arg.data ? root_arg.data : "");
    tk_buf_free(&root_arg);
    argv[n] = owned_args[n];
    ++n;
    for (size_t i = 0; i < module_count; ++i) {
        const TkJson *value = tk_json_get(modules, module_names[i]);
        char *rel = tk_zig_normalize_rel("", value->as.string.data);
        char *abs = rel ? tk_path_join(root_abs, rel) : NULL;
        TkBuf arg;
        tk_buf_init(&arg);
        tk_buf_printf(&arg, "-M%s=%s", module_names[i], abs ? abs : "");
        owned_args[n] = tk_strdup(arg.data ? arg.data : "");
        tk_buf_free(&arg);
        free(rel);
        free(abs);
        argv[n] = owned_args[n];
        ++n;
    }
    int timeout_ms = 90000;
    const char *timeout_env = getenv("TK_ANALYSIS_TIMEOUT_MS");
    if (timeout_env && *timeout_env) {
        long parsed = strtol(timeout_env, NULL, 10);
        if (parsed > 0 && parsed < 900000) timeout_ms = (int)parsed;
    }
    TkProcessResult proc;
    char proc_err[256] = "";
    int launched = tk_run_process(argv, n, root_abs, env->names, env->values, env->count,
                                  timeout_ms, &proc, proc_err, sizeof(proc_err));
    for (size_t i = 6 + module_count * 2 + 1; i < n; ++i) free(owned_args[i]);
    free(owned_args);
    free(argv);
    if (!launched) {
        out->detail = tk_strdup(proc_err);
        goto cleanup;
    }
    if (proc.timed_out) {
        out->detail = tk_strdup("Zig compiler analysis timed out");
        tk_process_result_free(&proc);
        goto cleanup;
    }
    if (proc.exit_code == 0) {
        if (out->status < 0) out->status = TK_PASSED;
        if (gap && !out->detail) out->detail = tk_strdup("Zig analysis has unresolved imports or gaps");
    } else {
        char *stderr_copy = tk_strdup(proc.stderr_text.data ? proc.stderr_text.data : "");
        const char *message = "";
        long diag_line = -1;
        if (stderr_copy) {
            char *save = NULL;
            for (char *line = strtok_r(stderr_copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
                long got = tk_zig_diagnostic_line(line, &message);
                if (got >= 0) {
                    diag_line = got;
                    break;
                }
            }
        }
        int known = message && (strstr(message, "undeclared identifier") ||
                                strstr(message, "expected type") ||
                                strstr(message, "has no member") ||
                                strstr(message, "unused function parameter"));
        int compile_status = (proc.exit_code == 1 && known) ? TK_VIOLATED : TK_INCOMPLETE;
        if (out->status < 0) out->status = compile_status;
        else out->status = tk_status_combine(out->status, compile_status);
        if (out->error_line < 0) out->error_line = diag_line;
        if (!out->error_path) out->error_path = tk_strdup(out->root_rel);
        if (!out->detail) {
            out->detail = tk_strdup(message && *message ? message :
                                   (proc.stderr_text.data ? proc.stderr_text.data : "Zig compiler failed"));
        }
        free(stderr_copy);
        tk_process_result_free(&proc);
    }
cleanup:
    for (size_t i = 0; i < module_count; ++i) free(module_names[i]);
    free(module_names);
    if (out->status < 0) out->status = TK_INCOMPLETE;
    if (out->status != TK_PASSED && !out->detail) out->detail = tk_strdup("Zig analysis incomplete");
    return 1;
}
