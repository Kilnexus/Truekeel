#include "cunit_internal.h"

static int tk_parse_headers(TkCUnit *unit, const char *root_full, const char *cwd_abs,
                            const TkToolInfo *tool, const char *stderr_text, char *err,
                            size_t errcap) {
    if (!stderr_text) return 1;
    char *copy = tk_strdup(stderr_text);
    if (!copy) return 0;
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\r' || line[len - 1] == ' ')) line[--len] = '\0';
        size_t depth = 0;
        while (line[depth] == '.') ++depth;
        if (!depth || line[depth] != ' ') continue;
        const char *path = line + depth;
        while (*path == ' ') ++path;
        if (!*path) continue;
        char *combined = (path[1] == ':' || path[0] == '/' || path[0] == '\\')
            ? tk_strdup(path) : tk_path_join(cwd_abs, path);
        char *full = combined ? tk_c_full_path(combined) : NULL;
        free(combined);
        if (!full) {
            tk_set_error(err, errcap, "cannot resolve header path: %s", path);
            free(copy);
            return 0;
        }
        int in_root = tk_c_path_inside(root_full, full);
        size_t lib_len = tk_c_trim_root_len(tool->lib_dir);
        int in_tool = _strnicmp(full, tool->lib_dir, lib_len) == 0 &&
                      (full[lib_len] == '\\' || full[lib_len] == '/' || full[lib_len] == '\0');
        if (!in_root && !in_tool) {
            tk_set_error(err, errcap, "header is outside the project and Zig library: %s", path);
            free(full);
            free(copy);
            return 0;
        }
        char *label = in_root ? tk_c_rel_posix(root_full, full) : tk_c_abs_posix(full);
        if (!label) {
            free(full);
            free(copy);
            return 0;
        }
        TkBuf hbytes;
        char read_err[256] = "";
        if (!tk_read_file(full, &hbytes, 256U * 1024U * 1024U, read_err, sizeof(read_err))) {
            tk_set_error(err, errcap, "cannot read header %s: %s", label, read_err);
            free(label);
            free(full);
            free(copy);
            return 0;
        }
        TkHeader *next = (TkHeader *)tk_realloc(unit->headers,
                                                (unit->header_count + 1) * sizeof(TkHeader));
        if (!next) {
            tk_buf_free(&hbytes);
            free(label);
            free(full);
            free(copy);
            return 0;
        }
        unit->headers = next;
        TkHeader *header = &unit->headers[unit->header_count];
        memset(header, 0, sizeof(*header));
        header->depth = (int)depth;
        header->file = label;
        tk_sha256_hex(hbytes.data, hbytes.len, header->sha);
        ++unit->header_count;
        tk_buf_free(&hbytes);
        free(full);
    }
    free(copy);
    return 1;
}

void tk_c_unit_free(TkCUnit *unit) {
    if (!unit) return;
    free(unit->key);
    free(unit->target);
    free(unit->file);
    free(unit->file_abs);
    for (size_t i = 0; i < unit->flag_count; ++i) free(unit->flags[i]);
    free(unit->flags);
    for (size_t i = 0; i < unit->header_count; ++i) free(unit->headers[i].file);
    free(unit->headers);
    for (size_t i = 0; i < unit->decl_count; ++i) {
        free(unit->decls[i].kind);
        free(unit->decls[i].name);
        free(unit->decls[i].type);
        free(unit->decls[i].file);
    }
    free(unit->decls);
    for (size_t i = 0; i < unit->call_count; ++i) {
        free(unit->calls[i].caller);
        free(unit->calls[i].callee);
        free(unit->calls[i].file);
    }
    free(unit->calls);
    tk_json_free(unit->layout);
    free(unit->error_path);
    free(unit->detail);
    memset(unit, 0, sizeof(*unit));
}

int tk_c_unit_analyze(const char *root_abs, const char *target, const TkJson *row,
                      const TkSnapshot *snap, const TkToolInfo *tool,
                      const TkChildEnv *env, TkCUnit *out) {
    (void)snap;
    memset(out, 0, sizeof(*out));
    out->status = TK_INCOMPLETE;
    out->error_line = -1;
    char *root_full = tk_c_full_path(root_abs);
    if (!root_full) {
        out->detail = tk_strdup("cannot resolve workspace root");
        return 1;
    }
    char *file_rel = NULL, *dir_abs = NULL;
    char **flags = NULL;
    size_t flag_count = 0;
    if (!tk_c_parse_flags(root_full, row, &file_rel, &dir_abs, &flags, &flag_count)) {
        out->detail = tk_strdup("compile database row has unsupported driver, flag, source, or include path");
        out->error_path = tk_strdup("<compile_commands>");
        free(root_full);
        return 1;
    }
    out->target = tk_strdup(target);
    out->file = file_rel;
    out->flags = flags;
    out->flag_count = flag_count;
    out->file_abs = tk_path_join(root_full, file_rel);
    char *row_key = NULL;
    char digest[65];
    if (tk_json_digest(row, digest)) {
        TkBuf keybuf;
        tk_buf_init(&keybuf);
        tk_buf_printf(&keybuf, "%s/c/%s@%s", target, file_rel, digest);
        row_key = tk_strdup(keybuf.data);
        tk_buf_free(&keybuf);
    }
    out->key = row_key;
    if (!out->target || !out->file_abs || !out->key) {
        out->detail = tk_strdup("allocation failed");
        goto done;
    }
    const char *std_flag = "-std=c11";
    for (size_t i = 0; i < flag_count; ++i) {
        if (!strcmp(flags[i], "-std=c17")) std_flag = "-std=c17";
    }
    int timeout_ms = 90000;
    const char *timeout_env = getenv("TK_ANALYSIS_TIMEOUT_MS");
    if (timeout_env && *timeout_env) {
        long parsed = strtol(timeout_env, NULL, 10);
        if (parsed > 0 && parsed < 900000) timeout_ms = (int)parsed;
    }
    const char *layout_argv[10];
    size_t n = 0;
    layout_argv[n++] = tool->zig_exe;
    layout_argv[n++] = "clang";
    layout_argv[n++] = "-target";
    layout_argv[n++] = "x86_64-windows-gnu";
    layout_argv[n++] = std_flag;
    layout_argv[n++] = "-dM";
    layout_argv[n++] = "-E";
    layout_argv[n++] = "-x";
    layout_argv[n++] = "c";
    layout_argv[n++] = "-";
    TkProcessResult layout_proc;
    char proc_err[256] = "";
    if (!tk_run_process(layout_argv, n, dir_abs, env->names, env->values, env->count,
                        timeout_ms < 30000 ? timeout_ms : 30000,
                        &layout_proc, proc_err, sizeof(proc_err))) {
        out->detail = tk_strdup(proc_err);
        goto done;
    }
    if (layout_proc.timed_out) {
        out->detail = tk_strdup("clang layout probe timed out");
        tk_process_result_free(&layout_proc);
        goto done;
    }
    if (layout_proc.exit_code != 0) {
        out->detail = tk_c_stderr_tail(layout_proc.stderr_text.data, 1200);
        tk_process_result_free(&layout_proc);
        goto done;
    }
    out->layout = tk_json_new_object(2);
    TkJson *macros = tk_json_new_object(8);
    static const char *const wanted[] = {
        "__SIZEOF_INT__", "__SIZEOF_LONG__", "__SIZEOF_LONG_LONG__", "__SIZEOF_POINTER__",
        "__CHAR_BIT__", "__BYTE_ORDER__", "__STDC_VERSION__"
    };
    char *layout_copy = tk_strdup(layout_proc.stdout_text.data ? layout_proc.stdout_text.data : "");
    tk_process_result_free(&layout_proc);
    if (!out->layout || !macros || !layout_copy) {
        free(layout_copy);
        tk_json_free(macros);
        out->detail = tk_strdup("allocation failed");
        goto done;
    }
    char *lsave = NULL;
    for (char *line = strtok_r(layout_copy, "\n", &lsave); line; line = strtok_r(NULL, "\n", &lsave)) {
        if (strncmp(line, "#define ", 8)) continue;
        char *name = line + 8;
        char *sep = name;
        while (*sep && *sep != ' ' && *sep != '\t' && *sep != '\r') ++sep;
        char saved = *sep;
        *sep = '\0';
        for (size_t i = 0; i < TK_ARRAY_LEN(wanted); ++i) {
            if (!strcmp(name, wanted[i])) {
                char *value = (saved == ' ' || saved == '\t') ? sep + 1 : sep;
                while (*value == ' ' || *value == '\t') ++value;
                char *end = value + strlen(value);
                while (end > value && (end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t')) *--end = '\0';
                tk_json_object_set_z(macros, name, value);
                break;
            }
        }
        *sep = saved;
    }
    free(layout_copy);
    tk_json_object_set(out->layout, "macros", macros);

    size_t argc = 0;
    size_t max_argc = 20 + flag_count + 2 + 2;
    const char **argv = (const char **)tk_calloc(max_argc, sizeof(char *));
    if (!argv) {
        out->detail = tk_strdup("allocation failed");
        goto done;
    }
    argv[argc++] = tool->zig_exe;
    argv[argc++] = "clang";
    argv[argc++] = "-target";
    argv[argc++] = "x86_64-windows-gnu";
    for (size_t i = 0; i < flag_count; ++i) argv[argc++] = flags[i];
    argv[argc++] = "-isystem";
    argv[argc++] = tool->include_dir;
    argv[argc++] = "-isystem";
    argv[argc++] = tool->windows_dir;
    argv[argc++] = "-H";
    argv[argc++] = "-fno-color-diagnostics";
    argv[argc++] = "-fsyntax-only";
    argv[argc++] = "-Xclang";
    argv[argc++] = "-ast-dump=json";
    argv[argc++] = out->file_abs;
    TkProcessResult proc;
    char run_err[256] = "";
    if (!tk_run_process(argv, argc, dir_abs, env->names, env->values, env->count, timeout_ms,
                        &proc, run_err, sizeof(run_err))) {
        out->detail = tk_strdup(run_err);
        free(argv);
        goto done;
    }
    free(argv);
    if (proc.timed_out) {
        out->detail = tk_strdup("clang analysis timed out");
        tk_process_result_free(&proc);
        goto done;
    }
    if (proc.exit_code != 0) {
        out->detail = tk_c_stderr_tail(proc.stderr_text.data, 3000);
        out->error_line = tk_c_line_from_diag(proc.stderr_text.data);
        out->error_path = tk_strdup(file_rel);
        out->status = (proc.exit_code == 1 && tk_c_confirmed_c_syntax(proc.stderr_text.data))
            ? TK_VIOLATED : TK_INCOMPLETE;
        tk_process_result_free(&proc);
        goto done;
    }
    char parse_err[256] = "";
    TkBuf source;
    tk_buf_init(&source);
    char source_err[256] = "";
    if (!tk_read_file(out->file_abs, &source, 64U * 1024U * 1024U, source_err, sizeof(source_err))) {
        out->detail = tk_strdup(source_err);
        tk_process_result_free(&proc);
        goto done;
    }
    if (!tk_parse_headers(out, root_full, dir_abs, tool,
                          proc.stderr_text.data ? proc.stderr_text.data : "", parse_err, sizeof(parse_err))) {
        out->detail = tk_strdup(parse_err);
        tk_buf_free(&source);
        tk_process_result_free(&proc);
        goto done;
    }
    if (!tk_c_parse_ast(out, root_full, root_abs,
                      proc.stdout_text.data ? proc.stdout_text.data : "",
                      source.data ? source.data : "", source.len,
                      parse_err, sizeof(parse_err))) {
        out->detail = tk_strdup(parse_err);
        tk_buf_free(&source);
        tk_process_result_free(&proc);
        goto done;
    }
    tk_buf_free(&source);
    out->status = TK_PASSED;
    tk_process_result_free(&proc);
done:
    free(dir_abs);
    free(root_full);
    if (out->status != TK_PASSED && !out->detail) out->detail = tk_strdup("C analysis incomplete");
    if (!out->detail && out->status != TK_PASSED) out->status = TK_INCOMPLETE;
    return 1;
}
