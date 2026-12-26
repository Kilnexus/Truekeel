#include "abi_internal.h"

char *abi_tail(const char *text, size_t max) {
    if (!text) return tk_strdup("");
    size_t len = strlen(text);
    return tk_strdup(len > max ? text + len - max : text);
}

int abi_binding_index(AbiBinding *b, size_t n, const char *name, const char *file) {
    for (size_t i = 0; i < n; ++i) if (!strcmp(b[i].name, name) && !strcmp(b[i].file, file)) return (int)i;
    return -1;
}

TkJson *abi_zig_probe(const char *root, const char *zig, const char *probe_dir,
                             const AbiRecord *rec, AbiBinding *binding, const TkChildEnv *env,
                             TkFindings *findings) {
    char *abs_file = tk_path_join(root, binding->file);
    TkBuf src; tk_buf_init(&src);
    tk_buf_puts(&src, "const std = @import(\"std\");\nextern fn puts(s: [*:0]const u8) c_int;\nconst m0 = @import(\"m0\");\npub fn main() void {\n");
    tk_buf_puts(&src, "    _ = puts(\"{\\\"size\\\":\");\n    _ = puts(std.fmt.comptimePrint(\"{d}\", .{@sizeOf(m0.");
    tk_buf_puts(&src, rec->name); tk_buf_puts(&src, ")}));\n    _ = puts(\",\\\"align\\\":\");\n    _ = puts(std.fmt.comptimePrint(\"{d}\", .{@alignOf(m0.");
    tk_buf_puts(&src, rec->name); tk_buf_puts(&src, ")}));\n    _ = puts(\",\\\"fields\\\":{\");\n    int first = 1;\n");
    if (strcmp(rec->tag, "union")) {
        for (size_t i = 0; i < rec->field_count; ++i) {
            tk_buf_printf(&src, "    _ = puts(\"%%s\\\"%s\\\":\");\n    _ = puts(std.fmt.comptimePrint(\"{d}\", .{@offsetOf(m0.%s, \"%s\")}));\n    first = 0;\n",
                          rec->fields[i].name, rec->name, rec->fields[i].name);
            if (i == 0) {
                // The first field still needs no leading comma; subsequent fields print one.
            }
        }
        // Rebuild the loop with proper separators to avoid relying on comptime state.
        size_t start = src.len;
        (void)start;
    }
    // Recreate the body with correct separators.
    tk_buf_free(&src);
    tk_buf_init(&src);
    tk_buf_puts(&src, "const std = @import(\"std\");\nextern fn puts(s: [*:0]const u8) c_int;\nconst m0 = @import(\"m0\");\npub fn main() void {\n");
    tk_buf_puts(&src, "    _ = puts(\"{\\\"size\\\":\");\n    _ = puts(std.fmt.comptimePrint(\"{d}\", .{@sizeOf(m0.");
    tk_buf_puts(&src, rec->name); tk_buf_puts(&src, ")}));\n    _ = puts(\",\\\"align\\\":\");\n    _ = puts(std.fmt.comptimePrint(\"{d}\", .{@alignOf(m0.");
    tk_buf_puts(&src, rec->name); tk_buf_puts(&src, ")}));\n    _ = puts(\",\\\"fields\\\":{\");\n");
    if (strcmp(rec->tag, "union")) {
        for (size_t i = 0; i < rec->field_count; ++i) {
            if (i) tk_buf_puts(&src, "    _ = puts(\",\");\n");
            tk_buf_printf(&src, "    _ = puts(\"\\\"%s\\\":\");\n    _ = puts(std.fmt.comptimePrint(\"{d}\", .{@offsetOf(m0.%s, \"%s\")}));\n",
                          rec->fields[i].name, rec->name, rec->fields[i].name);
        }
    }
    if (strcmp(rec->tag, "union")) {
        tk_buf_puts(&src, "    _ = puts(\"}\");\n    _ = puts(\",\\\"types\\\":{\");\n");
        for (size_t i = 0; i < rec->field_count; ++i) {
            if (i) tk_buf_puts(&src, "    _ = puts(\",\");\n");
            tk_buf_printf(&src,
                          "    _ = puts(\"\\\"%s\\\":\\\"\");\n    _ = puts(@typeName(@TypeOf(@as(m0.%s, undefined).%s)));\n    _ = puts(\"\\\"\");\n",
                          rec->fields[i].name, rec->name, rec->fields[i].name);
        }
        tk_buf_puts(&src, "    _ = puts(\"}}\\n\");\n}\n");
    } else {
        tk_buf_puts(&src, "    _ = puts(\"}}\\n\");\n}\n");
    }
    char zfile[1024], zexe[1024];
    snprintf(zfile, sizeof(zfile), "%s/layout-z-%s.zig", probe_dir, rec->name);
    snprintf(zexe, sizeof(zexe), "%s/layout-z-%s.exe", probe_dir, rec->name);
    char werr[256] = "";
    int ok = tk_write_atomic(zfile, src.data ? src.data : "", src.len, werr, sizeof(werr));
    tk_buf_free(&src);
    if (!ok) { free(abs_file); return NULL; }
    TkBuf exe_opt; tk_buf_init(&exe_opt);
    tk_buf_printf(&exe_opt, "-femit-bin=%s", zexe);
    TkBuf root_opt; tk_buf_init(&root_opt);
    tk_buf_printf(&root_opt, "-Mroot=%s", zfile);
    TkBuf mod_arg; tk_buf_init(&mod_arg);
    tk_buf_printf(&mod_arg, "-Mm0=%s", abs_file ? abs_file : "");
    const char *argv[32];
    size_t argc = 0;
    argv[argc++] = zig; argv[argc++] = "build-exe"; argv[argc++] = "-lc"; argv[argc++] = "-target";
    argv[argc++] = "x86_64-windows-gnu"; argv[argc++] = "-O"; argv[argc++] = "ReleaseSafe";
    argv[argc++] = exe_opt.data; argv[argc++] = "--dep"; argv[argc++] = "m0";
    argv[argc++] = root_opt.data; argv[argc++] = mod_arg.data;
    TkJson *value = NULL;
    TkProcessResult compiled; memset(&compiled, 0, sizeof(compiled)); char cerr[256] = "";
    if (!tk_run_process(argv, argc, probe_dir, (const char *const *)env->names,
                        (const char *const *)env->values, env->count, 90000, &compiled, cerr, sizeof(cerr)) ||
        compiled.exit_code != 0 || compiled.timed_out) {
        char *tail = abi_tail(compiled.stderr_text.data ? compiled.stderr_text.data : "", 300);
        TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "cannot measure Zig layout for %s: %s", rec->name,
                                               compiled.timed_out ? "probe compile timed out" : (tail[0] ? tail : "probe compile failed"));
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", binding->file, d.data);
        tk_buf_free(&d); free(tail);
        if (compiled.stderr_text.data) tk_process_result_free(&compiled);
        goto done;
    }
    tk_process_result_free(&compiled);
    const char *run_argv[] = {zexe, NULL};
    TkProcessResult run; memset(&run, 0, sizeof(run)); char rerr[256] = "";
    if (tk_run_process(run_argv, 1, probe_dir, (const char *const *)env->names,
                       (const char *const *)env->values, env->count, 30000, &run, rerr, sizeof(rerr)) &&
        run.exit_code == 0 && !run.timed_out) {
        TkBuf clean; tk_buf_init(&clean);
        for (size_t i = 0; i < run.stdout_text.len; ++i) {
            char c = run.stdout_text.data[i];
            if (!isspace((unsigned char)c)) tk_buf_putc(&clean, c);
        }
        char jerr[256] = "";
        value = tk_json_parse(clean.data ? clean.data : "", clean.len, jerr, sizeof(jerr), 0);
        tk_buf_free(&clean);
        if (!value) {
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "cannot measure Zig layout for %s: probe output is not JSON", rec->name);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", binding->file, d.data); tk_buf_free(&d);
        }
        tk_process_result_free(&run);
    } else if (run.stdout_text.data || run.stderr_text.data) {
        tk_process_result_free(&run);
    }
done:
    tk_buf_free(&exe_opt); tk_buf_free(&root_opt); tk_buf_free(&mod_arg);
    free(abs_file);
    return value;
}
