#include "abi_internal.h"

void abi_collect_c_records(const char *root, const TkJson *config, const char *zig,
                          const TkChildEnv *env, AbiRecord **records, size_t *record_count,
                          TkFindings *findings) {
    const TkJson *targets = tk_json_get(config, "targets");
    TkToolInfo tool;
    tk_tool_init(&tool);
    int tool_ok = tk_tool_discover(zig, &tool);
    for (size_t ti = 0; targets && targets->kind == TK_JSON_OBJECT && ti < targets->as.object.len; ++ti) {
        const TkJson *target = targets->as.object.members[ti].value;
        const char *rel = tk_json_get_str(target, "compile_commands", NULL);
        if (!rel) continue;
        char *cc_path = tk_path_join(root, rel);
        char err[256] = "";
        TkJson *rows = tk_proj_read_json(cc_path, err, sizeof(err));
        free(cc_path);
        if (!rows || rows->kind != TK_JSON_ARRAY) { tk_json_free(rows); continue; }
        for (size_t ri = 0; ri < rows->as.array.len; ++ri) {
            const TkJson *row = rows->as.array.items[ri];
            const char *dir_rel = tk_json_get_str(row, "directory", ".");
            char *cwd = tk_path_is_clean_relative(dir_rel) ? tk_path_join(root, dir_rel)
                        : (dir_rel && dir_rel[0] && !strcmp(dir_rel, ".") ? tk_strdup(root) : tk_proj_full_path(dir_rel));
            if (!cwd) cwd = tk_strdup(root);
            const TkJson *args = tk_json_get(row, "arguments");
            const char *argv[512];
            size_t argc = 0;
            argv[argc++] = zig; argv[argc++] = "clang"; argv[argc++] = "-target";
            argv[argc++] = "x86_64-windows-gnu";
            if (tool_ok) {
                argv[argc++] = "-isystem"; argv[argc++] = tool.include_dir;
                argv[argc++] = "-isystem"; argv[argc++] = tool.windows_dir;
            }
            argv[argc++] = "-fsyntax-only";
            argv[argc++] = "-Xclang"; argv[argc++] = "-ast-dump=json";
            for (size_t ai = 2; args && args->kind == TK_JSON_ARRAY && ai < args->as.array.len && argc + 2 < 512; ++ai) {
                if (args->as.array.items[ai]->kind != TK_JSON_STRING) continue;
                const char *arg = args->as.array.items[ai]->as.string.data;
                if (!strcmp(arg, "-c")) continue;
                argv[argc++] = arg;
            }
            TkProcessResult proc; char perr[256] = "";
            if (tk_run_process(argv, argc, cwd, (const char *const *)env->names,
                               (const char *const *)env->values, env->count, 60000, &proc, perr, sizeof(perr)) &&
                proc.exit_code == 0 && !proc.timed_out) {
                char jerr[256] = "";
                TkJson *ast = tk_json_parse(proc.stdout_text.data ? proc.stdout_text.data : "",
                                            proc.stdout_text.len, jerr, sizeof(jerr), 0);
                if (ast) {
                    abi_ast_records(ast, records, record_count, findings);
                    tk_json_free(ast);
                }
                tk_process_result_free(&proc);
            } else if (proc.stdout_text.data || proc.stderr_text.data) {
                tk_process_result_free(&proc);
            }
            free(cwd);
        }
        tk_json_free(rows);
    }
    tk_tool_free(&tool);
}
