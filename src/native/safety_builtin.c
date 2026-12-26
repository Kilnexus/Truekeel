#include "cli_util.h"

int tk_safety_builtin_scan(const char *root, int root_is_dir, int root_is_file,
                           unsigned long long max_lines, TkFindings *findings,
                           TkJson *checked) {
        if (!root_is_dir && !root_is_file) {
            tk_findings_addf(findings, TK_INCOMPLETE, "TK.ANALYSIS.SOURCE", root, -1, NULL,
                             "input root does not exist or is not a regular file/directory");
        } else {
            TkStringList files;
            tk_string_list_init(&files);
            char err[512] = "";
            int collected = 1;
            if (root_is_file) {
                collected = tk_string_list_add(&files, root);
                if (!collected) tk_set_error(err, sizeof(err), "allocation failed");
            } else {
                collected = tk_collect_budget_files(root, &files, err, sizeof(err));
            }
            if (!collected) {
                tk_findings_addf(findings, TK_INCOMPLETE, "TK.ANALYSIS.SOURCE", root, -1, NULL,
                                 "cannot enumerate builtin rule inputs: %s", err);
            } else if (!files.len) {
                tk_findings_addf(findings, TK_INCOMPLETE, "TK.ANALYSIS.SCOPE", root, -1, NULL,
                                 "builtin line-budget rule found no .c/.h/.zig input; zero checks is never a pass");
            } else {
                for (size_t i = 0; i < files.len; ++i) {
                    TkBuf content;
                    char read_err[512] = "";
                    char *label = tk_relative_label(root, files.items[i], root_is_dir);
                    if (!label) {
                        tk_findings_add(findings, TK_INCOMPLETE, "TK.ANALYSIS.SOURCE",
                                        root, -1, NULL, "allocation failed");
                        continue;
                    }
                    if (!tk_read_file(files.items[i], &content, 64U * 1024U * 1024U,
                                      read_err, sizeof(read_err))) {
                        tk_findings_addf(findings, TK_INCOMPLETE, "TK.ANALYSIS.SOURCE",
                                         label, -1, NULL, "cannot read input: %s", read_err);
                        TkJson *entry = tk_json_new_object(5);
                        if (entry) {
                            tk_json_object_set_z(entry, "file", label);
                            tk_json_object_set_z(entry, "status", "INCOMPLETE");
                            tk_json_object_set_z(entry, "gap", read_err);
                            if (!tk_json_array_push(checked, entry)) tk_json_free(entry);
                        }
                        free(label);
                        continue;
                    }
                    size_t lines = content.len && content.data[content.len - 1] != '\n';
                    for (size_t j = 0; j < content.len; ++j) lines += content.data[j] == '\n';
                    int exceeded = (unsigned long long)lines > max_lines;
                    TkJson *entry = tk_json_new_object(6);
                    if (!entry ||
                        !tk_json_object_set_z(entry, "file", label) ||
                        !tk_json_object_set_z(entry, "status", exceeded ? "VIOLATED" : "PASSED") ||
                        !tk_json_object_set_int(entry, "lines", (long long)lines) ||
                        !tk_json_object_set_int(entry, "bytes", (long long)content.len) ||
                        !tk_json_object_set_int(entry, "max_lines", (long long)max_lines) ||
                        !tk_json_array_push(checked, entry)) {
                        tk_json_free(entry);
                        tk_findings_add(findings, TK_INCOMPLETE, "TK.ANALYSIS.REPORT",
                                        label, -1, NULL, "cannot record checked file result");
                    }
                    if (exceeded) {
                        tk_findings_addf(findings, TK_VIOLATED, "TK.BUILTIN.LINE_BUDGET",
                                         label, -1, NULL,
                                         "%zu lines exceeds built-in limit %llu (this local rule checks line budget only)",
                                         lines, max_lines);
                    }
                    free(label);
                    tk_buf_free(&content);
                }
            }
            tk_string_list_free(&files);
        }
    return 1;
}
