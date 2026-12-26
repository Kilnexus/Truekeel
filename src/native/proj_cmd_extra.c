#include "proj_internal.h"
#include "managed_exec.h"

int tk_cmd_project_restore(int argc, char **argv) {
    const char *lock_path = NULL, *into = NULL, *json_out = NULL;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--lock") && i + 1 < argc) lock_path = argv[++i];
        else if (!strcmp(argv[i], "--into") && i + 1 < argc) into = argv[++i];
        else if (!strcmp(argv[i], "--json") && i + 1 < argc) json_out = argv[++i];
        else return pj_usage("project restore options: --lock FILE --into EMPTY_DIR [--json FILE]");
    }
    if (!lock_path || !into) return pj_usage("project restore requires --lock and --into");
    const char *rule = NULL;
    char err[512] = "";
    TkJson *report = NULL;
    int ok = tk_proj_restore(lock_path, into, &report, &rule, err, sizeof(err));
    if (!ok) { tk_json_free(report); return pj_emit_failure(rule, err); }
    if (json_out && !pj_write_json_option(json_out, report)) { tk_json_free(report); return TK_INCOMPLETE; }
    printf("Restored  %s  files=%zu  lock_sha256=%s\n",
           tk_json_get_str(report, "project_root", ""),
           (size_t)tk_json_get(report, "files")->as.array.len,
           tk_json_get_str(report, "lock_sha256", ""));
    tk_json_free(report);
    return TK_PASSED;
}
