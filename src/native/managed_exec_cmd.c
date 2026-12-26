#include "proj_internal.h"
#include "managed_exec.h"

static int mx_cmd_common(int argc, char **argv, int run_tests, const char *usage) {
    const char *root = NULL, *report = NULL, *json_out = NULL, *zig = NULL, *policy = NULL;
    int seen_root = 0, seen_report = 0, seen_json = 0, seen_zig = 0, seen_policy = 0;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) { if (seen_root++) return pj_usage(usage); root = argv[++i]; }
        else if ((!strcmp(argv[i], "--report") || !strcmp(argv[i], "--json")) && i + 1 < argc) {
            if (!strcmp(argv[i], "--json")) { if (seen_json++) return pj_usage(usage); json_out = argv[++i]; }
            else { if (seen_report++) return pj_usage(usage); report = argv[++i]; }
        } else if (!strcmp(argv[i], "--zig") && i + 1 < argc) { if (seen_zig++) return pj_usage(usage); zig = argv[++i]; }
        else if (!strcmp(argv[i], "--policy") && i + 1 < argc) { if (seen_policy++) return pj_usage(usage); policy = argv[++i]; if (!*policy) return pj_usage(usage); }
        else return pj_usage(usage);
    }
    if (!root || (report && json_out && strcmp(report, json_out))) return pj_usage(usage);
    return tk_managed_execute(root, zig, run_tests, report ? report : json_out, NULL, policy);
}

int tk_cmd_project_test(int argc, char **argv) {
    return mx_cmd_common(argc, argv, 1,
        "project test options: --root DIR [--policy FILE] [--report FILE | --json FILE] [--zig FILE]");
}

int tk_cmd_build_workspace(int argc, char **argv) {
    return mx_cmd_common(argc, argv, 0,
        "build workspace options: --root DIR [--policy FILE] [--report FILE | --json FILE] [--zig FILE]");
}
