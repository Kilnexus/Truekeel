#include "cli_util.h"
#include "workspace.h"

static void tk_check_help(FILE *out) {
    fprintf(out,
            "Usage: truekeel check workspace --root <directory> [--policy <file>]\n"
            "                                [--report <file>] [--zig <zig-0.17.1-exe>]\n"
            "\n"
            "Read-only native C/Zig workspace analysis. It never compiles a product.\n"
            "Profiles col6forge/quirewise/all currently perform read-only native input audit and return INCOMPLETE; full legacy policy rules are not migrated.\n");
}

int tk_cmd_check_profile(int argc, char **argv);

int tk_cmd_check(int argc, char **argv) {
    if (argc < 1) {
        tk_check_help(stderr);
        return TK_INCOMPLETE;
    }
    if (!strcmp(argv[0], "--help") || !strcmp(argv[0], "-h")) {
        tk_check_help(stdout);
        return TK_PASSED;
    }
    if (!strcmp(argv[0], "col6forge") || !strcmp(argv[0], "quirewise") || !strcmp(argv[0], "all"))
        return tk_cmd_check_profile(argc, argv);
    if (strcmp(argv[0], "workspace")) {
        fprintf(stderr,
                "INCOMPLETE [TK.NOT_MIGRATED] check profile '%s' has no native implementation yet; refusing to forward to legacy Python\n",
                argv[0]);
        return TK_INCOMPLETE;
    }
    const char *root = NULL;
    const char *policy = NULL;
    const char *report_path = NULL;
    const char *zig_override = NULL;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) {
            root = argv[++i];
        } else if (!strcmp(argv[i], "--policy") && i + 1 < argc) {
            policy = argv[++i];
        } else if (!strcmp(argv[i], "--report") && i + 1 < argc) {
            report_path = argv[++i];
        } else if (!strcmp(argv[i], "--zig") && i + 1 < argc) {
            zig_override = argv[++i];
        } else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            tk_check_help(stdout);
            return TK_PASSED;
        } else {
            fprintf(stderr, "INCOMPLETE TK.CLI: invalid or incomplete check option '%s'\n", argv[i]);
            return TK_INCOMPLETE;
        }
    }
    if (!root || !*root) {
        fprintf(stderr, "INCOMPLETE TK.CLI: check workspace requires --root <directory>\n");
        return TK_INCOMPLETE;
    }
    int default_report = 0;
    if (!report_path) {
        report_path = ".tmp/native-report-workspace.json";
        default_report = 1;
    }
    TkJson *report = tk_workspace_check(root, policy, zig_override);
    if (!report) {
        fprintf(stderr, "INCOMPLETE TK.MEMORY: cannot construct workspace report\n");
        return TK_INCOMPLETE;
    }
    int status = tk_status_from_name(tk_json_get_str(report, "status", "INCOMPLETE"));
    if (status < 0) status = TK_INCOMPLETE;
    char write_err[512] = "";
    int published = tk_publish_report(report_path, report, default_report,
                                      write_err, sizeof(write_err));
    tk_json_free(report);
    if (!published) {
        fprintf(stderr, "INCOMPLETE TK.REPORT.WRITE: %s\n", write_err);
        return TK_INCOMPLETE;
    }
    printf("Workspace  %s  report=%s\n", tk_status_name(status), report_path);
    return status;
}
