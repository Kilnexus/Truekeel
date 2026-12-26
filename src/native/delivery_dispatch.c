#include "proj_internal.h"
#include "delivery_native_internal.h"

int tk_cmd_deliver_main(int argc, char **argv) {
    if (argc < 1) return pj_usage("deliver options: install|verify --root/--dir ... [--report FILE]");
    const char *cmd = argv[0], *root = NULL, *into = NULL, *dir = NULL, *dll_path = NULL, *zig = NULL, *report = NULL, *work_arg = NULL, *policy = NULL;
    int seen = 0, samples = 2;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) { if (seen & 1) return pj_usage("duplicate option"); seen |= 1; root = argv[++i]; }
        else if (!strcmp(argv[i], "--into") && i + 1 < argc) { if (seen & 2) return pj_usage("duplicate option"); seen |= 2; into = argv[++i]; }
        else if (!strcmp(argv[i], "--dir") && i + 1 < argc) { if (seen & 4) return pj_usage("duplicate option"); seen |= 4; dir = argv[++i]; }
        else if (!strcmp(argv[i], "--zig") && i + 1 < argc) { if (seen & 8) return pj_usage("duplicate option"); seen |= 8; zig = argv[++i]; }
        else if (!strcmp(argv[i], "--report") && i + 1 < argc) { if (seen & 16) return pj_usage("duplicate option"); seen |= 16; report = argv[++i]; }
        else if (!strcmp(argv[i], "--work") && i + 1 < argc) { if (seen & 32) return pj_usage("duplicate option"); seen |= 32; work_arg = argv[++i]; }
        else if (!strcmp(argv[i], "--dll") && i + 1 < argc) { if (seen & 64) return pj_usage("duplicate option"); seen |= 64; dll_path = argv[++i]; }
        else if (!strcmp(argv[i], "--samples") && i + 1 < argc) { if (seen & 128) return pj_usage("duplicate option"); seen |= 128; samples = atoi(argv[++i]); }
        else if (!strcmp(argv[i], "--policy") && i + 1 < argc) { if (seen & 256) return pj_usage("duplicate option"); seen |= 256; policy = argv[++i]; if (!*policy) return pj_usage("empty policy"); }
        else return pj_usage("deliver install --root DIR --into DIR [--policy FILE] [--report FILE] [--zig FILE] | deliver verify --dir DIR [--report FILE]");
    }
    if (!strcmp(cmd, "install")) {
        if (!root || !into) return pj_usage("deliver install requires --root and --into");
        return dl_install(argc, argv, root, into, zig, report, policy);
    }
    if (!strcmp(cmd, "verify")) {
        if (!dir) return pj_usage("deliver verify requires --dir");
        TkJson *m = NULL, *f = NULL; int st = TK_INCOMPLETE; dl_verify_tree(dir, &m, &f, &st);
        TkJson *out = tk_json_new_object(4); tk_json_object_set_z(out, "status", tk_status_name(st)); tk_json_object_set(out, "findings", f); tk_json_object_set_bool(out, "verified", st == TK_PASSED ? 1 : 0);
        if (m) tk_json_object_set(out, "manifest", tk_json_deep_copy(m));
        char err[256] = ""; if (report) tk_proj_write_json(report, out, err, sizeof(err));
        printf("Delivery verify  %s  %s\n", tk_status_name(st), dir); tk_json_free(out); if (m) tk_json_free(m); return st;
    }
    if (!strcmp(cmd, "consume")) {
        if (!dir || !work_arg) return pj_usage("deliver consume requires --dir and --work");
        return dl_consume_main(dir, work_arg, zig, report);
    }
    if (!strcmp(cmd, "benchmark")) {
        if (!root || !work_arg) return pj_usage("deliver benchmark requires --root and --work");
        return dl_benchmark_main(root, work_arg, samples, zig, report, policy);
    }
    if (!strcmp(cmd, "core-dll")) {
        if (!dll_path || !work_arg) return pj_usage("deliver core-dll requires --dll and --work");
        return dl_core_main(dll_path, work_arg, zig, report);
    }
    return pj_emit_failure("TK.DELIVERY.NOT_MIGRATED", "this deliver subcommand is not implemented in the bounded N08 native subset");
}
