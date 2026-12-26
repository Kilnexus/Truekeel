#include "native/cli_util.h"
#include "native/workspace.h"
#include "native/proj_internal.h"
#include "native/abi_internal.h"
#include "native/managed_exec.h"

static void print_help(FILE *out, const char *program) {
    fprintf(out,
            "Truekeel native engineering checker\n"
            "\n"
            "Usage:\n"
            "  %s --help\n"
            "  %s --version\n"
            "  %s check workspace --root <directory> [--policy <file>] [--report <file>] [--zig <zig-exe>]\n"
            "  %s safety --root <directory> [--report <file>]\n"
            "  %s safety --root <directory-or-file> --rule line-budget --max-lines <n> [--report <file>]\n"
            "  %s project create --root <directory> --template c|zig|mixed [--json <file>]\n"
            "  %s project plan --root <directory> [--lock <file>] [--json <file>]\n"
            "  %s project check --root <directory> [--policy <file>] [--report <file>] [--json <file>]\n"
            "  %s project lock --root <directory> [--output <file>] [--update] [--json <file>]\n"
            "  %s project restore --lock <file> --into <empty-directory> [--json <file>]\n"
            "  %s project test --root <directory> [--report <file>]\n"
            "  %s build workspace --root <directory> [--report <file>] [--zig <zig-exe>]\n"
            "  %s abi --root <directory> [--contract <file>]... [--previous <report>] [--report <file>]\n"
            "\n"
            "Exit codes: 0 PASSED, 1 VIOLATED, 2 INCOMPLETE or usage error.\n"
            "No command forwards to the legacy Python implementation.\n",
            program, program, program, program, program, program, program, program, program,
            program, program, program, program);
}

int main(int argc, char **argv) {
    const char *program = argc > 0 && argv[0] && *argv[0] ? argv[0] : "truekeel.exe";
    if (argc < 2) {
        print_help(stderr, program);
        return TK_INCOMPLETE;
    }
    const char *command = argv[1];
    if (!strcmp(command, "--help") || !strcmp(command, "-h") || !strcmp(command, "help")) {
        print_help(stdout, program);
        return TK_PASSED;
    }
    if (!strcmp(command, "--version") || !strcmp(command, "version")) {
        printf("truekeel-native %s\n", TK_NATIVE_VERSION);
        return TK_PASSED;
    }
    if (!strcmp(command, "safety")) return tk_cmd_safety(argc - 2, argv + 2);
    if (!strcmp(command, "check")) return tk_cmd_check(argc - 2, argv + 2);
    if (!strcmp(command, "project")) return tk_cmd_project(argc - 2, argv + 2);
    if (!strcmp(command, "abi")) return tk_proj_abi_main(argc - 2, argv + 2);
    if (!strcmp(command, "build")) {
        if (argc >= 3 && !strcmp(argv[2], "workspace")) return tk_cmd_build_workspace(argc - 3, argv + 3);
        fprintf(stderr, "INCOMPLETE [TK.NOT_MIGRATED] build subcommand has no native implementation; refusing to forward to legacy Python\n");
        return TK_INCOMPLETE;
    }
    if (!strcmp(command, "deliver")) return tk_cmd_deliver_main(argc - 2, argv + 2);
    fprintf(stderr, "INCOMPLETE TK.CLI: invalid option or command '%s'\n", command);
    print_help(stderr, program);
    return TK_INCOMPLETE;
}
