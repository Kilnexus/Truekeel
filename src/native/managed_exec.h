#ifndef TRUEKEEL_NATIVE_MANAGED_EXEC_H
#define TRUEKEEL_NATIVE_MANAGED_EXEC_H

#include "cli_util.h"

int tk_managed_execute(const char *root, const char *zig, int run_tests,
                       const char *report_path, const char *json_out, const char *policy_path);
int tk_cmd_build_workspace(int argc, char **argv);
int tk_cmd_deliver_main(int argc, char **argv);

#endif
