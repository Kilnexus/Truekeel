#ifndef TRUEKEEL_NATIVE_MANAGED_EXEC_INTERNAL_H
#define TRUEKEEL_NATIVE_MANAGED_EXEC_INTERNAL_H
#include "proj_internal.h"
#include "managed_exec.h"
typedef struct MExec {
    const char *root, *zig, *mode;
    char run_id[33], started[40], out_dir[1200], snapshot_before[65], snapshot_after[65];
    char plan_id[65], zig_sha[65], zig_sha_end[65];
    TkJson *processes, *artifacts, *findings, *targets, *results, *expected_ids, *observed_ids;
    int overall, compile_calls, link_calls, assertion_calls;
    int revoked;
    int execution_failed;
    TkJson *gate;
} MExec;
char *mx_join(const char *a, const char *b);
void mx_finding(MExec *m, int status, const char *rule, const char *path, const char *detail);
int mx_digest_file(const char *path, char hex[65]);
int mx_snapshot(const char *root, const TkJson *config, char hex[65], long long *count);
void mx_plan_id(MExec *m, const char *test_plan);
void mx_argv_add(char **argv, size_t *argc, const char *s);
void mx_argv_free(char **argv, size_t argc);
int mx_run(MExec *m, const char *stage, const char *key, char **argv, size_t argc, int timeout_ms, TkProcessResult *res);
TkJson *mx_artifact(MExec *m, const char *role, const char *target, const char *path);
TkJson *mx_find_artifact(const MExec *m, const char *role, const char *target);
int mx_build_order(const TkJson *config, char names[][128], int *n);
int mx_build_target(MExec *m, const TkJson *config, const char *name, int *abort);
void mx_run_tests(MExec *m, const TkJson *eval, int *abort);
int mx_gate_run(const char *root, const TkJson *config, const TkJson *eval,
                const char *policy_path, const char *zig, TkJson **findings_out,
                TkJson **details_out);
#endif
