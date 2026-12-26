#ifndef TRUEKEEL_NATIVE_WORKSPACE_RUN_H
#define TRUEKEEL_NATIVE_WORKSPACE_RUN_H

#include "workspace.h"

#define WS_PRODUCER "truekeel-native/" TK_NATIVE_VERSION

typedef struct WsEvidence {
    char *key;
    struct tk_evidence plan;
    struct tk_evidence observed;
} WsEvidence;

typedef struct TkWs {
    char *root_arg;
    char *root_abs;
    TkSnapshot initial;
    TkSnapshot final;
    TkWorkspaceConfig config;
    TkToolInfo tool;
    TkChildEnv env;
    int env_ready;
    TkFindings findings;
    WsEvidence *evidence;
    size_t evidence_count;
    size_t evidence_cap;
    TkCUnit *cunits;
    size_t cunit_count;
    TkZigUnit *zunits;
    size_t zunit_count;
    char run_id[33];
    char started[40];
    int evidence_error;
} TkWs;

void tk_ws_debug(const char *message);
int tk_ws_ev_add(TkWs *ws, const char *object, const char *rule,
                 const char *target, const char *config, int observed_status);
int tk_ws_add_finding(TkFindings *findings, int status, const char *rule,
                      const char *path, long line, const char *target,
                      const char *detail);
int tk_ws_size_and_link_rules(TkWs *ws, char ***reached_out, size_t *reached_count);
int tk_ws_final_check(TkWs *ws);
int tk_ws_finish(TkWs *ws, TkJson **out);

#endif
