#ifndef TRUEKEEL_NATIVE_WORKSPACE_H
#define TRUEKEEL_NATIVE_WORKSPACE_H

#include "tk_internal.h"

typedef struct TkSnapEntry {
    char *path;
    char sha[65];
    size_t bytes;
    size_t lines;
} TkSnapEntry;

typedef struct TkSnapshot {
    TkSnapEntry *items;
    size_t len;
    size_t cap;
    char id[65];
    int ok;
    char error[512];
} TkSnapshot;

const TkSnapEntry *tk_snapshot_find(const TkSnapshot *snap, const char *path);
int tk_snapshot_same(const TkSnapshot *left, const TkSnapshot *right);
int tk_snapshot_take(const char *root_abs, TkSnapshot *out);
void tk_snapshot_free(TkSnapshot *snap);

typedef struct TkToolInfo {
    char *zig_input;
    char *zig_exe;
    char *lib_dir;
    char *include_dir;
    char *windows_dir;
    char *version;
    char *executable_sha256;
    int ok;
    char error[512];
} TkToolInfo;

int tk_hash_file(const char *path, char out[65]);
void tk_tool_init(TkToolInfo *tool);
void tk_tool_free(TkToolInfo *tool);
int tk_tool_discover(const char *zig_override, TkToolInfo *tool);

typedef struct TkChildEnv {
    const char **names;
    const char **values;
    size_t count;
    char **owned;
    size_t owned_count;
} TkChildEnv;

void tk_child_env_init(TkChildEnv *env);
void tk_child_env_free(TkChildEnv *env);
int tk_make_zig_env(const char *local_cache, const char *global_cache, TkChildEnv *env);

typedef struct TkPolicy {
    int has_max_lines;
    size_t max_lines;
    int has_max_bytes;
    size_t max_bytes;
    char **forbid;
    size_t forbid_count;
} TkPolicy;

void tk_policy_init(TkPolicy *policy);
void tk_policy_free(TkPolicy *policy);
int tk_policy_effective(const TkJson *project_policy, const char *trusted_policy_path,
                        TkPolicy *effective, char *err, size_t errcap);

typedef struct TkTargetRef {
    char *name;
    char *compile_commands;
    char *zig;
    TkJson *modules;
    TkJson *compile_rows;
    char **links;
    size_t link_count;
} TkTargetRef;

typedef struct TkProviderRef {
    char *name;
    char *dir;
    char *abs;
} TkProviderRef;

typedef struct TkRoleRef {
    char *path;
    char *role;
} TkRoleRef;

typedef struct TkWorkspaceConfig {
    TkJson *manifest;
    TkTargetRef *targets;
    size_t target_count;
    TkProviderRef *providers;
    size_t provider_count;
    TkRoleRef *roles;
    size_t role_count;
    TkPolicy policy;
    char error[512];
} TkWorkspaceConfig;

void tk_workspace_config_init(TkWorkspaceConfig *config);
void tk_workspace_config_free(TkWorkspaceConfig *config);
int tk_workspace_config_load(const char *root_abs, const char *policy_path,
                             const TkSnapshot *snap, TkWorkspaceConfig *config);

typedef struct TkHeader {
    int depth;
    char *file;
    char sha[65];
    char *provider;
} TkHeader;

typedef struct TkCDecl {
    char *kind;
    char *name;
    char *type;
    char *file;
    long line;
    int is_definition;
    int is_static;
    int variadic;
} TkCDecl;

typedef struct TkCCall {
    char *caller;
    char *callee;
    char *file;
    long line;
} TkCCall;

typedef struct TkCUnit {
    char *key;
    char *target;
    char *file;
    char *file_abs;
    char **flags;
    size_t flag_count;
    TkHeader *headers;
    size_t header_count;
    TkCDecl *decls;
    size_t decl_count;
    TkCCall *calls;
    size_t call_count;
    TkJson *layout;
    int status;
    long error_line;
    char *error_path;
    char *detail;
} TkCUnit;

int tk_c_unit_analyze(const char *root_abs, const char *target, const TkJson *row,
                      const TkSnapshot *snap, const TkToolInfo *tool,
                      const TkChildEnv *env, TkCUnit *out);
void tk_c_unit_free(TkCUnit *unit);

typedef struct TkZigNode {
    int kind;
    char *name;
    char *signature;
    char *file;
    long line;
    unsigned flags;
} TkZigNode;

typedef struct TkZigImport {
    char *file;
    long line;
    char *module;
    char *provider;
} TkZigImport;

typedef struct TkZigUnit {
    char *key;
    char *target;
    char *root_rel;
    char *root_abs;
    char **files;
    size_t file_count;
    TkZigNode *nodes;
    size_t node_count;
    TkZigImport *imports;
    size_t import_count;
    int status;
    long error_line;
    char *error_path;
    char *detail;
} TkZigUnit;

int tk_zig_scan_bytes(TkZigUnit *out, const char *file, const TkBuf *bytes);
int tk_zig_unit_analyze(const char *root_abs, const char *target, const char *root_rel,
                        const TkJson *modules, const TkToolInfo *tool,
                        const TkChildEnv *env, TkZigUnit *out);
void tk_zig_unit_free(TkZigUnit *unit);

TkJson *tk_workspace_check(const char *root_arg, const char *policy_path,
                           const char *zig_override);
int tk_cmd_check(int argc, char **argv);

typedef struct TkSemanticResult {
    int duplicate_status;
    int public_status;
    int interface_status;
} TkSemanticResult;

void tk_workspace_semantic_rules(const TkWorkspaceConfig *config,
                                 const TkCUnit *cunits, size_t cunit_count,
                                 const TkZigUnit *zunits, size_t zunit_count,
                                 TkFindings *findings, TkSemanticResult *result);

#endif
