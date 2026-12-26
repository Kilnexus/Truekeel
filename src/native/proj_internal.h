#ifndef TRUEKEEL_NATIVE_PROJ_INTERNAL_H
#define TRUEKEEL_NATIVE_PROJ_INTERNAL_H

#include "workspace.h"

typedef struct PjPkg {
    char *name;
    char *version;
    char *path;
    char *content;
    TkJson *manifest;
    TkSnapshot snap;
} PjPkg;

int pj_load_package(const char *root, const TkJson *decl, PjPkg *pkg, TkFindings *findings);
void pj_pkg_free(PjPkg *pkg);

typedef struct ProjBlob {
    char *path;
    unsigned char *data;
    size_t len;
} ProjBlob;

typedef struct ProjBlobList {
    ProjBlob *items;
    size_t len;
    size_t cap;
} ProjBlobList;

void tk_proj_blobs_free(ProjBlobList *list);
char *tk_proj_b64_encode(const unsigned char *data, size_t len);
unsigned char *tk_proj_b64_decode(const char *text, size_t len, size_t *out_len);

int tk_proj_finding(TkFindings *list, int status, const char *rule,
                    const char *path, const char *detail);
char *tk_proj_full_path(const char *path);
char *tk_proj_clean_relative(const char *value);
int tk_proj_remove_tree(const char *path);
TkJson *tk_json_deep_copy(const TkJson *value);
TkJson *tk_proj_read_json(const char *path, char *err, size_t errcap);
int tk_proj_write_json(const char *path, const TkJson *value, char *err, size_t errcap);
TkJson *tk_proj_snapshot_records(const TkSnapshot *snap, int packed, const char *root_abs);
int tk_proj_package_identity(const char *name, const char *version, const TkSnapshot *snap,
                             char out_hex[65], TkJson **records_out);
int tk_proj_unpack_records(const TkJson *records, const char *label,
                           ProjBlobList *out, const char **rule, char *err, size_t errcap);

TkJson *tk_proj_settings(const TkJson *config, const char **rule, char *err, size_t errcap);
TkJson *tk_proj_discover_tests(const TkJson *config, TkFindings *findings);
TkJson *tk_proj_evaluate(const char *root_abs, const TkJson *config);
TkJson *tk_proj_build_lock(const char *root_abs, const TkJson *config, const char *lock_path,
                           TkJson **evaluation_out);
int tk_proj_validate_lock(const TkJson *lock, const unsigned char **lock_bytes, size_t *lock_len,
                          ProjBlobList *project_files, ProjBlobList *dependencies,
                          TkJson **graph_out, TkJson **tests_out, const char **rule,
                          char *err, size_t errcap);
TkJson *tk_proj_lock_diff(const TkJson *old_lock, const TkJson *evaluation,
                          const TkJson *current_lock);
int tk_proj_restore(const char *lock_path, const char *into, TkJson **report,
                    const char **rule, char *err, size_t errcap);
TkJson *tk_proj_create_template(const char *root, const char *template_name,
                                const char **rule, char *err, size_t errcap);
TkJson *tk_proj_header_diagnostics(const char *root_abs, const TkJson *config,
                                   const TkJson *eval, const TkJson *static_report);
int pj_usage(const char *detail);
int pj_emit_failure(const char *rule, const char *detail);
int pj_write_json_option(const char *path, const TkJson *value);
TkJson *pj_load_config(const char *root_abs, char *err, size_t errcap);
int pj_status_from_text(const char *name);
int tk_cmd_project_restore(int argc, char **argv);
int tk_cmd_project_test(int argc, char **argv);
int tk_cmd_project(int argc, char **argv);
void tk_proj_target_graph(const char *root_abs, const TkJson *config, const TkJson *packages,
                          TkJson *nodes, TkJson *edges, TkFindings *findings, TkJson *targets_out);
void tk_proj_generators(const char *root_abs, const TkJson *config, TkJson *nodes, TkJson *edges,
                        TkFindings *findings);

#endif
