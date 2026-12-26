#ifndef TRUEKEEL_NATIVE_ABI_INTERNAL_H
#define TRUEKEEL_NATIVE_ABI_INTERNAL_H

#include "proj_internal.h"

typedef struct AbiSig {
    char *result;
    char **params;
    size_t count;
    int variadic;
    char error[160];
} AbiSig;

typedef struct AbiField { char *name; char *type; int bitfield; } AbiField;
typedef struct AbiRecord {
    char *name, *tag, *header;
    long line;
    AbiField *fields; size_t field_count;
    int has_bitfield;
    TkJson *measured;
} AbiRecord;
typedef struct AbiBinding {
    char *name, *file, *target, *label;
    long line;
    TkJson *measured;
} AbiBinding;

char *abi_trim_dup(const char *start, const char *end);
char *abi_trim(const char *text);
int abi_split_top(const char *inside, size_t len, char ***out, size_t *count);
const char *abi_find_fn_keyword(const char *sig);
char *abi_tail(const char *text, size_t max);
int abi_field_type_canon(const char *ctype, char *out, size_t cap);
void abi_collect_c_records(const char *root, const TkJson *config, const char *zig,
                           const TkChildEnv *env, AbiRecord **records, size_t *record_count,
                           TkFindings *findings);
int abi_contract_validate(const TkJson *raw, const char *path, char *err, size_t cap);
TkJson *abi_collect_pairs(const char *root, const TkJson *config, const TkJson *ws,
                          const TkJson *layouts, TkFindings *findings);
int abi_binding_index(AbiBinding *b, size_t n, const char *name, const char *file);
void abi_ast_records(const TkJson *node, AbiRecord **out, size_t *count, TkFindings *f);
TkJson *abi_zig_probe(const char *root, const char *zig, const char *probe_dir,
                      const AbiRecord *rec, AbiBinding *binding, const TkChildEnv *env,
                      TkFindings *findings);
void abi_sig_free(AbiSig *sig);
int abi_parse_c_sig(const char *type, int decl_variadic, AbiSig *out);
int abi_parse_zig_sig(const char *signature, AbiSig *out);
int abi_compare_signature(const AbiSig *c, const AbiSig *z, const TkJson *layouts,
                          TkBuf *detail);
const char *abi_lookup_layout_status(const TkJson *layouts, const char *name);

int tk_proj_abi_layouts(const char *root_abs, const TkJson *config,
                        const TkJson *workspace_report, const char *zig_exe,
                        TkJson **layouts_out, TkFindings *findings);
int tk_proj_abi_contracts(const char *root_abs, const TkJson *config, const TkJson *pairs,
                          const char *target, char **paths, size_t path_count,
                          const TkJson *previous, TkFindings *findings, int *contract_status,
                          TkJson **contracts_out, TkJson **loaded_out, int *requested);
int tk_proj_abi_main(int argc, char **argv);

#endif
