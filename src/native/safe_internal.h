#ifndef TRUEKEEL_NATIVE_SAFE_INTERNAL_H
#define TRUEKEEL_NATIVE_SAFE_INTERNAL_H

#include "proj_internal.h"

enum {
    SAFE_ST_IDENT = 1, SAFE_ST_NUM, SAFE_ST_STRING, SAFE_ST_CHAR, SAFE_ST_PUNCT
};
typedef struct SafeTok { int kind; char *text; long line; } SafeTok;
typedef struct SafeTokens { SafeTok *items; size_t len; char *rel; const TkJson *layouts; } SafeTokens;
typedef struct SafeFunc {
    char *name;
    char *file;
    long line;
    size_t body_start, body_end;
    size_t lparen, rparen;
    int lang; /* 0=C, 1=Zig */
} SafeFunc;

enum {
    SAFE_V_UNKNOWN = 0, SAFE_V_INT, SAFE_V_PTR, SAFE_V_UNINIT
};
enum {
    SAFE_P_NONE = 0, SAFE_P_NULL, SAFE_P_RESOURCE, SAFE_P_UNINIT, SAFE_P_UNKNOWN, SAFE_P_STACK, SAFE_P_LITERAL
};
typedef struct SafeVal {
    int kind;
    int width;
    int is_unsigned;
    int range_known;
    int nonzero;
    long long lo, hi;
    int ptr_state;
    int res_id;
    int maybe_null;
    int view;
    int view_readonly;
    long long view_offset, view_len, view_base;
    int ptr_elem_bytes;
    int ptr_elem_align;
    int ptr_base_align;
    char ptr_type[64];
    char *stack_name;
    int pending_res_id;
    int param_origin; /* unknown pointer value that originated as a pointer parameter */
} SafeVal;
typedef struct SafeVar { char *name; char *type_name; SafeVal val; int param_input; } SafeVar;
typedef struct SafeRes {
    int id;
    int alive;
    int maybe_fail;
    int escaped;
    int param_index; /* >= 0 for a synthetic pointer parameter resource */
    int may_read;    /* pointee bytes were read through this generation */
    int may_write;   /* pointee bytes were written through this generation */
    int may_release; /* an explicit release/transfer/close effect was applied */
    int may_retain;  /* reference count was incremented */
    int symbolic_input;  /* caller-owned input sub-object / buffer */
    int symbolic_access; /* accesses are bounded by an explicit field-buffer premise */
    int has_read;    /* byte extent read through this generation is recorded */
    int has_write;   /* byte extent written through this generation is recorded */
    long long read_lo, read_hi;
    long long write_lo, write_hi;
    long long capacity;
    char *type_name;
    int elem_bytes;
    int elem_align;
    char *source_file;
    long line;
    char *owner_var;
    int refcount;
    int pending_transfer;
    int thread_pending;
    int callback_registered;
    int callback_active;
    int callback_saved;
    int callback_pending;
    int zeroed;
    int raw_bytes;
} SafeRes;
typedef struct SafeBorrow {
    int res_id;
    long long offset, length;
    int readonly;
} SafeBorrow;
typedef struct SafeStructField {
    char *name;
    char type[96];
    int is_ptr, width, is_unsigned;
    int is_array, array_len, elem_bytes;
    long long offset, bytes, align;
} SafeStructField;
typedef struct SafeStructDef {
    char *name;
    SafeStructField *fields;
    size_t field_count;
    long long size, align;
} SafeStructDef;
typedef struct SafeState {
    SafeVar *vars;
    size_t var_count;
    SafeRes *resources;
    size_t res_count;
    SafeBorrow *borrows;
    size_t borrow_count;
    int summary_bottom;
    int init_object, init_cursor, init_child, init_root;
} SafeState;

typedef struct SafeEffect {
    char *symbol, *kind;
    int arg;
    int has_arg;
    char *resource_type, *type_name;
    int elem_bytes, elem_align;
    int may_fail, allow_null;
    int len_mode; /* 0 absent, 1 const, 2 arg */
    long long len_const;
    int len_arg;
    char *len_unit;
    int offset_mode; /* 0 absent, 1 const, 2 arg */
    long long offset_const;
    int offset_arg;
    char *borrow_mode;
    int has_cond_result_eq;
    int cond_result_eq;
    int invalid;
} SafeEffect;
typedef struct SafeEffectTable { SafeEffect *items; size_t len; } SafeEffectTable;
typedef struct SafeCtx SafeCtx;

typedef struct SafeSource {
    char *target;
    char *abs;
    char *rel;
    int lang;
    int unavailable;
    char *expanded;
    TkJson *layouts;
} SafeSource;
typedef struct SafeSources { SafeSource *items; size_t len; } SafeSources;
TkJson *safe_clang_layouts(char *dump);
void safe_load_layouts(SafeCtx *ctx, const TkJson *layouts);
void safe_frontend_evidence(const TkJson *scope, const char *snapshot, TkJson *checked);
void safe_frontend_collect(const char *root, SafeSources *sources, TkFindings *findings, TkJson *scope);
int safe_source_content(const char *abs, const char *expanded, TkBuf *out, char *err, size_t cap);
int safe_zig_build(const char *root, SafeSources *sources, TkFindings *findings, TkJson *scope);
int safe_source_add(const char *root, const char *target, const char *path,
                    int lang, SafeSources *out, TkFindings *findings, int must_exist);
void safe_load_compile_sources(const char *root, const char *target, const char *rel,
                               SafeSources *out, TkFindings *findings);
void safe_add_zig_source(const char *root, const char *target, const char *path,
                         SafeSources *out, TkFindings *findings);

typedef struct SafeFuncSummary {
    TkJson *json;
    int prop_status[4]; /* 0 memory, 1 type, 2 numeric, 3 lifetime */
    int has_gap;
} SafeFuncSummary;

void safe_field_plan(const SafeTokens *t, const SafeFunc *fn, TkJson *summary,
                     const TkJson *previous, const TkJson *providers);
int safe_field_apply(SafeCtx *ctx, SafeState *state, const TkJson *summary,
                     const SafeVal *args, size_t argc, long line, SafeVal *result);
int safe_materialize_resource(SafeCtx *ctx, SafeState *state, const TkJson *desc, long line, int *id_out);
void safe_provider_visibility(TkJson *provider, const TkJson *targets, const SafeSource *src,
                              const SafeTokens *tokens, const SafeFunc *fn);
int safe_provider_visible(const SafeCtx *ctx, const TkJson *provider);

/* safe_lex.c */
int safe_tokenize(const char *text, size_t len, SafeTokens *out);
void safe_tokens_free(SafeTokens *tokens);
int safe_extract_functions(const SafeTokens *tokens, int lang, SafeFunc **out, size_t *count);
void safe_functions_free(SafeFunc *funcs, size_t count);
int safe_tok_is(const SafeTok *tokens, size_t len, size_t i, const char *text);
size_t safe_match_delim(const SafeTokens *t, size_t open, size_t end);
int safe_type_from_text(const char *type, int lang, char *canon, size_t canon_cap,
                        int *is_ptr, int *width, int *is_unsigned);

/* safe_contract.c */
void safe_effect_table_init(SafeEffectTable *table);
void safe_effect_table_free(SafeEffectTable *table);
int safe_load_contracts(const char *root, const TkJson *config, SafeEffectTable *table,
                        TkFindings *findings);

/* safe_state.c */
int safe_state_clone(const SafeState *src, SafeState *dst);
void safe_state_free(SafeState *state);
int safe_var_find(const SafeState *state, const char *name);
int safe_state_add_var(SafeState *state, const char *name, const char *type_name, SafeVal val);
SafeVal safe_val_unknown(void);
SafeVal safe_val_int(long long lo, long long hi, int width, int is_unsigned, int range_known);
SafeVal safe_val_null(void);
SafeVal safe_val_uninit(void);
int safe_val_truth(const SafeVal *v); /* 1 true, 0 false, -1 unknown */
int safe_state_merge(const SafeState *a, const SafeState *b, SafeState *out);
int safe_res_find(SafeState *state, int id);
const SafeRes *safe_res_find_const(const SafeState *state, int id);
int safe_add_resource(SafeState *state, const SafeRes *res, int *id_out);
int safe_type_info(const char *canon, int lang, int *width, int *is_unsigned);
int safe_val_to_type(const char *type_name, int lang, SafeVal *v);
int safe_parse_number(const char *s, long long *out, int *width, int *is_unsigned);
SafeVal safe_convert_num(SafeCtx *ctx, SafeVal v, int width, int is_unsigned,
                         int explicit_cast, long line, const char *what);

/* safe_eval.c */
struct SafeCtx {
    const char *root;
    const char *target;
    const char *file;
    const char *function;
    int lang;
    const SafeTokens *tokens;
    const SafeEffectTable *effects;
    TkFindings *findings;
    int prop_status[4];
    int has_gap;
    long long steps;
    long long budget;
    int states_explored;
    int approximations;
    double start_ms;
    int block_depth;
    size_t guard_start, guard_end;
    struct { size_t start, end; } defers[8];
    int defer_count;
    TkJson *phase_conditions;
    TkJson *exit_effects;
    TkJson *unknowns;
    const TkJson *providers;
    TkJson *call_edges;
    int summary_mode;
    const TkJson *summaries;
    const TkJson *fn_summaries;
    TkJson *summary_exits;
    TkJson *summary_params;
    TkJson *pointer_preconditions;
    int summary_bottom_call;
    int return_is_pointer;
    SafeStructDef *structs;
    size_t struct_count;
    int structs_loaded;
};
int safe_eval_expr(SafeCtx *ctx, SafeState *state, size_t *idx, size_t end, SafeVal *out);
int safe_walk_statement(SafeCtx *ctx, SafeState *state, size_t *idx, size_t end, int *flow);
int safe_access(SafeCtx *ctx, SafeState *state, const SafeVal *ptr, const SafeVal *index,
                int is_write, int line, const char *what);
void safe_mark_pointer_escape(SafeCtx *ctx, SafeState *state, const SafeVal *v);
void safe_res_note_read(SafeRes *res, long long lo, long long hi);
void safe_res_note_write(SafeRes *res, long long lo, long long hi);
void safe_note_param_read(SafeCtx *ctx, const SafeVal *ptr, long long lo, long long hi, long line);
void safe_note_param_write(SafeCtx *ctx, const SafeVal *ptr, long long lo, long long hi, long line);
int safe_param_released(const SafeCtx *ctx, const char *name);
void safe_gap(SafeCtx *ctx, const char *rule, long line, const char *detail);
void safe_violation(SafeCtx *ctx, int prop, const char *rule, long line, const char *detail);
int safe_function_prop_from_rule(const char *rule);
int safe_analyze_function(const char *root, const char *target, const SafeTokens *tokens,
                          const SafeFunc *fn, const SafeEffectTable *effects,
                          const TkJson *providers, const TkJson *summaries,
                          const TkJson *fn_summaries, long long budget,
                          TkFindings *findings, TkJson **summary_out);
void safe_summary_exit(SafeCtx *ctx, SafeState *state, const SafeVal *rv, long line);
void safe_struct_free(SafeCtx *ctx);
SafeStructDef *safe_struct_find(SafeCtx *ctx, const char *type_name);
int safe_struct_decl(SafeCtx *ctx, SafeState *state, const char *vname, const char *type_name,
                     int zero_init, long line);
int safe_struct_member(SafeCtx *ctx, SafeState *state, const char *base, const char *field,
                       SafeVal *out);
int safe_struct_pointer_field(SafeCtx *ctx, SafeState *state, const SafeVal *ptr, const char *field,
                              long line, int is_write, SafeVal *out, char *var_path, size_t path_cap);
int safe_struct_is_aggregate(SafeCtx *ctx, const char *type_name);
int safe_array_index_read(SafeCtx *ctx, SafeState *state, const SafeVal *base, const SafeVal *index,
                          long line, SafeVal *out);
int safe_array_index_write(SafeCtx *ctx, SafeState *state, const SafeVal *base, const SafeVal *index,
                           SafeVal rhs, long line);
int safe_sizeof_var(SafeCtx *ctx, SafeState *state, const char *name, long long *bytes);
int safe_array_meta(const char *type_name, char *elem_type, size_t cap, int *len);
long long safe_view_back_elems(const SafeVal *ptr);
int safe_sizeof_member(SafeCtx *ctx, SafeState *state, const char *base, const char *field, long long *bytes);
int safe_sizeof_array_elem(SafeCtx *ctx, SafeState *state, const char *name, long long *bytes);
int safe_sizeof_member_elem(SafeCtx *ctx, SafeState *state, const char *base, const char *field, long long *bytes);
int safe_sizeof_deref(SafeCtx *ctx, SafeState *state, const char *name, int stars, long long *bytes);
int safe_summary_analyze(const char *root, const char *target, const SafeTokens *tokens,
                         const SafeFunc *fn, const SafeEffectTable *effects,
                         const TkJson *providers, const TkJson *summaries,
                         const TkJson *previous, long long budget, TkJson **exits_out);
int safe_solve_recursion(const char *root, const TkJson *source_list, const TkJson *providers,
                         const SafeEffectTable *effects, long long budget, int max_rounds,
                         TkFindings *findings, TkJson **summaries_out, TkJson **report_out);
int safe_preprocess(const char *root, const char *rel, const char *text, size_t len, TkBuf *out);
TkJson *safe_build_fn_summaries(const char *root, const TkJson *source_list, const TkJson *providers,
                                const SafeEffectTable *effects, const TkJson *rec_summaries, long long budget);
void safe_eval_retain_ext(SafeCtx *ctx, SafeState *state, const SafeEffect *e,
                          const SafeVal *args, size_t argc, long line, SafeVal *result);
int safe_eval_extra_call(SafeCtx *ctx, SafeState *state, const char *name, const char *fmt,
                         const SafeVal *args, size_t argc, long line, SafeVal *result);
void safe_eval_close_ext(SafeCtx *ctx, SafeState *state, const SafeEffect *e,
                         const SafeVal *args, size_t argc, long line, SafeVal *result);
void safe_eval_callback_ext(SafeCtx *ctx, SafeState *state, const SafeEffect *e,
                            const SafeVal *args, size_t argc, long line, SafeVal *result);
void safe_eval_thread_ext(SafeCtx *ctx, SafeState *state, const SafeEffect *e,
                          const SafeVal *args, size_t argc, long line, SafeVal *result);

/* safe_scope.c */
int safe_run_analysis(const char *root, TkFindings *findings, TkJson *checked,
                      TkJson **functions_out, TkJson **scope_out, TkJson **summary_out,
                      TkJson **contracts_out);
void safe_append_protocol_support(TkJson *summary_out);
void safe_scope_finish(TkJson *summary_out, TkJson *functions, TkJson *providers, TkJson *rec_report);
int safe_condition_refine(SafeCtx *ctx, SafeState *state, size_t start, size_t end, int branch_true);
int safe_condition_refine_call_transfer(SafeCtx *ctx, SafeState *state, size_t start,
                                       size_t end, int branch_true);

#endif
