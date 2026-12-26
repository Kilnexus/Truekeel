#ifndef TRUEKEEL_NATIVE_SAFE_EXPR_INTERNAL_H
#define TRUEKEEL_NATIVE_SAFE_EXPR_INTERNAL_H

#include "safe_internal.h"

typedef struct ExprP { SafeCtx *ctx; SafeState *state; size_t idx; size_t end; } ExprP;

void safe_skip_expr(ExprP *p);
int safe_is_type_word(const char *s);
int safe_c_cast(ExprP *p, SafeVal *out);
SafeVal safe_eval_call(ExprP *p, const char *name, long line);
SafeVal safe_eval_expr_prec(ExprP *p, int min_prec);
SafeVal safe_eval_primary(ExprP *p);
SafeVal safe_eval_sizeof_primary(ExprP *p, long line);
int safe_eval_update_ext(ExprP *p, SafeVal *out);
SafeVal safe_eval_members_ext(ExprP *p, SafeVal v);
SafeVal safe_bool_val(int known, int value);
SafeVal safe_binary_num(SafeCtx *ctx, const char *op, long line, SafeVal a, SafeVal b);
void safe_record_call_edge(SafeCtx *ctx, const char *name, long line, int has_contract);
void safe_apply_recursion_summary(SafeCtx *ctx, SafeState *state, const char *name,
                                  SafeVal *args, size_t argc, SafeVal *result,
                                  int *handled, long line);

#endif

int safe_ternary_tail(SafeCtx *ctx, SafeState *state, ExprP *p, SafeVal *v);
