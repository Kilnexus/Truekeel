#ifndef TRUEKEEL_NATIVE_SAFE_WALK_INTERNAL_H
#define TRUEKEEL_NATIVE_SAFE_WALK_INTERNAL_H

#include "safe_internal.h"

int safe_is_type_start(const char *s);
size_t safe_stmt_end(const SafeTokens *t, size_t i, size_t end);
size_t safe_skip_statement(const SafeTokens *t, size_t i, size_t end);
void safe_gap_local(SafeCtx *ctx, const char *rule, long line, const char *detail);
void safe_struct_initializer(SafeCtx *ctx, SafeState *state, const char *base,
                             const char *type, size_t begin, size_t end);
int safe_parse_decl_c(SafeCtx *ctx, SafeState *state, size_t *idx, size_t end, int *flow);
int safe_parse_decl_zig(SafeCtx *ctx, SafeState *state, size_t *idx, size_t end, int *flow);
int safe_assign_var(SafeCtx *ctx, SafeState *state, const char *name, SafeVal rhs, long line,
                    const char *what);
void safe_finish_path(SafeCtx *ctx, SafeState *state, long line);
void safe_walk_block(SafeCtx *ctx, SafeState *state, size_t start, size_t end, int *flow);
int safe_find_assign(const SafeTokens *t, size_t start, size_t semi);
int safe_walk_try_scalar_assign(SafeCtx *ctx, SafeState *state, size_t i, size_t eq,
                                size_t semi, size_t *idx_out);
int safe_walk_try_special_assign(SafeCtx *ctx, SafeState *state, size_t i, size_t eq,
                                 size_t semi, size_t *idx_out);

#endif
