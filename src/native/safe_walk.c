#include "safe_walk_internal.h"

#include "safe_internal.h"

int safe_is_type_start(const char *s) {
    static const char *types[] = {"void","char","short","int","long","signed","unsigned","float","double",
        "bool","_Bool","const","volatile","static","struct","int8_t","uint8_t","int16_t","uint16_t",
        "int32_t","uint32_t","int64_t","uint64_t","size_t","ssize_t","TkBuf","TkQueue","TkCallback",
        "i8","u8","i16","u16","i32","u32","i64","u64","usize","isize","c_int","c_uint"};
    for (size_t i = 0; i < sizeof(types)/sizeof(types[0]); ++i) if (!strcmp(s, types[i])) return 1;
    return 0;
}

size_t safe_stmt_end(const SafeTokens *t, size_t i, size_t end) {
    int par = 0, sq = 0, br = 0;
    while (i < end) {
        const char *s = t->items[i].text;
        int p = t->items[i].kind == SAFE_ST_PUNCT;
        if (p && !strcmp(s, "(")) ++par;
        else if (p && !strcmp(s, ")")) { if (par) --par; }
        else if (p && !strcmp(s, "[")) ++sq;
        else if (p && !strcmp(s, "]")) { if (sq) --sq; }
        else if (p && !strcmp(s, "{")) ++br;
        else if (p && !strcmp(s, "}")) { if (br) --br; else return i; }
        else if (p && !strcmp(s, ";") && !par && !sq && !br) return i;
        ++i;
    }
    return end;
}

size_t safe_skip_statement(const SafeTokens *t, size_t i, size_t end) {
    if (i >= end) return end;
    const char *s = t->items[i].text;
    if (!strcmp(s, "{")) { size_t c = safe_match_delim(t, i, end); return c == SIZE_MAX ? end : c + 1; }
    if (!strcmp(s, "if")) {
        i++;
        if (i < end && !strcmp(t->items[i].text, "(")) { size_t c = safe_match_delim(t, i, end); if (c != SIZE_MAX) i = c + 1; }
        i = safe_skip_statement(t, i, end);
        if (i < end && !strcmp(t->items[i].text, "else")) i = safe_skip_statement(t, i + 1, end);
        return i;
    }
    if (!strcmp(s, "while") || !strcmp(s, "for") || !strcmp(s, "switch")) {
        i++;
        if (i < end && !strcmp(t->items[i].text, "(")) { size_t c = safe_match_delim(t, i, end); if (c != SIZE_MAX) i = c + 1; }
        return safe_skip_statement(t, i, end);
    }
    if (!strcmp(s, "do")) {
        i = safe_skip_statement(t, i + 1, end);
        if (i < end && !strcmp(t->items[i].text, "while")) {
            i++;
            if (i < end && !strcmp(t->items[i].text, "(")) { size_t c = safe_match_delim(t, i, end); if (c != SIZE_MAX) i = c + 1; }
            if (i < end && !strcmp(t->items[i].text, ";")) ++i;
        }
        return i;
    }
    size_t semi = safe_stmt_end(t, i, end);
    return semi < end ? semi + 1 : end;
}

static void safe_json_add_string(TkJson *arr, const char *s) {
    if (arr && arr->kind == TK_JSON_ARRAY) tk_json_array_push(arr, tk_json_new_string_z(s ? s : ""));
}

static void safe_record_tokens(SafeCtx *ctx, TkJson *arr, const char *prefix, size_t start, size_t end) {
    if (!arr) return;
    TkBuf b; tk_buf_init(&b);
    tk_buf_puts(&b, prefix ? prefix : "");
    for (size_t i = start; i < end && b.len < 300; ++i) {
        if (i > start) tk_buf_putc(&b, ' ');
        tk_buf_puts(&b, ctx->tokens->items[i].text);
    }
    safe_json_add_string(arr, b.data ? b.data : "");
    tk_buf_free(&b);
}

void safe_gap_local(SafeCtx *ctx, const char *rule, long line, const char *detail) {
    safe_gap(ctx, rule, line, detail);
}

static int safe_execute_defers(SafeCtx *ctx, SafeState *state) {
    int flow = 0;
    for (int i = ctx->defer_count - 1; i >= 0; --i) {
        size_t di = ctx->defers[i].start;
        int inner_flow = 0;
        safe_walk_statement(ctx, state, &di, ctx->defers[i].end, &inner_flow);
        flow |= inner_flow;
    }
    return flow;
}

static void safe_check_leaks(SafeCtx *ctx, SafeState *state, long line) {
    for (size_t i = 0; i < state->res_count; ++i) {
        const SafeRes *r = &state->resources[i];
        if (!r->alive || r->escaped) continue;
        if (r->pending_transfer) {
            TkBuf d; tk_buf_init(&d);
            tk_buf_printf(&d, "resource generation %d has an unchecked conditional transfer outcome", r->id);
            safe_gap(ctx, "TK.TRANSFER.UNKNOWN_OUTCOME", line, d.data);
            tk_buf_free(&d);
            continue;
        }
        if (r->thread_pending) {
            TkBuf d; tk_buf_init(&d);
            tk_buf_printf(&d, "resource generation %d was handed to a thread without an observed join; schedule is unknown", r->id);
            safe_gap(ctx, "TK.THREAD.SCHEDULE_UNKNOWN", line, d.data);
            tk_buf_free(&d);
            continue;
        }
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "resource generation %d (%s, capacity %lld) acquired at %s:%ld is still live at exit",
                      r->id, r->type_name ? r->type_name : "?", r->capacity,
                      r->source_file ? r->source_file : "?", r->line);
        safe_violation(ctx, 3, "TK.LIFETIME.LEAK", line, d.data);
        tk_buf_free(&d);
    }
}

void safe_finish_path(SafeCtx *ctx, SafeState *state, long line) {
    if (ctx->lang == 1 && ctx->defer_count) (void)safe_execute_defers(ctx, state);
    if (ctx->summary_mode) return;
    safe_check_leaks(ctx, state, line);
}

void safe_walk_block(SafeCtx *ctx, SafeState *state, size_t start, size_t end, int *flow) {
    size_t i = start;
    int guard = 0;
    while (i < end && *flow == 0 && ++guard < 100000) {
        if (!strcmp(ctx->tokens->items[i].text, ";")) { ++i; continue; }
        safe_walk_statement(ctx, state, &i, end, flow);
    }
}

int safe_walk_statement(SafeCtx *ctx, SafeState *state, size_t *idx, size_t end, int *flow) {
    const SafeTokens *t = ctx->tokens;
    size_t i = *idx;
    if (i >= end) return 0;
    if (++ctx->steps > ctx->budget) {
        if (!ctx->has_gap) safe_gap_local(ctx, "TK.ANALYSIS.BUDGET", t->items[i].line, "analysis budget exhausted; remaining paths are unresolved");
        *idx = end; return 0;
    }
    const char *s = t->items[i].text;
    long line = t->items[i].line;
    if (!strcmp(s, ";")) { *idx = i + 1; return 0; }
    if (!strcmp(s, "{")) {
        size_t close = safe_match_delim(t, i, end);
        if (close == SIZE_MAX) { safe_gap_local(ctx, "TK.ANALYSIS.PARSE", line, "unterminated block"); *idx = end; return 0; }
        ++ctx->block_depth;
        safe_walk_block(ctx, state, i + 1, close, flow);
        --ctx->block_depth;
        *idx = close + 1;
        return 0;
    }
    if (!strcmp(s, "if")) {
        if (i + 1 >= end || strcmp(t->items[i + 1].text, "(")) {
            safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "if without a parenthesised condition is outside the subset");
            *idx = safe_skip_statement(t, i, end); return 0;
        }
        size_t close = safe_match_delim(t, i + 1, end);
        if (close == SIZE_MAX) { safe_gap_local(ctx, "TK.ANALYSIS.PARSE", line, "unterminated if condition"); *idx = end; return 0; }
        size_t pi = i + 2;
        SafeVal cond = safe_val_unknown();
        ctx->guard_start = i + 2; ctx->guard_end = close;
        safe_eval_expr(ctx, state, &pi, close, &cond);
        ctx->guard_start = ctx->guard_end = 0;
        int truth = safe_val_truth(&cond);
        size_t then_i = close + 1;
        if (then_i >= end) { safe_gap_local(ctx, "TK.ANALYSIS.PARSE", line, "if has no body"); *idx = end; return 0; }
        int has_else = 0;
        size_t after_then = safe_skip_statement(t, then_i, end);
        if (after_then < end && !strcmp(t->items[after_then].text, "else")) has_else = 1;
        if (truth == 1) {
            SafeState st; if (!safe_state_clone(state, &st)) { *idx = end; return 0; }
            safe_condition_refine(ctx, &st, i + 2, close, 1);
            size_t ti = then_i; int tf = 0;
            safe_walk_statement(ctx, &st, &ti, end, &tf);
            safe_state_free(state); *state = st;
            *flow = tf;
            *idx = after_then;
            if (has_else) *idx = safe_skip_statement(t, after_then + 1, end);
            return 0;
        }
        if (truth == 0) {
            if (has_else) {
                SafeState st; if (!safe_state_clone(state, &st)) { *idx = end; return 0; }
                safe_condition_refine(ctx, &st, i + 2, close, 0);
                size_t ei = after_then + 1; int ef = 0;
                safe_walk_statement(ctx, &st, &ei, end, &ef);
                safe_state_free(state); *state = st;
                *flow = ef; *idx = ei; return 0;
            }
            SafeState st; if (!safe_state_clone(state, &st)) { *idx = end; return 0; }
            safe_condition_refine(ctx, &st, i + 2, close, 0);
            safe_state_free(state); *state = st;
            *idx = after_then; return 0;
        }
        SafeState ts, es;
        if (!safe_state_clone(state, &ts)) { *idx = end; return 0; }
        safe_condition_refine(ctx, &ts, i + 2, close, 1);
        size_t ti = then_i; int tf = 0;
        safe_walk_statement(ctx, &ts, &ti, end, &tf);
        if (has_else) {
            if (!safe_state_clone(state, &es)) { safe_state_free(&ts); *idx = end; return 0; }
            safe_condition_refine(ctx, &es, i + 2, close, 0);
            size_t ei = after_then + 1; int ef = 0;
            safe_walk_statement(ctx, &es, &ei, end, &ef);
            *idx = ei;
            if (tf && ef) { *flow = 1; }
            else if (tf) { safe_state_free(&ts); safe_state_free(state); *state = es; return 0; }
            else if (ef) { safe_state_free(&es); safe_state_free(state); *state = ts; *flow = 0; return 0; }
            else {
                SafeState merged;
                if (safe_state_merge(&ts, &es, &merged)) { safe_state_free(state); *state = merged; }
            }
            safe_state_free(&ts); safe_state_free(&es);
            return 0;
        } else {
            if (!safe_state_clone(state, &es)) { safe_state_free(&ts); *idx = end; return 0; }
            safe_condition_refine(ctx, &es, i + 2, close, 0);
            *idx = after_then;
            if (tf) { safe_state_free(state); *state = es; safe_state_free(&ts); return 0; }
            SafeState merged;
            if (safe_state_merge(&ts, &es, &merged)) { safe_state_free(state); *state = merged; }
            safe_state_free(&ts); safe_state_free(&es);
            return 0;
        }
    }
    if (!strcmp(s, "while") || !strcmp(s, "for") || !strcmp(s, "do") || !strcmp(s, "switch")) {
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "%s loop/switch analysis is not converged in the N05 bounded local subset; reachable body is not used as a pass", s);
        safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, d.data); tk_buf_free(&d);
        *idx = safe_skip_statement(t, i, end); return 0;
    }
    if (!strcmp(s, "goto")) {
        safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "goto control flow is not modeled in N05 local subset");
        *idx = safe_skip_statement(t, i, end); return 0;
    }
    if (!strcmp(s, "break") || !strcmp(s, "continue")) {
        safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "break/continue outside a modeled loop is unsupported");
        *idx = safe_skip_statement(t, i, end); return 0;
    }
    if (t->items[i].kind == SAFE_ST_IDENT && i + 1 < end && !strcmp(t->items[i + 1].text, ":")) {
        *idx = i + 2; return 0;
    }
    if (!strcmp(s, "return")) {
        size_t semi = safe_stmt_end(t, i + 1, end);
        size_t expr_start = i + 1;
        SafeVal rv = safe_val_int(0, 0, 32, 0, 1);
        if (expr_start < semi) {
            size_t tmp = expr_start;
            safe_eval_expr(ctx, state, &tmp, semi, &rv);
            if (tmp < semi) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "return expression was not fully parsed");
        }
        if (rv.kind == SAFE_V_PTR && rv.ptr_state == SAFE_P_STACK) {
            safe_violation(ctx, 3, "TK.LIFETIME.STACK_ESCAPE", line, "returning the address of a local stack object");
        } else if (rv.kind == SAFE_V_PTR && rv.ptr_state == SAFE_P_RESOURCE) {
            int ri = safe_res_find(state, rv.res_id);
            if (ri >= 0) {
                state->resources[ri].escaped = 1;
                const char *owner = state->resources[ri].owner_var;
                char rp[32]; snprintf(rp, sizeof(rp), "@r%d.", state->resources[ri].id);
                if (owner && *owner) {
                    size_t olen = strlen(owner);
                    for (size_t j = 0; j < state->res_count; ++j) {
                        const char *child = state->resources[j].owner_var;
                        if (child && ((!strncmp(child, owner, olen) && child[olen] == '.') || !strncmp(child, rp, strlen(rp)))) state->resources[j].escaped = 1;
                    }
                }
            }
        }
        safe_record_tokens(ctx, ctx->exit_effects, "return ", expr_start, semi);
        safe_finish_path(ctx, state, line);
        if (ctx->summary_mode) safe_summary_exit(ctx, state, &rv, line);
        if (ctx->phase_conditions) safe_record_tokens(ctx, ctx->phase_conditions, "return@", expr_start, semi);
        *flow = 1;
        *idx = semi < end ? semi + 1 : end;
        return 0;
    }
    if (!strcmp(s, "defer")) {
        size_t after = i + 1;
        size_t semi = safe_stmt_end(t, after, end);
        size_t stmt_end = semi < end ? semi + 1 : end;
        if (ctx->block_depth == 0 && ctx->defer_count < 8) {
            ctx->defers[ctx->defer_count].start = after;
            ctx->defers[ctx->defer_count].end = stmt_end;
            ctx->defer_count++;
        } else {
            safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "defer in nested scope or beyond defer capacity is unsupported");
        }
        *idx = stmt_end; return 0;
    }
    if (!strcmp(s, "errdefer") || !strcmp(s, "try")) {
        safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "errdefer/try error-flow analysis is not modeled in N05 local subset");
        *idx = safe_skip_statement(t, i, end); return 0;
    }
    if (!strcmp(s, "const") || !strcmp(s, "var")) {
        if (ctx->lang == 1 && safe_parse_decl_zig(ctx, state, idx, end, flow)) return 0;
    }
    if (ctx->lang == 0 && safe_parse_decl_c(ctx, state, idx, end, flow)) return 0;
    size_t semi = safe_stmt_end(t, i, end);
    if (semi >= end) { safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "statement has no terminating semicolon"); *idx = end; return 0; }
    int eq = safe_find_assign(t, i, semi);
    if (eq >= 0) {
        // LHS must be a variable or variable[index].
        if (safe_walk_try_scalar_assign(ctx, state, i, (size_t)eq, semi, idx)) return 0;
        if (i + 2 < (size_t)eq && t->items[i].kind == SAFE_ST_IDENT &&
            !strcmp(t->items[i + 1].text, "[") && !strcmp(t->items[eq].text, "=")) {
            size_t close = safe_match_delim(t, i + 1, semi);
            if (close != SIZE_MAX && close + 1 == (size_t)eq) {
                int vi = safe_var_find(state, t->items[i].text);
                SafeVal base = vi >= 0 ? state->vars[vi].val : safe_val_unknown();
                SafeVal index = safe_val_unknown();
                size_t ti = i + 2;
                safe_eval_expr(ctx, state, &ti, close, &index);
                safe_access(ctx, state, &base, &index, 1, line, "indexed write");
                size_t ri = eq + 1;
                SafeVal rhs = safe_val_unknown();
                safe_eval_expr(ctx, state, &ri, semi, &rhs);
                if (base.kind == SAFE_V_PTR && base.ptr_state != SAFE_P_STACK)
                    safe_mark_pointer_escape(ctx, state, &rhs);
                safe_array_index_write(ctx, state, &base, &index, rhs, line);
                *idx = semi + 1; return 0;
            }
        }
        if (safe_walk_try_special_assign(ctx, state, i, (size_t)eq, semi, idx)) return 0;
        safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "assignment target (member/deref/compound) is outside the bounded subset");
        *idx = semi + 1; return 0;
    }
    // expression statement
    size_t tmp = i;
    SafeVal ignored = safe_val_unknown();
    safe_eval_expr(ctx, state, &tmp, semi, &ignored);
    if (tmp < semi) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "expression statement was not fully parsed");
    *idx = semi + 1;
    return 0;
}
