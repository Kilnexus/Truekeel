#include "safe_walk_internal.h"

int safe_condition_refine(SafeCtx *ctx, SafeState *state, size_t start, size_t end, int branch_true) {
    const SafeTokens *t = ctx->tokens;
    if (start >= end) return 0;
    if (state->init_root) {
        int success = branch_true == !strcmp(t->items[end-2].text, "==");
        if (success) state->vars[state->init_cursor].val = safe_val_int(0,0,32,0,1);
        else {
            state->vars[state->init_object].val = safe_val_null();
            for (size_t i = 0; i < state->res_count; ++i) {
                SafeRes *r = &state->resources[i];
                if (r->id == state->init_root || r->id == state->init_child) r->alive = 0;
            }
        }
        state->init_root = 0;
        return 1;
    }
    if (safe_condition_refine_call_transfer(ctx, state, start, end, branch_true)) return 1;
    /* Supports a single "ident op literal" comparison; other conditions remain unrefined. */
    if (t->items[start].kind != SAFE_ST_IDENT) return 0;
    if (start + 2 >= end) return 0;
    const char *op = t->items[start + 1].text;
    if (strcmp(op, "==") && strcmp(op, "!=") && strcmp(op, "<") && strcmp(op, "<=") &&
        strcmp(op, ">") && strcmp(op, ">=")) return 0;
    int neg = 0; size_t li = start + 2;
    if (li < end && !strcmp(t->items[li].text, "-")) { neg = 1; ++li; }
    int is_null_literal = li < end && t->items[li].kind == SAFE_ST_IDENT &&
                          !strcmp(t->items[li].text, "null");
    if (li >= end || (t->items[li].kind != SAFE_ST_NUM && !is_null_literal) || li + 1 != end) return 0;
    long long n = 0; int w = 32, u = 0;
    (void)w; (void)u;
    if (!is_null_literal && !safe_parse_number(t->items[li].text, &n, &w, &u)) return 0;
    if (neg) n = -n;
    int vi = safe_var_find(state, t->items[start].text);
    if (vi < 0) return 0;
    SafeVar *v = &state->vars[vi];
    const char *rel = op;
    if (!branch_true) {
        if (!strcmp(op, "==")) rel = "!="; else if (!strcmp(op, "!=")) rel = "==";
        else if (!strcmp(op, "<")) rel = ">="; else if (!strcmp(op, "<=")) rel = ">";
        else if (!strcmp(op, ">")) rel = "<="; else if (!strcmp(op, ">=")) rel = "<";
    }
    if (v->val.pending_res_id >= 0 && n == 0 && (!strcmp(rel, "==") || !strcmp(rel, "!="))) {
        int ri = safe_res_find(state, v->val.pending_res_id);
        if (ri >= 0) {
            if (!strcmp(rel, "==")) {
                state->resources[ri].pending_transfer = 0;
                state->resources[ri].alive = 0;
                state->resources[ri].refcount = 0;
            } else {
                state->resources[ri].pending_transfer = 0;
            }
        }
        v->val.pending_res_id = -1;
    }
    if (v->val.kind == SAFE_V_PTR && n == 0 && (!strcmp(rel, "==") || !strcmp(rel, "!="))) {
        if (!strcmp(rel, "==")) {
            if (v->val.ptr_state == SAFE_P_RESOURCE) {
                int ri = safe_res_find(state, v->val.res_id);
                if (ri >= 0) state->resources[ri].alive = 0;
            }
            free(v->val.stack_name);
            v->val = safe_val_null();
        } else {
            if (v->val.ptr_state == SAFE_P_RESOURCE) { v->val.maybe_null = 0; v->val.nonzero = 1; }
        }
        return 1;
    }
    if (v->val.kind != SAFE_V_INT) return 0;
    if ((!strcmp(rel, "==") || !strcmp(rel, "!=")) && n == 0) {
        if (!strcmp(rel, "==")) { v->val.lo = v->val.hi = 0; v->val.range_known = 1; v->val.nonzero = 0; }
        else {
            v->val.nonzero = 1;
            if (v->val.range_known) {
                if (v->val.hi == 0) v->val.hi = -1;
                else if (v->val.lo == 0) v->val.lo = 1;
                else if (v->val.lo <= 0 && v->val.hi >= 0) v->val.lo = 0;
                if (!v->val.is_unsigned && v->val.lo <= 0 && v->val.hi >= 0) v->val.range_known = 0;
            }
        }
        return 1;
    }
    if (!v->val.range_known) {
        int w = v->val.width > 0 ? v->val.width : 32;
        if (w > 64) return 1;
        if (v->val.is_unsigned) { v->val.lo = 0; v->val.hi = w >= 63 ? LLONG_MAX : ((1LL << w) - 1); }
        else { v->val.lo = w == 64 ? LLONG_MIN : -(1LL << (w - 1)); v->val.hi = w == 64 ? LLONG_MAX : ((1LL << (w - 1)) - 1); }
        v->val.range_known = 1;
    }
    if (!strcmp(rel, "==")) v->val.lo = v->val.hi = n;
    else if (!strcmp(rel, "<")) { if (n - 1 < v->val.hi) v->val.hi = n - 1; }
    else if (!strcmp(rel, "<=")) { if (n < v->val.hi) v->val.hi = n; }
    else if (!strcmp(rel, ">")) { if (n + 1 > v->val.lo) v->val.lo = n + 1; }
    else if (!strcmp(rel, ">=")) { if (n > v->val.lo) v->val.lo = n; }
    return 1;
}

int safe_condition_refine_call_transfer(SafeCtx *ctx, SafeState *state, size_t start,
                                               size_t end, int branch_true) {
    const SafeTokens *t = ctx->tokens;
    if (start + 1 >= end || t->items[start].kind != SAFE_ST_IDENT ||
        strcmp(t->items[start + 1].text, "(")) return 0;
    const char *name = t->items[start].text;
    const SafeEffect *te = NULL;
    for (size_t i = 0; ctx->effects && i < ctx->effects->len; ++i) {
        const SafeEffect *e = &ctx->effects->items[i];
        if (!strcmp(e->symbol, name) && !strcmp(e->kind, "transfer") && e->has_cond_result_eq) { te = e; break; }
    }
    if (!te) return 0;
    size_t close = safe_match_delim(t, start + 1, end);
    if (close == SIZE_MAX || close + 2 >= end) return 0;
    const char *op = t->items[close + 1].text;
    if (strcmp(op, "==") && strcmp(op, "!=")) return 0;
    if (t->items[close + 2].kind != SAFE_ST_NUM || close + 3 != end) return 0;
    long long n = 0; int w = 32, u = 0;
    if (!safe_parse_number(t->items[close + 2].text, &n, &w, &u)) return 0;
    int success_truth = !strcmp(op, "==") ? (n == te->cond_result_eq) : (n != te->cond_result_eq);
    int transferred = branch_true == success_truth;
    for (size_t ri = 0; ri < state->res_count; ++ri) {
        if (!state->resources[ri].pending_transfer) continue;
        state->resources[ri].pending_transfer = 0;
        if (transferred) {
            state->resources[ri].alive = 0;
            state->resources[ri].refcount = 0;
        }
        return 1;
    }
    return 0;
}
