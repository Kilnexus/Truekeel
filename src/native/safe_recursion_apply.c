#include "safe_expr_internal.h"

static const TkJson *recursion_summary_for(const SafeCtx *ctx, const TkJson *summaries, const char *name) {
    if (!summaries || summaries->kind != TK_JSON_ARRAY) return NULL;
    for (size_t i = 0; i < summaries->as.array.len; ++i) {
        const TkJson *s = summaries->as.array.items[i];
        if (!strcmp(tk_json_get_str(s, "symbol", ""), name) &&
            !strcmp(tk_json_get_str(s, "target", ""), ctx->target ? ctx->target : "")) return s;
    }
    return NULL;
}

void safe_apply_recursion_summary(SafeCtx *ctx, SafeState *state, const char *name,
                                  SafeVal *args, size_t argc, SafeVal *result,
                                  int *handled, long line) {
    const TkJson *s = recursion_summary_for(ctx, ctx->summaries, name);
    if (!s) return;
    int ready = tk_json_get_bool(s, "ready", 0);
    int converged = tk_json_get_bool(s, "converged", 0);
    if (!ready) {
        if (ctx->summary_mode) {
            state->summary_bottom = 1; *handled = 1; *result = safe_val_unknown();
        }
        return;
    }
    if (!ctx->summary_mode && !converged) return;
    *handled = 1;
    const TkJson *pp = tk_json_get(s, "pointer_params");
    for (size_t i = 0; pp && pp->kind == TK_JSON_ARRAY && i < pp->as.array.len; ++i) {
        const TkJson *p = pp->as.array.items[i];
        long long idx = tk_json_get_int(p, "index", -1);
        if (idx < 0 || (size_t)idx >= argc) continue;
        int must = tk_json_get_bool(p, "must_release", 0);
        int may = tk_json_get_bool(p, "may_release", 0);
        SafeVal *av = &args[idx];
        if (av->kind == SAFE_V_PTR && av->ptr_state == SAFE_P_RESOURCE) {
            int ri = safe_res_find(state, av->res_id);
            if (ri >= 0) {
                if (must) {
                    state->resources[ri].alive = 0; state->resources[ri].refcount = 0;
                    state->resources[ri].pending_transfer = 0;
                } else if (may && !ctx->summary_mode) {
                    safe_gap(ctx, "TK.ANALYSIS.RECURSION_EFFECT_UNKNOWN", line,
                             "recursive summary releases this pointer on only some paths");
                }
            }
        }
    }
    const char *rk = tk_json_get_str(s, "return_kind", "unknown");
    if (!strcmp(rk, "int")) {
        *result = safe_val_int(tk_json_get_int(s, "return_lo", 0),
                               tk_json_get_int(s, "return_hi", 0),
                               (int)tk_json_get_int(s, "return_width", 32),
                               tk_json_get_bool(s, "return_unsigned", 0),
                               tk_json_get_bool(s, "return_range_known", 0));
    } else if (!strcmp(rk, "alias")) {
        long long idx = tk_json_get_int(s, "return_alias_index", -1);
        if (idx >= 0 && (size_t)idx < argc) *result = args[idx];
        else *result = safe_val_unknown();
    } else {
        *result = safe_val_unknown();
    }
}
