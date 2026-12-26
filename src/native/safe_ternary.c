#include "safe_internal.h"
#include "safe_expr_internal.h"

int safe_ternary_tail(SafeCtx *ctx, SafeState *state, ExprP *p, SafeVal *v) {
    if (p->idx >= p->end || strcmp(ctx->tokens->items[p->idx].text, "?")) return 0;
    size_t q = p->idx + 1, colon = SIZE_MAX; int nested = 0, par = 0, sq = 0;
    for (size_t i = q; i < p->end; ++i) {
        const char *s = ctx->tokens->items[i].text; int pu = ctx->tokens->items[i].kind == SAFE_ST_PUNCT;
        if (pu && !strcmp(s, "(")) ++par; else if (pu && !strcmp(s, ")")) --par;
        else if (pu && !strcmp(s, "[")) ++sq; else if (pu && !strcmp(s, "]")) --sq;
        else if (!par && !sq && pu && !strcmp(s, "?")) ++nested;
        else if (!par && !sq && pu && !strcmp(s, ":")) { if (nested == 0) { colon = i; break; } --nested; }
    }
    if (colon == SIZE_MAX) return 0;
    SafeVal tv = safe_val_unknown(), ev = safe_val_unknown();
    size_t ti = q, ei = colon + 1;
    safe_eval_expr(ctx, state, &ti, colon, &tv);
    safe_eval_expr(ctx, state, &ei, p->end, &ev);
    p->idx = ei;
    int truth = safe_val_truth(v);
    if (truth == 1) *v = tv; else if (truth == 0) *v = ev; else *v = safe_val_unknown();
    return 1;
}
