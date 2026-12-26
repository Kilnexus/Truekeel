#include "safe_walk_internal.h"
#include "safe_expr_internal.h"

static int sa_assign_op(const char *s) {
    static const char *const ops[] = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="};
    for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); ++i) if (!strcmp(s, ops[i])) return 1;
    return 0;
}

int safe_find_assign(const SafeTokens *t, size_t start, size_t semi) {
    int par = 0, sq = 0;
    for (size_t i = start; i < semi; ++i) {
        const char *s = t->items[i].text; int p = t->items[i].kind == SAFE_ST_PUNCT;
        if (p && !strcmp(s, "(")) ++par; else if (p && !strcmp(s, ")")) --par;
        else if (p && !strcmp(s, "[")) ++sq; else if (p && !strcmp(s, "]")) --sq;
        else if (p && !par && !sq && sa_assign_op(s)) return (int)i;
    }
    return -1;
}

/* Simple scalar assignment and compound assignment. The RHS is evaluated
   before the target update; compound arithmetic uses the bounded numeric
   semantics (including overflow checking) and then the declared-type cast. */
int safe_walk_try_scalar_assign(SafeCtx *ctx, SafeState *state, size_t i, size_t eq,
                                size_t semi, size_t *idx_out) {
    const SafeTokens *t = ctx->tokens;
    if (i + 1 != eq || t->items[i].kind != SAFE_ST_IDENT || t->items[eq].kind != SAFE_ST_PUNCT ||
        !sa_assign_op(t->items[eq].text)) return 0;
    long line = t->items[i].line;
    const char *op = t->items[eq].text;
    int vi = safe_var_find(state, t->items[i].text);
    SafeVal old = vi >= 0 ? state->vars[vi].val : safe_val_unknown();
    size_t tmp = eq + 1;
    SafeVal rhs = safe_val_unknown();
    safe_eval_expr(ctx, state, &tmp, semi, &rhs);
    if (tmp < semi) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "assignment right-hand side was not fully parsed");
    if (!strcmp(op, "=")) {
        safe_assign_var(ctx, state, t->items[i].text, rhs, line, "assignment");
    } else if (vi < 0) {
        safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "compound assignment to an unknown variable");
    } else {
        char bop[4]; size_t n = strlen(op);
        if (n < 2 || n > 3 || op[n - 1] != '=') {
            safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "compound assignment operator is unsupported");
        } else {
            memcpy(bop, op, n - 1); bop[n - 1] = 0;
            if (old.kind == SAFE_V_UNINIT) safe_violation(ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "compound assignment reads an uninitialized variable");
            SafeVal combined = safe_binary_num(ctx, bop, line, old, rhs);
            safe_assign_var(ctx, state, t->items[i].text, combined, line, "compound assignment");
        }
    }
    *idx_out = semi + 1;
    return 1;
}

/* Prefix/postfix ++/-- on a simple scalar local. Pointer/aggregate updates
   stay explicit gaps rather than being approximated. */
int safe_eval_update_ext(ExprP *p, SafeVal *out) {
    const SafeTokens *t = p->ctx->tokens;
    size_t i = p->idx;
    if (i >= p->end) return 0;
    if (i + 3 < p->end && t->items[i].kind == SAFE_ST_IDENT &&
        t->items[i + 1].kind == SAFE_ST_PUNCT && !strcmp(t->items[i + 1].text, "->") &&
        t->items[i + 2].kind == SAFE_ST_IDENT && t->items[i + 3].kind == SAFE_ST_PUNCT &&
        (!strcmp(t->items[i + 3].text, "++") || !strcmp(t->items[i + 3].text, "--"))) {
        long line = t->items[i].line;
        const char *op = t->items[i + 3].text;
        int bi = safe_var_find(p->state, t->items[i].text);
        SafeVal pv = bi >= 0 ? p->state->vars[bi].val : safe_val_unknown();
        SafeVal target = safe_val_unknown();
        char path[192] = "";
        p->idx = i + 4;
        *out = safe_val_unknown();
        if (!safe_struct_pointer_field(p->ctx, p->state, &pv, t->items[i + 2].text, line, 1,
                                       &target, path, sizeof(path)) || !path[0]) {
            safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line,
                     "member increment/decrement target is not a verified aggregate field");
            return 1;
        }
        int vi = safe_var_find(p->state, path);
        if (vi < 0) {
            safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "member increment target has no backing field");
            return 1;
        }
        SafeVal old = p->state->vars[vi].val;
        old.stack_name = NULL;
        if (old.kind != SAFE_V_INT) {
            safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line,
                     "member increment/decrement of a non-integer field");
            return 1;
        }
        SafeVal one = safe_val_int(1, 1, old.width ? old.width : 32, old.is_unsigned ? 1 : 0, 1);
        SafeVal next = safe_binary_num(p->ctx, op[0] == '+' ? "+" : "-", line, old, one);
        safe_assign_var(p->ctx, p->state, path, next, line, "member increment/decrement");
        *out = old;
        return 1;
    }
    int prefix = 0; size_t vi_tok = 0, after = 0; const char *op = NULL;
    if (t->items[i].kind == SAFE_ST_PUNCT &&
        (!strcmp(t->items[i].text, "++") || !strcmp(t->items[i].text, "--"))) {
        if (i + 1 >= p->end || t->items[i + 1].kind != SAFE_ST_IDENT) return 0;
        prefix = 1; vi_tok = i + 1; after = i + 2; op = t->items[i].text;
    } else if (t->items[i].kind == SAFE_ST_IDENT && i + 1 < p->end &&
               t->items[i + 1].kind == SAFE_ST_PUNCT &&
               (!strcmp(t->items[i + 1].text, "++") || !strcmp(t->items[i + 1].text, "--"))) {
        vi_tok = i; after = i + 2; op = t->items[i + 1].text;
    } else return 0;
    long line = t->items[vi_tok].line;
    int vi = safe_var_find(p->state, t->items[vi_tok].text);
    p->idx = after;
    *out = safe_val_unknown();
    if (vi < 0) {
        safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "increment/decrement of an unknown variable");
        return 1;
    }
    SafeVal old = p->state->vars[vi].val;
    if (old.kind != SAFE_V_INT) {
        safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "increment/decrement of a non-integer or pointer variable");
        return 1;
    }
    old.stack_name = NULL;
    SafeVal one = safe_val_int(1, 1, old.width ? old.width : 32, 0, 1);
    SafeVal next = safe_binary_num(p->ctx, op[0] == '+' ? "+" : "-", line, old, one);
    safe_assign_var(p->ctx, p->state, t->items[vi_tok].text, next, line, "increment/decrement");
    *out = prefix ? p->state->vars[vi].val : old;
    return 1;
}

static SafeVal sa_member_index(ExprP *p, SafeVal v) {
    const SafeTokens *t = p->ctx->tokens;
    while (p->idx < p->end && t->items[p->idx].kind == SAFE_ST_PUNCT && !strcmp(t->items[p->idx].text, "[")) {
        long line = t->items[p->idx].line; int width = 0, unsg = 0, isp = 0; char canon[64] = "";
        if (v.kind == SAFE_V_PTR && v.ptr_type[0]) safe_type_from_text(v.ptr_type, 0, canon, sizeof(canon), &isp, &width, &unsg);
        p->idx++;
        SafeVal index = safe_eval_expr_prec(p, 0);
        if (p->idx < p->end && !strcmp(t->items[p->idx].text, "]")) p->idx++;
        else { safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unterminated member index expression"); break; }
        safe_access(p->ctx, p->state, &v, &index, 0, line, "member indexed read");
        SafeVal elem = safe_val_unknown();
        if (safe_array_index_read(p->ctx, p->state, &v, &index, line, &elem)) v = elem;
        else if (v.kind == SAFE_V_PTR && v.view && v.ptr_elem_bytes == 8 && !strcmp(v.ptr_type, "void")) {
            v = safe_val_unknown(); v.kind = SAFE_V_PTR; v.ptr_state = SAFE_P_UNKNOWN; v.maybe_null = 1; v.res_id = -1;
        } else v = safe_val_int(0, 0, width > 0 ? width : 32, unsg, 0);
    }
    return v;
}

/* Parse member chains so a missing aggregate layout is diagnosed precisely
   instead of leaving tokens behind as a generic expression failure. Pointer
   arrow bases still receive their null/provenance/bounds check first. */
SafeVal safe_eval_members_ext(ExprP *p, SafeVal v) {
    const SafeTokens *t = p->ctx->tokens;
    char path[192] = "";
    if (p->idx >= 1 && p->idx <= p->end && t->items[p->idx - 1].kind == SAFE_ST_IDENT) {
        int vi = safe_var_find(p->state, t->items[p->idx - 1].text);
        if (vi >= 0 && safe_struct_is_aggregate(p->ctx, p->state->vars[vi].type_name))
            snprintf(path, sizeof(path), "%s", p->state->vars[vi].name);
    }
    while (p->idx < p->end && t->items[p->idx].kind == SAFE_ST_PUNCT &&
           (!strcmp(t->items[p->idx].text, ".") || !strcmp(t->items[p->idx].text, "->"))) {
        int arrow = !strcmp(t->items[p->idx].text, "->");
        long line = t->items[p->idx].line;
        p->idx++;
        if (p->idx >= p->end || t->items[p->idx].kind != SAFE_ST_IDENT) {
            safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "member access lacks a field identifier");
            return safe_val_unknown();
        }
        const char *field = t->items[p->idx].text;
        p->idx++;
        if (arrow) {
            SafeVal member = safe_val_unknown();
            if (safe_struct_pointer_field(p->ctx, p->state, &v, field, line, 0, &member, NULL, 0)) {
                if (member.kind == SAFE_V_UNINIT) safe_violation(p->ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "read of an uninitialized pointer member field");
                path[0] = 0; v = sa_member_index(p, member); continue;
            }
            if (v.kind == SAFE_V_PTR && v.ptr_state == SAFE_P_NULL) {
                SafeVal zero = safe_val_int(0, 0, 32, 0, 1);
                safe_access(p->ctx, p->state, &v, &zero, 0, line, "member base dereference");
                path[0] = 0; v = safe_val_unknown(); continue;
            }
            SafeVal zero = safe_val_int(0, 0, 32, 0, 1);
            safe_access(p->ctx, p->state, &v, &zero, 0, line, "member base dereference");
            path[0] = 0;
        } else if (path[0]) {
            SafeVal member = safe_val_unknown();
            if (safe_struct_member(p->ctx, p->state, path, field, &member)) {
                size_t plen = strlen(path);
                if (plen + strlen(field) + 2 < sizeof(path)) { path[plen] = '.'; strcpy(path + plen + 1, field); }
                v = member;
                if (v.kind == SAFE_V_UNINIT) safe_violation(p->ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "read of an uninitialized aggregate field");
                v = sa_member_index(p, v);
                continue;
            }
            path[0] = 0;
        }
        safe_gap(p->ctx, "TK.MEMORY.MEMBER_LAYOUT_UNKNOWN", line, "member access requires verified aggregate layout beyond scalar/resource subset");
        v = safe_val_unknown();
    }
    return v;
}

/* Pointer target write: *p = rhs. The dereference is checked through the
   resource/view provenance model; no aggregate/member layout is invented. */
int safe_walk_try_special_assign(SafeCtx *ctx, SafeState *state, size_t i, size_t eq,
                                 size_t semi, size_t *idx_out) {
    const SafeTokens *t = ctx->tokens;
    if (t->items[i].kind == SAFE_ST_IDENT && t->items[eq].kind == SAFE_ST_PUNCT && !strcmp(t->items[eq].text, "=")) {
        size_t open = i + 1;
        while (open < eq && !(t->items[open].kind == SAFE_ST_PUNCT && !strcmp(t->items[open].text, "["))) ++open;
        if (open < eq && open > i + 1 && eq >= 2 && !strcmp(t->items[eq - 1].text, "]") &&
            safe_match_delim(t, open, eq) == eq - 1) {
            long line = t->items[i].line;
            ExprP ep; ep.ctx = ctx; ep.state = state; ep.idx = i; ep.end = open;
            SafeVal base = safe_eval_expr_prec(&ep, 0);
            if (ep.idx < open) safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "member indexed assignment base was not fully parsed");
            SafeVal index = safe_val_unknown(); size_t ti = open + 1;
            safe_eval_expr(ctx, state, &ti, eq - 1, &index);
            safe_access(ctx, state, &base, &index, 1, line, "member indexed write");
            SafeVal rhs = safe_val_unknown(); size_t tr = eq + 1;
            safe_eval_expr(ctx, state, &tr, semi, &rhs);
            if (tr < semi) safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "assignment right-hand side was not fully parsed");
            if (base.kind == SAFE_V_PTR && base.ptr_state != SAFE_P_STACK)
                safe_mark_pointer_escape(ctx, state, &rhs);
            safe_array_index_write(ctx, state, &base, &index, rhs, line);
            *idx_out = semi + 1;
            return 1;
        }
    }
    if (t->items[i].kind == SAFE_ST_IDENT && eq == i + 3 &&
        (!strcmp(t->items[i + 1].text, "->")) && t->items[i + 2].kind == SAFE_ST_IDENT &&
        sa_assign_op(t->items[eq].text)) {
        long line = t->items[i].line; const char *op = t->items[eq].text;
        int bi = safe_var_find(state, t->items[i].text);
        SafeVal pv = bi >= 0 ? state->vars[bi].val : safe_val_unknown();
        SafeVal target = safe_val_unknown(); char path[192] = "";
        int handled = safe_struct_pointer_field(ctx, state, &pv, t->items[i + 2].text, line, 1, &target, path, sizeof(path));
        size_t tmp = eq + 1; SafeVal rhs = safe_val_unknown();
        safe_eval_expr(ctx, state, &tmp, semi, &rhs);
        if (tmp < semi) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "assignment right-hand side was not fully parsed");
        if (pv.kind == SAFE_V_PTR && pv.ptr_state != SAFE_P_STACK)
            safe_mark_pointer_escape(ctx, state, &rhs);
        if (!handled) {
            SafeVal zero = safe_val_int(0, 0, 32, 0, 1);
            safe_access(ctx, state, &pv, &zero, 1, line, "pointer member write");
            if (!(pv.kind == SAFE_V_PTR && pv.ptr_state == SAFE_P_NULL))
                safe_gap(ctx, "TK.MEMORY.MEMBER_LAYOUT_UNKNOWN", line, "pointer member assignment requires verified aggregate layout/provenance");
        } else if (path[0]) {
            int vi = safe_var_find(state, path);
            if (vi < 0) safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "member assignment target has no verified field variable");
            else if (!strcmp(op, "=")) safe_assign_var(ctx, state, path, rhs, line, "pointer member assignment");
            else {
                size_t n = strlen(op); char bop[4]; SafeVal old = state->vars[vi].val;
                if (n < 2 || n > 3) safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unsupported compound member assignment operator");
                else {
                    memcpy(bop, op, n - 1); bop[n - 1] = 0;
                    if (old.kind == SAFE_V_UNINIT) safe_violation(ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "compound pointer member assignment reads an uninitialized field");
                    SafeVal combined = safe_binary_num(ctx, bop, line, old, rhs);
                    safe_assign_var(ctx, state, path, combined, line, "compound pointer member assignment");
                }
            }
        }
        *idx_out = semi + 1;
        return 1;
    }
    if (t->items[i].kind == SAFE_ST_IDENT && i + 3 <= eq && eq < semi) {
        char path[192] = ""; snprintf(path, sizeof(path), "%s", t->items[i].text);
        size_t k = i + 1; int member = 0, valid = 1;
        while (k + 1 < eq) {
            if (t->items[k].kind == SAFE_ST_PUNCT && !strcmp(t->items[k].text, ".") && t->items[k + 1].kind == SAFE_ST_IDENT) {
                size_t plen = strlen(path);
                if (plen + strlen(t->items[k + 1].text) + 2 >= sizeof(path)) { valid = 0; break; }
                path[plen] = '.'; strcpy(path + plen + 1, t->items[k + 1].text); member = 1; k += 2;
            } else { valid = 0; break; }
        }
        const char *op = t->items[eq].text;
        if (valid && member && k == eq && sa_assign_op(op)) {
            long line = t->items[i].line; size_t tmp = eq + 1; SafeVal rhs = safe_val_unknown();
            safe_eval_expr(ctx, state, &tmp, semi, &rhs);
            if (tmp < semi) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "assignment right-hand side was not fully parsed");
            int vi = safe_var_find(state, path);
            if (vi < 0) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "member assignment target has no verified aggregate field");
            else if (!strcmp(op, "=")) safe_assign_var(ctx, state, path, rhs, line, "member assignment");
            else {
                size_t n = strlen(op); char bop[4];
                if (n < 2 || n > 3) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unsupported compound member assignment operator");
                else {
                    memcpy(bop, op, n - 1); bop[n - 1] = 0;
                    SafeVal old = state->vars[vi].val;
                    if (old.kind == SAFE_V_UNINIT) safe_violation(ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "compound member assignment reads an uninitialized field");
                    SafeVal combined = safe_binary_num(ctx, bop, line, old, rhs);
                    safe_assign_var(ctx, state, path, combined, line, "compound member assignment");
                }
            }
            *idx_out = semi + 1;
            return 1;
        }
    }
    if (eq != i + 2 || t->items[i].kind != SAFE_ST_PUNCT || strcmp(t->items[i].text, "*") ||
        t->items[i + 1].kind != SAFE_ST_IDENT) return 0;
    long line = t->items[i].line;
    int vi = safe_var_find(state, t->items[i + 1].text);
    SafeVal pv = vi >= 0 ? state->vars[vi].val : safe_val_unknown();
    SafeVal zero = safe_val_int(0, 0, 32, 0, 1);
    safe_access(ctx, state, &pv, &zero, 1, line, "pointer target write");
    size_t tmp = eq + 1; SafeVal rhs = safe_val_unknown();
    safe_eval_expr(ctx, state, &tmp, semi, &rhs);
    if (tmp < semi) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "assignment right-hand side was not fully parsed");
    if (pv.kind == SAFE_V_PTR && pv.ptr_state != SAFE_P_STACK)
        safe_mark_pointer_escape(ctx, state, &rhs);
    *idx_out = semi + 1;
    return 1;
}
