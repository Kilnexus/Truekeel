#include "safe_internal.h"
#include "safe_walk_internal.h"

static void sa_elem_name(char *out, size_t cap, const char *array, long long index) {
    snprintf(out, cap, "%s[%lld]", array, index);
}

int safe_array_index_read(SafeCtx *ctx, SafeState *state, const SafeVal *base, const SafeVal *index,
                          long line, SafeVal *out) {
    (void)ctx; (void)line;
    if (!base || base->kind != SAFE_V_PTR || !base->view || !base->stack_name) return 0;
    int len = 0; char etype[96] = "";
    int bi = safe_var_find(state, base->stack_name);
    if (bi < 0 || !safe_array_meta(state->vars[bi].type_name, etype, sizeof(etype), &len)) return 0;
    int isp = 0, width = 0, unsg = 0; char canon[64] = "";
    if (!safe_type_from_text(etype, 0, canon, sizeof(canon), &isp, &width, &unsg) || width <= 0) return 0;
    long long eb = base->ptr_elem_bytes > 0 ? base->ptr_elem_bytes : 1;
    long long off = (base->view_offset >= base->view_base && (base->view_offset - base->view_base) % eb == 0) ? (base->view_offset - base->view_base) / eb : 0;
    long long eff = index && index->kind == SAFE_V_INT && index->range_known ? index->lo + off : -1;
    if (index && index->kind == SAFE_V_INT && index->range_known && index->lo == index->hi && eff >= 0 && eff < len) {
        char nm[192]; sa_elem_name(nm, sizeof(nm), base->stack_name, eff);
        int vi = safe_var_find(state, nm);
        if (vi >= 0 && state->vars[vi].val.kind == SAFE_V_UNINIT) {
            safe_violation(ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "read of an uninitialized local array element");
            if (isp) { *out = safe_val_unknown(); out->kind = SAFE_V_PTR; out->ptr_state = SAFE_P_UNKNOWN; out->maybe_null = 1; out->res_id = -1; }
            else *out = safe_val_int(0, 0, width, unsg, 0);
        } else if (vi >= 0) *out = state->vars[vi].val;
        else if (isp) { *out = safe_val_unknown(); out->kind = SAFE_V_PTR; out->ptr_state = SAFE_P_UNKNOWN; out->maybe_null = 1; out->res_id = -1; }
        else *out = safe_val_int(0, 0, width, unsg, 0);
        return 1;
    }
    if (isp) { *out = safe_val_unknown(); out->kind = SAFE_V_PTR; out->ptr_state = SAFE_P_UNKNOWN; out->maybe_null = 1; out->res_id = -1; }
    else *out = safe_val_int(0, 0, width, unsg, 0);
    return 1;
}

int safe_array_index_write(SafeCtx *ctx, SafeState *state, const SafeVal *base, const SafeVal *index,
                           SafeVal rhs, long line) {
    if (!base || base->kind != SAFE_V_PTR || !base->view || !base->stack_name) return 0;
    int len = 0; char etype[96] = "";
    int bi = safe_var_find(state, base->stack_name);
    if (bi < 0 || !safe_array_meta(state->vars[bi].type_name, etype, sizeof(etype), &len)) return 0;
    int isp = 0, width = 0, unsg = 0; char canon[64] = "";
    if (!safe_type_from_text(etype, 0, canon, sizeof(canon), &isp, &width, &unsg) || width <= 0) return 1;
    long long eb = base->ptr_elem_bytes > 0 ? base->ptr_elem_bytes : 1;
    long long off = (base->view_offset >= base->view_base && (base->view_offset - base->view_base) % eb == 0) ? (base->view_offset - base->view_base) / eb : 0;
    long long eff = index && index->kind == SAFE_V_INT && index->range_known ? index->lo + off : -1;
    if (index && index->kind == SAFE_V_INT && index->range_known && index->lo == index->hi && eff >= 0 && eff < len) {
        char nm[192]; sa_elem_name(nm, sizeof(nm), base->stack_name, eff);
        if (safe_var_find(state, nm) >= 0) safe_assign_var(ctx, state, nm, rhs, line, "array element assignment");
        return 1;
    }
    for (int k = 0; k < len; ++k) {
        char nm[192]; sa_elem_name(nm, sizeof(nm), base->stack_name, k);
        int vi = safe_var_find(state, nm);
        if (vi >= 0 && state->vars[vi].val.kind != SAFE_V_UNINIT) {
            SafeVal iv = safe_val_unknown();
            if (isp) { iv.kind = SAFE_V_PTR; iv.ptr_state = SAFE_P_UNKNOWN; iv.maybe_null = 1; iv.res_id = -1; }
            else iv = safe_val_int(0, 0, width, unsg, 0);
            safe_assign_var(ctx, state, nm, iv, line, "invalidate array element on dynamic write");
        }
    }
    return 1;
}
