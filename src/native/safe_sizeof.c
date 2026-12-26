#include "safe_internal.h"

long long safe_view_back_elems(const SafeVal *ptr) {
    long long eb = ptr->ptr_elem_bytes > 0 ? ptr->ptr_elem_bytes : 1;
    if (ptr->view && ptr->view_offset >= ptr->view_base && (ptr->view_offset - ptr->view_base) % eb == 0)
        return (ptr->view_offset - ptr->view_base) / eb;
    return 0;
}

int safe_sizeof_var(SafeCtx *ctx, SafeState *state, const char *name, long long *bytes) {
    int vi = safe_var_find(state, name);
    if (vi < 0) return 0;
    const char *tn = state->vars[vi].type_name;
    SafeStructDef *def = safe_struct_find(ctx, tn);
    if (def) { *bytes = def->size; return 1; }
    const char *lb = tn ? strchr(tn, '[') : NULL, *rb = lb ? strchr(lb, ']') : NULL;
    if (lb && rb) {
        char etype[96] = ""; size_t pre = (size_t)(lb - tn); if (pre >= sizeof(etype)) pre = sizeof(etype) - 1;
        memcpy(etype, tn, pre); etype[pre] = 0;
        long long n = 0; int ok = 1;
        for (const char *q = lb + 1; q < rb; ++q) { if (!isdigit((unsigned char)*q) || n > 1000000) { ok = 0; break; } n = n * 10 + (*q - '0'); }
        char canon[64] = ""; int ip = 0, w = 0, u = 0;
        if (ok && n > 0 && safe_type_from_text(etype, 0, canon, sizeof(canon), &ip, &w, &u) && (w > 0 || ip)) {
            *bytes = n * (ip ? 8 : (w / 8)); return 1;
        }
    }
    SafeVal sv = state->vars[vi].val;
    if (sv.kind == SAFE_V_PTR) { *bytes = 8; return 1; }
    if (sv.kind == SAFE_V_INT && sv.width > 0) { *bytes = sv.width / 8; return 1; }
    return 0;
}

int safe_sizeof_member(SafeCtx *ctx, SafeState *state, const char *base, const char *field, long long *bytes) {
    int vi = safe_var_find(state, base); if (vi < 0) return 0;
    SafeStructDef *def = safe_struct_find(ctx, state->vars[vi].type_name); if (!def) return 0;
    for (size_t i = 0; i < def->field_count; ++i)
        if (!strcmp(def->fields[i].name, field)) { *bytes = def->fields[i].bytes; return 1; }
    return 0;
}

int safe_sizeof_array_elem(SafeCtx *ctx, SafeState *state, const char *name, long long *bytes) {
    int vi = safe_var_find(state, name); if (vi < 0) return 0;
    char etype[96] = ""; int len = 0;
    if (!safe_array_meta(state->vars[vi].type_name, etype, sizeof(etype), &len)) {
        const char *tn = state->vars[vi].type_name; if (!tn) return 0;
        int stars = 0; for (const char *q = tn; *q; ++q) if (*q == '*') ++stars;
        if (stars <= 0) return 0;
        if (stars >= 2) { *bytes = 8; return 1; }
        char base[96] = ""; size_t bn = 0;
        for (const char *q = tn; *q && *q != '*' && bn + 1 < sizeof(base); ++q) base[bn++] = *q;
        while (bn > 0 && base[bn - 1] == ' ') base[--bn] = 0;
        SafeStructDef *pd = safe_struct_find(ctx, base);
        if (pd) { *bytes = pd->size; return 1; }
        char canon[64] = ""; int ip = 0, w = 0, u = 0;
        if (safe_type_from_text(base, 0, canon, sizeof(canon), &ip, &w, &u) && w > 0) *bytes = w / 8; else *bytes = 8;
        return 1;
    }
    int ip = 0, w = 0, u = 0; char canon[64] = "";
    if (!safe_type_from_text(etype, 0, canon, sizeof(canon), &ip, &w, &u) || (!ip && w <= 0)) return 0;
    *bytes = ip ? 8 : (w / 8); return 1;
}

int safe_sizeof_member_elem(SafeCtx *ctx, SafeState *state, const char *base, const char *field, long long *bytes) {
    int vi = safe_var_find(state, base); if (vi < 0) return 0;
    SafeStructDef *def = safe_struct_find(ctx, state->vars[vi].type_name); if (!def) return 0;
    for (size_t i = 0; i < def->field_count; ++i) if (!strcmp(def->fields[i].name, field)) {
        SafeStructField *f = &def->fields[i];
        if (f->is_array) { *bytes = f->elem_bytes; return 1; }
        if (!f->is_ptr) return 0;
        int stars = 0; for (const char *q = f->type; *q; ++q) if (*q == '*') ++stars;
        if (stars >= 2) { *bytes = 8; return 1; }
        char base[96] = ""; size_t bn = 0;
        for (const char *q = f->type; *q && *q != '*' && bn + 1 < sizeof(base); ++q) base[bn++] = *q;
        while (bn > 0 && base[bn - 1] == ' ') base[--bn] = 0;
        SafeStructDef *pd = safe_struct_find(ctx, base);
        if (pd) { *bytes = pd->size; return 1; }
        char canon[64] = ""; int ip = 0, w = 0, u = 0;
        if (safe_type_from_text(base, 0, canon, sizeof(canon), &ip, &w, &u) && w > 0) *bytes = w / 8; else *bytes = 8;
        return 1;
    }
    return 0;
}

int safe_sizeof_deref(SafeCtx *ctx, SafeState *state, const char *name, int stars, long long *bytes) {
    int vi = safe_var_find(state, name); if (vi < 0 || stars <= 0) return 0;
    const char *tn = state->vars[vi].type_name; if (!tn) return 0;
    int have = 0; for (const char *q = tn; *q; ++q) if (*q == '*') ++have;
    if (stars > have) return 0;
    int rem = have - stars;
    if (rem >= 1) { *bytes = 8; return 1; }
    char base[96] = ""; size_t bn = 0;
    for (const char *q = tn; *q && *q != '*' && bn + 1 < sizeof(base); ++q) base[bn++] = *q;
    while (bn > 0 && base[bn - 1] == ' ') base[--bn] = 0;
    SafeStructDef *pd = safe_struct_find(ctx, base);
    if (pd) { *bytes = pd->size; return 1; }
    char canon[64] = ""; int ip = 0, w = 0, u = 0;
    if (safe_type_from_text(base, 0, canon, sizeof(canon), &ip, &w, &u) && w > 0) { *bytes = w / 8; return 1; }
    return 0;
}
