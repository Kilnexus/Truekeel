#include "safe_internal.h"

SafeVal safe_val_unknown(void) {
    SafeVal v;
    memset(&v, 0, sizeof(v));
    v.kind = SAFE_V_UNKNOWN;
    v.res_id = -1;
    v.pending_res_id = -1;
    return v;
}

SafeVal safe_val_int(long long lo, long long hi, int width, int is_unsigned, int range_known) {
    SafeVal v = safe_val_unknown();
    v.kind = SAFE_V_INT;
    v.width = width;
    v.is_unsigned = is_unsigned;
    v.range_known = range_known;
    v.lo = lo;
    v.hi = hi;
    return v;
}

SafeVal safe_val_null(void) {
    SafeVal v = safe_val_unknown();
    v.kind = SAFE_V_PTR;
    v.ptr_state = SAFE_P_NULL;
    v.res_id = -1;
    v.maybe_null = 1;
    return v;
}

SafeVal safe_val_uninit(void) {
    SafeVal v = safe_val_unknown();
    v.kind = SAFE_V_UNINIT;
    v.res_id = -1;
    return v;
}

int safe_type_info(const char *canon, int lang, int *width, int *is_unsigned) {
    (void)lang;
    *width = 0; *is_unsigned = 0;
    if (!canon) return 0;
    if (!strcmp(canon, "bool")) { *width = 1; *is_unsigned = 1; return 1; }
    if (!strcmp(canon, "float")) { *width = 32; *is_unsigned = 0; return 1; }
    if (!strcmp(canon, "double")) { *width = 64; *is_unsigned = 0; return 1; }
    if (!strncmp(canon, "uint", 4)) {
        int w = atoi(canon + 4); if (w == 8 || w == 16 || w == 32 || w == 64) { *width = w; *is_unsigned = 1; return 1; }
    }
    if (!strncmp(canon, "int", 3)) {
        int w = atoi(canon + 3); if (w == 8 || w == 16 || w == 32 || w == 64) { *width = w; *is_unsigned = 0; return 1; }
    }
    if (!strcmp(canon, "usize")) { *width = 64; *is_unsigned = 1; return 1; }
    if (!strcmp(canon, "isize")) { *width = 64; *is_unsigned = 0; return 1; }
    return 0;
}

static char *safe_dup(const char *s) { return tk_strdup(s ? s : ""); }

int safe_var_find(const SafeState *state, const char *name) {
    for (size_t i = 0; i < state->var_count; ++i)
        if (!strcmp(state->vars[i].name, name)) return (int)i;
    return -1;
}

int safe_state_add_var(SafeState *state, const char *name, const char *type_name, SafeVal val) {
    if (val.stack_name) { char *dup = safe_dup(val.stack_name); if (!dup) return 0; val.stack_name = dup; }
    int existing = safe_var_find(state, name);
    if (existing >= 0) {
        SafeVar *v = &state->vars[existing];
        free(v->val.stack_name);
        v->val = val;
        if (type_name && *type_name && !v->type_name) v->type_name = safe_dup(type_name);
        return 1;
    }
    SafeVar *next = (SafeVar *)tk_realloc(state->vars, (state->var_count + 1) * sizeof(SafeVar));
    if (!next) return 0;
    state->vars = next;
    SafeVar *v = &state->vars[state->var_count++];
    v->name = safe_dup(name);
    v->type_name = safe_dup(type_name);
    v->val = val;
    v->param_input = 0;
    return v->name && v->type_name;
}

int safe_res_find(SafeState *state, int id) {
    for (size_t i = 0; i < state->res_count; ++i) if (state->resources[i].id == id) return (int)i;
    return -1;
}

const SafeRes *safe_res_find_const(const SafeState *state, int id) {
    for (size_t i = 0; i < state->res_count; ++i) if (state->resources[i].id == id) return &state->resources[i];
    return NULL;
}

int safe_add_resource(SafeState *state, const SafeRes *res, int *id_out) {
    int id = 1;
    for (size_t i = 0; i < state->res_count; ++i) if (state->resources[i].id >= id) id = state->resources[i].id + 1;
    SafeRes *next = (SafeRes *)tk_realloc(state->resources, (state->res_count + 1) * sizeof(SafeRes));
    if (!next) return 0;
    state->resources = next;
    SafeRes *r = &state->resources[state->res_count++];
    *r = *res;
    r->id = id;
    r->type_name = safe_dup(res->type_name);
    r->source_file = safe_dup(res->source_file);
    r->owner_var = res->owner_var ? safe_dup(res->owner_var) : NULL;
    if (id_out) *id_out = id;
    return r->type_name && r->source_file;
}

void safe_res_note_read(SafeRes *res, long long lo, long long hi) {
    if (!res || hi <= lo) return;
    if (!res->has_read) { res->has_read = 1; res->read_lo = lo; res->read_hi = hi; }
    else { if (lo < res->read_lo) res->read_lo = lo; if (hi > res->read_hi) res->read_hi = hi; }
    res->may_read = 1;
}

void safe_res_note_write(SafeRes *res, long long lo, long long hi) {
    if (!res || hi <= lo) return;
    if (!res->has_write) { res->has_write = 1; res->write_lo = lo; res->write_hi = hi; }
    else { if (lo < res->write_lo) res->write_lo = lo; if (hi > res->write_hi) res->write_hi = hi; }
    res->may_write = 1;
}

int safe_state_clone(const SafeState *src, SafeState *dst) {
    memset(dst, 0, sizeof(*dst));
    dst->init_object = src->init_object; dst->init_cursor = src->init_cursor;
    dst->init_child = src->init_child; dst->init_root = src->init_root;
    for (size_t i = 0; i < src->var_count; ++i) {
        SafeVar *next = (SafeVar *)tk_realloc(dst->vars, (dst->var_count + 1) * sizeof(SafeVar));
        if (!next) goto fail;
        dst->vars = next;
        SafeVar *v = &dst->vars[dst->var_count++];
        *v = src->vars[i];
        v->name = safe_dup(src->vars[i].name);
        v->type_name = safe_dup(src->vars[i].type_name);
        v->val.stack_name = src->vars[i].val.stack_name ? safe_dup(src->vars[i].val.stack_name) : NULL;
        if (!v->name || !v->type_name) goto fail;
    }
    for (size_t i = 0; i < src->res_count; ++i) {
        SafeRes *next = (SafeRes *)tk_realloc(dst->resources, (dst->res_count + 1) * sizeof(SafeRes));
        if (!next) goto fail;
        dst->resources = next;
        SafeRes *r = &dst->resources[dst->res_count++];
        *r = src->resources[i];
        r->type_name = safe_dup(src->resources[i].type_name);
        r->source_file = safe_dup(src->resources[i].source_file);
        r->owner_var = src->resources[i].owner_var ? safe_dup(src->resources[i].owner_var) : NULL;
        if (!r->type_name || !r->source_file) goto fail;
    }
    if (src->borrow_count) {
        dst->borrows = (SafeBorrow *)tk_malloc(src->borrow_count * sizeof(SafeBorrow));
        if (!dst->borrows) goto fail;
        memcpy(dst->borrows, src->borrows, src->borrow_count * sizeof(SafeBorrow));
        dst->borrow_count = src->borrow_count;
    }
    return 1;
fail:
    safe_state_free(dst);
    return 0;
}

void safe_state_free(SafeState *state) {
    if (!state) return;
    for (size_t i = 0; i < state->var_count; ++i) {
        free(state->vars[i].name); free(state->vars[i].type_name);
        free(state->vars[i].val.stack_name);
    }
    free(state->vars);
    for (size_t i = 0; i < state->res_count; ++i) {
        free(state->resources[i].type_name); free(state->resources[i].source_file);
        free(state->resources[i].owner_var);
    }
    free(state->resources);
    free(state->borrows);
    memset(state, 0, sizeof(*state));
}

int safe_val_truth(const SafeVal *v) {
    if (!v) return -1;
    if (v->kind == SAFE_V_INT && v->range_known && v->lo == v->hi) return v->lo != 0;
    if (v->kind == SAFE_V_PTR) {
        if (v->ptr_state == SAFE_P_NULL) return 0;
        if (v->ptr_state == SAFE_P_RESOURCE && !v->maybe_null) return 1;
        if (v->nonzero) return 1;
        return -1;
    }
    if (v->nonzero) return 1;
    return -1;
}

static SafeVal safe_merge_val(const SafeVal *a, const SafeVal *b) {
    if (a->kind == SAFE_V_INT && b->kind == SAFE_V_INT) {
        SafeVal r = *a;
        r.width = a->width > b->width ? a->width : b->width;
        r.is_unsigned = a->is_unsigned || b->is_unsigned;
        r.range_known = a->range_known && b->range_known;
        r.lo = a->lo < b->lo ? a->lo : b->lo;
        r.hi = a->hi > b->hi ? a->hi : b->hi;
        r.nonzero = a->nonzero && b->nonzero;
        r.kind = SAFE_V_INT;
        return r;
    }
    if (a->kind == SAFE_V_PTR && b->kind == SAFE_V_PTR) {
        SafeVal r;
        if (a->ptr_state == SAFE_P_RESOURCE && b->ptr_state == SAFE_P_NULL) {
            r = *a; r.maybe_null = 1; return r;
        }
        if (b->ptr_state == SAFE_P_RESOURCE && a->ptr_state == SAFE_P_NULL) {
            r = *b; r.maybe_null = 1; return r;
        }
        if (a->ptr_state == SAFE_P_RESOURCE && b->ptr_state == SAFE_P_RESOURCE && a->res_id == b->res_id) {
            r = *a;
            r.maybe_null = a->maybe_null || b->maybe_null;
            r.view = a->view || b->view;
            r.view_readonly = a->view_readonly && b->view_readonly;
            r.view_offset = a->view_offset < b->view_offset ? a->view_offset : b->view_offset;
            r.view_len = a->view_len > b->view_len ? a->view_len : b->view_len;
            r.view_base = a->view_base < b->view_base ? a->view_base : b->view_base;
            r.nonzero = a->nonzero && b->nonzero;
            return r;
        }
        if (a->ptr_state == b->ptr_state) return *a;
        SafeVal u = safe_val_unknown();
        u.kind = SAFE_V_PTR;
        u.ptr_state = SAFE_P_UNKNOWN;
        u.maybe_null = 1;
        return u;
    }
    if (a->kind == SAFE_V_UNINIT || b->kind == SAFE_V_UNINIT) return safe_val_uninit();
    SafeVal u = safe_val_unknown();
    if (a->kind == SAFE_V_UNKNOWN) return u;
    return u;
}

int safe_state_merge(const SafeState *a, const SafeState *b, SafeState *out) {
    if (!safe_state_clone(a, out)) return 0;
    for (size_t i = 0; i < b->var_count; ++i) {
        const SafeVar *bv = &b->vars[i];
        int ai = safe_var_find(out, bv->name);
        if (ai < 0) continue; /* declared only on one continuing path: not visible after join */
        SafeVar *av = &out->vars[ai];
        SafeVal merged = safe_merge_val(&av->val, &bv->val);
        char *merged_stack = merged.stack_name ? safe_dup(merged.stack_name) : NULL;
        free(av->val.stack_name);
        av->val = merged;
        av->val.stack_name = merged_stack;
        av->param_input = av->param_input || bv->param_input;
    }
    for (size_t i = 0; i < b->res_count; ++i) {
        const SafeRes *br = &b->resources[i];
        int ai = safe_res_find(out, br->id);
        if (ai >= 0) {
            out->resources[ai].alive = out->resources[ai].alive || br->alive;
            out->resources[ai].escaped = out->resources[ai].escaped || br->escaped;
            out->resources[ai].may_read = out->resources[ai].may_read || br->may_read;
            out->resources[ai].may_write = out->resources[ai].may_write || br->may_write;
            out->resources[ai].may_release = out->resources[ai].may_release || br->may_release;
            out->resources[ai].may_retain = out->resources[ai].may_retain || br->may_retain;
            out->resources[ai].symbolic_input = out->resources[ai].symbolic_input || br->symbolic_input;
            out->resources[ai].symbolic_access = out->resources[ai].symbolic_access || br->symbolic_access;
            if (br->has_read) {
                if (!out->resources[ai].has_read) {
                    out->resources[ai].has_read = 1;
                    out->resources[ai].read_lo = br->read_lo;
                    out->resources[ai].read_hi = br->read_hi;
                } else {
                    if (br->read_lo < out->resources[ai].read_lo) out->resources[ai].read_lo = br->read_lo;
                    if (br->read_hi > out->resources[ai].read_hi) out->resources[ai].read_hi = br->read_hi;
                }
            }
            if (br->has_write) {
                if (!out->resources[ai].has_write) {
                    out->resources[ai].has_write = 1;
                    out->resources[ai].write_lo = br->write_lo;
                    out->resources[ai].write_hi = br->write_hi;
                } else {
                    if (br->write_lo < out->resources[ai].write_lo) out->resources[ai].write_lo = br->write_lo;
                    if (br->write_hi > out->resources[ai].write_hi) out->resources[ai].write_hi = br->write_hi;
                }
            }
            out->resources[ai].maybe_fail = out->resources[ai].maybe_fail || br->maybe_fail;
            out->resources[ai].pending_transfer = out->resources[ai].pending_transfer || br->pending_transfer;
            out->resources[ai].thread_pending = out->resources[ai].thread_pending || br->thread_pending;
            out->resources[ai].callback_registered = out->resources[ai].callback_registered || br->callback_registered;
            out->resources[ai].callback_active = out->resources[ai].callback_active || br->callback_active;
            if (br->refcount > out->resources[ai].refcount) out->resources[ai].refcount = br->refcount;
        } else {
            SafeRes *next = (SafeRes *)tk_realloc(out->resources, (out->res_count + 1) * sizeof(SafeRes));
            if (!next) return 0;
            out->resources = next;
            SafeRes *r = &out->resources[out->res_count++];
            *r = *br;
            r->type_name = safe_dup(br->type_name); r->source_file = safe_dup(br->source_file);
            r->owner_var = br->owner_var ? safe_dup(br->owner_var) : NULL;
        }
    }
    for (size_t i = 0; i < b->borrow_count; ++i) {
        int found = 0;
        for (size_t j = 0; j < out->borrow_count; ++j)
            if (out->borrows[j].res_id == b->borrows[i].res_id &&
                out->borrows[j].offset == b->borrows[i].offset &&
                out->borrows[j].length == b->borrows[i].length) found = 1;
        if (found) continue;
        SafeBorrow *next = (SafeBorrow *)tk_realloc(out->borrows, (out->borrow_count + 1) * sizeof(SafeBorrow));
        if (!next) return 0;
        out->borrows = next;
        out->borrows[out->borrow_count++] = b->borrows[i];
    }
    out->summary_bottom = a->summary_bottom || b->summary_bottom;
    return 1;
}

int safe_val_to_type(const char *type_name, int lang, SafeVal *v) {
    int is_ptr = 0, width = 0, is_unsigned = 0;
    char canon[64] = "";
    if (!safe_type_from_text(type_name, lang, canon, sizeof(canon), &is_ptr, &width, &is_unsigned)) return 1;
    if (is_ptr) {
        if (v->kind == SAFE_V_INT && v->range_known && v->lo == 0 && v->hi == 0) {
            SafeVal n = safe_val_null();
            *v = n;
            return 1;
        }
        if (v->kind == SAFE_V_PTR) {
            if (v->ptr_type[0] == 0 || !strcmp(v->ptr_type, "void")) snprintf(v->ptr_type, sizeof(v->ptr_type), "%s", canon);
            if (v->ptr_elem_bytes <= 1 && strcmp(v->ptr_type, "void")) {
                int isp2 = 0, w2 = 0, u2 = 0; char c2[64] = "";
                if (safe_type_from_text(v->ptr_type, lang, c2, sizeof(c2), &isp2, &w2, &u2) && !isp2 && w2 > 0) {
                    v->ptr_elem_bytes = w2 / 8; v->ptr_elem_align = v->ptr_elem_bytes;
                }
            }
            return 1;
        }
        if (v->kind == SAFE_V_UNINIT) return 1;
        return 1;
    }
    if (v->kind == SAFE_V_INT) {
        v->width = width; v->is_unsigned = is_unsigned;
        return 1;
    }
    return 1;
}
