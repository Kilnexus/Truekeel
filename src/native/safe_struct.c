#include "safe_internal.h"
#include "safe_walk_internal.h"

static long long ss_up(long long v, long long a) { return (v + a - 1) / a * a; }

/* Model a pointer-typed field of a caller-owned parameter object as a
   symbolic caller-owned child generation. Aggregate children have their real
   layout; scalar buffers are accessible only under an explicit per-call-site
   field-buffer precondition recorded when the buffer is indexed. */
static SafeVal ss_symbolic_field(SafeCtx *ctx, SafeState *state, const char *field_type,
                                 const char *owner_key, long line) {
    char canon[80] = ""; int ip = 0, width = 0, uns = 0;
    int ok = safe_type_from_text(field_type, ctx->lang, canon, sizeof(canon), &ip, &width, &uns);
    const char *base = ok && canon[0] ? canon : "int32";
    SafeStructDef *def = safe_struct_find(ctx, base);
    SafeRes r; memset(&r, 0, sizeof(r));
    r.alive = 1; r.refcount = 1; r.param_index = -1; r.escaped = 1;
    r.symbolic_input = 1;
    r.type_name = (char *)base;
    r.source_file = (char *)ctx->file; r.line = line;
    r.owner_var = (char *)owner_key;
    if (def && def->size > 0) {
        r.capacity = def->size; r.raw_bytes = 1;
        r.elem_bytes = (int)def->size;
        r.elem_align = (int)(def->align > 0 ? def->align : 1);
    } else {
        r.symbolic_access = 1; r.raw_bytes = 0;
        r.elem_bytes = ok && width > 0 ? width / 8 : 1;
        r.elem_align = r.elem_bytes; r.capacity = 0;
    }
    if (r.elem_bytes <= 0) r.elem_bytes = 1;
    int id = -1;
    SafeVal v = safe_val_unknown();
    if (!safe_add_resource(state, &r, &id)) return v;
    v.kind = SAFE_V_PTR; v.ptr_state = SAFE_P_RESOURCE; v.res_id = id;
    v.maybe_null = 1; v.nonzero = 0;
    v.ptr_elem_bytes = r.elem_bytes; v.ptr_elem_align = r.elem_bytes; v.ptr_base_align = r.elem_bytes;
    snprintf(v.ptr_type, sizeof(v.ptr_type), "%s", base);
    return v;
}

void safe_struct_free(SafeCtx *ctx) {
    if (!ctx) return;
    for (size_t i = 0; i < ctx->struct_count; ++i) {
        SafeStructDef *d = &ctx->structs[i];
        free(d->name);
        for (size_t k = 0; k < d->field_count; ++k) free(d->fields[k].name);
        free(d->fields);
    }
    free(ctx->structs);
    ctx->structs = NULL; ctx->struct_count = 0; ctx->structs_loaded = 0;
}

static int ss_add_field(SafeCtx *ctx, const SafeTokens *t, size_t start, size_t end, SafeStructDef *d,
                        long long *size, long long *max_align) {
    (void)ctx;
    if (end <= start + 1) return 0;
    for (size_t i = start; i < end; ++i)
        if (!strcmp(t->items[i].text, ",") || !strcmp(t->items[i].text, ":")) return 0;
    size_t name_pos = end - 1; int is_array = 0; long long array_len = 0;
    if (t->items[end - 1].kind == SAFE_ST_PUNCT && !strcmp(t->items[end - 1].text, "]")) {
        if (end < start + 5 || strcmp(t->items[end - 3].text, "[") || t->items[end - 2].kind != SAFE_ST_NUM) return 0;
        const char *num = t->items[end - 2].text; long long n = 0;
        if (!*num) return 0;
        for (const char *q = num; *q; ++q) { if (!isdigit((unsigned char)*q)) return 0; if (n > 1000000) return 0; n = n * 10 + (*q - '0'); }
        if (n <= 0 || n > 1000000) return 0;
        is_array = 1; array_len = n; name_pos = end - 4;
    }
    for (size_t i = start; i < name_pos; ++i)
        if (!strcmp(t->items[i].text, "[") || !strcmp(t->items[i].text, "]")) return 0;
    if (t->items[name_pos].kind != SAFE_ST_IDENT) return 0;
    char type[96] = "", name[64] = "";
    snprintf(name, sizeof(name), "%s", t->items[name_pos].text);
    int ptr = 0, saw_struct = 0;
    for (size_t i = start; i < name_pos; ++i) {
        const char *s = t->items[i].text;
        if (t->items[i].kind == SAFE_ST_PUNCT && s[0] == '*') {
            for (const char *q = s; *q; ++q) if (*q == '*') { ptr = 1; strncat(type, "*", sizeof(type) - strlen(type) - 1); }
            if (s[strspn(s, "*")]) return 0;
        }
        else if (t->items[i].kind == SAFE_ST_IDENT) {
            if (!strcmp(s, "struct")) saw_struct = 1;
            strncat(type, s, sizeof(type) - strlen(type) - 1);
        } else return 0;
        if (strlen(type) + 8 >= sizeof(type)) return 0;
    }
    if (!type[0]) return 0;
    int is_ptr = 0, width = 0, is_unsigned = 0; char canon[64] = "";
    long long bytes = 0, align = 0, off = 0;
    if (ptr) { is_ptr = 1; width = 64; is_unsigned = 1; bytes = 8; align = 8; }
    else {
        if (saw_struct) return 0;
        if (!safe_type_from_text(type, 0, canon, sizeof(canon), &is_ptr, &width, &is_unsigned) ||
            is_ptr || width <= 0) return 0;
        bytes = width / 8; align = bytes > 8 ? 8 : bytes;
    }
    long long elem_bytes = bytes;
    if (is_array) bytes *= array_len;
    off = ss_up(*size, align);
    SafeStructField *nf = (SafeStructField *)realloc(d->fields, (d->field_count + 1) * sizeof(*nf));
    if (!nf) return 0;
    d->fields = nf;
    SafeStructField *f = &d->fields[d->field_count];
    memset(f, 0, sizeof(*f));
    f->name = tk_strdup(name); if (!f->name) return 0;
    snprintf(f->type, sizeof(f->type), "%s", type);
    f->is_ptr = is_ptr; f->width = width; f->is_unsigned = is_unsigned;
    f->is_array = is_array; f->array_len = (int)array_len; f->elem_bytes = (int)elem_bytes;
    f->offset = off; f->bytes = bytes; f->align = align;
    ++d->field_count;
    *size = off + bytes;
    if (align > *max_align) *max_align = align;
    return 1;
}

static void ss_scan(SafeCtx *ctx) {
    if (ctx->structs_loaded) return;
    ctx->structs_loaded = 1;
    const SafeTokens *t = ctx->tokens;
    if (!t) return;
    if (t->layouts) { safe_load_layouts(ctx,t->layouts); return; }
    for (size_t i = 0; i + 3 < t->len; ++i) {
        if (t->items[i].kind != SAFE_ST_IDENT || strcmp(t->items[i].text, "struct")) continue;
        size_t open = 0; const char *name = NULL;
        if (i + 1 < t->len && t->items[i + 1].kind == SAFE_ST_PUNCT && !strcmp(t->items[i + 1].text, "{")) {
            open = i + 1;
            size_t ac = safe_match_delim(t, open, t->len);
            if (ac == SIZE_MAX) break;
            if (ac + 1 >= t->len || t->items[ac + 1].kind != SAFE_ST_IDENT) { i = ac; continue; }
            name = t->items[ac + 1].text;
        } else if (i + 2 < t->len && t->items[i + 1].kind == SAFE_ST_IDENT && t->items[i + 2].kind == SAFE_ST_PUNCT &&
                   !strcmp(t->items[i + 2].text, "{")) {
            open = i + 2; name = t->items[i + 1].text;
        } else continue;
        size_t close = safe_match_delim(t, open, t->len);
        if (close == SIZE_MAX) break;
        int dup = 0;
        for (size_t d = 0; d < ctx->struct_count; ++d) if (!strcmp(ctx->structs[d].name, name)) dup = 1;
        SafeStructDef def; memset(&def, 0, sizeof(def));
        def.name = tk_strdup(name);
        long long size = 0, max_align = 1;
        int valid = def.name != NULL && close > i + 3;
        size_t j = open + 1;
        while (valid && j < close) {
            if (t->items[j].kind == SAFE_ST_PUNCT && !strcmp(t->items[j].text, ";")) { ++j; continue; }
            size_t semi = j;
            while (semi < close && !(t->items[semi].kind == SAFE_ST_PUNCT && !strcmp(t->items[semi].text, ";"))) {
                if (!strcmp(t->items[semi].text, "{")) { valid = 0; break; }
                ++semi;
            }
            if (!valid || semi >= close) { valid = 0; break; }
            if (!ss_add_field(ctx, t, j, semi, &def, &size, &max_align)) { valid = 0; break; }
            j = semi + 1;
        }
        if (valid && !dup) {
            SafeStructDef *next = (SafeStructDef *)realloc(ctx->structs, (ctx->struct_count + 1) * sizeof(*next));
            if (next) {
                ctx->structs = next;
                def.size = ss_up(size, max_align); def.align = max_align;
                ctx->structs[ctx->struct_count++] = def;
                def.name = NULL; def.fields = NULL; def.field_count = 0;
            } else valid = 0;
        }
        if (def.name) free(def.name);
        for (size_t k = 0; k < def.field_count; ++k) free(def.fields[k].name);
        free(def.fields);
        i = close;
    }
}

SafeStructDef *safe_struct_find(SafeCtx *ctx, const char *type_name) {
    ss_scan(ctx);
    if (!type_name) return NULL;
    const char *n = type_name;
    while (*n && isspace((unsigned char)*n)) ++n;
    if (!strncmp(n, "struct", 6)) { n += 6; while (*n && isspace((unsigned char)*n)) ++n; }
    char clean[80] = ""; size_t k = 0;
    for (const char *p = n; *p && k + 1 < sizeof(clean); ++p) {
        if (*p == '*') continue;
        if (!isspace((unsigned char)*p)) clean[k++] = *p;
    }
    for (size_t i = 0; i < ctx->struct_count; ++i)
        if (!strcmp(ctx->structs[i].name, clean)) return &ctx->structs[i];
    return NULL;
}

int safe_struct_is_aggregate(SafeCtx *ctx, const char *type_name) {
    return type_name && !strchr(type_name, '*') && safe_struct_find(ctx, type_name) != NULL;
}

int safe_struct_decl(SafeCtx *ctx, SafeState *state, const char *vname, const char *type_name,
                     int zero_init, long line) {
    SafeStructDef *def = safe_struct_find(ctx, type_name);
    if (!def) return 0;
    for (size_t i = 0; i < def->field_count; ++i) {
        const SafeStructField *f = &def->fields[i];
        char full[192]; snprintf(full, sizeof(full), "%s.%s", vname, f->name);
        if (safe_var_find(state, full) >= 0) continue;
        if (f->is_array) {
            if (!zero_init) continue;
            SafeVal av = safe_val_unknown();
            av.kind = SAFE_V_PTR; av.ptr_state = SAFE_P_STACK; av.res_id = -1; av.nonzero = 1;
            av.view = 1; av.view_offset = 0; av.view_len = f->array_len; av.view_readonly = 0;
            av.ptr_elem_bytes = f->elem_bytes; av.ptr_elem_align = f->align; av.ptr_base_align = f->align;
            av.stack_name = tk_strdup(full);
            char canon[64] = ""; int ip = 0, w = 0, u = 0;
            if (safe_type_from_text(f->type, 0, canon, sizeof(canon), &ip, &w, &u)) snprintf(av.ptr_type, sizeof(av.ptr_type), "%s", f->is_ptr ? "void" : canon);
            char arrtype[160]; snprintf(arrtype, sizeof(arrtype), "%s[%d]", f->type, f->array_len);
            if (!safe_state_add_var(state, full, arrtype, av)) {
                safe_gap(ctx, "TK.ANALYSIS.REPORT", line, "cannot record aggregate array variable");
                return 0;
            }
            if (f->array_len <= 64) for (int k = 0; k < f->array_len; ++k) {
                char elemname[192]; snprintf(elemname, sizeof(elemname), "%s[%d]", full, k);
                SafeVal ev = f->is_ptr ? safe_val_null() : safe_val_int(0, 0, f->width, f->is_unsigned, 1);
                if (!safe_state_add_var(state, elemname, f->type, ev)) {
                    safe_gap(ctx, "TK.ANALYSIS.REPORT", line, "cannot record aggregate array element");
                    return 0;
                }
            }
            continue;
        }
        SafeVal val = safe_val_uninit();
        if (f->is_ptr) {
            if (zero_init) val = safe_val_null();
            else { val = safe_val_unknown(); val.kind = SAFE_V_PTR; val.ptr_state = SAFE_P_UNINIT; val.res_id = -1; }
        } else if (zero_init) val = safe_val_int(0, 0, f->width, f->is_unsigned, 1);
        if (!safe_state_add_var(state, full, f->type, val)) {
            safe_gap(ctx, "TK.ANALYSIS.REPORT", line, "cannot record aggregate field variable");
            return 0;
        }
    }
    return 1;
}

int safe_struct_member(SafeCtx *ctx, SafeState *state, const char *base, const char *field,
                       SafeVal *out) {
    int bi = safe_var_find(state, base);
    if (bi < 0) return 0;
    SafeStructDef *def = safe_struct_find(ctx, state->vars[bi].type_name);
    if (!def) return 0;
    int found = 0;
    for (size_t i = 0; i < def->field_count; ++i)
        if (!strcmp(def->fields[i].name, field)) { found = 1; break; }
    if (!found) return 0;
    char full[192]; snprintf(full, sizeof(full), "%s.%s", base, field);
    int vi = safe_var_find(state, full);
    if (vi < 0) return 0;
    if (out) *out = state->vars[vi].val;
    return 1;
}

int safe_struct_pointer_field(SafeCtx *ctx, SafeState *state, const SafeVal *ptr, const char *field,
                              long line, int is_write, SafeVal *out, char *var_path, size_t path_cap) {
    *out = safe_val_unknown();
    if (var_path && path_cap) var_path[0] = 0;
    if (!ptr || ptr->kind != SAFE_V_PTR) return 0;
    if (ptr->ptr_state == SAFE_P_STACK) {
        if (!ptr->stack_name || !safe_struct_member(ctx, state, ptr->stack_name, field, out)) return 0;
        if (var_path && path_cap) snprintf(var_path, path_cap, "%s.%s", ptr->stack_name, field);
        return 1;
    }
    if (ptr->ptr_state == SAFE_P_UNKNOWN && ptr->stack_name && ptr->ptr_type[0]) {
        /* A pointer parameter has explicit preconditions. Each accessed field
           is backed by a shadow variable keyed by the parameter origin. While
           the shadow still represents caller input, a read requires readable
           bytes and a write requires writable bytes; known calls discharge
           those extents separately. A locally written field is no longer
           caller input, so a later read observes this function's own write. */
        if (ptr->param_origin) {
            if (safe_param_released(ctx, ptr->stack_name)) {
                safe_violation(ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line,
                               "aggregate member access through a released pointer parameter");
                return 1;
            }
            SafeStructDef *udef = safe_struct_find(ctx, ptr->ptr_type);
            if (!udef) return 0;
            SafeStructField *ufld = NULL;
            for (size_t i = 0; i < udef->field_count; ++i)
                if (!strcmp(udef->fields[i].name, field)) ufld = &udef->fields[i];
            if (!ufld) return 0;
            char key[192];
            snprintf(key, sizeof(key), "@p%s.%s", ptr->stack_name, field);
            int vi = safe_var_find(state, key);
            if (vi < 0) {
                SafeVal iv;
                if (ufld->is_ptr) {
                    char owner_key[192];
                    snprintf(owner_key, sizeof(owner_key), "@p%s.%s", ptr->stack_name, field);
                    iv = ss_symbolic_field(ctx, state, ufld->type, owner_key, line);
                } else {
                    iv = safe_val_int(0, 0, ufld->width, ufld->is_unsigned, 0);
                }
                if (!safe_state_add_var(state, key, ufld->type, iv)) return 0;
                vi = safe_var_find(state, key);
                if (vi >= 0) state->vars[vi].param_input = 1;
            }
            long long base = ptr->view ? ptr->view_offset : 0;
            long long lo = base + ufld->offset, hi = lo + ufld->bytes;
            if (is_write) { if (vi >= 0 && state->vars[vi].param_input) safe_note_param_write(ctx, ptr, lo, hi, line); }
            else if (vi >= 0 && state->vars[vi].param_input) safe_note_param_read(ctx, ptr, lo, hi, line);
            if (vi >= 0) *out = state->vars[vi].val;
            if (var_path && path_cap) snprintf(var_path, path_cap, "%s", key);
            return 1;
        }
        safe_gap(ctx, "TK.ANALYSIS.UNKNOWN_POINTER", line,
                 "aggregate member access through a pointer with unknown provenance");
        return 1;
    }
    if (ptr->ptr_state != SAFE_P_RESOURCE) return 0;
    SafeStructDef *def = safe_struct_find(ctx, ptr->ptr_type);
    if (!def) return 0;
    SafeStructField *fld = NULL;
    for (size_t i = 0; i < def->field_count; ++i) if (!strcmp(def->fields[i].name, field)) fld = &def->fields[i];
    if (!fld) return 0;
    int ri = safe_res_find(state, ptr->res_id);
    if (ri < 0) { safe_gap(ctx, "TK.ANALYSIS.UNKNOWN_POINTER", line, "member access through an unknown resource id"); return 1; }
    SafeRes *res = &state->resources[ri];
    {
        long long mlo = (ptr->view ? ptr->view_offset : 0) + fld->offset;
        long long mhi = mlo + fld->bytes;
        if (is_write) safe_res_note_write(res, mlo, mhi); else safe_res_note_read(res, mlo, mhi);
    }
    if (!res->alive) { safe_violation(ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line, "aggregate member access through released resource"); return 1; }
    if (res->thread_pending) { safe_violation(ctx, 3, "TK.THREAD.OWNER_CONFLICT", line, "aggregate member access while ownership handed to thread"); return 1; }
    if (res->pending_transfer) { safe_violation(ctx, 3, "TK.TRANSFER.UNKNOWN_OUTCOME", line, "aggregate member access during unresolved transfer"); return 1; }
    if (is_write && ptr->view && ptr->view_readonly) { safe_violation(ctx, 0, "TK.MEMORY.READONLY_WRITE", line, "write to aggregate member through read-only view"); return 1; }
    long long cap = ptr->view ? ptr->view_len : res->capacity;
    if (cap < 0) { safe_gap(ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line, "aggregate resource capacity not proven at acquisition"); return 1; }
    if (fld->offset < 0 || fld->offset + fld->bytes > cap) {
        TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "aggregate field %s [%lld,%lld) exceeds proven capacity %lld", field, fld->offset, fld->offset + fld->bytes, cap);
        safe_violation(ctx, 0, "TK.MEMORY.BOUNDS", line, d.data); tk_buf_free(&d); return 1;
    }
    if (fld->is_array) {
        if (is_write) { safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "whole aggregate array assignment is unsupported"); return 1; }
        SafeVal av = safe_val_unknown();
        av.kind = SAFE_V_PTR; av.ptr_state = SAFE_P_RESOURCE; av.res_id = ptr->res_id; av.nonzero = 1;
        av.view = 1; av.view_offset = (ptr->view ? ptr->view_offset : 0) + fld->offset; av.view_len = fld->array_len; av.view_readonly = ptr->view ? ptr->view_readonly : 0;
        av.view_base = av.view_offset;
        av.ptr_elem_bytes = fld->elem_bytes; av.ptr_elem_align = fld->align; av.ptr_base_align = fld->align;
        char canon[64] = ""; int ip = 0, w = 0, u = 0;
        if (safe_type_from_text(fld->type, 0, canon, sizeof(canon), &ip, &w, &u)) snprintf(av.ptr_type, sizeof(av.ptr_type), "%s", fld->is_ptr ? "void" : canon);
        if (!ptr->view) {
            char basekey[96]; snprintf(basekey, sizeof(basekey), "@r%d.%s", res->id, field);
            int bvi = safe_var_find(state, basekey);
            if (bvi < 0) {
                char arrtype[160]; snprintf(arrtype, sizeof(arrtype), "%s[%d]", fld->type, fld->array_len);
                if (!safe_state_add_var(state, basekey, arrtype, safe_val_unknown())) {
                    safe_gap(ctx, "TK.ANALYSIS.REPORT", line, "cannot record heap array base variable"); return 1;
                }
            }
            if (fld->array_len <= 64) for (int k = 0; k < fld->array_len; ++k) {
                char elemkey[192]; snprintf(elemkey, sizeof(elemkey), "%s[%d]", basekey, k);
                if (safe_var_find(state, elemkey) < 0) {
                    SafeVal ev;
                    if (res->zeroed) {
                        if (fld->is_ptr) ev = safe_val_null();
                        else ev = safe_val_int(0, 0, fld->width, fld->is_unsigned, 1);
                    } else if (res->param_index >= 0) {
                        /* Caller-provided memory is initialized but its value is
                           unconstrained until the summary precondition is checked. */
                        if (fld->is_ptr) {
                            ev = safe_val_unknown(); ev.kind = SAFE_V_PTR;
                            ev.ptr_state = SAFE_P_UNKNOWN; ev.maybe_null = 1; ev.res_id = -1;
                        } else ev = safe_val_int(0, 0, fld->width, fld->is_unsigned, 0);
                    } else ev = safe_val_uninit();
                    if (!safe_state_add_var(state, elemkey, fld->type, ev)) {
                        safe_gap(ctx, "TK.ANALYSIS.REPORT", line, "cannot record heap array element"); return 1;
                    }
                }
            }
            av.stack_name = tk_strdup(basekey);
        }
        *out = av; return 1;
    }
    if (!ptr->view) {
        char key[96]; snprintf(key, sizeof(key), "@r%d.%s", res->id, field);
        int vi = safe_var_find(state, key);
        if (vi < 0) {
            SafeVal init;
            if (fld->is_ptr) {
                if (res->zeroed) init = safe_val_null();
                else if (res->param_index >= 0 || res->symbolic_input) {
                    char owner_key[192];
                    if (res->param_index >= 0 && res->owner_var && *res->owner_var)
                        snprintf(owner_key, sizeof(owner_key), "@p%s.%s", res->owner_var, field);
                    else
                        snprintf(owner_key, sizeof(owner_key), "@r%d.%s", res->id, field);
                    init = ss_symbolic_field(ctx, state, fld->type, owner_key, line);
                }
                else { init = safe_val_unknown(); init.kind = SAFE_V_PTR; init.ptr_state = SAFE_P_UNINIT; init.res_id = -1; }
            } else if (res->zeroed) init = safe_val_int(0, 0, fld->width, fld->is_unsigned, 1);
            else if (res->param_index >= 0 || res->symbolic_input) init = safe_val_int(0, 0, fld->width, fld->is_unsigned, 0);
            else init = safe_val_uninit();
            if (!safe_state_add_var(state, key, fld->type, init)) {
                safe_gap(ctx, "TK.ANALYSIS.REPORT", line, "cannot record aggregate heap field variable");
                return 1;
            }
            vi = safe_var_find(state, key);
        }
        if (is_write) {
            if (var_path && path_cap) snprintf(var_path, path_cap, "%s", key);
            return 1;
        }
        if (vi >= 0) *out = state->vars[vi].val;
        return 1;
    }
    if (fld->is_ptr) {
        *out = safe_val_unknown(); out->kind = SAFE_V_PTR; out->ptr_state = SAFE_P_UNKNOWN; out->maybe_null = 1; out->res_id = -1;
        snprintf(out->ptr_type, sizeof(out->ptr_type), "%.*s", (int)(strcspn(fld->type, "*") < sizeof(out->ptr_type) ? strcspn(fld->type, "*") : sizeof(out->ptr_type) - 1), fld->type);
    } else *out = safe_val_int(0, 0, fld->width, fld->is_unsigned, 0);
    return 1;
}

int safe_array_meta(const char *type_name, char *elem_type, size_t cap, int *len) {
    if (!type_name) return 0;
    const char *lb = strchr(type_name, '['), *rb = lb ? strchr(lb, ']') : NULL;
    if (!lb || !rb || lb == type_name || rb == lb + 1) return 0;
    long long n = 0;
    for (const char *q = lb + 1; q < rb; ++q) { if (!isdigit((unsigned char)*q) || n > 1000000) return 0; n = n * 10 + (*q - '0'); }
    if (n <= 0 || n > 1000000) return 0;
    size_t pre = (size_t)(lb - type_name); if (pre >= cap) pre = cap - 1;
    memcpy(elem_type, type_name, pre); elem_type[pre] = 0; *len = (int)n; return 1;
}
