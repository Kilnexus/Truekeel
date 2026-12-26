#include "safe_walk_internal.h"

/* Only simple constants are side-effect free in this subset. Commit the
   initialized values together. Missing fields retain C's implicit zero. */
static int constants(const SafeTokens *t, size_t pos, size_t end,
                     const SafeStructDef *def, SafeVal *values, unsigned char *assigned) {
    size_t field = 0;
    while (pos < end) {
        if (!strcmp(t->items[pos].text,".")) {
            if (pos+2 >= end || strcmp(t->items[pos+2].text,"=")) return 0;
            for (field = 0; field < def->field_count; ++field)
                if (!strcmp(def->fields[field].name,t->items[pos+1].text)) break;
            pos += 3;
        }
        if (field >= def->field_count || pos >= end || assigned[field]) return 0;
        const SafeStructField *f = &def->fields[field];
        if (f->is_array || strstr(f->type,"float") || strstr(f->type,"double")) return 0;
        int neg = !strcmp(t->items[pos].text,"-");
        if (neg) ++pos;
        long long value; int width, uns;
        if (pos >= end || t->items[pos].kind != SAFE_ST_NUM || strlen(t->items[pos].text) >= 64 ||
            !safe_parse_number(t->items[pos].text,&value,&width,&uns) || (neg && uns)) return 0;
        if (neg) value = -value;
        if (f->is_ptr) {
            if (value) return 0;
            values[field] = safe_val_null();
        } else {
            if (f->width <= 1 || f->width > 64 || (f->is_unsigned && value < 0)) return 0;
            int bits = f->width - !f->is_unsigned;
            if (bits < 63) {
                long long limit = 1LL << bits;
                if (value >= limit || value < -limit) return 0;
            }
            values[field] = safe_val_int(value,value,f->width,f->is_unsigned,1);
        }
        assigned[field++] = 1;
        ++pos;
        if (pos < end && strcmp(t->items[pos++].text,",")) return 0;
    }
    return 1;
}

void safe_struct_initializer(SafeCtx *ctx, SafeState *state, const char *base,
                             const char *type, size_t begin, size_t end) {
    SafeStructDef *def = safe_struct_find(ctx,type);
    SafeVal values[64];
    unsigned char assigned[64] = {0};
    int known = def && def->field_count <= 64 && strlen(base) < 96;
    for (size_t i = 0; known && i < def->field_count; ++i)
        if (def->fields[i].is_array) known = 0;
    if (known) known = constants(ctx->tokens,begin,end,def,values,assigned);
    long line = ctx->tokens->items[begin].line;
    if (!known) safe_gap(ctx,"TK.ANALYSIS.UNSUPPORTED",line,"aggregate initializer requires simple scalar constants");
    for (size_t i = 0; def && i < def->field_count; ++i) {
        const SafeStructField *field = &def->fields[i];
        if (known && !assigned[i]) continue;
        char key[192];
        int len = snprintf(key,sizeof(key),"%s.%s",base,field->name);
        int vi = len < 0 || (size_t)len >= sizeof(key) ? -1 : safe_var_find(state,key);
        if (vi < 0) { safe_gap(ctx,"TK.ANALYSIS.REPORT",line,"missing aggregate field"); continue; }
        SafeVal v = known ? values[i] : safe_val_unknown();
        if (!known && field->is_ptr) { v.kind = SAFE_V_PTR; v.ptr_state = SAFE_P_UNKNOWN; v.maybe_null = 1; }
        free(state->vars[vi].val.stack_name);
        state->vars[vi].val = v;
    }
}
