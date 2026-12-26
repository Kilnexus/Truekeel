#include "safe_internal.h"

/* Clang's complete record dump reports byte offsets for the selected target.
   Accept whole, named records only. Bitfields, unions, anonymous members,
   embedded records and unfamiliar types never fall back to guessed offsets. */
static int identifier(const char *s) {
    if (!s || !*s || strlen(s) >= 64 || (!isalpha((unsigned char)*s) && *s != '_')) return 0;
    for (++s; *s; ++s) if (!isalnum((unsigned char)*s) && *s != '_') return 0;
    return 1;
}

static int member(TkJson *fields, char *decl, long long offset, long long *end) {
    char *space = strrchr(decl,' ');
    if (!space || !identifier(space+1) || offset < *end || offset > INT32_MAX) return 0;
    *space = 0;
    char *name = space+1, *bracket = strchr(decl,'[');
    int count = 0;
    if (bracket) {
        char *after;
        long n = strtol(bracket+1,&after,10);
        if (n <= 0 || n > 1000000 || strcmp(after,"]")) return 0;
        *bracket = 0;
        count = (int)n;
    }
    if (!*decl || strlen(decl) >= 96 || strpbrk(decl,"():") || strstr(decl,"_Atomic")) return 0;
    char canon[80];
    int ptr, width, uns;
    if (!safe_type_from_text(decl,0,canon,sizeof(canon),&ptr,&width,&uns)) return 0;
    if (ptr) { width = 64; uns = 1; }
    else if (width != 8 && width != 16 && width != 32 && width != 64) return 0;
    for (size_t i = 0; i < fields->as.array.len; ++i)
        if (!strcmp(name,tk_json_get_str(fields->as.array.items[i],"name",""))) return 0;
    int bytes = width/8;
    if (offset % bytes) return 0;
    *end = offset + (long long)bytes*(count ? count : 1);
    TkJson *f = tk_json_new_object(7);
    tk_json_object_set_z(f,"name",name);
    tk_json_object_set_z(f,"type",decl);
    tk_json_object_set_int(f,"offset",offset);
    tk_json_object_set_int(f,"width",width);
    tk_json_object_set_int(f,"count",count);
    tk_json_object_set_bool(f,"pointer",ptr);
    tk_json_object_set_bool(f,"unsigned",uns);
    return tk_json_array_push(fields,f);
}

TkJson *safe_clang_layouts(char *dump) {
    TkJson *records = tk_json_new_array(0), *fields = NULL;
    char *save = NULL, name[64] = "";
    long long end = 0;
    for (char *line = strtok_r(dump,"\r\n",&save); line; line = strtok_r(NULL,"\r\n",&save)) {
        char *bar = strchr(line,'|');
        if (!bar) { tk_json_free(fields); fields = NULL; continue; }
        *bar++ = 0;
        if (!strncmp(bar," struct ",8)) {
            tk_json_free(fields); fields = NULL; end = 0;
            if (!identifier(bar+8)) continue;
            snprintf(name,sizeof(name),"%s",bar+8);
            fields = tk_json_new_array(0);
            continue;
        }
        if (!fields) continue;
        if (!strncmp(bar," [sizeof=",9)) {
            long long size = 0, align = 0;
            int used = 0;
            int ok = sscanf(bar," [sizeof=%lld, align=%lld]%n",&size,&align,&used) == 2 &&
                     used && !bar[used] && size >= end && size <= INT32_MAX && align > 0 &&
                     size % align == 0 && fields->as.array.len;
            for (size_t i = 0; ok && i < fields->as.array.len; ++i)
                if (tk_json_get_int(fields->as.array.items[i],"width",0)/8 > align) ok = 0;
            if (ok) {
                TkJson *record = tk_json_new_object(4);
                tk_json_object_set_z(record,"name",name);
                tk_json_object_set_int(record,"size",size);
                tk_json_object_set_int(record,"align",align);
                tk_json_object_set(record,"fields",fields);
                tk_json_array_push(records,record);
            } else tk_json_free(fields);
            fields = NULL;
            continue;
        }
        char *stop;
        long long offset = strtoll(line,&stop,10);
        if (stop == line || stop[strspn(stop," \t")] || strncmp(bar,"   ",3) ||
            bar[3] == ' ' || !member(fields,bar+3,offset,&end)) {
            tk_json_free(fields); fields = NULL;
        }
    }
    tk_json_free(fields);
    return records;
}

void safe_load_layouts(SafeCtx *ctx, const TkJson *layouts) {
    for (size_t i = 0; i < layouts->as.array.len; ++i) {
        const TkJson *record = layouts->as.array.items[i];
        const char *name = tk_json_get_str(record,"name","");
        int ambiguous = 0;
        for (size_t j = 0; j < layouts->as.array.len; ++j)
            if (j != i && !strcmp(name,tk_json_get_str(layouts->as.array.items[j],"name",""))) ambiguous = 1;
        if (ambiguous) continue;
        const TkJson *fields = tk_json_get(record,"fields");
        SafeStructDef *next = tk_realloc(ctx->structs,(ctx->struct_count+1)*sizeof(*next));
        if (!next) return;
        ctx->structs = next;
        SafeStructDef *d = &next[ctx->struct_count];
        memset(d,0,sizeof(*d));
        d->fields = tk_calloc(fields->as.array.len,sizeof(*d->fields));
        d->name = tk_strdup(name);
        if (!d->fields || !d->name) { free(d->name); free(d->fields); return; }
        d->size = tk_json_get_int(record,"size",0);
        d->align = tk_json_get_int(record,"align",0);
        for (size_t j = 0; j < fields->as.array.len; ++j) {
            const TkJson *entry = fields->as.array.items[j];
            SafeStructField *f = &d->fields[j];
            f->name = tk_strdup(tk_json_get_str(entry,"name",""));
            if (!f->name) {
                for (size_t k = 0; k < j; ++k) free(d->fields[k].name);
                free(d->fields); free(d->name); return;
            }
            snprintf(f->type,sizeof(f->type),"%s",tk_json_get_str(entry,"type",""));
            f->offset = tk_json_get_int(entry,"offset",0);
            f->width = (int)tk_json_get_int(entry,"width",0);
            f->is_ptr = tk_json_get_bool(entry,"pointer",0);
            f->is_unsigned = tk_json_get_bool(entry,"unsigned",0);
            f->array_len = (int)tk_json_get_int(entry,"count",0);
            f->is_array = f->array_len > 0;
            f->align = f->elem_bytes = f->width/8;
            f->bytes = f->elem_bytes * (f->is_array ? f->array_len : 1);
            ++d->field_count;
        }
        ++ctx->struct_count;
    }
}
