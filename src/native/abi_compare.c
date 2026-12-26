#include "abi_internal.h"

static void abi_norm_ws(const char *text, TkBuf *out) {
    tk_buf_init(out);
    if (!text) return;
    int space = 0;
    for (const char *p = text; *p; ++p) {
        if (isspace((unsigned char)*p)) { space = 1; continue; }
        if (space && out->len) tk_buf_putc(out, ' ');
        tk_buf_putc(out, *p);
        space = 0;
    }
}

typedef struct AbiScalar { int width; int sg; int vd; } AbiScalar;

static int abi_c_scalar(const char *type, AbiScalar *out) {
    TkBuf norm;
    abi_norm_ws(type, &norm);
    if (!norm.data) return 0;
    struct { const char *n; int w, s, v; } table[] = {
        {"void",0,0,1}, {"signed char",8,1,0}, {"unsigned char",8,0,0},
        {"char",8,1,0}, {"short",16,1,0}, {"short int",16,1,0}, {"signed short",16,1,0},
        {"unsigned short",16,0,0}, {"unsigned short int",16,0,0}, {"int",32,1,0},
        {"signed",32,1,0}, {"signed int",32,1,0}, {"unsigned",32,0,0},
        {"unsigned int",32,0,0}, {"long",32,1,0}, {"long int",32,1,0},
        {"signed long",32,1,0}, {"unsigned long",32,0,0}, {"unsigned long int",32,0,0},
        {"long long",64,1,0}, {"long long int",64,1,0}, {"signed long long",64,1,0},
        {"unsigned long long",64,0,0}, {"unsigned long long int",64,0,0},
        {"int8_t",8,1,0}, {"uint8_t",8,0,0}, {"int16_t",16,1,0}, {"uint16_t",16,0,0},
        {"int32_t",32,1,0}, {"uint32_t",32,0,0}, {"int64_t",64,1,0}, {"uint64_t",64,0,0},
        {"size_t",64,0,0}, {"ssize_t",64,1,0}, {"ptrdiff_t",64,1,0},
        {"_Bool",1,0,0}, {"bool",1,0,0}
    };
    for (size_t i = 0; i < sizeof(table)/sizeof(table[0]); ++i) {
        if (!strcmp(norm.data, table[i].n)) {
            out->width = table[i].w; out->sg = table[i].s; out->vd = table[i].v;
            tk_buf_free(&norm);
            return 1;
        }
    }
    tk_buf_free(&norm);
    return 0;
}

static int abi_z_scalar(const char *type, AbiScalar *out) {
    TkBuf norm;
    abi_norm_ws(type, &norm);
    if (!norm.data) return 0;
    struct { const char *n; int w, s, v; } table[] = {
        {"void",0,0,1}, {"bool",1,0,0}, {"i8",8,1,0}, {"u8",8,0,0},
        {"i16",16,1,0}, {"u16",16,0,0}, {"i32",32,1,0}, {"u32",32,0,0},
        {"i64",64,1,0}, {"u64",64,0,0}, {"isize",64,1,0}, {"usize",64,0,0},
        {"c_char",8,1,0}, {"c_short",16,1,0}, {"c_ushort",16,0,0},
        {"c_int",32,1,0}, {"c_uint",32,0,0}, {"c_long",32,1,0}, {"c_ulong",32,0,0},
        {"c_longlong",64,1,0}, {"c_ulonglong",64,0,0}
    };
    for (size_t i = 0; i < sizeof(table)/sizeof(table[0]); ++i) {
        if (!strcmp(norm.data, table[i].n)) {
            out->width = table[i].w; out->sg = table[i].s; out->vd = table[i].v;
            tk_buf_free(&norm);
            return 1;
        }
    }
    tk_buf_free(&norm);
    return 0;
}

static void abi_strip_const(char *text) {
    TkBuf out;
    abi_norm_ws(text, &out);
    TkBuf clean;
    tk_buf_init(&clean);
    const char *p = out.data ? out.data : "";
    while (*p) {
        while (*p == ' ') ++p;
        const char *q = p;
        while (*q && *q != ' ') ++q;
        size_t n = (size_t)(q - p);
        if (!(n == 5 && !strncmp(p, "const", 5)) &&
            !(n == 8 && !strncmp(p, "volatile", 8))) {
            if (clean.len) tk_buf_putc(&clean, ' ');
            tk_buf_append(&clean, p, n);
        }
        p = q;
    }
    snprintf(text, strlen(text) + 1, "%s", clean.data ? clean.data : "");
    tk_buf_free(&out);
    tk_buf_free(&clean);
}

const char *abi_lookup_layout_status(const TkJson *layouts, const char *name) {
    const TkJson *compared = layouts ? tk_json_get(layouts, "compared") : NULL;
    for (size_t i = 0; compared && compared->kind == TK_JSON_ARRAY && i < compared->as.array.len; ++i) {
        const TkJson *item = compared->as.array.items[i];
        const char *label = tk_json_get_str(item, "type", "");
        const char *at = strchr(label, '@');
        size_t n = at ? (size_t)(at - label) : strlen(label);
        if (strlen(name) == n && !strncmp(label, name, n))
            return tk_json_get_str(item, "status", "");
    }
    return NULL;
}

static int abi_identifier(const char *s, char *out, size_t cap) {
    while (*s == ' ') ++s;
    if (!(isalpha((unsigned char)*s) || *s == '_')) return 0;
    const char *p = s;
    while (isalnum((unsigned char)*p) || *p == '_') ++p;
    if (*p && *p != ' ' && !strchr(s, '\0')) return 0;
    if (p - s >= (ptrdiff_t)cap) return 0;
    memcpy(out, s, (size_t)(p - s));
    out[p - s] = 0;
    return 1;
}

static int abi_compare_type(const char *c_raw, const char *z_raw, const TkJson *layouts,
                            TkBuf *detail, int depth);

static int abi_compare_callback(const char *c_raw, const char *z_raw, const TkJson *layouts,
                                TkBuf *detail, int depth) {
    TkBuf cn, zn;
    abi_norm_ws(c_raw, &cn);
    abi_norm_ws(z_raw, &zn);
    const char *c = cn.data ? cn.data : "";
    const char *z = zn.data ? zn.data : "";
    int result = 2;
    TkBuf c_result, z_result;
    tk_buf_init(&c_result); tk_buf_init(&z_result);
    char **c_params = NULL, **z_params = NULL;
    size_t c_count = 0, z_count = 0;
    const char *c_open = strstr(c, "(*");
    if (!c_open) { tk_buf_puts(detail, "C callback syntax is not recognised"); goto done; }
    c_open = strchr(c_open, '(');
    int cdepth = 0;
    const char *c_close = NULL;
    for (const char *p = c_open; *p; ++p) {
        if (*p == '(') ++cdepth;
        else if (*p == ')' && --cdepth == 0) { c_close = p; break; }
    }
    if (!c_close) { tk_buf_puts(detail, "C callback parentheses are incomplete"); goto done; }
    const char *c_paren = strstr(c_close, "(");
    if (!c_paren) { tk_buf_puts(detail, "C callback parameters are missing"); goto done; }
    cdepth = 0;
    const char *c_end = NULL;
    for (const char *p = c_paren; *p; ++p) {
        if (*p == '(') ++cdepth;
        else if (*p == ')' && --cdepth == 0) { c_end = p; break; }
    }
    if (!c_end) { tk_buf_puts(detail, "C callback parentheses are incomplete"); goto done; }
    tk_buf_append(&c_result, c, (size_t)(c_open - c));
    abi_strip_const(c_result.data ? c_result.data : "");
    const char *z_fn = abi_find_fn_keyword(z);
    if (!z_fn) { tk_buf_puts(detail, "Zig callback function pointer is not recognised"); goto done; }
    if (strstr(z_fn, "callconv") && !strstr(z_fn, "callconv(.c)") && !strstr(z_fn, "callconv(.C)")) {
        tk_buf_puts(detail, "only C calling convention callbacks are supported");
        goto done;
    }
    const char *z_open = strchr(z_fn, '(');
    if (!z_open) { tk_buf_puts(detail, "Zig callback parameters are missing"); goto done; }
    int zdepth = 0;
    const char *z_close = NULL;
    for (const char *p = z_open; *p; ++p) {
        if (*p == '(') ++zdepth;
        else if (*p == ')' && --zdepth == 0) { z_close = p; break; }
    }
    if (!z_close) { tk_buf_puts(detail, "Zig callback parentheses are incomplete"); goto done; }
    const char *z_after = z_close + 1;
    while (*z_after && isspace((unsigned char)*z_after)) ++z_after;
    if (!strncmp(z_after, "callconv", 8)) {
        const char *cc = strchr(z_after, '(');
        if (cc) {
            int ccd = 0;
            for (const char *q = cc; *q; ++q) {
                if (*q == '(') ++ccd;
                else if (*q == ')' && --ccd == 0) { z_after = q + 1; break; }
            }
        }
        while (*z_after && isspace((unsigned char)*z_after)) ++z_after;
    }
    tk_buf_append(&z_result, z_after, strlen(z_after));
    abi_strip_const(z_result.data ? z_result.data : "");
    if (!abi_split_top(c_paren + 1, (size_t)(c_end - c_paren - 1), &c_params, &c_count) ||
        !abi_split_top(z_open + 1, (size_t)(z_close - z_open - 1), &z_params, &z_count)) {
        tk_buf_puts(detail, "cannot split callback parameters");
        goto done;
    }
    if (c_count != z_count) {
        tk_buf_printf(detail, "callback parameter count C %zu vs Zig %zu", c_count, z_count);
        result = 1; goto done;
    }
    int r = abi_compare_type(c_result.data ? c_result.data : "", z_result.data ? z_result.data : "",
                             layouts, detail, depth + 1);
    if (r) { result = r; goto done; }
    for (size_t i = 0; i < c_count; ++i) {
        char *ztype = NULL;
        char *colon = strchr(z_params[i], ':');
        if (colon) ztype = abi_trim(colon + 1);
        else ztype = tk_strdup(z_params[i]);
        if (!ztype) { result = 2; goto done; }
        r = abi_compare_type(c_params[i], ztype, layouts, detail, depth + 1);
        free(ztype);
        if (r) { result = r; goto done; }
    }
    result = 0;
done:
    for (size_t i = 0; i < c_count; ++i) free(c_params[i]);
    for (size_t i = 0; i < z_count; ++i) free(z_params[i]);
    free(c_params); free(z_params);
    tk_buf_free(&c_result); tk_buf_free(&z_result);
    tk_buf_free(&cn); tk_buf_free(&zn);
    return result;
}

static int abi_compare_type(const char *c_raw, const char *z_raw, const TkJson *layouts,
                            TkBuf *detail, int depth) {
    if (depth > 12) { tk_buf_puts(detail, "type nesting is too deep"); return 2; }
    char *c = abi_trim(c_raw), *z = abi_trim(z_raw);
    if (!c || !z) { free(c); free(z); tk_buf_puts(detail, "allocation failed"); return 2; }
    int result = 2;
    int z_optional = 0;
    char *zz = z;
    if (*zz == '?') { z_optional = 1; ++zz; }
    while (*zz == ' ') ++zz;
    char *cbase = NULL;
    char *ctrim = NULL;
    if (strstr(c, "(*") || (strstr(zz, "fn") && (strstr(zz, "callconv") || strstr(zz, "fn (")))) {
        result = abi_compare_callback(c, z, layouts, detail, depth);
        goto done;
    }
    if ((strchr(c, '[') && strchr(c, '[') < strchr(c, ')')) || (*zz == '[' && zz[1] != '*')) {
        const char *cbr = strrchr(c, '[');
        const char *cend = cbr ? strchr(cbr, ']') : NULL;
        const char *zend = strchr(zz, ']');
        if (!cbr || !cend || *zz != '[' || !zend) {
            tk_buf_puts(detail, "array type is not fixed-size on both sides");
            goto done;
        }
        char *clen_s = abi_trim_dup(cbr + 1, cend);
        char *zlen_s = abi_trim_dup(zz + 1, zend);
        if (!clen_s || !zlen_s || !*clen_s || !*zlen_s) {
            free(clen_s); free(zlen_s);
            tk_buf_puts(detail, "flexible array length is unsupported");
            goto done;
        }
        long clen = strtol(clen_s, NULL, 10), zlen = strtol(zlen_s, NULL, 10);
        free(clen_s); free(zlen_s);
        if (clen != zlen) {
            tk_buf_printf(detail, "array length C %ld vs Zig %ld", clen, zlen);
            result = 1; goto done;
        }
        char *cbase = abi_trim_dup(c, cbr);
        const char *zelem = zend + 1;
        result = abi_compare_type(cbase ? cbase : "", zelem, layouts, detail, depth + 1);
        free(cbase);
        goto done;
    }
    // Pointer types.
    cbase = abi_trim(c);
    ctrim = cbase ? abi_trim(cbase) : NULL;
    if (ctrim) {
        char *end = ctrim + strlen(ctrim);
        int stars = 0;
        while (end > ctrim) {
            while (end > ctrim && isspace((unsigned char)end[-1])) --end;
            if (end > ctrim && end[-1] == '*') { ++stars; --end; continue; }
            break;
        }
        *end = 0;
        int c_ptr = stars > 0;
        int z_ptr = *zz == '*';
        if (c_ptr || z_ptr) {
            if (!(c_ptr && z_ptr)) {
                tk_buf_puts(detail, "pointer vs non-pointer");
                result = 1; goto done;
            }
            // Strip one pointer level from both.
            const char *zp = zz;
            if (!strncmp(zp, "[*:0]", 5)) zp += 5;
            else if (!strncmp(zp, "[*]", 3)) zp += 3;
            else if (*zp == '*') ++zp;
            while (*zp == ' ') ++zp;
            char *z_pointee = abi_trim(zp);
            if (!z_pointee) goto done;
            char *z_base = z_pointee;
            if (!strncmp(z_pointee, "const ", 6)) { z_base = abi_trim(z_pointee + 6); free(z_pointee); z_pointee = z_base; }
            char *c_pointee = NULL;
            if (stars > 1) {
                TkBuf cb; tk_buf_init(&cb); tk_buf_printf(&cb, "%s *", ctrim); c_pointee = tk_strdup(cb.data ? cb.data : "*"); tk_buf_free(&cb);
            } else c_pointee = tk_strdup(ctrim);
            char *cbp = c_pointee ? abi_trim(c_pointee) : NULL;
            char *zbp = z_pointee ? abi_trim(z_pointee) : NULL;
            if (!cbp || !zbp) { free(c_pointee); free(z_pointee); free(cbp); free(zbp); goto done; }
            abi_strip_const(cbp);
            if (!strcmp(cbp, "void") && !strcmp(zbp, "anyopaque")) result = 0;
            else if (!strcmp(cbp, "void") && z_optional) result = 0;
            else result = abi_compare_type(cbp, zbp, layouts, detail, depth + 1);
            free(c_pointee); free(z_pointee); free(cbp); free(zbp);
            goto done;
        }
    }
    // Scalar types.
    AbiScalar cs, zs;
    char *csc = abi_trim(c), *zsc = abi_trim(z);
    if (csc) abi_strip_const(csc);
    if (zsc) abi_strip_const(zsc);
    if (csc && zsc && abi_c_scalar(csc, &cs) && abi_z_scalar(zsc, &zs)) {
        if (cs.vd != zs.vd) { tk_buf_printf(detail, "C %s vs Zig %s", csc, zsc); result = 1; }
        else if (cs.vd && zs.vd) result = 0;
        else if (cs.width != zs.width || cs.sg != zs.sg) {
            tk_buf_printf(detail, "C %s is %d-bit %s, Zig %s is %d-bit %s", csc, cs.width,
                          cs.sg ? "signed" : "unsigned", zsc, zs.width, zs.sg ? "signed" : "unsigned");
            result = 1;
        } else result = 0;
        free(csc); free(zsc);
        goto done;
    }
    free(csc); free(zsc);
    // Named types: keep the last component for Zig qualified names.
    if (ctrim) abi_strip_const(ctrim);
    const char *cname_src = ctrim ? ctrim : "";
    if (!strncmp(cname_src, "struct ", 7)) cname_src += 7;
    else if (!strncmp(cname_src, "union ", 6)) cname_src += 6;
    else if (!strncmp(cname_src, "enum ", 5)) cname_src += 5;
    char cname[128] = "", zname[128] = "";
    if (ctrim && abi_identifier(cname_src, cname, sizeof(cname)) && *zz) {
        const char *dot = strrchr(zz, '.');
        const char *zexpr = dot ? dot + 1 : zz;
        if (!abi_identifier(zexpr, zname, sizeof(zname))) {
            tk_buf_puts(detail, "unsupported Zig named type expression");
            result = 2; goto done;
        }
        if (strcmp(cname, zname)) {
            tk_buf_printf(detail, "named type C %s vs Zig %s", cname, zname);
            result = 1; goto done;
        }
        const char *status = abi_lookup_layout_status(layouts, cname);
        if (!status) {
            tk_buf_printf(detail, "named type %s has no measured layout evidence", cname);
            result = 2; goto done;
        }
        if (strcmp(status, "PASSED")) {
            tk_buf_printf(detail, "named type %s layout is %s", cname, status);
            result = !strcmp(status, "VIOLATED") ? 1 : 2;
            goto done;
        }
        result = 0;
        goto done;
    }
    tk_buf_printf(detail, "unsupported type comparison: C '%s' vs Zig '%s'", c_raw ? c_raw : "",
                  z_raw ? z_raw : "");
    result = 2;
done:
    free(ctrim);
    free(cbase);
    free(c); free(z);
    return result;
}

int abi_compare_signature(const AbiSig *c, const AbiSig *z, const TkJson *layouts,
                          TkBuf *detail) {
    if (!c || !z) return 2;
    if (c->variadic) {
        tk_buf_puts(detail, "C variadic functions are outside the supported ABI subset");
        return 2;
    }
    if (c->count != z->count) {
        tk_buf_printf(detail, "parameter count C %zu vs Zig %zu", c->count, z->count);
        return 1;
    }
    TkBuf local;
    tk_buf_init(&local);
    int result = abi_compare_type(c->result ? c->result : "", z->result ? z->result : "",
                                  layouts, &local, 0);
    if (result) {
        tk_buf_printf(detail, "result: %s", local.data ? local.data : "type mismatch");
        tk_buf_free(&local);
        return result;
    }
    for (size_t i = 0; i < c->count; ++i) {
        tk_buf_init(&local);
        result = abi_compare_type(c->params[i], z->params[i], layouts, &local, 0);
        if (result) {
            tk_buf_printf(detail, "parameter %zu: %s", i + 1,
                          local.data ? local.data : "type mismatch");
            tk_buf_free(&local);
            return result;
        }
        tk_buf_free(&local);
    }
    return 0;
}
