#include "safe_internal.h"

void safe_effect_table_init(SafeEffectTable *table) { memset(table, 0, sizeof(*table)); }

void safe_effect_table_free(SafeEffectTable *table) {
    if (!table) return;
    for (size_t i = 0; i < table->len; ++i) {
        SafeEffect *e = &table->items[i];
        free(e->symbol); free(e->kind); free(e->resource_type); free(e->type_name);
        free(e->len_unit); free(e->borrow_mode);
    }
    free(table->items);
    memset(table, 0, sizeof(*table));
}

static char *safe_dup(const char *s) { return s ? tk_strdup(s) : NULL; }

static int safe_effect_add(SafeEffectTable *table, const TkJson *iface, const TkJson *eff) {
    if (!eff || eff->kind != TK_JSON_OBJECT) return 0;
    SafeEffect *next = (SafeEffect *)tk_realloc(table->items, (table->len + 1) * sizeof(SafeEffect));
    if (!next) return 0;
    table->items = next;
    SafeEffect *e = &table->items[table->len++];
    memset(e, 0, sizeof(*e));
    e->symbol = safe_dup(tk_json_get_str(iface, "symbol", ""));
    e->kind = safe_dup(tk_json_get_str(eff, "kind", ""));
    const TkJson *arg = tk_json_get(eff, "arg");
    if (arg && arg->kind == TK_JSON_INT) { e->arg = (int)arg->as.integer; e->has_arg = 1; }
    e->resource_type = safe_dup(tk_json_get_str(eff, "resource_type", ""));
    e->type_name = safe_dup(tk_json_get_str(eff, "type_name", ""));
    e->elem_bytes = (int)tk_json_get_int(eff, "elem_bytes", 0);
    e->elem_align = (int)tk_json_get_int(eff, "elem_align", 0);
    e->may_fail = tk_json_get_bool(eff, "may_fail", 0);
    e->allow_null = tk_json_get_bool(eff, "allow_null", 0);
    const TkJson *length = tk_json_get(eff, "length");
    if (length && length->kind == TK_JSON_OBJECT) {
        const TkJson *a = tk_json_get(length, "arg");
        const TkJson *c = tk_json_get(length, "const");
        if (a && a->kind == TK_JSON_INT) { e->len_mode = 2; e->len_arg = (int)a->as.integer; }
        else if (c && c->kind == TK_JSON_INT) { e->len_mode = 1; e->len_const = c->as.integer; }
        e->len_unit = safe_dup(tk_json_get_str(length, "unit", ""));
    }
    const TkJson *offset = tk_json_get(eff, "offset");
    if (offset && offset->kind == TK_JSON_OBJECT) {
        const TkJson *a = tk_json_get(offset, "arg");
        const TkJson *c = tk_json_get(offset, "const");
        if (a && a->kind == TK_JSON_INT) { e->offset_mode = 2; e->offset_arg = (int)a->as.integer; }
        else if (c && c->kind == TK_JSON_INT) { e->offset_mode = 1; e->offset_const = c->as.integer; }
    }
    e->borrow_mode = safe_dup(tk_json_get_str(eff, "mode", ""));
    const TkJson *condition = tk_json_get(eff, "condition");
    if (condition && condition->kind == TK_JSON_OBJECT) {
        const TkJson *result = tk_json_get(condition, "result");
        if (result && result->kind == TK_JSON_OBJECT) {
            const TkJson *eq = tk_json_get(result, "eq");
            if (eq && eq->kind == TK_JSON_INT) {
                e->has_cond_result_eq = 1;
                e->cond_result_eq = (int)eq->as.integer;
            }
        }
    }
    if (!e->symbol || !e->kind) return 0;
    if (!strcmp(e->kind, "acquire")) {
        if (!*e->resource_type || !e->len_mode || !*e->type_name || e->elem_bytes <= 0 || e->elem_align <= 0)
            e->invalid = 1;
        if (e->len_unit && *e->len_unit && strcmp(e->len_unit, "bytes") && strcmp(e->len_unit, "elements") &&
            strcmp(e->len_unit, "count") && strcmp(e->len_unit, "items")) e->invalid = 1;
    } else if (!strcmp(e->kind, "release") || !strcmp(e->kind, "close")) {
        if (!e->has_arg) e->invalid = 1;
    } else if (!strcmp(e->kind, "borrow")) {
        if (!e->has_arg || !e->offset_mode || !e->len_mode || !e->borrow_mode) e->invalid = 1;
    } else if (!strcmp(e->kind, "transfer")) {
        if (!e->has_arg) e->invalid = 1;
        if (condition && !e->has_cond_result_eq) e->invalid = 1;
    } else if (!strcmp(e->kind, "retain") || !strncmp(e->kind, "callback_", 9) ||
               !strcmp(e->kind, "thread_send") || !strcmp(e->kind, "thread_join")) {
        if (!e->has_arg) e->invalid = 1;
    }
    return 1;
}

int safe_load_contracts(const char *root, const TkJson *config, SafeEffectTable *table,
                        TkFindings *findings) {
    safe_effect_table_init(table);
    const TkJson *ver = tk_json_get(config, "verification");
    const TkJson *contracts = ver ? tk_json_get(ver, "contracts") : NULL;
    if (!contracts) return 1;
    if (contracts->kind != TK_JSON_ARRAY) {
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.CONTRACT", "truekeel.json",
                        "verification.contracts is not a list");
        return 0;
    }
    for (size_t i = 0; i < contracts->as.array.len; ++i) {
        if (contracts->as.array.items[i]->kind != TK_JSON_STRING) continue;
        const char *rel = contracts->as.array.items[i]->as.string.data;
        char *clean = tk_proj_clean_relative(rel);
        char *path = clean ? tk_path_join(root, clean) : tk_strdup(rel);
        free(clean);
        char err[512] = "";
        TkJson *doc = path ? tk_proj_read_json(path, err, sizeof(err)) : NULL;
        if (!doc) {
            TkBuf d; tk_buf_init(&d);
            tk_buf_printf(&d, "cannot load safety contract %s: %s", rel, err);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.CONTRACT", rel, d.data);
            tk_buf_free(&d); free(path);
            continue;
        }
        const TkJson *ifaces = tk_json_get(doc, "interfaces");
        for (size_t ii = 0; ifaces && ifaces->kind == TK_JSON_ARRAY && ii < ifaces->as.array.len; ++ii) {
            const TkJson *iface = ifaces->as.array.items[ii];
            const TkJson *effects = tk_json_get(iface, "effects");
            for (size_t ei = 0; effects && effects->kind == TK_JSON_ARRAY && ei < effects->as.array.len; ++ei) {
                if (!safe_effect_add(table, iface, effects->as.array.items[ei])) {
                    tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.CONTRACT", rel,
                                    "cannot record safety contract effect");
                }
            }
        }
        tk_json_free(doc);
        free(path);
    }
    return 1;
}
