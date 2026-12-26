#include "abi_internal.h"

static int ac_keys_ok(const TkJson *obj, const char *const *allowed, size_t n) {
    if (!obj || obj->kind != TK_JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->as.object.len; ++i) {
        int ok = 0;
        for (size_t k = 0; k < n; ++k)
            if (!strcmp(obj->as.object.members[i].key, allowed[k])) ok = 1;
        if (!ok) return 0;
    }
    return 1;
}

static int ac_name_ok(const char *s, int plus) {
    if (!s || !*s) return 0;
    for (const char *p = s; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        int ok = isalnum(c) || c == '_' || c == '.' || c == '-' || (plus && c == '+');
        if (!ok) return 0;
    }
    return 1;
}

static int ac_symbol_ok(const char *s) {
    if (!s || !(isalpha((unsigned char)*s) || *s == '_')) return 0;
    for (const char *p = s + 1; *p; ++p) if (!(isalnum((unsigned char)*p) || *p == '_')) return 0;
    return 1;
}

static int ac_array_strings(const TkJson *v) {
    if (!v || v->kind != TK_JSON_ARRAY || !v->as.array.len) return 0;
    for (size_t i = 0; i < v->as.array.len; ++i)
        if (v->as.array.items[i]->kind != TK_JSON_STRING || !v->as.array.items[i]->as.string.len) return 0;
    return 1;
}

static int ac_supported_core(const char *name) {
    return !strcmp(name, "abi-facts/1") || !strcmp(name, "effects/1");
}

static int ac_effect_kind(const char *kind) {
    const char *kinds[] = {"acquire", "release", "borrow_read", "borrow_write", "transfer",
        "retain", "invalidate", "view", "check", "init", "assign_field", "close", "store",
        "load", "borrow", "callback_register", "callback_cancel", "callback_invoke",
        "callback_save", "callback_post", "callback_dispatch", "callback_enter",
        "callback_exit", "thread_send", "thread_recv", "thread_join"};
    for (size_t i = 0; i < sizeof(kinds)/sizeof(kinds[0]); ++i) if (!strcmp(kind, kinds[i])) return 1;
    return 0;
}

int abi_contract_validate(const TkJson *raw, const char *path, char *err, size_t cap) {
    static const char *const top[] = {"format", "id", "version", "source", "targets",
                                      "requires_core", "interfaces", "evidence"};
    if (!raw || raw->kind != TK_JSON_OBJECT || !ac_keys_ok(raw, top, 8)) {
        snprintf(err, cap, "contract has invalid fields"); return 0;
    }
    const char *fmt = tk_json_get_str(raw, "format", "");
    if (strcmp(fmt, "truekeel.contract/1")) {
        snprintf(err, cap, "unsupported contract format '%s'", fmt); return 0;
    }
    const char *id = tk_json_get_str(raw, "id", "");
    const char *ver = tk_json_get_str(raw, "version", "");
    const char *src = tk_json_get_str(raw, "source", "");
    if (!*id || !*ver || !*src || !ac_name_ok(id, 0) || !ac_name_ok(ver, 1)) {
        snprintf(err, cap, "contract id/version/source invalid"); return 0;
    }
    if (!ac_array_strings(tk_json_get(raw, "targets"))) {
        snprintf(err, cap, "contract targets must be a non-empty string list"); return 0;
    }
    const TkJson *core = tk_json_get(raw, "requires_core");
    if (!core || core->kind != TK_JSON_ARRAY) {
        snprintf(err, cap, "contract requires_core must be a string list"); return 0;
    }
    for (size_t i = 0; i < core->as.array.len; ++i) {
        if (core->as.array.items[i]->kind != TK_JSON_STRING ||
            !ac_supported_core(core->as.array.items[i]->as.string.data)) {
            snprintf(err, cap, "contract requires unsupported core semantics: %s",
                     core->as.array.items[i]->kind == TK_JSON_STRING ? core->as.array.items[i]->as.string.data : "?");
            return 0;
        }
    }
    const TkJson *ifaces = tk_json_get(raw, "interfaces");
    if (!ifaces || ifaces->kind != TK_JSON_ARRAY || !ifaces->as.array.len) {
        snprintf(err, cap, "contract needs at least one interface"); return 0;
    }
    static const char *const ikeys[] = {"symbol", "calling_convention", "params", "result",
                                        "effects", "provider", "implementation", "evidence"};
    static const char *const impl_keys[] = {"package", "version", "content_sha256"};
    static const char *const param_keys[] = {"index", "nullable", "unit", "name"};
    static const char *const result_keys[] = {"nullable", "success", "failure"};
    for (size_t i = 0; i < ifaces->as.array.len; ++i) {
        const TkJson *it = ifaces->as.array.items[i];
        if (!it || it->kind != TK_JSON_OBJECT || !ac_keys_ok(it, ikeys, 8)) {
            snprintf(err, cap, "contract interface %zu has invalid fields", i); return 0;
        }
        const char *symbol = tk_json_get_str(it, "symbol", "");
        if (!ac_symbol_ok(symbol)) {
            snprintf(err, cap, "contract interface %zu has invalid symbol", i); return 0;
        }
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(tk_json_get_str(ifaces->as.array.items[j], "symbol", ""), symbol)) {
                snprintf(err, cap, "duplicate contract symbol %s", symbol); return 0;
            }
        const char *cc = tk_json_get_str(it, "calling_convention", "c");
        if (strcmp(cc, "c") && strcmp(cc, "cdecl")) {
            snprintf(err, cap, "unsupported calling convention '%s' for %s", cc, symbol); return 0;
        }
        const TkJson *provider = tk_json_get(it, "provider");
        if (provider && (provider->kind != TK_JSON_STRING || !provider->as.string.len)) {
            snprintf(err, cap, "invalid provider for %s", symbol); return 0;
        }
        const TkJson *impl = tk_json_get(it, "implementation");
        if (impl) {
            if (impl->kind != TK_JSON_OBJECT || !ac_keys_ok(impl, impl_keys, 3) ||
                tk_json_get(impl, "package") == NULL ||
                tk_json_get(tk_json_get(impl, "package") ? impl : impl, "package")->kind != TK_JSON_STRING ||
                !tk_json_get_str(impl, "package", "")[0]) {
                snprintf(err, cap, "invalid implementation binding for %s", symbol); return 0;
            }
        }
        const TkJson *params = tk_json_get(it, "params");
        if (params) {
            if (params->kind != TK_JSON_ARRAY) {
                snprintf(err, cap, "params for %s must be a list", symbol); return 0;
            }
            for (size_t p = 0; p < params->as.array.len; ++p) {
                const TkJson *param = params->as.array.items[p];
                if (!param || param->kind != TK_JSON_OBJECT || !ac_keys_ok(param, param_keys, 4)) {
                    snprintf(err, cap, "invalid param annotation for %s", symbol); return 0;
                }
                const TkJson *idx = tk_json_get(param, "index");
                if (idx && (idx->kind != TK_JSON_INT || idx->as.integer < 0)) {
                    snprintf(err, cap, "invalid param index for %s", symbol); return 0;
                }
                const TkJson *nullable = tk_json_get(param, "nullable");
                if (nullable && nullable->kind != TK_JSON_BOOL) {
                    snprintf(err, cap, "nullable must be boolean for %s", symbol); return 0;
                }
                const char *unit = tk_json_get_str(param, "unit", NULL);
                if (unit && strcmp(unit, "bytes") && strcmp(unit, "elements") &&
                    strcmp(unit, "count") && strcmp(unit, "items")) {
                    snprintf(err, cap, "unsupported unit for %s", symbol); return 0;
                }
            }
        }
        const TkJson *result = tk_json_get(it, "result");
        if (result && (result->kind != TK_JSON_OBJECT || !ac_keys_ok(result, result_keys, 3))) {
            snprintf(err, cap, "invalid result annotation for %s", symbol); return 0;
        }
        const TkJson *effects = tk_json_get(it, "effects");
        if (effects) {
            if (effects->kind != TK_JSON_ARRAY) {
                snprintf(err, cap, "effects for %s must be a list", symbol); return 0;
            }
            for (size_t e = 0; e < effects->as.array.len; ++e) {
                const TkJson *eff = effects->as.array.items[e];
                if (!eff || eff->kind != TK_JSON_OBJECT ||
                    !ac_effect_kind(tk_json_get_str(eff, "kind", ""))) {
                    snprintf(err, cap, "unsupported effect kind for %s", symbol); return 0;
                }
            }
        }
    }
    (void)path;
    return 1;
}
