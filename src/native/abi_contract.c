#include "abi_internal.h"

typedef struct Aci {
    TkFindings *findings;
    int *status;
} Aci;

static void ac_add(Aci *c, int status, const char *rule, const char *path,
                   const char *detail, const char *symbol) {
    TkBuf d;
    tk_buf_init(&d);
    if (symbol && *symbol) tk_buf_printf(&d, "%s: %s", symbol, detail ? detail : rule);
    else tk_buf_puts(&d, detail ? detail : rule);
    tk_findings_add(c->findings, status, rule, path ? path : "truekeel.json", -1, NULL, d.data);
    tk_buf_free(&d);
    *c->status = tk_status_combine(*c->status, status);
}

static const TkJson *ac_find_binding_by_symbol(const TkJson *pairs, const char *symbol) {
    for (size_t i = 0; pairs && pairs->kind == TK_JSON_ARRAY && i < pairs->as.array.len; ++i) {
        const TkJson *pair = pairs->as.array.items[i];
        if (!strcmp(tk_json_get_str(pair, "symbol", ""), symbol)) return pair;
    }
    return NULL;
}

static int ac_providers(const TkJson *pairs, const char *symbol, char ***out, size_t *count) {
    *out = NULL; *count = 0;
    for (size_t i = 0; pairs && pairs->kind == TK_JSON_ARRAY && i < pairs->as.array.len; ++i) {
        const TkJson *pair = pairs->as.array.items[i];
        if (strcmp(tk_json_get_str(pair, "symbol", ""), symbol)) continue;
        const char *dir = tk_json_get_str(pair, "direction", "");
        const char *prov = !strcmp(dir, "C-calls-Zig") ? tk_json_get_str(pair, "z_target", "")
                           : tk_json_get_str(pair, "c_target", "");
        int found = 0;
        for (size_t j = 0; j < *count; ++j) if (!strcmp((*out)[j], prov)) found = 1;
        if (!found && *prov) {
            char **next = (char **)tk_realloc(*out, (*count + 1) * sizeof(char *));
            if (!next) return 0;
            *out = next; (*out)[(*count)++] = tk_strdup(prov);
        }
    }
    return 1;
}

static TkJson *ac_impl_state(const TkJson *evaluation, const TkJson *impl, Aci *c,
                             const char *path, const char *symbol, const char *contract_label) {
    TkJson *state = tk_json_new_object(4);
    if (!state) return NULL;
    if (!impl) {
        tk_json_object_set_z(state, "status", "NOT_VERIFIED");
        tk_json_object_set_z(state, "reason", "no implementation evidence supplied");
        return state;
    }
    const char *package = tk_json_get_str(impl, "package", "");
    const TkJson *found = NULL;
    const TkJson *pkgs = tk_json_get(evaluation, "packages");
    for (size_t i = 0; pkgs && pkgs->kind == TK_JSON_ARRAY && i < pkgs->as.array.len; ++i)
        if (!strcmp(tk_json_get_str(pkgs->as.array.items[i], "name", ""), package)) found = pkgs->as.array.items[i];
    if (!found) {
        tk_json_object_set_z(state, "status", "INCOMPLETE");
        tk_json_object_set_z(state, "package", package);
        tk_json_object_set_z(state, "reason", "bound implementation package is not resolved/locked");
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "contract %s binds missing implementation package %s", contract_label, package);
        ac_add(c, TK_INCOMPLETE, "TK.CONTRACT.IMPLEMENTATION", path, d.data, symbol);
        tk_buf_free(&d);
        return state;
    }
    TkBuf mismatch; tk_buf_init(&mismatch);
    const char *want_v = tk_json_get_str(impl, "version", NULL);
    const char *got_v = tk_json_get_str(found, "version", "");
    const char *want_h = tk_json_get_str(impl, "content_sha256", NULL);
    const char *got_h = tk_json_get_str(found, "content_sha256", "");
    if (want_v && strcmp(want_v, got_v)) { tk_buf_printf(&mismatch, "version %s != %s", want_v, got_v); }
    if (want_h && strcmp(want_h, got_h)) { if (mismatch.len) tk_buf_puts(&mismatch, "; "); tk_buf_puts(&mismatch, "content_sha256 differs"); }
    if (mismatch.len) {
        tk_json_object_set_z(state, "status", "STALE");
        tk_json_object_set_z(state, "package", package);
        tk_json_object_set_z(state, "reason", mismatch.data);
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "contract %s implementation %s is stale: %s", contract_label, package, mismatch.data);
        ac_add(c, TK_VIOLATED, "TK.CONTRACT.STALE", path, d.data, symbol);
        tk_buf_free(&d);
    } else {
        tk_json_object_set_z(state, "status", "BOUND_UNVERIFIED");
        tk_json_object_set_z(state, "package", package);
        tk_json_object_set_z(state, "version", got_v);
        tk_json_object_set_z(state, "content_sha256", got_h);
        tk_json_object_set_z(state, "reason", "implementation identity matches contract binding; behavior still needs implementation evidence");
    }
    tk_buf_free(&mismatch);
    return state;
}

int tk_proj_abi_contracts(const char *root_abs, const TkJson *config, const TkJson *pairs,
                          const char *target, char **paths, size_t path_count,
                          const TkJson *previous, TkFindings *findings, int *contract_status,
                          TkJson **contracts_out, TkJson **loaded_out, int *requested) {
    *contracts_out = NULL;
    if (loaded_out) *loaded_out = tk_json_new_array(0);
    *contract_status = TK_PASSED;
    *requested = path_count > 0;
    if (!path_count) {
        TkJson *empty = tk_json_new_object(3);
        tk_json_object_set_z(empty, "status", "NOT_REQUESTED");
        tk_json_object_set(empty, "bindings", tk_json_new_array(0));
        tk_json_object_set(empty, "findings", tk_json_new_array(0));
        *contracts_out = empty;
        return 1;
    }
    Aci ctx = {findings, contract_status};
    TkJson *loaded = tk_json_new_array(path_count);
    TkJson *bindings = tk_json_new_array(0);
    TkJson *cf_snapshot = tk_findings_to_json(findings);
    TkJson *eval = tk_proj_evaluate(root_abs, config);
    int ok = loaded && bindings && eval;
    for (size_t pi = 0; pi < path_count && ok; ++pi) {
        char err[512] = "";
        TkJson *raw = tk_proj_read_json(paths[pi], err, sizeof(err));
        if (!raw) {
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "contract file not found or invalid: %s", err);
            ac_add(&ctx, TK_INCOMPLETE, "TK.CONTRACT.INVALID", paths[pi], d.data, NULL);
            tk_buf_free(&d);
            continue;
        }
        if (!abi_contract_validate(raw, paths[pi], err, sizeof(err))) {
            ac_add(&ctx, TK_INCOMPLETE, "TK.CONTRACT.INVALID", paths[pi], err, NULL);
            tk_json_free(raw);
            continue;
        }
        char digest[65];
        tk_json_digest(raw, digest);
        TkJson *lc = tk_json_new_object(4);
        tk_json_object_set_z(lc, "path", paths[pi]);
        tk_json_object_set_z(lc, "id", tk_json_get_str(raw, "id", ""));
        tk_json_object_set_z(lc, "version", tk_json_get_str(raw, "version", ""));
        tk_json_object_set_z(lc, "digest", digest);
        tk_json_object_set(lc, "targets", tk_json_deep_copy(tk_json_get(raw, "targets")));
        tk_json_array_push(loaded, lc);
        const TkJson *targets = tk_json_get(raw, "targets");
        int applies = 0;
        for (size_t t = 0; targets && targets->kind == TK_JSON_ARRAY && t < targets->as.array.len; ++t) {
            if (targets->as.array.items[t]->kind == TK_JSON_STRING &&
                (!strcmp(targets->as.array.items[t]->as.string.data, target) ||
                 !strcmp(targets->as.array.items[t]->as.string.data, "*"))) applies = 1;
        }
        if (!applies) { tk_json_free(raw); continue; }
        const char *cid = tk_json_get_str(raw, "id", "");
        const char *cver = tk_json_get_str(raw, "version", "");
        TkBuf label; tk_buf_init(&label);
        tk_buf_printf(&label, "%s@%s", cid, cver);
        const TkJson *ifaces = tk_json_get(raw, "interfaces");
        for (size_t ii = 0; ifaces && ii < ifaces->as.array.len; ++ii) {
            const TkJson *interface = ifaces->as.array.items[ii];
            const char *symbol = tk_json_get_str(interface, "symbol", "");
            if (!ac_find_binding_by_symbol(pairs, symbol)) {
                TkBuf d; tk_buf_init(&d);
                tk_buf_printf(&d, "contract %s declares %s, but no cross-language ABI interface was found", label.data, symbol);
                ac_add(&ctx, TK_INCOMPLETE, "TK.CONTRACT.SYMBOL_MISSING", paths[pi], d.data, symbol);
                tk_buf_free(&d);
                continue;
            }
            char **provs = NULL; size_t prov_count = 0;
            ac_providers(pairs, symbol, &provs, &prov_count);
            const TkJson *decl_provider = tk_json_get(interface, "provider");
            const char *provider = NULL;
            if (decl_provider && decl_provider->kind == TK_JSON_STRING) {
                const char *decl = decl_provider->as.string.data;
                if (prov_count != 1 || strcmp(provs[0], decl)) {
                    TkBuf d; tk_buf_init(&d);
                    tk_buf_printf(&d, "contract %s binds %s to provider %s, actual providers differ", label.data, symbol, decl);
                    ac_add(&ctx, TK_VIOLATED, "TK.CONTRACT.PROVIDER", paths[pi], d.data, symbol);
                    tk_buf_free(&d);
                    for (size_t p = 0; p < prov_count; ++p) free(provs[p]);
                    free(provs); continue;
                }
                provider = decl;
            } else if (prov_count > 1) {
                TkBuf d; tk_buf_init(&d);
                tk_buf_printf(&d, "contract applies to multiple providers for %s", symbol);
                ac_add(&ctx, TK_INCOMPLETE, "TK.CONTRACT.AMBIGUOUS", paths[pi], d.data, symbol);
                tk_buf_free(&d);
                for (size_t p = 0; p < prov_count; ++p) free(provs[p]);
                free(provs); continue;
            } else if (prov_count == 1) provider = provs[0];
            const TkJson *impl = tk_json_get(interface, "implementation");
            TkJson *impl_state = ac_impl_state(eval, impl, &ctx, paths[pi], symbol, label.data);
            TkJson *binding = tk_json_new_object(15);
            tk_json_object_set_z(binding, "symbol", symbol);
            tk_json_object_set_z(binding, "provider", provider ? provider : "");
            tk_json_object_set_z(binding, "contract_id", cid);
            tk_json_object_set_z(binding, "version", cver);
            tk_json_object_set_z(binding, "contract_digest", digest);
            tk_json_object_set_z(binding, "path", paths[pi]);
            tk_json_object_set_z(binding, "calling_convention", tk_json_get_str(interface, "calling_convention", "c"));
            tk_json_object_set(binding, "params", tk_json_deep_copy(tk_json_get(interface, "params")));
            tk_json_object_set(binding, "result", tk_json_deep_copy(tk_json_get(interface, "result")));
            tk_json_object_set(binding, "effects", tk_json_deep_copy(tk_json_get(interface, "effects")));
            tk_json_object_set(binding, "implementation", impl_state);
            const TkJson *ev = tk_json_get(interface, "evidence");
            if (!ev) ev = tk_json_get(raw, "evidence");
            tk_json_object_set_z(binding, "evidence_level", ev && ev->kind == TK_JSON_STRING ? ev->as.string.data : "contract");
            tk_json_object_set_z(binding, "applicability", "candidate");
            tk_json_array_push(bindings, binding);
            for (size_t p = 0; p < prov_count; ++p) free(provs[p]);
            free(provs);
        }
        tk_buf_free(&label);
        tk_json_free(raw);
    }
    // Detect conflicting bindings sharing the same symbol and provider.
    for (size_t i = 0; i < bindings->as.array.len; ++i) {
        const TkJson *a = bindings->as.array.items[i];
        int count = 0;
        for (size_t j = 0; j < bindings->as.array.len; ++j) {
            const TkJson *b = bindings->as.array.items[j];
            if (!strcmp(tk_json_get_str(a, "symbol", ""), tk_json_get_str(b, "symbol", "")) &&
                !strcmp(tk_json_get_str(a, "provider", ""), tk_json_get_str(b, "provider", ""))) ++count;
        }
        if (count > 1) {
            tk_json_object_set_z((TkJson *)a, "applicability", "CONFLICT");
        } else {
            const TkJson *impl = tk_json_get(a, "implementation");
            const char *st = impl ? tk_json_get_str(impl, "status", "") : "NOT_VERIFIED";
            tk_json_object_set_z((TkJson *)a, "applicability",
                                 (!strcmp(st, "STALE") || !strcmp(st, "INCOMPLETE")) ? "INCOMPLETE" : "APPLICABLE");
        }
    }
    for (size_t i = 0; i < bindings->as.array.len; ++i) {
        const TkJson *a = bindings->as.array.items[i];
        if (strcmp(tk_json_get_str(a, "applicability", ""), "CONFLICT")) continue;
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "multiple contracts match %s on provider %s", tk_json_get_str(a, "symbol", ""),
                      tk_json_get_str(a, "provider", ""));
        ac_add(&ctx, TK_INCOMPLETE, "TK.CONTRACT.CONFLICT", tk_json_get_str(a, "path", ""), d.data,
               tk_json_get_str(a, "symbol", ""));
        tk_buf_free(&d);
    }
    if (previous) {
        const TkJson *pb = tk_json_get(tk_json_get(previous, "contracts"), "bindings");
        for (size_t i = 0; pb && pb->kind == TK_JSON_ARRAY && i < pb->as.array.len; ++i) {
            const TkJson *old = pb->as.array.items[i];
            const char *sym = tk_json_get_str(old, "symbol", "");
            const char *prov = tk_json_get_str(old, "provider", "");
            const char *digest = tk_json_get_str(old, "contract_digest", "");
            const TkJson *current = NULL;
            for (size_t j = 0; j < bindings->as.array.len; ++j) {
                const TkJson *cur = bindings->as.array.items[j];
                if (!strcmp(tk_json_get_str(cur, "symbol", ""), sym) &&
                    !strcmp(tk_json_get_str(cur, "provider", ""), prov)) current = cur;
            }
            if (!current || strcmp(tk_json_get_str(current, "contract_digest", ""), digest)) {
                TkBuf d; tk_buf_init(&d);
                tk_buf_printf(&d, "previous contract evidence for %s is invalidated", sym);
                ac_add(&ctx, TK_VIOLATED, "TK.CONTRACT.STALE_EVIDENCE",
                       tk_json_get_str(old, "path", "lock"), d.data, sym);
                tk_buf_free(&d);
            }
        }
    }
    TkJson *contracts = tk_json_new_object(3);
    tk_json_object_set_z(contracts, "status", tk_status_name(*contract_status));
    tk_json_object_set(contracts, "bindings", bindings);
    tk_json_object_set(contracts, "findings", tk_json_new_array(0));
    *contracts_out = contracts;
    if (loaded_out) *loaded_out = loaded; else tk_json_free(loaded);
    tk_json_free(cf_snapshot);
    tk_json_free(eval);
    (void)root_abs; (void)config;
    return ok;
}
