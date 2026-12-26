#include "workspace.h"

static int tk_only_keys(const TkJson *obj, const char *const *allowed, size_t n,
                        const char **bad) {
    if (!obj || obj->kind != TK_JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->as.object.len; ++i) {
        const char *key = obj->as.object.members[i].key;
        int found = 0;
        for (size_t j = 0; j < n; ++j) {
            if (!strcmp(key, allowed[j])) {
                found = 1;
                break;
            }
        }
        if (!found) {
            if (bad) *bad = key;
            return 0;
        }
    }
    return 1;
}

static int tk_parse_policy(const TkJson *policy, int *has_lines, size_t *lines,
                           int *has_bytes, size_t *bytes, char ***forbid_out,
                           size_t *forbid_count, char *err, size_t errcap) {
    if (!policy || policy->kind == TK_JSON_NULL) return 1;
    static const char *const allowed[] = {"max_lines", "max_bytes", "forbid_headers"};
    const char *bad = NULL;
    if (!tk_only_keys(policy, allowed, TK_ARRAY_LEN(allowed), &bad)) {
        tk_set_error(err, errcap, "invalid policy field '%s'", bad ? bad : "?");
        return 0;
    }
    const TkJson *line_value = tk_json_get(policy, "max_lines");
    if (line_value) {
        if (line_value->kind != TK_JSON_INT || line_value->as.integer <= 0) {
            tk_set_error(err, errcap, "invalid line limit");
            return 0;
        }
        *has_lines = 1;
        *lines = (size_t)line_value->as.integer;
    }
    const TkJson *byte_value = tk_json_get(policy, "max_bytes");
    if (byte_value) {
        if (byte_value->kind != TK_JSON_INT || byte_value->as.integer <= 0) {
            tk_set_error(err, errcap, "invalid byte limit");
            return 0;
        }
        *has_bytes = 1;
        *bytes = (size_t)byte_value->as.integer;
    }
    const TkJson *forbid = tk_json_get(policy, "forbid_headers");
    if (forbid) {
        if (forbid->kind != TK_JSON_ARRAY) {
            tk_set_error(err, errcap, "invalid forbidden headers");
            return 0;
        }
        for (size_t i = 0; i < forbid->as.array.len; ++i) {
            const TkJson *item = forbid->as.array.items[i];
            if (item->kind != TK_JSON_STRING || !item->as.string.len) {
                tk_set_error(err, errcap, "invalid forbidden headers");
                return 0;
            }
            char **next = (char **)tk_realloc(*forbid_out, (*forbid_count + 1) * sizeof(char *));
            if (!next) return 0;
            *forbid_out = next;
            (*forbid_out)[*forbid_count] = tk_strdup(item->as.string.data);
            if (!(*forbid_out)[*forbid_count]) return 0;
            ++*forbid_count;
        }
    }
    return 1;
}

static int tk_forbid_cmp(const void *left, const void *right) {
    const char *const *a = (const char *const *)left;
    const char *const *b = (const char *const *)right;
    return strcmp(*a, *b);
}

void tk_policy_init(TkPolicy *policy) {
    memset(policy, 0, sizeof(*policy));
}

void tk_policy_free(TkPolicy *policy) {
    if (!policy) return;
    for (size_t i = 0; i < policy->forbid_count; ++i) free(policy->forbid[i]);
    free(policy->forbid);
    memset(policy, 0, sizeof(*policy));
}

int tk_policy_effective(const TkJson *project_policy, const char *trusted_policy_path,
                        TkPolicy *effective, char *err, size_t errcap) {
    tk_policy_init(effective);
    int phl = 0, phb = 0, thl = 0, thb = 0;
    size_t pml = 0, pmb = 0, tml = 0, tmb = 0;
    char **pf = NULL, **tf = NULL;
    size_t pfc = 0, tfc = 0;
    if (!tk_parse_policy(project_policy, &phl, &pml, &phb, &pmb, &pf, &pfc, err, errcap)) goto fail;
    TkJson *trusted_json = NULL;
    if (trusted_policy_path && *trusted_policy_path) {
        TkBuf bytes;
        char read_err[256] = "";
        if (!tk_read_file(trusted_policy_path, &bytes, 16U * 1024U * 1024U, read_err, sizeof(read_err))) {
            tk_set_error(err, errcap, "cannot read trusted policy: %s", read_err);
            goto fail;
        }
        char parse_err[256] = "";
        trusted_json = tk_json_parse(bytes.data, bytes.len, parse_err, sizeof(parse_err), 1);
        tk_buf_free(&bytes);
        if (!trusted_json) {
            tk_set_error(err, errcap, "invalid trusted policy: %s", parse_err);
            goto fail;
        }
        if (trusted_json->kind != TK_JSON_OBJECT) {
            tk_set_error(err, errcap, "trusted policy must be an object");
            tk_json_free(trusted_json);
            goto fail;
        }
    }
    if (trusted_json && !tk_parse_policy(trusted_json, &thl, &tml, &thb, &tmb, &tf, &tfc, err, errcap)) {
        tk_json_free(trusted_json);
        goto fail;
    }
    tk_json_free(trusted_json);
    if (thl && phl && pml > tml) {
        tk_set_error(err, errcap, "project cannot relax trusted max_lines");
        goto fail;
    }
    if (thb && phb && pmb > tmb) {
        tk_set_error(err, errcap, "project cannot relax trusted max_bytes");
        goto fail;
    }
    if (phl) { effective->has_max_lines = 1; effective->max_lines = pml; }
    else if (thl) { effective->has_max_lines = 1; effective->max_lines = tml; }
    if (phb) { effective->has_max_bytes = 1; effective->max_bytes = pmb; }
    else if (thb) { effective->has_max_bytes = 1; effective->max_bytes = tmb; }
    char **all = (char **)tk_calloc((pfc + tfc) ? (pfc + tfc) : 1, sizeof(char *));
    if (!all) goto fail;
    size_t count = 0;
    for (size_t i = 0; i < pfc; ++i) all[count++] = pf[i];
    for (size_t i = 0; i < tfc; ++i) all[count++] = tf[i];
    if (count > 1) qsort(all, count, sizeof(char *), tk_forbid_cmp);
    effective->forbid = (char **)tk_calloc(count ? count : 1, sizeof(char *));
    if (!effective->forbid) {
        free(all);
        goto fail;
    }
    size_t unique = 0;
    for (size_t i = 0; i < count; ++i) {
        int dup = 0;
        for (size_t j = 0; j < unique; ++j) {
            if (!strcmp(effective->forbid[j], all[i])) {
                dup = 1;
                break;
            }
        }
        if (!dup) effective->forbid[unique++] = tk_strdup(all[i]);
    }
    effective->forbid_count = unique;
    free(all);
    for (size_t i = 0; i < pfc; ++i) free(pf[i]);
    free(pf);
    for (size_t i = 0; i < tfc; ++i) free(tf[i]);
    free(tf);
    return 1;
fail:
    for (size_t i = 0; i < pfc; ++i) free(pf[i]);
    free(pf);
    for (size_t i = 0; i < tfc; ++i) free(tf[i]);
    free(tf);
    tk_policy_free(effective);
    return 0;
}
