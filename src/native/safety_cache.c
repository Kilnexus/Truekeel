#include "safety_cache.h"
#include "cli_util.h"

static int cache_hash_file(TkSha256 *h, const char *label, const char *path, char *err, size_t errcap) {
    TkBuf bytes;
    if (!tk_read_file(path, &bytes, 64U * 1024U * 1024U, err, errcap)) return 0;
    tk_sha256_update(h, "|file|", 6);
    tk_sha256_update(h, label ? label : "", strlen(label ? label : ""));
    tk_sha256_update(h, "|", 1);
    unsigned long long len = (unsigned long long)bytes.len;
    tk_sha256_update(h, &len, sizeof(len));
    tk_sha256_update(h, bytes.data ? bytes.data : "", bytes.len);
    tk_buf_free(&bytes);
    return 1;
}

static int cache_cmp_str(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

int safety_cache_key(const char *root, char *hex, size_t cap, char *err, size_t errcap) {
    TkSha256 h;
    tk_sha256_init(&h);
    const char *ver = "safety-cache/3|truekeel-native/" TK_NATIVE_VERSION "|safety-local-fn/1";
    tk_sha256_update(&h, ver, strlen(ver));
    tk_sha256_update(&h, "|root|", 6);
    tk_sha256_update(&h, root, strlen(root));
    tk_sha256_update(&h, "|", 1);
    char *cfg_path = tk_path_join(root, "truekeel.json");
    if (!cfg_path) { snprintf(err, errcap, "allocation failed"); return 0; }
    char rerr[512] = "";
    if (!cache_hash_file(&h, "truekeel.json", cfg_path, rerr, sizeof(rerr))) {
        free(cfg_path); snprintf(err, errcap, "%s", rerr); return 0;
    }
    TkJson *config = tk_proj_read_json(cfg_path, rerr, sizeof(rerr));
    free(cfg_path);
    if (!config) { snprintf(err, errcap, "%s", rerr); return 0; }
    const TkJson *verification = tk_json_get(config, "verification");
    const TkJson *contracts = verification ? tk_json_get(verification, "contracts") : NULL;
    for (size_t i = 0; contracts && contracts->kind == TK_JSON_ARRAY && i < contracts->as.array.len; ++i) {
        if (contracts->as.array.items[i]->kind != TK_JSON_STRING) continue;
        const char *rel = contracts->as.array.items[i]->as.string.data;
        char *clean = tk_proj_clean_relative(rel);
        char *path = clean ? tk_path_join(root, clean) : tk_strdup(rel);
        free(clean);
        if (path && tk_path_is_file(path)) {
            if (!cache_hash_file(&h, rel, path, rerr, sizeof(rerr))) {
                free(path); tk_json_free(config); snprintf(err, errcap, "%s", rerr); return 0;
            }
        } else {
            tk_sha256_update(&h, "|missing-contract|", 18);
            tk_sha256_update(&h, rel, strlen(rel));
        }
        free(path);
    }
    const TkJson *targets = tk_json_get(config, "targets");
    for (size_t i = 0; targets && targets->kind == TK_JSON_OBJECT && i < targets->as.object.len; ++i) {
        const TkJson *cc = tk_json_get(targets->as.object.members[i].value, "compile_commands");
        if (!cc || cc->kind != TK_JSON_STRING) continue;
        const char *rel = cc->as.string.data;
        char *clean = tk_proj_clean_relative(rel);
        char *path = clean ? tk_path_join(root, clean) : tk_strdup(rel);
        free(clean);
        if (path && tk_path_is_file(path)) {
            if (!cache_hash_file(&h, rel, path, rerr, sizeof(rerr))) {
                free(path); tk_json_free(config); snprintf(err, errcap, "%s", rerr); return 0;
            }
        } else {
            tk_sha256_update(&h, "|missing-compile-db|", 20);
            tk_sha256_update(&h, rel, strlen(rel));
        }
        free(path);
    }
    tk_json_free(config);
    TkStringList sources;
    tk_string_list_init(&sources);
    if (!tk_collect_budget_files(root, &sources, rerr, sizeof(rerr))) {
        tk_string_list_free(&sources);
        snprintf(err, errcap, "%s", rerr); return 0;
    }
    qsort(sources.items, sources.len, sizeof(char *), cache_cmp_str);
    for (size_t i = 0; i < sources.len; ++i) {
        char *label = tk_relative_label(root, sources.items[i], 1);
        if (!cache_hash_file(&h, label ? label : sources.items[i], sources.items[i], rerr, sizeof(rerr))) {
            free(label); tk_string_list_free(&sources); snprintf(err, errcap, "%s", rerr); return 0;
        }
        free(label);
    }
    tk_string_list_free(&sources);
    unsigned char digest[32];
    tk_sha256_final(&h, digest);
    if (cap < 65) { snprintf(err, errcap, "cache key buffer too small"); return 0; }
    static const char *hexchars = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        hex[i * 2] = hexchars[digest[i] >> 4];
        hex[i * 2 + 1] = hexchars[digest[i] & 15];
    }
    hex[64] = 0;
    return 1;
}

static char *cache_path(const char *cache_dir, const char *key) {
    char name[128];
    snprintf(name, sizeof(name), "%s.json", key ? key : "invalid");
    return tk_path_join(cache_dir, name);
}

int safety_cache_load(const char *cache_dir, const char *key, TkJson **report_out) {
    *report_out = NULL;
    char *path = cache_path(cache_dir, key);
    if (!path || !tk_path_is_file(path)) { free(path); return 0; }
    char err[256] = "";
    TkJson *r = tk_proj_read_json(path, err, sizeof(err));
    free(path);
    if (!r || r->kind != TK_JSON_OBJECT || !tk_json_get(r, "status") ||
        !tk_json_get(r, "findings") || !tk_json_get(r, "functions") || !tk_json_get(r, "evidence")) {
        tk_json_free(r); return 0;
    }
    *report_out = r;
    return 1;
}

int safety_cache_store(const char *cache_dir, const char *key, const TkJson *report,
                       char *err, size_t errcap) {
    if (!tk_path_ensure_dir(cache_dir)) { snprintf(err, errcap, "cannot create cache directory"); return 0; }
    char *path = cache_path(cache_dir, key);
    if (!path) { snprintf(err, errcap, "allocation failed"); return 0; }
    int ok = tk_proj_write_json(path, (TkJson *)report, err, errcap);
    free(path);
    return ok;
}
