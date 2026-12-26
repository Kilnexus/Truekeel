#include "workspace.h"

#include <io.h>

void tk_tool_init(TkToolInfo *tool) {
    memset(tool, 0, sizeof(*tool));
}

void tk_tool_free(TkToolInfo *tool) {
    if (!tool) return;
    free(tool->zig_input);
    free(tool->zig_exe);
    free(tool->lib_dir);
    free(tool->include_dir);
    free(tool->windows_dir);
    free(tool->version);
    free(tool->executable_sha256);
    memset(tool, 0, sizeof(*tool));
}

static int tk_hash_file(const char *path, char out[65]) {
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return 0;
    FILE *file = _wfopen(wide, L"rb");
    free(wide);
    if (!file) return 0;
    TkSha256 ctx;
    tk_sha256_init(&ctx);
    unsigned char buffer[65536];
    size_t got;
    while ((got = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        tk_sha256_update(&ctx, buffer, got);
    }
    int ok = !ferror(file);
    fclose(file);
    if (!ok) return 0;
    unsigned char digest[32];
    tk_sha256_final(&ctx, digest);
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32; ++i) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 15];
    }
    out[64] = '\0';
    return 1;
}

static char *tk_trimmed_copy(const char *text) {
    if (!text) return NULL;
    const char *start = text;
    while (*start && isspace((unsigned char)*start)) ++start;
    const char *end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1])) --end;
    return tk_strndup(start, (size_t)(end - start));
}

static char *tk_zig_env_string(const char *text, const char *key) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), ".%s = ", key);
    const char *found = strstr(text, pattern);
    if (!found) return NULL;
    found += strlen(pattern);
    if (*found != '"') return NULL;
    const char *end = found + 1;
    while (*end) {
        if (*end == '\\' && end[1]) end += 2;
        else if (*end == '"') break;
        else ++end;
    }
    if (*end != '"') return NULL;
    size_t len = (size_t)(end - found + 1);
    char *quoted = tk_strndup(found, len);
    if (!quoted) return NULL;
    char err[128] = "";
    TkJson *parsed = tk_json_parse(quoted, len, err, sizeof(err), 1);
    free(quoted);
    if (!parsed || parsed->kind != TK_JSON_STRING) {
        tk_json_free(parsed);
        return NULL;
    }
    char *value = tk_strdup(parsed->as.string.data);
    tk_json_free(parsed);
    return value;
}

static char *tk_full_path_utf8(const char *path) {
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return NULL;
    DWORD needed = GetFullPathNameW(wide, 0, NULL, NULL);
    wchar_t *full = needed ? (wchar_t *)tk_malloc((size_t)needed * sizeof(wchar_t)) : NULL;
    if (full && !GetFullPathNameW(wide, needed, full, NULL)) {
        free(full);
        full = NULL;
    }
    free(wide);
    if (!full) return NULL;
    char *utf8 = tk_wide_to_utf8(full);
    free(full);
    return utf8;
}

static int tk_path_within_parent(const char *child, const char *parent) {
    size_t parent_len = strlen(parent);
    if (!parent_len) return 0;
    char *child_full = tk_full_path_utf8(child);
    char *parent_full = tk_full_path_utf8(parent);
    if (!child_full || !parent_full) {
        free(child_full);
        free(parent_full);
        return 0;
    }
    while (parent_len > 1 && strchr("\\/", parent_full[parent_len - 1])) --parent_len;
    int inside = _strnicmp(child_full, parent_full, parent_len) == 0 &&
                 (child_full[parent_len] == '\\' || child_full[parent_len] == '/' ||
                  !child_full[parent_len]);
    free(child_full);
    free(parent_full);
    return inside;
}

int tk_tool_discover(const char *zig_override, TkToolInfo *tool) {
    tk_tool_init(tool);
    const char *input = (zig_override && *zig_override) ? zig_override :
                        (getenv("TRUEKEEL_ZIG") && *getenv("TRUEKEEL_ZIG") ? getenv("TRUEKEEL_ZIG") : "zig");
    tool->zig_input = tk_strdup(input);
    if (!tool->zig_input) {
        tk_set_error(tool->error, sizeof(tool->error), "allocation failed");
        return 0;
    }
    const char *version_argv[] = {input, "version"};
    TkProcessResult version_result;
    char proc_err[256] = "";
    if (!tk_run_process(version_argv, 2, NULL, NULL, NULL, 0, 20000, &version_result,
                        proc_err, sizeof(proc_err))) {
        tk_set_error(tool->error, sizeof(tool->error), "cannot start Zig: %s", proc_err);
        return 0;
    }
    if (version_result.exit_code != 0) {
        tk_set_error(tool->error, sizeof(tool->error), "zig version exit %d", version_result.exit_code);
        tk_process_result_free(&version_result);
        return 0;
    }
    tool->version = tk_trimmed_copy(version_result.stdout_text.data ? version_result.stdout_text.data : "");
    tk_process_result_free(&version_result);
    if (!tool->version || strcmp(tool->version, "0.17.1")) {
        tk_set_error(tool->error, sizeof(tool->error), "Zig 0.17.1 required, found %s",
                     tool->version ? tool->version : "(unknown)");
        return 0;
    }
    const char *env_argv[] = {input, "env"};
    TkProcessResult env_result;
    if (!tk_run_process(env_argv, 2, NULL, NULL, NULL, 0, 20000, &env_result,
                        proc_err, sizeof(proc_err))) {
        tk_set_error(tool->error, sizeof(tool->error), "zig env failed: %s", proc_err);
        return 0;
    }
    if (env_result.exit_code != 0) {
        tk_set_error(tool->error, sizeof(tool->error), "zig env exit %d", env_result.exit_code);
        tk_process_result_free(&env_result);
        return 0;
    }
    const char *env_text = env_result.stdout_text.data ? env_result.stdout_text.data : "";
    char *zig_exe = tk_zig_env_string(env_text, "zig_exe");
    char *lib_dir = tk_zig_env_string(env_text, "lib_dir");
    tk_process_result_free(&env_result);
    if (!zig_exe || !lib_dir) {
        free(zig_exe);
        free(lib_dir);
        tk_set_error(tool->error, sizeof(tool->error), "zig env did not report zig_exe and lib_dir");
        return 0;
    }
    tool->zig_exe = tk_full_path_utf8(zig_exe);
    tool->lib_dir = tk_full_path_utf8(lib_dir);
    free(zig_exe);
    free(lib_dir);
    if (!tool->zig_exe || !tool->lib_dir || !tk_path_is_dir(tool->lib_dir)) {
        tk_set_error(tool->error, sizeof(tool->error), "Zig distribution paths are not available");
        return 0;
    }
    char *parent = tk_path_dirname(tool->zig_exe);
    int within = parent && tk_path_within_parent(tool->lib_dir, parent);
    free(parent);
    if (!within) {
        tk_set_error(tool->error, sizeof(tool->error),
                     "Zig standard library is outside the selected distribution");
        return 0;
    }
    tool->include_dir = tk_path_join(tool->lib_dir, "include");
    tool->windows_dir = tk_path_join(tool->lib_dir, "libc\\include\\any-windows-any");
    if (!tool->include_dir || !tool->windows_dir || !tk_path_is_dir(tool->include_dir) ||
        !tk_path_is_dir(tool->windows_dir)) {
        tk_set_error(tool->error, sizeof(tool->error), "Zig include directories are missing");
        return 0;
    }
    tool->executable_sha256 = (char *)tk_malloc(65);
    if (!tool->executable_sha256 || !tk_hash_file(tool->zig_exe, tool->executable_sha256)) {
        tk_set_error(tool->error, sizeof(tool->error), "cannot hash Zig executable");
        return 0;
    }
    tool->ok = 1;
    return 1;
}

void tk_child_env_init(TkChildEnv *env) {
    memset(env, 0, sizeof(*env));
}

void tk_child_env_free(TkChildEnv *env) {
    if (!env) return;
    for (size_t i = 0; i < env->owned_count; ++i) free(env->owned[i]);
    free(env->owned);
    free(env->names);
    free(env->values);
    memset(env, 0, sizeof(*env));
}

static int tk_env_add(TkChildEnv *env, const char *name, const char *value) {
    char *n = tk_strdup(name);
    char *v = tk_strdup(value ? value : "");
    char **owned = (char **)tk_realloc(env->owned, (env->owned_count + 2) * sizeof(char *));
    if (!n || !v || !owned) {
        free(n);
        free(v);
        if (owned) env->owned = owned;
        return 0;
    }
    env->owned = owned;
    env->owned[env->owned_count++] = n;
    env->owned[env->owned_count++] = v;
    const char **names = (const char **)tk_realloc((void *)env->names, (env->count + 1) * sizeof(char *));
    if (!names) return 0;
    env->names = names;
    const char **values = (const char **)tk_realloc((void *)env->values, (env->count + 1) * sizeof(char *));
    if (!values) return 0;
    env->values = values;
    env->names[env->count] = n;
    env->values[env->count] = v;
    ++env->count;
    return 1;
}

int tk_make_zig_env(const char *local_cache, const char *global_cache, TkChildEnv *env) {
    tk_child_env_init(env);
    if (!tk_path_ensure_dir(local_cache) || !tk_path_ensure_dir(global_cache)) return 0;
    const char *system_root = getenv("SystemRoot");
    if (!system_root || !*system_root) system_root = "C:\\Windows";
    const char *windir = getenv("WINDIR");
    if (!windir || !*windir) windir = system_root;
    const char *sysdrive = getenv("SYSTEMDRIVE");
    if (!sysdrive || !*sysdrive) sysdrive = "C:";
    const char *temp = getenv("TEMP");
    if (!temp || !*temp) temp = getenv("TMP");
    if (!temp || !*temp) temp = global_cache;
    const char *path = getenv("PATH");
    if (!path) path = "";
    const char *numcpu = getenv("NUMBER_OF_PROCESSORS");
    int ok = tk_env_add(env, "SystemRoot", system_root) &&
             tk_env_add(env, "WINDIR", windir) &&
             tk_env_add(env, "SYSTEMDRIVE", sysdrive) &&
             tk_env_add(env, "TEMP", temp) &&
             tk_env_add(env, "TMP", temp) &&
             tk_env_add(env, "PATH", path) &&
             tk_env_add(env, "ZIG_LOCAL_CACHE_DIR", local_cache) &&
             tk_env_add(env, "ZIG_GLOBAL_CACHE_DIR", global_cache) &&
             tk_env_add(env, "ZIG_NO_PROGRESS", "1") &&
             tk_env_add(env, "NO_COLOR", "1");
    if (ok && numcpu && *numcpu) ok = tk_env_add(env, "NUMBER_OF_PROCESSORS", numcpu);
    if (!ok) tk_child_env_free(env);
    return ok;
}
