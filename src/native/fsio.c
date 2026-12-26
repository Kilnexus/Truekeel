#include "tk_internal.h"

#include <io.h>
#include <process.h>
#include <sys/stat.h>

int tk_utf8_to_wide(const char *text, wchar_t **out) {
    if (!text || !out) return 0;
    *out = NULL;
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0);
    if (count <= 0) return 0;
    wchar_t *wide = (wchar_t *)tk_malloc((size_t)count * sizeof(wchar_t));
    if (!wide) return 0;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, wide, count)) {
        free(wide);
        return 0;
    }
    *out = wide;
    return 1;
}

char *tk_wide_to_utf8(const wchar_t *text) {
    if (!text) return NULL;
    int count = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
    if (count <= 0) return NULL;
    char *narrow = (char *)tk_malloc((size_t)count);
    if (!narrow) return NULL;
    if (!WideCharToMultiByte(CP_UTF8, 0, text, -1, narrow, count, NULL, NULL)) {
        free(narrow);
        return NULL;
    }
    return narrow;
}

int tk_path_exists(const char *path) {
    if (!path || !*path) return 0;
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return 0;
    DWORD attributes = GetFileAttributesW(wide);
    free(wide);
    return attributes != INVALID_FILE_ATTRIBUTES;
}

/* Static build discovery never follows a directory junction or file link. */
int tk_path_local_file(const char *root, const char *relative) {
    if (!tk_path_is_clean_relative(relative)) return 0;
    char *path = tk_path_join(root,relative);
    if (!path) return 0;
    int ok = 1;
    for (char *p = path + strlen(root); ok; ++p) {
        if (*p && *p != '/' && *p != 92) continue;
        char sep = *p; *p = 0;
        wchar_t *wide = NULL;
        DWORD attr = tk_utf8_to_wide(path,&wide) ? GetFileAttributesW(wide) : INVALID_FILE_ATTRIBUTES;
        free(wide); *p = sep;
        ok = attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_REPARSE_POINT) &&
             (sep ? !!(attr & FILE_ATTRIBUTE_DIRECTORY) : !(attr & FILE_ATTRIBUTE_DIRECTORY));
        if (!sep) break;
    }
    free(path);
    return ok;
}

int tk_path_is_file(const char *path) {
    if (!path || !*path) return 0;
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return 0;
    DWORD attributes = GetFileAttributesW(wide);
    free(wide);
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

int tk_path_is_dir(const char *path) {
    if (!path || !*path) return 0;
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return 0;
    DWORD attributes = GetFileAttributesW(wide);
    free(wide);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY);
}

int tk_path_ensure_dir(const char *path) {
    if (!path || !*path) return 0;
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return 0;
    size_t len = wcslen(wide);
    for (size_t i = 0; i <= len; ++i) {
        wchar_t saved = wide[i];
        if (i > 0 && (wide[i] == L'\\' || wide[i] == L'/')) {
            wide[i] = L'\0';
            if (wcslen(wide) > 0 && !(wcslen(wide) == 2 && wide[1] == L':')) {
                if (!CreateDirectoryW(wide, NULL)) {
                    DWORD error = GetLastError();
                    if (error != ERROR_ALREADY_EXISTS) {
                        DWORD attr = GetFileAttributesW(wide);
                        if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                            free(wide);
                            return 0;
                        }
                    }
                    DWORD attr = GetFileAttributesW(wide);
                    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                        free(wide);
                        return 0;
                    }
                }
            }
            wide[i] = saved;
        }
    }
    if (!CreateDirectoryW(wide, NULL)) {
        DWORD error = GetLastError();
        if (error != ERROR_ALREADY_EXISTS) {
            DWORD attr = GetFileAttributesW(wide);
            if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                free(wide);
                return 0;
            }
        }
    }
    DWORD attr = GetFileAttributesW(wide);
    free(wide);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

char *tk_path_join(const char *left, const char *right) {
    if (!left) left = "";
    if (!right) right = "";
    size_t a = strlen(left), b = strlen(right);
    int slash = a > 0 && left[a - 1] != '/' && left[a - 1] != '\\' && b > 0;
    if (a > SIZE_MAX - b - 2) return NULL;
    char *out = (char *)tk_malloc(a + b + 2);
    if (!out) return NULL;
    memcpy(out, left, a);
    size_t pos = a;
    if (slash) out[pos++] = '\\';
    memcpy(out + pos, right, b);
    out[pos + b] = '\0';
    return out;
}

char *tk_path_dirname(const char *path) {
    if (!path) return tk_strdup(".");
    size_t len = strlen(path);
    while (len > 1 && (path[len - 1] == '/' || path[len - 1] == '\\')) --len;
    while (len > 0 && path[len - 1] != '/' && path[len - 1] != '\\') --len;
    if (!len) return tk_strdup(".");
    while (len > 1 && (path[len - 1] == '/' || path[len - 1] == '\\')) --len;
    if (len == 2 && path[1] == ':') return tk_strndup(path, 3);
    return tk_strndup(path, len);
}

char *tk_path_basename(const char *path) {
    if (!path) return tk_strdup("");
    size_t len = strlen(path);
    while (len > 1 && (path[len - 1] == '/' || path[len - 1] == '\\')) --len;
    size_t start = len;
    while (start > 0 && path[start - 1] != '/' && path[start - 1] != '\\') --start;
    return tk_strndup(path + start, len - start);
}

int tk_path_is_clean_relative(const char *path) {
    if (!path || !*path) return 0;
    if (path[0] == '/' || path[0] == '\\') return 0;
    if (isalpha((unsigned char)path[0]) && path[1] == ':') return 0;
    if (strchr(path, ':')) return 0;
    const char *p = path;
    while (*p) {
        const char *start = p;
        while (*p && *p != '/' && *p != '\\') ++p;
        size_t len = (size_t)(p - start);
        if (!len || (len == 1 && start[0] == '.') ||
            (len == 2 && start[0] == '.' && start[1] == '.')) return 0;
        if (*p) ++p;
    }
    return 1;
}

int tk_read_file(const char *path, TkBuf *out, size_t max_bytes,
                 char *err, size_t errcap) {
    tk_buf_init(out);
    if (!path || !*path) {
        tk_set_error(err, errcap, "empty input path");
        return 0;
    }
    if (!tk_path_is_file(path)) {
        tk_set_error(err, errcap, "input is not a regular file: %s", path);
        return 0;
    }
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) {
        tk_set_error(err, errcap, "invalid UTF-8 path");
        return 0;
    }
    FILE *file = _wfopen(wide, L"rb");
    if (!file) {
        tk_set_error(err, errcap, "cannot open %s: %s", path, strerror(errno));
        free(wide);
        return 0;
    }
    free(wide);
    if (_fseeki64(file, 0, SEEK_END) != 0) {
        tk_set_error(err, errcap, "cannot seek %s", path);
        fclose(file);
        return 0;
    }
    __int64 size = _ftelli64(file);
    if (size < 0 || (uint64_t)size > SIZE_MAX - 1 || (max_bytes && (uint64_t)size > max_bytes)) {
        tk_set_error(err, errcap, "input too large or invalid size: %s", path);
        fclose(file);
        return 0;
    }
    if (_fseeki64(file, 0, SEEK_SET) != 0) {
        tk_set_error(err, errcap, "cannot rewind %s", path);
        fclose(file);
        return 0;
    }
    size_t length = (size_t)size;
    if (!tk_buf_reserve(out, length + 1)) {
        tk_set_error(err, errcap, "allocation failed reading %s", path);
        fclose(file);
        return 0;
    }
    if (length) {
        size_t got = fread(out->data, 1, length, file);
        if (got != length) {
            tk_set_error(err, errcap, "short read of %s", path);
            fclose(file);
            tk_buf_free(out);
            return 0;
        }
    }
    fclose(file);
    out->data[length] = '\0';
    out->len = length;
    return 1;
}

static volatile LONG g_tmp_counter = 0;

int tk_write_atomic_ex(const char *path, const void *data, size_t len,
                       int fail_stage, char *err, size_t errcap) {
    if (!path || !*path || (len && !data)) {
        tk_set_error(err, errcap, "invalid atomic write request");
        return 0;
    }
    char *dir = tk_path_dirname(path);
    char *base = tk_path_basename(path);
    if (!dir || !base || !*base) {
        tk_set_error(err, errcap, "invalid report path");
        free(dir);
        free(base);
        return 0;
    }
    LONG counter = InterlockedIncrement(&g_tmp_counter);
    TkBuf temp;
    tk_buf_init(&temp);
    int temp_built = tk_buf_printf(&temp, "%s%c.%s.tmp-%ld-%ld", dir,
                                   (dir[0] && strchr("\\/", dir[strlen(dir) - 1])) ? dir[0] : '\\',
                                   base, (long)_getpid(), (long)counter);
    free(dir);
    free(base);
    if (!temp_built) {
        tk_set_error(err, errcap, "cannot allocate temporary path");
        tk_buf_free(&temp);
        return 0;
    }
    wchar_t *temp_wide = NULL;
    wchar_t *path_wide = NULL;
    if (!tk_utf8_to_wide(temp.data, &temp_wide) || !tk_utf8_to_wide(path, &path_wide)) {
        tk_set_error(err, errcap, "invalid UTF-8 path for report");
        free(temp_wide);
        free(path_wide);
        tk_buf_free(&temp);
        return 0;
    }
    FILE *file = _wfopen(temp_wide, L"wb");
    if (!file) {
        tk_set_error(err, errcap, "cannot create temporary report: %s", strerror(errno));
        free(temp_wide);
        free(path_wide);
        tk_buf_free(&temp);
        return 0;
    }
    int ok = 1;
    if (len) {
        if (fwrite(data, 1, len, file) != len) ok = 0;
    }
    if (ok && fflush(file) != 0) ok = 0;
    if (ok && _commit(_fileno(file)) != 0) ok = 0;
    if (fclose(file) != 0) ok = 0;
    if (!ok) {
        tk_set_error(err, errcap, "failed writing temporary report");
        DeleteFileW(temp_wide);
        free(temp_wide);
        free(path_wide);
        tk_buf_free(&temp);
        return 0;
    }
    if (fail_stage > 0) {
        tk_set_error(err, errcap, "injected failure before atomic publication");
        DeleteFileW(temp_wide);
        free(temp_wide);
        free(path_wide);
        tk_buf_free(&temp);
        return 0;
    }
    if (!MoveFileExW(temp_wide, path_wide, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DWORD code = GetLastError();
        tk_set_error(err, errcap, "cannot publish report (win32 error %lu)", (unsigned long)code);
        DeleteFileW(temp_wide);
        free(temp_wide);
        free(path_wide);
        tk_buf_free(&temp);
        return 0;
    }
    free(temp_wide);
    free(path_wide);
    tk_buf_free(&temp);
    return 1;
}

int tk_write_atomic(const char *path, const void *data, size_t len,
                    char *err, size_t errcap) {
    return tk_write_atomic_ex(path, data, len, 0, err, errcap);
}

void tk_run_id(char out[33]) {
    unsigned char seed[40];
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    DWORD tick = GetTickCount();
    uintptr_t addr = (uintptr_t)&qpc;
    memcpy(seed, &qpc, sizeof(qpc));
    memcpy(seed + 8, &pid, sizeof(pid));
    memcpy(seed + 12, &tid, sizeof(tid));
    memcpy(seed + 16, &tick, sizeof(tick));
    memcpy(seed + 20, &addr, sizeof(addr));
    for (size_t i = 28; i < sizeof(seed); ++i) seed[i] = (unsigned char)(rand() & 0xFF);
    char hex[65];
    tk_sha256_hex(seed, sizeof(seed), hex);
    memcpy(out, hex, 32);
    out[32] = '\0';
}

void tk_utc_now(char *out, size_t cap) {
    SYSTEMTIME time;
    GetSystemTime(&time);
    snprintf(out, cap, "%04u-%02u-%02uT%02u:%02u:%02uZ",
             (unsigned)time.wYear, (unsigned)time.wMonth, (unsigned)time.wDay,
             (unsigned)time.wHour, (unsigned)time.wMinute, (unsigned)time.wSecond);
}
