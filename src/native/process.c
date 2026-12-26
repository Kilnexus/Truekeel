#include "tk_internal.h"

#include <wchar.h>

typedef struct WideBuf {
    wchar_t *data;
    size_t len;
    size_t cap;
} WideBuf;

static void wb_init(WideBuf *buf) {
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

static void wb_free(WideBuf *buf) {
    free(buf->data);
    wb_init(buf);
}

static int wb_reserve(WideBuf *buf, size_t extra) {
    if (extra > SIZE_MAX - buf->len - 1) return 0;
    size_t need = buf->len + extra + 1;
    if (need <= buf->cap) return 1;
    size_t cap = buf->cap ? buf->cap : 256;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    wchar_t *next = (wchar_t *)tk_realloc(buf->data, cap * sizeof(wchar_t));
    if (!next) return 0;
    buf->data = next;
    buf->cap = cap;
    buf->data[buf->len] = L'\0';
    return 1;
}

static int wb_append(WideBuf *buf, const wchar_t *text, size_t len) {
    if (!wb_reserve(buf, len)) return 0;
    memcpy(buf->data + buf->len, text, len * sizeof(wchar_t));
    buf->len += len;
    buf->data[buf->len] = L'\0';
    return 1;
}

static int wb_putc(WideBuf *buf, wchar_t ch) {
    return wb_append(buf, &ch, 1);
}

static int wb_puts(WideBuf *buf, const wchar_t *text) {
    return text && wb_append(buf, text, wcslen(text));
}

static int tk_append_quoted_arg(WideBuf *buf, const wchar_t *arg) {
    int needs_quotes = !*arg || wcspbrk(arg, L" \t\n\v\"") != NULL;
    if (!needs_quotes) return wb_append(buf, arg, wcslen(arg));
    if (!wb_putc(buf, L'"')) return 0;
    for (const wchar_t *p = arg;; ++p) {
        size_t backslashes = 0;
        while (*p == L'\\') {
            ++backslashes;
            ++p;
        }
        if (*p == L'"') {
            for (size_t i = 0; i < backslashes * 2 + 1; ++i) {
                if (!wb_putc(buf, L'\\')) return 0;
            }
            if (!wb_putc(buf, L'"')) return 0;
        } else if (!*p) {
            for (size_t i = 0; i < backslashes * 2; ++i) {
                if (!wb_putc(buf, L'\\')) return 0;
            }
            break;
        } else {
            for (size_t i = 0; i < backslashes; ++i) {
                if (!wb_putc(buf, L'\\')) return 0;
            }
            if (!wb_putc(buf, *p)) return 0;
        }
    }
    return wb_putc(buf, L'"');
}

static wchar_t *tk_resolve_executable(const char *name, char *err, size_t errcap) {
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(name, &wide)) {
        tk_set_error(err, errcap, "invalid executable path");
        return NULL;
    }
    if (wcschr(wide, L'\\') || wcschr(wide, L'/') || wcschr(wide, L':')) {
        if (!wcschr(wide, L':')) {
            DWORD needed = GetFullPathNameW(wide, 0, NULL, NULL);
            if (needed) {
                wchar_t *full = (wchar_t *)tk_malloc((size_t)needed * sizeof(wchar_t));
                if (full && GetFullPathNameW(wide, needed, full, NULL)) {
                    free(wide);
                    return full;
                }
                free(full);
            }
        }
        return wide;
    }
    DWORD needed = SearchPathW(NULL, wide, L".exe", 0, NULL, NULL);
    if (!needed) needed = SearchPathW(NULL, wide, NULL, 0, NULL, NULL);
    if (!needed) {
        tk_set_error(err, errcap, "cannot locate executable on PATH: %s", name);
        free(wide);
        return NULL;
    }
    wchar_t *full = (wchar_t *)tk_malloc((size_t)needed * sizeof(wchar_t));
    if (!full) {
        free(wide);
        return NULL;
    }
    DWORD got = SearchPathW(NULL, wide, L".exe", needed, full, NULL);
    if (!got) got = SearchPathW(NULL, wide, NULL, needed, full, NULL);
    free(wide);
    if (!got) {
        free(full);
        tk_set_error(err, errcap, "cannot resolve executable on PATH");
        return NULL;
    }
    return full;
}

typedef struct TkEnvEntry {
    wchar_t *value;
} TkEnvEntry;

static int tk_env_entry_cmp(const void *left, const void *right) {
    const TkEnvEntry *a = (const TkEnvEntry *)left;
    const TkEnvEntry *b = (const TkEnvEntry *)right;
    const wchar_t *al = wcschr(a->value, L'=');
    const wchar_t *bl = wcschr(b->value, L'=');
    size_t an = al ? (size_t)(al - a->value) : wcslen(a->value);
    size_t bn = bl ? (size_t)(bl - b->value) : wcslen(b->value);
    size_t n = an < bn ? an : bn;
    int cmp = _wcsnicmp(a->value, b->value, n);
    if (cmp) return cmp;
    if (an < bn) return -1;
    if (an > bn) return 1;
    return 0;
}

static wchar_t *tk_build_environment(const char *const *names, const char *const *values,
                                     size_t count, char *err, size_t errcap) {
    TkEnvEntry *entries = (TkEnvEntry *)tk_calloc(count ? count : 1, sizeof(TkEnvEntry));
    if (!entries) return NULL;
    size_t made = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!names[i] || !values[i]) continue;
        size_t nl = strlen(names[i]), vl = strlen(values[i]);
        if (nl > SIZE_MAX - vl - 2) {
            tk_set_error(err, errcap, "environment entry too long");
            goto fail;
        }
        char *joined = (char *)tk_malloc(nl + vl + 2);
        if (!joined) goto fail;
        memcpy(joined, names[i], nl);
        joined[nl] = '=';
        memcpy(joined + nl + 1, values[i], vl);
        joined[nl + 1 + vl] = '\0';
        entries[made].value = NULL;
        if (!tk_utf8_to_wide(joined, &entries[made].value)) {
            free(joined);
            tk_set_error(err, errcap, "invalid UTF-8 environment entry");
            goto fail;
        }
        free(joined);
        ++made;
    }
    qsort(entries, made, sizeof(TkEnvEntry), tk_env_entry_cmp);
    size_t total = 1;
    for (size_t i = 0; i < made; ++i) total += wcslen(entries[i].value) + 1;
    wchar_t *block = (wchar_t *)tk_malloc(total * sizeof(wchar_t));
    if (!block) goto fail;
    size_t pos = 0;
    for (size_t i = 0; i < made; ++i) {
        size_t len = wcslen(entries[i].value);
        memcpy(block + pos, entries[i].value, (len + 1) * sizeof(wchar_t));
        pos += len + 1;
    }
    block[pos] = L'\0';
    for (size_t i = 0; i < made; ++i) free(entries[i].value);
    free(entries);
    return block;
fail:
    for (size_t i = 0; i < made; ++i) free(entries[i].value);
    free(entries);
    return NULL;
}

void tk_process_result_init(TkProcessResult *result) {
    if (!result) return;
    memset(result, 0, sizeof(*result));
    tk_buf_init(&result->stdout_text);
    tk_buf_init(&result->stderr_text);
    result->exit_code = -1;
}

void tk_process_result_free(TkProcessResult *result) {
    if (!result) return;
    tk_buf_free(&result->stdout_text);
    tk_buf_free(&result->stderr_text);
}

static void tk_drain_pipe(HANDLE pipe, TkBuf *out) {
    char buffer[65536];
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(pipe, NULL, 0, NULL, &available, NULL)) break;
        if (!available) break;
        DWORD chunk = available > sizeof(buffer) ? (DWORD)sizeof(buffer) : available;
        DWORD got = 0;
        if (!ReadFile(pipe, buffer, chunk, &got, NULL) || !got) break;
        if (!tk_buf_append(out, buffer, got)) break;
    }
}

int tk_run_process(const char *const *argv, size_t argc, const char *cwd,
                   const char *const *env_names, const char *const *env_values,
                   size_t env_count, int timeout_ms, TkProcessResult *result,
                   char *err, size_t errcap) {
    if (!result) return 0;
    tk_process_result_init(result);
    if (!argv || !argc || !argv[0]) {
        result->launch_error = 1;
        tk_set_error(err, errcap, "empty process command");
        return 0;
    }
    wchar_t *application = tk_resolve_executable(argv[0], err, errcap);
    if (!application) {
        result->launch_error = 1;
        return 0;
    }
    WideBuf command;
    wb_init(&command);
    wchar_t *cwd_wide = NULL;
    wchar_t *env_block = NULL;
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE out_read = NULL, out_write = NULL, err_read = NULL, err_write = NULL;
    HANDLE nul_handle = INVALID_HANDLE_VALUE;
    HANDLE job = NULL;
    PROCESS_INFORMATION proc;
    memset(&proc, 0, sizeof(proc));
    int started = 0;
    int ok = 0;
    int timed_out = 0;
    LARGE_INTEGER frequency, start_counter, end_counter;
    QueryPerformanceFrequency(&frequency);
    int built = wb_putc(&command, L'"') && wb_puts(&command, application) &&
                wb_putc(&command, L'"');
    for (size_t i = 1; i < argc && built; ++i) {
        wchar_t *arg = NULL;
        if (!tk_utf8_to_wide(argv[i] ? argv[i] : "", &arg)) {
            tk_set_error(err, errcap, "command argument is not valid UTF-8");
            built = 0;
            break;
        }
        built = wb_putc(&command, L' ') && tk_append_quoted_arg(&command, arg);
        free(arg);
    }
    if (!built) {
        tk_set_error(err, errcap, "cannot build process command line");
        goto cleanup;
    }
    if (cwd && *cwd && !tk_utf8_to_wide(cwd, &cwd_wide)) {
        tk_set_error(err, errcap, "invalid working directory");
        goto cleanup;
    }
    if (env_names) {
        env_block = tk_build_environment(env_names, env_values, env_count, err, errcap);
        if (!env_block) goto cleanup;
    }
    if (!CreatePipe(&out_read, &out_write, &sa, 1024U * 1024U) || !CreatePipe(&err_read, &err_write, &sa, 1024U * 1024U)) {
        tk_set_error(err, errcap, "cannot create process pipes (win32 error %lu)", (unsigned long)GetLastError());
        goto cleanup;
    }
    if (!SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(err_read, HANDLE_FLAG_INHERIT, 0)) {
        tk_set_error(err, errcap, "cannot configure process pipes");
        goto cleanup;
    }
    nul_handle = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &sa, OPEN_EXISTING, 0, NULL);
    if (nul_handle == INVALID_HANDLE_VALUE) {
        tk_set_error(err, errcap, "cannot open NUL device");
        goto cleanup;
    }
    job = CreateJobObjectW(NULL, NULL);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info;
        memset(&info, 0, sizeof(info));
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof(info));
    }
    STARTUPINFOW startup;
    memset(&startup, 0, sizeof(startup));
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    startup.hStdInput = nul_handle;
    startup.hStdOutput = out_write;
    startup.hStdError = err_write;
    DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
    if (env_names) flags |= CREATE_UNICODE_ENVIRONMENT;
    if (!CreateProcessW(application, command.data, NULL, NULL, TRUE, flags, env_block,
                        cwd_wide, &startup, &proc)) {
        DWORD code = GetLastError();
        result->win_error = code;
        tk_set_error(err, errcap, "cannot launch %s (win32 error %lu)", argv[0], (unsigned long)code);
        goto cleanup;
    }
    started = 1;
    if (job) AssignProcessToJobObject(job, proc.hProcess);
    ResumeThread(proc.hThread);
    CloseHandle(proc.hThread);
    proc.hThread = NULL;
    CloseHandle(out_write);
    out_write = NULL;
    CloseHandle(err_write);
    err_write = NULL;
    CloseHandle(nul_handle);
    nul_handle = INVALID_HANDLE_VALUE;
    QueryPerformanceCounter(&start_counter);
    for (;;) {
        DWORD wait = WaitForSingleObject(proc.hProcess, 0);
        int exited = wait == WAIT_OBJECT_0;
        if (!exited && timeout_ms >= 0) {
            LARGE_INTEGER now;
            QueryPerformanceCounter(&now);
            double elapsed_ms = (double)(now.QuadPart - start_counter.QuadPart) * 1000.0 /
                                (double)frequency.QuadPart;
            if (elapsed_ms > (double)timeout_ms) {
                timed_out = 1;
                if (job) TerminateJobObject(job, 124);
                else TerminateProcess(proc.hProcess, 124);
                WaitForSingleObject(proc.hProcess, 5000);
                exited = 1;
            }
        }
        size_t before_io = result->stdout_text.len + result->stderr_text.len;
        tk_drain_pipe(out_read, &result->stdout_text);
        tk_drain_pipe(err_read, &result->stderr_text);
        if (exited) break;
        if (result->stdout_text.len + result->stderr_text.len == before_io) Sleep(0);
    }
    tk_drain_pipe(out_read, &result->stdout_text);
    tk_drain_pipe(err_read, &result->stderr_text);
    QueryPerformanceCounter(&end_counter);
    result->seconds = (double)(end_counter.QuadPart - start_counter.QuadPart) /
                      (double)frequency.QuadPart;
    result->timed_out = timed_out;
    DWORD exit_code = 124;
    if (!timed_out) {
        if (!GetExitCodeProcess(proc.hProcess, &exit_code)) exit_code = 1;
    }
    result->exit_code = (int)exit_code;
    ok = 1;
cleanup:
    if (started && !ok) {
        if (job) TerminateJobObject(job, 124);
        else if (proc.hProcess) TerminateProcess(proc.hProcess, 124);
        if (proc.hProcess) WaitForSingleObject(proc.hProcess, 5000);
    }
    if (proc.hThread) CloseHandle(proc.hThread);
    if (proc.hProcess) CloseHandle(proc.hProcess);
    if (job) CloseHandle(job);
    if (out_read) CloseHandle(out_read);
    if (out_write) CloseHandle(out_write);
    if (err_read) CloseHandle(err_read);
    if (err_write) CloseHandle(err_write);
    if (nul_handle != INVALID_HANDLE_VALUE) CloseHandle(nul_handle);
    free(application);
    free(cwd_wide);
    free(env_block);
    wb_free(&command);
    if (!ok) {
        result->launch_error = 1;
        tk_process_result_free(result);
        return 0;
    }
    return 1;
}
