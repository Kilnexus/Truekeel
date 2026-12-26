#include "tk_internal.h"

#include <process.h>

typedef int (*TkReconcileFn)(struct tk_evidence *, size_t, struct tk_evidence *, size_t,
                             size_t, size_t);
typedef int (*TkBudgetFn)(const char *, size_t, size_t, size_t, struct tk_budget *);
typedef int (*TkIncludesFn)(const char *, size_t, tk_include_fn);
typedef int (*TkParseZigFn)(const char *, size_t, const char *, struct zig_facts *);
typedef int (*TkZigFn)(const char *, size_t, int, int, const char *, struct zig_facts *);
typedef int (*TkZigNodesFn)(const char *, size_t, tk_zig_node_fn);

typedef struct TkDll {
    HMODULE module;
    TkReconcileFn reconcile;
    TkBudgetFn budget;
    TkIncludesFn includes;
    TkParseZigFn parse_zig;
    TkZigFn zig;
    TkZigNodesFn zig_nodes;
} TkDll;

static int g_checks;
static int g_checks_failed;
static int g_groups;
static int g_groups_failed;
static int g_group_failed;

static void group_begin(void) {
    g_group_failed = 0;
}

static void group_end(const char *name) {
    ++g_groups;
    if (g_group_failed) {
        ++g_groups_failed;
        fprintf(stderr, "[FAIL] %s\n", name);
    } else {
        printf("[PASS] %s\n", name);
    }
    fflush(stdout);
    fflush(stderr);
}

#define CHECK(cond) do { \
    ++g_checks; \
    if (!(cond)) { \
        ++g_checks_failed; \
        g_group_failed = 1; \
        fprintf(stderr, "  %s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static int g_include_count;
static size_t g_include_lines[8];
static char g_include_paths[8][80];

static void test_include_cb(size_t line, const char *path) {
    if (g_include_count < (int)TK_ARRAY_LEN(g_include_lines)) {
        g_include_lines[g_include_count] = line;
        snprintf(g_include_paths[g_include_count], sizeof(g_include_paths[0]), "%s", path);
    }
    ++g_include_count;
}

static unsigned g_node_kinds[256];
static size_t g_node_count;

static void test_node_cb(unsigned kind, size_t start, size_t end, size_t name_pos,
                         size_t name_len, unsigned flags) {
    (void)start;
    (void)end;
    (void)name_pos;
    (void)name_len;
    (void)flags;
    if (g_node_count < TK_ARRAY_LEN(g_node_kinds)) g_node_kinds[g_node_count] = kind;
    ++g_node_count;
}

static int test_load_symbol(HMODULE module, const char *name, void *target, size_t target_size) {
    FARPROC proc = GetProcAddress(module, name);
    if (!proc || target_size != sizeof(proc)) return 0;
    memcpy(target, &proc, sizeof(proc));
    return 1;
}

static int test_load_dll(const char *path, TkDll *dll) {
    memset(dll, 0, sizeof(*dll));
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return 0;
    dll->module = LoadLibraryW(wide);
    free(wide);
    if (!dll->module) return 0;
    int ok = test_load_symbol(dll->module, "tk_reconcile", &dll->reconcile, sizeof(dll->reconcile)) &&
             test_load_symbol(dll->module, "tk_budget", &dll->budget, sizeof(dll->budget)) &&
             test_load_symbol(dll->module, "tk_includes", &dll->includes, sizeof(dll->includes)) &&
             test_load_symbol(dll->module, "tk_parse_zig", &dll->parse_zig, sizeof(dll->parse_zig)) &&
             test_load_symbol(dll->module, "tk_zig", &dll->zig, sizeof(dll->zig)) &&
             test_load_symbol(dll->module, "tk_zig_nodes", &dll->zig_nodes, sizeof(dll->zig_nodes));
    if (!ok) {
        FreeLibrary(dll->module);
        memset(dll, 0, sizeof(*dll));
    }
    return ok;
}

static void test_sha256_json(void) {
    group_begin();
    char hex[65];
    tk_sha256_hex("", 0, hex);
    CHECK(!strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    tk_sha256_hex("abc", 3, hex);
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    const char *input = "{\"b\":[1,true,null,\"x\"],\"a\":\"h\\u00e9llo\"}";
    char err[256] = "";
    TkJson *json = tk_json_parse(input, strlen(input), err, sizeof(err), 1);
    CHECK(json != NULL);
    if (json) {
        CHECK(!strcmp(tk_json_get_str(json, "a", ""), "h\xC3\xA9llo"));
        const TkJson *array = tk_json_get(json, "b");
        CHECK(array && array->kind == TK_JSON_ARRAY && array->as.array.len == 4);
        TkBuf compact;
        tk_buf_init(&compact);
        CHECK(tk_json_write(&compact, json, 0, 1));
        const char *expected = "{\"a\":\"h\\u00e9llo\",\"b\":[1,true,null,\"x\"]}";
        CHECK(compact.data && !strcmp(compact.data, expected));
        char digest[65];
        CHECK(tk_json_digest(json, digest));
        char expected_digest[65];
        tk_sha256_hex(expected, strlen(expected), expected_digest);
        CHECK(!strcmp(digest, expected_digest));
        tk_buf_free(&compact);
        tk_json_free(json);
    }

    TkJson *duplicate = tk_json_parse("{\"a\":1,\"a\":2}", strlen("{\"a\":1,\"a\":2}"), err, sizeof(err), 1);
    CHECK(duplicate == NULL);
    duplicate = tk_json_parse("{\"a\":1,\"a\":2}", strlen("{\"a\":1,\"a\":2}"), err, sizeof(err), 0);
    CHECK(duplicate && duplicate->kind == TK_JSON_OBJECT && duplicate->as.object.len == 2);
    tk_json_free(duplicate);
    CHECK(tk_json_parse("{\"a\":[1", strlen("{\"a\":[1"), err, sizeof(err), 1) == NULL);
    CHECK(tk_json_parse("{\"a\":\"\\uD800\"}", strlen("{\"a\":\"\\uD800\"}"), err, sizeof(err), 1) == NULL);
    CHECK(tk_json_parse("null trailing", strlen("null trailing"), err, sizeof(err), 1) == NULL);
    CHECK(!tk_utf8_valid("\xC0\xAF", 2));

    tk_test_fail_alloc_after(0);
    err[0] = '\0';
    TkJson *failed = tk_json_parse("{\"a\":1}", 7, err, sizeof(err), 1);
    tk_test_fail_alloc_after(-1);
    CHECK(failed == NULL);
    CHECK(err[0] != '\0');
    TkJson *recovered = tk_json_parse("{\"a\":1}", 7, err, sizeof(err), 1);
    CHECK(recovered != NULL);
    tk_json_free(recovered);
    group_end("sha256-json-and-allocation-failure");
}

static int test_contains_tmp(const char *dir) {
    char *pattern = tk_path_join(dir, ".*.tmp-*");
    if (!pattern) return 1;
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(pattern, &wide)) {
        free(pattern);
        return 1;
    }
    free(pattern);
    WIN32_FIND_DATAW data;
    HANDLE handle = FindFirstFileW(wide, &data);
    free(wide);
    if (handle == INVALID_HANDLE_VALUE) return 0;
    FindClose(handle);
    return 1;
}

static void test_filesystem_atomic(void) {
    group_begin();
    wchar_t temp[MAX_PATH];
    DWORD len = GetTempPathW(MAX_PATH, temp);
    CHECK(len > 0 && len < MAX_PATH);
    if (!len || len >= MAX_PATH) {
        group_end("filesystem-atomic-publication");
        return;
    }
    char *temp_utf8 = tk_wide_to_utf8(temp);
    CHECK(temp_utf8 != NULL);
    if (!temp_utf8) {
        group_end("filesystem-atomic-publication");
        return;
    }
    TkBuf dirname;
    tk_buf_init(&dirname);
    tk_buf_printf(&dirname, "%s", temp_utf8);
    if (dirname.len && strchr("\\/", dirname.data[dirname.len - 1])) {
        dirname.data[--dirname.len] = '\0';
    }
    tk_buf_printf(&dirname, "\\tk-native-selftest-%ld-%lu", (long)_getpid(),
                  (unsigned long)GetTickCount());
    free(temp_utf8);
    CHECK(tk_path_ensure_dir(dirname.data));
    char *file_path = tk_path_join(dirname.data, "report.json");
    char err[512] = "";
    CHECK(file_path && tk_write_atomic(file_path, "old", 3, err, sizeof(err)));
    TkBuf content;
    CHECK(tk_read_file(file_path, &content, 1024, err, sizeof(err)));
    CHECK(content.len == 3 && !memcmp(content.data, "old", 3));
    tk_buf_free(&content);
    CHECK(!tk_write_atomic_ex(file_path, "new", 3, 1, err, sizeof(err)));
    CHECK(tk_read_file(file_path, &content, 1024, err, sizeof(err)));
    CHECK(content.len == 3 && !memcmp(content.data, "old", 3));
    tk_buf_free(&content);
    CHECK(!test_contains_tmp(dirname.data));
    CHECK(tk_write_atomic(file_path, "new", 3, err, sizeof(err)));
    CHECK(tk_read_file(file_path, &content, 1024, err, sizeof(err)));
    CHECK(content.len == 3 && !memcmp(content.data, "new", 3));
    tk_buf_free(&content);
    CHECK(!tk_read_file(file_path, &content, 2, err, sizeof(err)));
    tk_buf_free(&content);
    CHECK(tk_read_file(file_path, &content, 0, err, sizeof(err)));
    CHECK(content.len == 3);
    tk_buf_free(&content);
    char *subdir = tk_path_join(dirname.data, "subdir");
    CHECK(subdir && tk_path_ensure_dir(subdir));
    CHECK(!tk_write_atomic(subdir, "x", 1, err, sizeof(err)));
    CHECK(tk_path_is_dir(subdir));
    CHECK(!test_contains_tmp(dirname.data));
    char *missing = tk_path_join(dirname.data, "missing\\report.json");
    CHECK(missing && !tk_write_atomic(missing, "x", 1, err, sizeof(err)));
    CHECK(!test_contains_tmp(dirname.data));
    CHECK(tk_read_file(missing, &content, 1024, err, sizeof(err)) == 0);
    tk_buf_free(&content);
    CHECK(tk_path_is_clean_relative("src/ok.c"));
    CHECK(!tk_path_is_clean_relative("../bad.c"));
    CHECK(!tk_path_is_clean_relative("C:/absolute.c"));
    CHECK(!tk_path_is_clean_relative("/rooted.c"));
    CHECK(!tk_path_is_clean_relative("src/./x.c"));
    wchar_t *file_wide = NULL;
    wchar_t *missing_wide = NULL;
    wchar_t *dir_wide = NULL;
    wchar_t *sub_wide = NULL;
    if (tk_utf8_to_wide(file_path, &file_wide)) DeleteFileW(file_wide);
    if (tk_utf8_to_wide(missing, &missing_wide)) DeleteFileW(missing_wide);
    if (tk_utf8_to_wide(subdir, &sub_wide)) RemoveDirectoryW(sub_wide);
    if (tk_utf8_to_wide(dirname.data, &dir_wide)) RemoveDirectoryW(dir_wide);
    free(file_wide);
    free(missing_wide);
    free(sub_wide);
    free(dir_wide);
    free(file_path);
    free(missing);
    free(subdir);
    tk_buf_free(&dirname);
    group_end("filesystem-atomic-publication");
}

static void test_budget_includes(TkDll *dll) {
    group_begin();
    struct tk_budget out;
    CHECK(dll->budget("", 0, 3, 0, &out) == TK_PASSED && out.lines == 0 && out.bytes == 0);
    CHECK(dll->budget("\n", 1, 3, 0, &out) == TK_PASSED && out.lines == 1);
    CHECK(dll->budget("a\r\nb", 4, 3, 0, &out) == TK_PASSED && out.lines == 2);
    CHECK(dll->budget("a\n\n", 3, 3, 0, &out) == TK_PASSED && out.lines == 2);
    CHECK(dll->budget("a\nb", 3, 1, 0, &out) == TK_VIOLATED);
    CHECK(dll->budget("abcd", 4, 10, 3, &out) == TK_VIOLATED);
    CHECK(dll->budget("x", 1, 10, 0, NULL) == TK_INCOMPLETE);
    CHECK(dll->budget(NULL, 1, 10, 0, &out) == TK_INCOMPLETE);
    CHECK(dll->budget(NULL, 0, 10, 0, &out) == TK_PASSED);

    const char *source = "/*\n#include \"ignore.h\"\n*/\n// skip\n"
                         "char *p = \"//\";\n"
                         "# /**/ include \\\n  <quire/core/x.h>\n#include \"ok.h\"\n";
    g_include_count = 0;
    CHECK(dll->includes(source, strlen(source), test_include_cb) == TK_PASSED);
    CHECK(g_include_count == 2);
    CHECK(g_include_lines[0] == 6 && !strcmp(g_include_paths[0], "quire/core/x.h"));
    CHECK(g_include_lines[1] == 8 && !strcmp(g_include_paths[1], "ok.h"));
    CHECK(dll->includes("/* unfinished", 13, test_include_cb) == TK_INCOMPLETE);
    CHECK(dll->includes(NULL, 1, test_include_cb) == TK_INCOMPLETE);
    CHECK(dll->includes("x", (size_t)-1, test_include_cb) == TK_INCOMPLETE);
    CHECK(dll->includes("int x;", 6, NULL) == TK_PASSED);
    group_end("dll-budget-and-include-scan");
}

static void test_zig_exports(TkDll *dll) {
    group_begin();
    const char *source = "pub fn run() void {}\n"
                         "pub const TypeSpec = struct { x: i32 };\n"
                         "const shared = @import(\"x\");\n"
                         "const validatedArrayActual = shared.validatedArrayActual;\n";
    struct zig_facts facts;
    memset(&facts, 0, sizeof(facts));
    CHECK(dll->parse_zig(source, strlen(source), "x", &facts) == TK_PASSED);
    CHECK(facts.decls >= 4 && facts.implementation >= 1 && facts.type_spec == 2);
    CHECK(dll->parse_zig("const x = ;", strlen("const x = ;"), "x", &facts) == TK_VIOLATED);
    CHECK(facts.syntax == 1);
    CHECK(dll->parse_zig(NULL, 0, "x", &facts) == TK_INCOMPLETE);
    CHECK(dll->parse_zig(source, strlen(source), NULL, &facts) == TK_INCOMPLETE);
    CHECK(dll->parse_zig(source, strlen(source), "x", NULL) == TK_INCOMPLETE);

    memset(&facts, 0, sizeof(facts));
    CHECK(dll->zig(source, strlen(source), 0, 0, "", &facts) == TK_PASSED);
    const char *bad_route = "fn validatedArrayActual() void {}\n";
    memset(&facts, 0, sizeof(facts));
    CHECK(dll->zig(bad_route, strlen(bad_route), 1, 1, "x", &facts) == TK_VIOLATED);
    CHECK(facts.route == 1);
    CHECK(dll->zig(NULL, 0, 1, 1, "x", &facts) == TK_INCOMPLETE);

    g_node_count = 0;
    CHECK(dll->zig_nodes(source, strlen(source), test_node_cb) == 0);
    CHECK(g_node_count >= 4);
    size_t functions = 0, bindings = 0, imports = 0;
    for (size_t i = 0; i < g_node_count && i < TK_ARRAY_LEN(g_node_kinds); ++i) {
        functions += g_node_kinds[i] == 1;
        bindings += g_node_kinds[i] == 2;
        imports += g_node_kinds[i] == 3;
    }
    CHECK(functions >= 1 && bindings >= 2 && imports >= 1);
    g_node_count = 0;
    CHECK(dll->zig_nodes("const x = ;", strlen("const x = ;"), test_node_cb) == 1);
    CHECK(g_node_count == 1 && g_node_kinds[0] == 0);
    CHECK(dll->zig_nodes(NULL, 0, test_node_cb) == 2);
    CHECK(dll->zig_nodes("const x = 1;", strlen("const x = 1;"), NULL) == 2);
    group_end("dll-zig-parser-six-exports");
}

static void init_evidence(struct tk_evidence *rows, size_t count, const char *const *keys,
                          const int *statuses) {
    for (size_t i = 0; i < count; ++i) {
        rows[i].key = keys ? keys[i] : NULL;
        rows[i].status = statuses ? statuses[i] : TK_PASSED;
        rows[i].issue = TK_ISSUE_OK;
    }
}

static void test_ledger_case(TkDll *dll, const char *const *plan_keys, size_t nplan,
                             const char *const *obs_keys, const int *obs_statuses, size_t nobs,
                             int expected_verdict, size_t min_gaps, size_t expected_violations,
                             size_t expected_issue_count, unsigned expected_issue,
                             size_t expected_plan_issue_count, unsigned expected_plan_issue) {
    struct tk_evidence plan[8];
    struct tk_evidence observed[8];
    init_evidence(plan, nplan, plan_keys, NULL);
    init_evidence(observed, nobs, obs_keys, obs_statuses);
    int core_verdict = dll->reconcile(plan, nplan, observed, nobs, 0, 0);
    CHECK(core_verdict == expected_verdict);
    size_t observed_issues = 0;
    size_t plan_issues = 0;
    for (size_t i = 0; i < nobs; ++i) observed_issues += observed[i].issue == expected_issue;
    for (size_t i = 0; i < nplan; ++i) plan_issues += plan[i].issue == expected_plan_issue;
    if (observed_issues != expected_issue_count || plan_issues != expected_plan_issue_count) {
        fprintf(stderr, "  ledger case plan[0]=%s nplan=%zu nobs=%zu observed_issues=%zu/%zu plan_issues=%zu/%zu\n",
                (nplan && plan_keys) ? plan_keys[0] : "(null)", nplan, nobs,
                observed_issues, expected_issue_count, plan_issues, expected_plan_issue_count);
    }
    CHECK(observed_issues == expected_issue_count);
    CHECK(plan_issues == expected_plan_issue_count);

    init_evidence(plan, nplan, plan_keys, NULL);
    init_evidence(observed, nobs, obs_keys, obs_statuses);
    TkLedger ledger;
    tk_ledger_run(&ledger, plan, nplan, observed, nobs);
    CHECK(ledger.verdict == core_verdict);
    CHECK(ledger.verdict == expected_verdict);
    CHECK(ledger.gaps >= min_gaps);
    CHECK(ledger.violations == expected_violations);
}

static void test_evidence_reconcile(TkDll *dll) {
    group_begin();
    const char *ab[] = {"a", "b"};
    const char *a[] = {"a"};
    const char *aa[] = {"a", "a"};
    const char *ac[] = {"a:app", "c:lib"};
    const char *a_app_b_app[] = {"a:app", "b:app"};
    const char *a_app[] = {"a:app"};
    const char *abc[] = {"a", "b", "c"};
    const char *a_c[] = {"a", "c"};
    const int pass2[] = {TK_PASSED, TK_PASSED};
    const int pass1[] = {TK_PASSED};
    const int viol1[] = {TK_VIOLATED};
    const int invalid1[] = {99};

    test_ledger_case(dll, ab, 2, ab, pass2, 2, TK_PASSED, 0, 0, 0, 99, 0, 99);
    test_ledger_case(dll, ab, 2, a, pass1, 1, TK_INCOMPLETE, 1, 0, 0, 99, 1, TK_ISSUE_MISSING);
    test_ledger_case(dll, ab, 2, aa, pass2, 2, TK_INCOMPLETE, 1, 0, 1, TK_ISSUE_DUPLICATE, 1, TK_ISSUE_MISSING);
    test_ledger_case(dll, a_app_b_app, 2, ac, pass2, 2, TK_INCOMPLETE, 2, 0, 1, TK_ISSUE_UNEXPECTED, 1, TK_ISSUE_MISSING);
    test_ledger_case(dll, ab, 2, a, viol1, 1, TK_INCOMPLETE, 1, 1, 0, 99, 1, TK_ISSUE_MISSING);
    test_ledger_case(dll, a, 1, a, invalid1, 1, TK_INCOMPLETE, 1, 0, 1, TK_ISSUE_INVALID, 0, 99);
    test_ledger_case(dll, ab, 2, a, viol1, 1, TK_INCOMPLETE, 1, 1, 0, 99, 1, TK_ISSUE_MISSING);
    test_ledger_case(dll, a_app, 1, a_app, viol1, 1, TK_VIOLATED, 0, 1, 0, 99, 0, 99);
    test_ledger_case(dll, abc, 3, a_c, pass2, 2, TK_INCOMPLETE, 1, 0, 0, 99, 1, TK_ISSUE_MISSING);

    TkLedger empty;
    tk_ledger_run(&empty, NULL, 0, NULL, 0);
    CHECK(empty.verdict == TK_INCOMPLETE && empty.gaps == 1);
    CHECK(dll->reconcile(NULL, 0, NULL, 0, 0, 0) == TK_INCOMPLETE);
    CHECK(dll->reconcile(NULL, 2, NULL, 0, 0, 0) == TK_INCOMPLETE);
    CHECK(dll->reconcile(NULL, 0, NULL, 2, 0, 0) == TK_INCOMPLETE);

    struct tk_evidence duplicate_plan[] = {
        {"a", TK_PASSED, 99},
        {"a", TK_PASSED, 99}
    };
    struct tk_evidence duplicate_obs[] = {
        {"a", TK_PASSED, 99},
        {"b", TK_PASSED, 99}
    };
    CHECK(dll->reconcile(duplicate_plan, 2, duplicate_obs, 2, 0, 0) == TK_INCOMPLETE);
    CHECK(duplicate_plan[1].issue == TK_ISSUE_DUPLICATE);
    CHECK(duplicate_obs[1].issue == TK_ISSUE_UNEXPECTED);
    group_end("evidence-reconcile-fail-closed");
}

static void test_process_runner(void) {
    group_begin();
    const char *shell = getenv("ComSpec");
    if (!shell || !*shell) shell = "C:\\Windows\\System32\\cmd.exe";
    const char *argv[] = {shell, "/d", "/c", "echo process-ok& echo err-ok 1>&2 & exit /b 7"};
    TkProcessResult result;
    char err[512] = "";
    int ran = tk_run_process(argv, TK_ARRAY_LEN(argv), NULL, NULL, NULL, 0, 10000,
                             &result, err, sizeof(err));
    CHECK(ran == 1);
    if (ran) {
        CHECK(result.exit_code == 7);
        CHECK(result.timed_out == 0);
        CHECK(result.stdout_text.data && strstr(result.stdout_text.data, "process-ok"));
        CHECK(result.stderr_text.data && strstr(result.stderr_text.data, "err-ok"));
        CHECK(result.seconds >= 0.0);
        tk_process_result_free(&result);
    } else {
        fprintf(stderr, "  process runner launch error: %s\n", err);
    }
    CHECK(tk_run_process(NULL, 0, NULL, NULL, NULL, 0, 1000, &result, err, sizeof(err)) == 0);
    CHECK(result.launch_error == 1);
    group_end("native-process-runner-capture");
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: truekeel-selftest <path-to-truekeel.dll>\n");
        return 2;
    }
    TkDll dll;
    if (!test_load_dll(argv[1], &dll)) {
        fprintf(stderr, "cannot load native DLL or resolve the six legacy exports: %s (win32 error %lu)\n",
                argv[1], (unsigned long)GetLastError());
        return 2;
    }
    test_sha256_json();
    test_filesystem_atomic();
    test_budget_includes(&dll);
    test_zig_exports(&dll);
    test_evidence_reconcile(&dll);
    test_process_runner();
    FreeLibrary(dll.module);
    printf("native selftest: groups=%d passed=%d failed=%d checks=%d failed_checks=%d\n",
           g_groups, g_groups - g_groups_failed, g_groups_failed, g_checks, g_checks_failed);
    return g_groups_failed ? 1 : 0;
}
