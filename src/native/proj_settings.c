#include "proj_internal.h"

static int tk_ps_only_keys(const TkJson *obj, const char *const *keys, size_t count) {
    if (!obj || obj->kind != TK_JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->as.object.len; ++i) {
        int found = 0;
        for (size_t k = 0; k < count; ++k) {
            if (!strcmp(obj->as.object.members[i].key, keys[k])) found = 1;
        }
        if (!found) return 0;
    }
    return 1;
}

static int tk_ps_name_ok(const char *value, int allow_plus) {
    if (!value || !*value) return 0;
    for (const char *p = value; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        int ok = isalnum(c) || c == '_' || c == '.' || c == '-';
        if (allow_plus && c == '+') ok = 1;
        if (!ok) return 0;
    }
    return 1;
}

TkJson *tk_proj_settings(const TkJson *config, const char **rule, char *err, size_t errcap) {
    *rule = "TK.PROJECT";
    err[0] = '\0';
    TkJson *result = tk_json_new_object(5);
    TkJson *deps = tk_json_new_array(0);
    TkJson *tests = NULL;
    TkJson *required = NULL;
    if (!result || !deps) goto fail;
    const TkJson *raw = tk_json_get(config, "project");
    const char *name = "", *version = "0.0.0";
    if (raw) {
        static const char *const project_keys[] = {"name", "version", "dependencies",
                                                   "tests", "required_tests"};
        if (!tk_ps_only_keys(raw, project_keys, 5)) {
            snprintf(err, errcap, "project has invalid fields");
            goto fail;
        }
        name = tk_json_get_str(raw, "name", "");
        version = tk_json_get_str(raw, "version", "0.0.0");
        if (!tk_json_get(raw, "name")) name = "";
        if (!tk_json_get(raw, "version")) version = "0.0.0";
        if ((name && *name && !tk_ps_name_ok(name, 0)) || !tk_ps_name_ok(version, 1)) {
            snprintf(err, errcap, "invalid project name or version");
            goto fail;
        }
        const TkJson *raw_deps = tk_json_get(raw, "dependencies");
        if (raw_deps) {
            static const char *const dep_keys[] = {"name", "version", "path"};
            if (raw_deps->kind != TK_JSON_ARRAY) {
                snprintf(err, errcap, "project dependencies must be a list");
                goto fail;
            }
            for (size_t i = 0; i < raw_deps->as.array.len; ++i) {
                const TkJson *dep = raw_deps->as.array.items[i];
                if (!dep || dep->kind != TK_JSON_OBJECT || !tk_ps_only_keys(dep, dep_keys, 3)) {
                    snprintf(err, errcap, "dependency %zu is invalid", i);
                    goto fail;
                }
                const char *dn = tk_json_get_str(dep, "name", NULL);
                const char *dv = tk_json_get_str(dep, "version", NULL);
                const char *dp = tk_json_get_str(dep, "path", NULL);
                char *clean = tk_proj_clean_relative(dp);
                if (!dn || !tk_ps_name_ok(dn, 0) || !dv || !tk_ps_name_ok(dv, 1) || !clean) {
                    free(clean);
                    snprintf(err, errcap, "dependency %zu has invalid name, version, or path", i);
                    goto fail;
                }
                TkJson *item = tk_json_new_object(3);
                if (!item || !tk_json_object_set_z(item, "name", dn) ||
                    !tk_json_object_set_z(item, "version", dv) ||
                    !tk_json_object_set_z(item, "path", clean) ||
                    !tk_json_array_push(deps, item)) {
                    free(clean);
                    tk_json_free(item);
                    goto fail;
                }
                free(clean);
            }
        }
        const TkJson *raw_tests = tk_json_get(raw, "tests");
        if (raw_tests) {
            if (raw_tests->kind != TK_JSON_ARRAY) {
                snprintf(err, errcap, "project tests must be a list");
                goto fail;
            }
            tests = tk_json_deep_copy(raw_tests);
        } else {
            tests = tk_json_new_array(0);
        }
        const TkJson *raw_required = tk_json_get(raw, "required_tests");
        if (raw_required) {
            if (raw_required->kind != TK_JSON_ARRAY) {
                snprintf(err, errcap, "required_tests must be a list");
                goto fail;
            }
            for (size_t i = 0; i < raw_required->as.array.len; ++i) {
                const TkJson *item = raw_required->as.array.items[i];
                if (!item || item->kind != TK_JSON_STRING || !item->as.string.len) {
                    snprintf(err, errcap, "required_tests must contain non-empty strings");
                    goto fail;
                }
            }
            required = tk_json_deep_copy(raw_required);
        } else {
            required = tk_json_new_array(0);
        }
    } else {
        tests = tk_json_new_array(0);
        required = tk_json_new_array(0);
    }
    if (!tests || !required) goto fail;
    if (!tk_json_object_set_z(result, "name", name) ||
        !tk_json_object_set_z(result, "version", version) ||
        !tk_json_object_set(result, "dependencies", deps)) goto fail;
    deps = NULL;
    if (!tk_json_object_set(result, "tests", tests)) goto fail;
    tests = NULL;
    if (!tk_json_object_set(result, "required_tests", required)) goto fail;
    required = NULL;
    *rule = NULL;
    return result;
fail:
    if (deps) tk_json_free(deps);
    if (tests) tk_json_free(tests);
    if (required) tk_json_free(required);
    tk_json_free(result);
    if (!err[0]) snprintf(err, errcap, "cannot allocate project settings");
    return NULL;
}

TkJson *tk_proj_discover_tests(const TkJson *config, TkFindings *findings) {
    const char *rule = NULL;
    char err[256] = "";
    TkJson *settings = tk_proj_settings(config, &rule, err, sizeof(err));
    if (!settings) {
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.PROJECT", "truekeel.json", err);
        return NULL;
    }
    TkJson *tests_out = tk_json_new_array(0);
    const TkJson *tests = tk_json_get(settings, "tests");
    const TkJson *required = tk_json_get(settings, "required_tests");
    const TkJson *targets = tk_json_get(config, "targets");
    if (!tests_out) goto fail;
    static const char *const test_keys[] = {"id", "target", "required", "condition",
                                            "args", "expect_exit", "expect_stdout", "timeout"};
    for (size_t i = 0; i < tests->as.array.len; ++i) {
        const TkJson *item = tests->as.array.items[i];
        if (!item || item->kind != TK_JSON_OBJECT || !tk_ps_only_keys(item, test_keys, 8)) {
            char detail[128];
            snprintf(detail, sizeof(detail), "test %zu has invalid fields or type", i);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json", detail);
            continue;
        }
        const char *id = tk_json_get_str(item, "id", NULL);
        if (!id || !tk_ps_name_ok(id, 0)) {
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json",
                            "test has an invalid id");
            continue;
        }
        int duplicate = 0;
        for (size_t j = 0; j < tests_out->as.array.len; ++j) {
            if (!strcmp(tk_json_get_str(tests_out->as.array.items[j], "id", ""), id)) duplicate = 1;
        }
        if (duplicate) {
            TkBuf detail;
            tk_buf_init(&detail);
            tk_buf_printf(&detail, "duplicate test id %s", id);
            tk_proj_finding(findings, TK_VIOLATED, "TK.TEST.PLAN", "truekeel.json", detail.data);
            tk_buf_free(&detail);
            continue;
        }
        const char *target = tk_json_get_str(item, "target", NULL);
        const TkJson *target_obj = target ? tk_json_get(targets, target) : NULL;
        const char *kind = target_obj ? tk_json_get_str(target_obj, "kind", "") : "";
        if (!target_obj || target_obj->kind != TK_JSON_OBJECT) {
            TkBuf detail;
            tk_buf_init(&detail);
            tk_buf_printf(&detail, "test %s refers to missing target %s", id,
                          target ? target : "(null)");
            tk_proj_finding(findings, TK_VIOLATED, "TK.TEST.PLAN", "truekeel.json", detail.data);
            tk_buf_free(&detail);
            continue;
        }
        if (strcmp(kind, "c-executable") && strcmp(kind, "zig-executable")) {
            TkBuf detail;
            tk_buf_init(&detail);
            tk_buf_printf(&detail, "test %s target %s is not an executable", id, target);
            tk_proj_finding(findings, TK_VIOLATED, "TK.TEST.PLAN", "truekeel.json", detail.data);
            tk_buf_free(&detail);
            continue;
        }
        const TkJson *req = tk_json_get(item, "required");
        int required_flag = 1;
        if (req) {
            if (req->kind != TK_JSON_BOOL) {
                tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json",
                                "test required must be boolean");
                continue;
            }
            required_flag = req->as.boolean != 0;
        }
        const TkJson *cond = tk_json_get(item, "condition");
        int skipped = 0, condition_unknown = 0;
        TkJson *cond_copy = cond ? tk_json_deep_copy(cond) : tk_json_new_string_z("always");
        if (!cond_copy) goto fail;
        if (cond_copy->kind == TK_JSON_STRING) {
            if (!strcmp(cond_copy->as.string.data, "never")) skipped = 1;
            else if (strcmp(cond_copy->as.string.data, "always")) condition_unknown = 1;
        } else if (cond_copy->kind == TK_JSON_BOOL) {
            if (!cond_copy->as.boolean) skipped = 1;
        } else if (cond_copy->kind == TK_JSON_OBJECT && cond_copy->as.object.len == 1 &&
                   !strcmp(cond_copy->as.object.members[0].key, "config")) {
            if (cond_copy->as.object.members[0].value->kind != TK_JSON_STRING) condition_unknown = 1;
        } else {
            condition_unknown = 1;
        }
        if (condition_unknown) {
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json",
                            "test has an unknown condition");
            tk_json_free(cond_copy);
            continue;
        }
        const TkJson *args = tk_json_get(item, "args");
        TkJson *args_copy = args ? tk_json_deep_copy(args) : tk_json_new_array(0);
        if (!args_copy || args_copy->kind != TK_JSON_ARRAY) {
            tk_json_free(args_copy);
            tk_json_free(cond_copy);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json",
                            "test args must be strings");
            continue;
        }
        int args_ok = 1;
        for (size_t a = 0; a < args_copy->as.array.len; ++a) {
            if (args_copy->as.array.items[a]->kind != TK_JSON_STRING) args_ok = 0;
        }
        if (!args_ok) {
            tk_json_free(args_copy);
            tk_json_free(cond_copy);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json",
                            "test args must be strings");
            continue;
        }
        const TkJson *expect_exit = tk_json_get(item, "expect_exit");
        long long expect_exit_value = 0;
        if (expect_exit) {
            if (expect_exit->kind != TK_JSON_INT) {
                tk_json_free(args_copy);
                tk_json_free(cond_copy);
                tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json",
                                "test expect_exit must be integer");
                continue;
            }
            expect_exit_value = expect_exit->as.integer;
        }
        const TkJson *expect_stdout = tk_json_get(item, "expect_stdout");
        if (expect_stdout && expect_stdout->kind != TK_JSON_STRING && expect_stdout->kind != TK_JSON_NULL) {
            tk_json_free(args_copy);
            tk_json_free(cond_copy);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json",
                            "test expect_stdout must be a string");
            continue;
        }
        const TkJson *timeout = tk_json_get(item, "timeout");
        long long timeout_value = 30;
        if (timeout) {
            if (timeout->kind != TK_JSON_INT || timeout->as.integer <= 0 || timeout->as.integer > 600) {
                tk_json_free(args_copy);
                tk_json_free(cond_copy);
                tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json",
                                "test timeout must be 1..600");
                continue;
            }
            timeout_value = timeout->as.integer;
        }
        if (skipped && required_flag) {
            TkBuf detail;
            tk_buf_init(&detail);
            tk_buf_printf(&detail, "required test %s is disabled by its condition", id);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json", detail.data);
            tk_buf_free(&detail);
        }
        TkJson *entry = tk_json_new_object(11);
        if (!entry) {
            tk_json_free(args_copy);
            tk_json_free(cond_copy);
            goto fail;
        }
        TkJson *stdout_copy = expect_stdout ? tk_json_deep_copy(expect_stdout) : tk_json_new_null();
        if (!stdout_copy || !tk_json_object_set_z(entry, "id", id) ||
            !tk_json_object_set_z(entry, "target", target) ||
            !tk_json_object_set_bool(entry, "required", required_flag) ||
            !tk_json_object_set(entry, "condition", cond_copy) ||
            !tk_json_object_set(entry, "args", args_copy) ||
            !tk_json_object_set_int(entry, "expect_exit", expect_exit_value) ||
            !tk_json_object_set(entry, "expect_stdout", stdout_copy) ||
            !tk_json_object_set_int(entry, "timeout", timeout_value) ||
            !tk_json_object_set_z(entry, "source", "project.tests") ||
            !tk_json_object_set_z(entry, "action", skipped ? "skip" : "run") ||
            !tk_json_array_push(tests_out, entry)) {
            tk_json_free(entry);
            goto fail;
        }
    }
    if (required && required->kind == TK_JSON_ARRAY) {
        for (size_t i = 0; i < required->as.array.len; ++i) {
            const TkJson *item = required->as.array.items[i];
            const char *id = item && item->kind == TK_JSON_STRING ? item->as.string.data : "";
            int known = 0, marked_required = 0;
            for (size_t j = 0; j < tests_out->as.array.len; ++j) {
                const TkJson *test = tests_out->as.array.items[j];
                if (!strcmp(tk_json_get_str(test, "id", ""), id)) {
                    known = 1;
                    marked_required = tk_json_get_bool(test, "required", 0);
                }
            }
            if (!known) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "required test %s was not discovered", id);
                tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json", detail.data);
                tk_buf_free(&detail);
            } else if (!marked_required) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "required test %s is not marked required", id);
                tk_proj_finding(findings, TK_INCOMPLETE, "TK.TEST.PLAN", "truekeel.json", detail.data);
                tk_buf_free(&detail);
            }
        }
        int duplicate_required = 0;
        for (size_t i = 0; i < required->as.array.len; ++i) {
            for (size_t j = 0; j < i; ++j) {
                const char *x = required->as.array.items[i]->as.string.data;
                const char *y = required->as.array.items[j]->as.string.data;
                if (!strcmp(x, y)) duplicate_required = 1;
            }
        }
        if (duplicate_required) {
            tk_proj_finding(findings, TK_VIOLATED, "TK.TEST.PLAN", "truekeel.json",
                            "required_tests contains duplicate ids");
        }
    }
    tk_json_free(settings);
    return tests_out;
fail:
    tk_json_free(tests_out);
    tk_json_free(settings);
    return NULL;
}
