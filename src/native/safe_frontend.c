#include "safe_internal.h"
#include "cunit_internal.h"

int safe_source_content(const char *abs, const char *expanded, TkBuf *out, char *err, size_t cap) {
    if (!expanded) return tk_read_file(abs,out,32U*1024U*1024U,err,cap);
    tk_buf_init(out);
    return tk_buf_puts(out,expanded);
}

/* Interpret Clang line markers, keeping only the primary translation unit.
   A nonmonotonic mapping is not a usable source location. */
static char *primary_text(const char *src, const char *pp) {
    TkBuf out; tk_buf_init(&out);
    int primary = 0, seen = 0;
    long line = 1, next = 1;
    for (const char *p = pp; p && *p;) {
        const char *end = strchr(p,'\n');
        size_t n = end ? (size_t)(end-p) : strlen(p);
        if (n && p[n-1] == '\r') --n;
        if (n >= 3 && p[0] == '#' && p[1] == ' ' && isdigit((unsigned char)p[2])) {
            char *q;
            long location = strtol(p+2,&q,10);
            if (location < 1 || location > 2000000 || p+n-q < 2 || q[0] != ' ' || q[1] != '"') goto fail;
            char path[4096]; size_t k = 0;
            for (q += 2; q < p+n && *q != '"'; ++q) {
                if (k+1 >= sizeof(path)) goto fail;
                if (*q == '\\' && q+1 < p+n && q[1] == '\\') ++q;
                path[k++] = *q == '/' ? '\\' : *q;
            }
            if (q >= p+n) goto fail;
            path[k] = 0;
            primary = !_stricmp(path,src);
            if (primary) { line = location; seen = 1; }
        } else if (primary) {
            if (line < next || line > 2000000 || (n && *p == '#')) goto fail;
            while (next < line) { if (!tk_buf_putc(&out,'\n')) goto fail; ++next; }
            if (!tk_buf_append(&out,p,n) || !tk_buf_putc(&out,'\n')) goto fail;
            ++line; ++next;
        }
        p = end ? end+1 : NULL;
    }
    if (seen && out.len) return out.data;
fail:
    tk_buf_free(&out); return NULL;
}

/* Only a closed list of declarative options is accepted from build.zig.
   Never pass a build script, arbitrary driver arguments or response files. */
static TkJson *compile_row(const char *file, const TkJson *flags) {
    if (!flags || flags->kind != TK_JSON_ARRAY || flags->as.array.len > 16) return NULL;
    TkJson *row = tk_json_new_object(3), *argv = tk_json_new_array(0);
    tk_json_object_set_z(row,"directory",".");
    tk_json_object_set_z(row,"file",file);
    tk_json_object_set(row,"arguments",argv);
    tk_json_array_push(argv,tk_json_new_string_z("zig"));
    tk_json_array_push(argv,tk_json_new_string_z("clang"));
    for (size_t i = 0; i < flags->as.array.len; ++i) {
        const char *s = flags->as.array.items[i]->as.string.data;
        if (strcmp(s,"-std=c11") && strcmp(s,"-std=c17") && strcmp(s,"-Wall") &&
            strcmp(s,"-Wextra") && strcmp(s,"-pedantic-errors") && strncmp(s,"-D",2) &&
            strncmp(s,"-U",2)) { tk_json_free(row); return NULL; }
        tk_json_array_push(argv,tk_json_new_string_z(s));
    }
    tk_json_array_push(argv,tk_json_new_string_z("-c"));
    tk_json_array_push(argv,tk_json_new_string_z(file));
    return row;
}

static int probe(const TkCUnit *unit, const TkToolInfo *tool, const TkChildEnv *env,
                 const char *root, int layout, TkBuf *text, char *err, size_t cap) {
    const char *argv[40] = {tool->zig_exe,"clang","-target","x86_64-windows-gnu"};
    size_t n = 4;
    for (size_t i = 0; i < unit->flag_count; ++i) argv[n++] = unit->flags[i];
    argv[n++] = "-isystem"; argv[n++] = tool->include_dir;
    argv[n++] = "-isystem"; argv[n++] = tool->windows_dir;
    argv[n++] = "-fno-color-diagnostics";
    if (layout) {
        argv[n++] = "-fsyntax-only"; argv[n++] = "-Xclang";
        argv[n++] = "-fdump-record-layouts-complete";
    } else argv[n++] = "-E";
    argv[n++] = unit->file_abs;
    TkProcessResult result;
    int timeout = 30000;
    const char *limit = getenv("TK_ANALYSIS_TIMEOUT_MS");
    if (limit) {
        long value = strtol(limit,NULL,10);
        if (value > 0 && value < timeout) timeout = (int)value;
    }
    if (!tk_run_process(argv,n,root,env->names,env->values,env->count,timeout,&result,err,cap)) return 0;
    int ok = !result.timed_out && !result.launch_error && !result.exit_code;
    if (ok) {
        *text = result.stdout_text;
        tk_buf_init(&result.stdout_text);
    } else snprintf(err,cap,"Clang %s probe failed (timeout=%d, exit=%d)",
                    layout ? "record layout" : "preprocessor",result.timed_out,result.exit_code);
    tk_process_result_free(&result);
    return ok;
}

static int input_same(const char *abs, const char *expected) {
    char hash[65];
    return tk_hash_file(abs,hash) && !strcmp(expected,hash);
}

static int check_inputs(const char *root, const TkJson *inputs) {
    for (size_t i = 0; i < inputs->as.array.len; ++i) {
        const TkJson *item = inputs->as.array.items[i];
        const char *path = tk_json_get_str(item,"file","");
        char *abs = tk_path_join(root,path);
        int ok = abs && tk_path_local_file(root,path) && input_same(abs,tk_json_get_str(item,"sha256",""));
        free(abs);
        if (!ok) return 0;
    }
    return 1;
}

/* Reconcile every active definition in the main file with the token walk.
   Header bodies and unmatched forms never silently grant coverage. */
static int reconcile(const TkCUnit *facts, const char *source, TkJson *unit) {
    SafeTokens t;
    if (!safe_tokenize(source,strlen(source),&t)) return 0;
    SafeFunc *functions = NULL;
    size_t count = 0, matched = 0;
    safe_extract_functions(&t,0,&functions,&count);
    TkJson *definitions = tk_json_new_array(0);
    tk_json_object_set(unit,"definitions",definitions);
    size_t expected = 0;
    for (size_t i = 0; i < facts->decl_count; ++i) {
        const TkCDecl *decl = &facts->decls[i];
        if (!decl->is_definition || strcmp(decl->kind,"FunctionDecl") ||
            strcmp(decl->file,facts->file)) continue;
        ++expected;
        size_t hits = 0;
        for (size_t j = 0; j < count; ++j)
            if (!strcmp(decl->name,functions[j].name) && decl->line == functions[j].line) ++hits;
        if (hits == 1) ++matched;
        TkJson *d = tk_json_new_object(5);
        tk_json_object_set_z(d,"symbol",decl->name);
        tk_json_object_set_int(d,"line",decl->line);
        tk_json_object_set_z(d,"signature",decl->type);
        tk_json_object_set_bool(d,"static",decl->is_static);
        tk_json_object_set_bool(d,"matched",hits == 1);
        tk_json_array_push(definitions,d);
    }
    tk_json_object_set_int(unit,"extracted",(long long)count);
    safe_functions_free(functions,count); safe_tokens_free(&t);
    return matched == count && matched == expected;
}

static int analyze_unit(const char *root, const TkToolInfo *tool, const TkChildEnv *env,
                        const TkJson *flags, SafeSource *src, TkJson *unit, TkFindings *findings) {
    TkCUnit facts = {0};
    TkJson *row = compile_row(src->rel,flags);
    int status = TK_INCOMPLETE;
    char err[512] = "unsupported C options", hash[65];
    TkBuf pp = {0}, dump = {0};
    tk_json_object_set_z(unit,"file",src->rel);
    if (!row) goto done;
    if (!tk_c_unit_analyze(root,src->target,row,NULL,tool,env,&facts) || facts.status != TK_PASSED) {
        status = facts.status == TK_VIOLATED ? TK_VIOLATED : TK_INCOMPLETE;
        snprintf(err,sizeof(err),"%s",facts.detail ? facts.detail : "Clang translation unit unavailable");
        goto done;
    }
    if (!probe(&facts,tool,env,root,0,&pp,err,sizeof(err)) ||
        !probe(&facts,tool,env,root,1,&dump,err,sizeof(err))) goto done;
    TkJson *headers = tk_json_new_array(0);
    tk_json_object_set(unit,"headers",headers);
    for (size_t h = 0; h < facts.header_count; ++h) {
        const TkHeader *header = &facts.headers[h];
        int local = tk_path_is_clean_relative(header->file);
        char *abs = local ? tk_path_join(root,header->file) : tk_strdup(header->file);
        int same = abs && (!local || tk_path_local_file(root,header->file)) && input_same(abs,header->sha);
        free(abs);
        if (!same) { snprintf(err,sizeof(err),"changed or nonlocal header"); goto done; }
        TkJson *item = tk_json_new_object(4);
        tk_json_object_set_z(item,"origin",local ? "project" : "toolchain");
        if (local) tk_json_object_set_z(item,"path",header->file);
        tk_json_object_set_z(item,"sha256",header->sha);
        tk_json_object_set_int(item,"depth",header->depth);
        tk_json_array_push(headers,item);
    }
    char *absolute = tk_c_full_path(facts.file_abs);
    src->expanded = absolute ? primary_text(absolute,pp.data) : NULL;
    free(absolute);
    if (!src->expanded) { snprintf(err,sizeof(err),"cannot map preprocessed source lines"); goto done; }
    if (!reconcile(&facts,src->expanded,unit)) {
        free(src->expanded); src->expanded = NULL;
        snprintf(err,sizeof(err),"Clang definitions differ from expanded source inventory"); goto done;
    }
    src->layouts = safe_clang_layouts(dump.data);
    tk_json_object_set(unit,"records",tk_json_deep_copy(src->layouts));
    tk_json_object_set(unit,"target_layout",tk_json_deep_copy(facts.layout));
    tk_json_object_set_z(unit,"key",facts.key);
    tk_sha256_hex(src->expanded,strlen(src->expanded),hash);
    tk_json_object_set_z(unit,"expanded_sha256",hash);
    tk_json_object_set_int(unit,"declarations",(long long)facts.decl_count);
    tk_json_object_set_int(unit,"calls",(long long)facts.call_count);
    status = TK_PASSED;
done:
    tk_json_object_set_z(unit,"status",tk_status_name(status));
    if (status != TK_PASSED) {
        tk_json_object_set_z(unit,"detail",err);
        tk_findings_add(findings,status,"TK.ANALYSIS.C_FRONTEND",src->rel,facts.error_line,NULL,err);
    }
    tk_json_free(row);
    tk_c_unit_free(&facts);
    tk_buf_free(&pp); tk_buf_free(&dump);
    return status == TK_PASSED;
}

static void observation(TkJson *checked, const char *snapshot, const char *file,
                        const char *rule, const char *status) {
    TkJson *item = tk_json_new_object(10);
    tk_json_object_set_z(item,"object",file);
    tk_json_object_set_z(item,"file",file);
    tk_json_object_set_z(item,"rule",rule);
    tk_json_object_set_int(item,"version",1);
    tk_json_object_set_z(item,"phase","frontend");
    tk_json_object_set_z(item,"target","zig-frontend");
    tk_json_object_set_z(item,"config","build.zig-static-frontend");
    tk_json_object_set_z(item,"snapshot",snapshot);
    tk_json_object_set_z(item,"producer","truekeel-native/" TK_NATIVE_VERSION);
    tk_json_object_set_z(item,"status",status);
    tk_json_array_push(checked,item);
}

void safe_frontend_evidence(const TkJson *scope, const char *snapshot, TkJson *checked) {
    /* Build selection remains unverified independently of every local pass. */
    observation(checked,snapshot,"build.zig","TK.ANALYSIS.BUILD_ZIG","INCOMPLETE");
    const TkJson *build = tk_json_get(scope,"build_zig");
    const TkJson *inputs = tk_json_get(build,"inputs");
    for (size_t i = 0; inputs && i < inputs->as.array.len; ++i) {
        const TkJson *input = inputs->as.array.items[i];
        const char *file = tk_json_get_str(input,"file","");
        const char *kind = tk_json_get_str(input,"kind","");
        if (!strcmp(kind,"header")) continue;
        int c = !strcmp(kind,"C");
        const TkJson *frontend = tk_json_get(scope,c ? "c_frontend" : "zig_frontend");
        const TkJson *units = frontend ? tk_json_get(frontend,"units") : NULL;
        const char *status = "INCOMPLETE";
        for (size_t j = 0; units && j < units->as.array.len; ++j) {
            const TkJson *unit = units->as.array.items[j];
            if (strcmp(file,tk_json_get_str(unit,"file",""))) continue;
            status = tk_json_get_str(unit,c ? "status" : "syntax","INCOMPLETE");
            if (c && tk_json_get_bool(frontend,"drift",0)) status = "INCOMPLETE";
            break;
        }
        observation(checked,snapshot,file,c ? "TK.ANALYSIS.C_FRONTEND" : "TK.ANALYSIS.ZIG_AST",status);
    }
}

void safe_frontend_collect(const char *root, SafeSources *sources, TkFindings *findings, TkJson *scope) {
    TkJson *report = tk_json_new_object(8), *units = tk_json_new_array(0);
    const TkJson *build = tk_json_get(scope,"build_zig");
    const TkJson *inputs = tk_json_get(build,"inputs");
    tk_json_object_set(scope,"c_frontend",report);
    tk_json_object_set(report,"units",units);
    tk_json_object_set_z(report,"analysis_target","x86_64-windows-gnu");
    tk_json_object_set_bool(report,"build_target_verified",0);
    TkToolInfo tool = {0}; TkChildEnv env = {0};
    char *full = tk_c_full_path(root), *local = tk_c_full_path(".tmp/clang-local");
    char *global = tk_c_full_path(".tmp/clang-global");
    int passed = 0, total = 0;
    if (!full || !local || !global || tk_c_path_inside(full,local) || tk_c_path_inside(full,global) ||
        !check_inputs(full,inputs) || !tk_tool_discover(NULL,&tool) ||
        !tk_make_zig_env(local,global,&env)) {
        tk_proj_finding(findings,TK_INCOMPLETE,"TK.ANALYSIS.C_FRONTEND","build.zig",
                        *tool.error ? tool.error : "inputs or independent compiler cache unavailable");
        goto done;
    }
    tk_json_object_set_z(report,"zig_version",tool.version);
    tk_json_object_set_z(report,"zig_sha256",tool.executable_sha256);
    for (size_t i = 0; i < sources->len; ++i) {
        SafeSource *src = &sources->items[i];
        if (src->lang) continue;
        TkJson *unit = tk_json_new_object(10);
        tk_json_array_push(units,unit);
        ++total;
        passed += analyze_unit(full,&tool,&env,tk_json_get(build,"declared_flags"),src,unit,findings);
    }
    if (!check_inputs(full,inputs) || !input_same(tool.zig_exe,tool.executable_sha256)) {
        tk_proj_finding(findings,TK_INCOMPLETE,"TK.ANALYSIS.DRIFT","build.zig","compiler or frontend inputs changed");
        for (size_t i = 0; i < sources->len; ++i) {
            if (sources->items[i].lang) continue;
            free(sources->items[i].expanded); sources->items[i].expanded = NULL;
            tk_json_free(sources->items[i].layouts); sources->items[i].layouts = NULL;
        }
        tk_json_object_set_bool(report,"drift",1);
        passed = 0;
    }
done:
    tk_json_object_set_int(report,"accepted_units",passed);
    tk_json_object_set_bool(report,"flags_applied",total && passed == total);
    tk_json_object_set_z(report,"status",total && passed == total ? "PASSED" : "INCOMPLETE");
    tk_tool_free(&tool); tk_child_env_free(&env);
    free(full); free(local); free(global);
}
