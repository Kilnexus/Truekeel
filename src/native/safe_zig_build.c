#include "safe_internal.h"
#include "workspace.h"
#include "zigresolve.h"

/* Inventory a literal AddCSourceFilesOptions attached to a named module.
   Nothing in the build script is executed. Unresolved configuration always
   remains a scope gap, even if every enumerated function passes. */
typedef struct {
    const char *root;
    SafeSources *sources;
    TkFindings *findings;
    TkJson *inputs, *flags, *outside;
    char area[256];
    TkJson *zig_units;
    int parsed, attempted;
} Scan;

static void gap(Scan *s, const char *file, const char *detail) {
    tk_proj_finding(s->findings,TK_INCOMPLETE,"TK.ANALYSIS.BUILD_ZIG",file,detail);
}

static int suffix(const char *path, const char *ext) {
    size_t n = strlen(path), k = strlen(ext);
    return n > k && !strcmp(path+n-k,ext);
}

static int literal(const SafeTok *token, char *out, size_t cap) {
    size_t n = strlen(token->text);
    if (token->kind != SAFE_ST_STRING || n < 3 || n-2 >= cap ||
        token->text[n-1] != '"' || strchr(token->text,'\\')) return 0;
    memcpy(out,token->text+1,n-2); out[n-2] = 0;
    return 1;
}

static int path_ok(const char *path) {
    if (strncmp(path,"src/",4) || !tk_path_is_clean_relative(path) || strstr(path,"/.")) return 0;
    for (const char *p = path; *p; ++p)
        if (!isalnum((unsigned char)*p) && !strchr("_-./",*p)) return 0;
    return 1;
}

static void add(Scan *s, const char *path, int zig) {
    if (!path_ok(path) || !suffix(path,zig ? ".zig" : ".c") ||
        !tk_path_local_file(s->root,path) || s->sources->len >= 512) {
        gap(s,path,"missing, nonlocal or unsupported frontend input"); return;
    }
    if (!safe_source_add(s->root,"zig-frontend",path,zig,s->sources,s->findings,1))
        gap(s,path,"cannot register frontend input");
}

static int read_input(Scan *s, const char *path, const char *kind, TkBuf *buf) {
    char *abs = tk_path_join(s->root,path), err[256] = "", hash[65];
    int ok = abs && tk_path_local_file(s->root,path) &&
             tk_read_file(abs,buf,4U*1024U*1024U,err,sizeof(err));
    free(abs);
    if (!ok) { gap(s,path,"cannot read local input"); return 0; }
    tk_sha256_hex(buf->data,buf->len,hash);
    TkJson *item = tk_json_new_object(3);
    tk_json_object_set_z(item,"file",path);
    tk_json_object_set_z(item,"kind",kind);
    tk_json_object_set_z(item,"sha256",hash);
    tk_json_array_push(s->inputs,item);
    return 1;
}

#define IS(i,s) ((i) < t->len && !strcmp(t->items[(i)].text,(s)))

static int options(Scan *s, const SafeTokens *t, const char *name) {
    size_t open = SIZE_MAX;
    for (size_t i = 0; i+2 < t->len; ++i) {
        if (!IS(i,"const") || !IS(i+1,name)) continue;
        size_t j = i+2;
        while (j < t->len && !IS(j,"=") && !IS(j,";")) ++j;
        if (open != SIZE_MAX || !IS(j,"=") || !IS(j+1,".") || !IS(j+2,"{")) return 0;
        open = j+2;
    }
    if (open == SIZE_MAX) return 0;
    size_t end = safe_match_delim(t,open,t->len);
    if (end == SIZE_MAX) return 0;
    int seen = 0;
    for (size_t i = open+1; i < end;) {
        int files = IS(i+1,"files");
        int bit = files ? 1 : 2;
        if ((seen & bit) || (!files && !IS(i+1,"flags")) || !IS(i,".") || !IS(i+2,"=") ||
            !IS(i+3,"&") || !IS(i+4,".") || !IS(i+5,"{")) return 0;
        seen |= bit;
        i += 6;
        while (i < end && !IS(i,"}")) {
            char value[256];
            if (!literal(&t->items[i++],value,sizeof(value))) return 0;
            if (files) {
                if (!path_ok(value) || !suffix(value,".c")) return 0;
                size_t n = (size_t)(strrchr(value,'/')-value)+1;
                if (!s->area[0]) { memcpy(s->area,value,n); s->area[n] = 0; }
                if (strncmp(value,s->area,strlen(s->area))) return 0;
                add(s,value,0);
            } else tk_json_array_push(s->flags,tk_json_new_string_z(value));
            if (IS(i,",")) ++i; else if (!IS(i,"}")) return 0;
        }
        if (i >= end) return 0;
        ++i;
        if (IS(i,",")) ++i; else if (i != end) return 0;
    }
    return (seen & 1) && s->area[0];
}

static int module(Scan *s, const SafeTokens *t) {
    const char *binding = NULL, *opts = NULL;
    char root[256] = "";
    for (size_t i = 0; i+6 < t->len; ++i) {
        if (!IS(i,"const") || !IS(i+2,"=") || !IS(i+4,".") || !IS(i+5,"addModule") || !IS(i+6,"(")) continue;
        size_t end = safe_match_delim(t,i+6,t->len);
        if (end == SIZE_MAX) return 0;
        for (size_t j = end+1; j+5 < t->len; ++j) {
            if (!IS(j,t->items[i+1].text) || !IS(j+1,".") || !IS(j+2,"addCSourceFiles")) continue;
            if (binding || !IS(j+3,"(") || t->items[j+4].kind != SAFE_ST_IDENT || !IS(j+5,")")) return 0;
            binding = t->items[i+1].text; opts = t->items[j+4].text;
            for (size_t k = i+7; k+6 < end; ++k)
                if (IS(k,"root_source_file") && IS(k+1,"=") && IS(k+3,".") && IS(k+4,"path") &&
                    IS(k+5,"(") && IS(k+7,")") && !literal(&t->items[k+6],root,sizeof(root))) return 0;
        }
    }
    if (!binding || !*root || !options(s,t,opts)) return 0;
    add(s,root,1);
    for (size_t i = 0; i+1 < t->len; ++i) {
        if (!IS(i,"addExecutable") || !IS(i+1,"(")) continue;
        size_t end = safe_match_delim(t,i+1,t->len);
        if (end == SIZE_MAX) return 0;
        int imports = 0;
        char src[256] = "";
        for (size_t k = i+2; k+2 < end; ++k) {
            if (IS(k,"module") && IS(k+1,"=") && IS(k+2,binding)) imports = 1;
            if (IS(k,"root_source_file") && IS(k+1,"=") && IS(k+4,"path") &&
                IS(k+5,"(") && IS(k+7,")") && k+7 < end) literal(&t->items[k+6],src,sizeof(src));
        }
        if (imports) {
            if (path_ok(src)) add(s,src,1);
            else if (tk_path_is_clean_relative(src) && suffix(src,".zig"))
                tk_json_array_push(s->outside,tk_json_new_string_z(src));
            else gap(s,"build.zig","unresolved executable root");
        }
    }
    return 1;
}

static void import_edge(Scan *s, const char *rel, const TkZigNode *node, TkJson *edges) {
    TkJson *edge = tk_json_new_object(4);
    tk_json_array_push(edges,edge);
    tk_json_object_set_int(edge,"line",node->line);
    tk_json_object_set_z(edge,"specifier",node->name);
    const char *status = "module";
    if (node->kind == 4 || strchr(node->name,92)) {
        status = "unsupported";
        gap(s,rel,"dynamic or escaped Zig import");
    } else if (suffix(node->name,".zig")) {
        const char *slash = strrchr(rel,'/');
        char *dir = slash ? tk_strndup(rel,(size_t)(slash-rel)) : tk_strdup("");
        char *path = dir ? tk_zig_normalize_rel(dir,node->name) : NULL;
        if (!path || !path_ok(path)) {
            status = "nonlocal";
            gap(s,rel,"Zig import leaves source tree");
        } else {
            tk_json_object_set_z(edge,"path",path);
            if (strncmp(path,s->area,strlen(s->area))) {
                status = "outside_frontend";
                tk_json_array_push(s->outside,tk_json_new_string_z(path));
            } else if (!tk_path_local_file(s->root,path)) {
                status = "missing";
                gap(s,path,"missing or linked Zig import");
            } else {
                add(s,path,1);
                status = "local";
            }
        }
        free(path); free(dir);
    }
    tk_json_object_set_z(edge,"resolution",status);
}

static int parse_unit(Scan *s, const char *rel, const TkBuf *buf, int follow) {
    TkZigUnit unit = {0};
    int status = tk_zig_scan_bytes(&unit,rel,buf);
    ++s->attempted;
    TkJson *row = tk_json_new_object(6), *edges = tk_json_new_array(0);
    tk_json_object_set_z(row,"file",rel);
    tk_json_object_set_z(row,"syntax",tk_status_name(status));
    tk_json_object_set(row,"imports",edges);
    tk_json_array_push(s->zig_units,row);
    if (status != TK_PASSED) {
        long line = unit.node_count ? unit.nodes[0].line : -1;
        tk_findings_add(s->findings,status,"TK.ANALYSIS.ZIG_AST",rel,line,NULL,
                        status == TK_VIOLATED ? "Zig syntax error" : "Zig AST unavailable");
    } else {
        ++s->parsed;
        int functions = 0, exports = 0, bindings = 0;
        for (size_t j = 0; j < unit.node_count; ++j) {
            const TkZigNode *node = &unit.nodes[j];
            if (node->kind == 1) { ++functions; if (node->flags & 2) ++exports; }
            if (node->kind == 2) ++bindings;
            if (follow && (node->kind == 3 || node->kind == 4)) import_edge(s,rel,node,edges);
        }
        tk_json_object_set_int(row,"function_declarations",functions);
        tk_json_object_set_int(row,"exports",exports);
        tk_json_object_set_int(row,"bindings",bindings);
    }
    tk_zig_unit_free(&unit);
    return status == TK_PASSED;
}

/* Track local quoted headers as inputs even when there is no compiler
   include search path. They do not establish a translation unit. */
static void headers(Scan *s, const char *rel, const char *data, int depth) {
    const char *slash = strrchr(rel,'/');
    if (!slash) return;
    size_t dir = (size_t)(slash-rel)+1;
    for (const char *p = data; p && *p;) {
        const char *end = strchr(p,10);
        const char *q = p + strspn(p," \t");
        p = end ? end+1 : NULL;
        if (*q != '#') continue;
        ++q; q += strspn(q," \t");
        if (strncmp(q,"include",7)) continue;
        q += 7; q += strspn(q," \t");
        if (*q != '"') continue;
        ++q;
        const char *stop = strchr(q,'"');
        char file[512];
        if (!stop || (end && stop > end) || dir+(size_t)(stop-q) >= sizeof(file) || depth >= 16) {
            gap(s,rel,"unknown header input"); continue;
        }
        memcpy(file,rel,dir); memcpy(file+dir,q,(size_t)(stop-q)); file[dir+(stop-q)] = 0;
        if (!path_ok(file) || !suffix(file,".h")) { gap(s,rel,"unsupported header path"); continue; }
        int seen = 0;
        for (size_t i = 0; i < s->inputs->as.array.len; ++i)
            if (!strcmp(file,tk_json_get_str(s->inputs->as.array.items[i],"file",""))) seen = 1;
        if (seen) continue;
        TkBuf buf;
        if (!read_input(s,file,"header",&buf)) continue;
        headers(s,file,buf.data,depth+1);
        tk_buf_free(&buf);
    }
}

int safe_zig_build(const char *root, SafeSources *sources, TkFindings *findings, TkJson *scope) {
    Scan scan = {root,sources,findings,tk_json_new_array(0),tk_json_new_array(0),tk_json_new_array(0),{0},tk_json_new_array(0),0,0};
    TkJson *info = tk_json_new_object(8);
    tk_json_object_set(scope,"build_zig",info);
    tk_json_object_set(info,"inputs",scan.inputs);
    tk_json_object_set(info,"declared_flags",scan.flags);
    tk_json_object_set(info,"outside_frontend",scan.outside);
    tk_json_object_set_bool(info,"executed",0);
    TkJson *syntax = tk_json_new_object(5);
    tk_json_object_set(scope,"zig_frontend",syntax);
    tk_json_object_set_z(syntax,"parser","std.zig.Ast");
    tk_json_object_set_bool(syntax,"semantic_binding_verified",0);
    tk_json_object_set(syntax,"units",scan.zig_units);
    TkBuf script;
    SafeTokens tokens;
    int found = 0;
    if (read_input(&scan,"build.zig","build",&script)) {
        if (parse_unit(&scan,"build.zig",&script,0) && safe_tokenize(script.data,script.len,&tokens)) {
            found = module(&scan,&tokens);
            safe_tokens_free(&tokens);
        }
        tk_buf_free(&script);
    }
    tk_json_object_set_bool(info,"literal_options",found);
    tk_json_object_set_z(info,"frontend_directory",scan.area);
    gap(&scan,"build.zig",found ?
        "static frontend subset only; build target, Zig semantics and full build graph unverified" :
        "missing, ambiguous or dynamic C module declaration");
    for (size_t i = 0; i < sources->len; ++i) {
        const char *rel = sources->items[i].rel;
        int zig = sources->items[i].lang;
        TkBuf buf;
        if (!read_input(&scan,rel,zig ? "Zig" : "C",&buf)) continue;
        if (!zig) headers(&scan,rel,buf.data,0);
        if (zig && parse_unit(&scan,rel,&buf,1)) {
            /* Keep exactly the bytes that supplied the AST for all passes. */
            sources->items[i].expanded = buf.data;
            tk_buf_init(&buf);
        }
        tk_buf_free(&buf);
    }
    tk_json_object_set_int(syntax,"parsed_files",scan.parsed);
    tk_json_object_set_int(syntax,"attempted_files",scan.attempted);
    return found;
}
