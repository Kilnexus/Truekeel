#include "abi_internal.h"

static void abi_free_records(AbiRecord *r, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        free(r[i].name); free(r[i].tag); free(r[i].header);
        for (size_t f = 0; f < r[i].field_count; ++f) { free(r[i].fields[f].name); free(r[i].fields[f].type); }
        free(r[i].fields); tk_json_free(r[i].measured);
    }
    free(r);
}
static const char *abi_loc_file(const TkJson *n) {
    if (!n || n->kind != TK_JSON_OBJECT) return NULL;
    const TkJson *f = tk_json_get(n, "file");
    if (f && f->kind == TK_JSON_STRING) return f->as.string.data;
    const char *keys[] = {"loc", "includedFrom", "expansionLoc", "spellingLoc", "begin"};
    for (size_t i = 0; i < sizeof(keys)/sizeof(keys[0]); ++i) {
        const char *x = abi_loc_file(tk_json_get(n, keys[i]));
        if (x) return x;
    }
    return NULL;
}
static int abi_record_index(AbiRecord *r, size_t n, const char *name) {
    for (size_t i = 0; i < n; ++i) if (!strcmp(r[i].name, name)) return (int)i;
    return -1;
}
void abi_ast_records(const TkJson *node, AbiRecord **out, size_t *count, TkFindings *f) {
    if (!node) return;
    if (node->kind == TK_JSON_OBJECT) {
        if (!strcmp(tk_json_get_str(node, "kind", ""), "RecordDecl") &&
            tk_json_get_bool(node, "completeDefinition", 0)) {
            const char *name = tk_json_get_str(node, "name", NULL);
            const char *tag = tk_json_get_str(node, "tagUsed", NULL);
            const char *file = abi_loc_file(tk_json_get(node, "loc"));
            char *clean = name ? tk_proj_clean_relative(file) : NULL;
            if (name && *name && tag && clean && (strstr(clean, ".h") || strstr(clean, ".hpp"))) {
                AbiField *fields = NULL; size_t fc = 0; int bf = 0;
                const TkJson *inner = tk_json_get(node, "inner");
                for (size_t i = 0; inner && inner->kind == TK_JSON_ARRAY && i < inner->as.array.len; ++i) {
                    const TkJson *c = inner->as.array.items[i];
                    if (strcmp(tk_json_get_str(c, "kind", ""), "FieldDecl")) continue;
                    const char *fn = tk_json_get_str(c, "name", NULL);
                    const TkJson *ty = tk_json_get(c, "type");
                    const char *ft = ty ? tk_json_get_str(ty, "qualType", NULL) : NULL;
                    if (!fn || !*fn || !ft) continue;
                    int bits = tk_json_get_bool(c, "isBitfield", 0) || tk_json_get_bool(c, "isBitField", 0);
                    if (bits) bf = 1;
                    AbiField *nf = (AbiField *)tk_realloc(fields, (fc + 1) * sizeof(AbiField));
                    if (!nf) break;
                    fields = nf; fields[fc].name = tk_strdup(fn); fields[fc].type = tk_strdup(ft);
                    fields[fc].bitfield = bits; ++fc;
                }
                int existing = abi_record_index(*out, *count, name);
                if (existing < 0) {
                    AbiRecord *nr = (AbiRecord *)tk_realloc(*out, (*count + 1) * sizeof(AbiRecord));
                    if (nr) {
                        *out = nr; AbiRecord *r = &(*out)[(*count)++];
                        memset(r, 0, sizeof(*r));
                        r->name = tk_strdup(name); r->tag = tk_strdup(tag); r->header = clean; clean = NULL;
                        const TkJson *loc = tk_json_get(node, "loc");
                        r->line = loc ? (long)tk_json_get_int(loc, "line", -1) : -1;
                        r->fields = fields; r->field_count = fc; r->has_bitfield = bf; fields = NULL;
                    }
                } else if ((*out)[existing].field_count != fc) {
                    TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "record %s has multiple incompatible declarations across C units", name);
                    tk_proj_finding(f, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", clean, d.data); tk_buf_free(&d);
                }
                for (size_t i = 0; i < fc; ++i) { free(fields ? fields[i].name : NULL); free(fields ? fields[i].type : NULL); }
                free(fields); free(clean);
            }
        }
        const TkJson *inner = tk_json_get(node, "inner");
        for (size_t i = 0; inner && inner->kind == TK_JSON_ARRAY && i < inner->as.array.len; ++i)
            abi_ast_records(inner->as.array.items[i], out, count, f);
    } else if (node->kind == TK_JSON_ARRAY) {
        for (size_t i = 0; i < node->as.array.len; ++i) abi_ast_records(node->as.array.items[i], out, count, f);
    }
}

static TkJson *abi_measure_c(const char *root, const char *zig, const AbiRecord *r,
                             const TkChildEnv *env, const char *probe_dir, TkFindings *f) {
    char *abs_header = tk_path_join(root, r->header);
    TkBuf src; tk_buf_init(&src);
    tk_buf_puts(&src, "#include <stddef.h>\n#include <stdio.h>\n#include \"");
    tk_buf_puts(&src, abs_header ? abs_header : "");
    tk_buf_puts(&src, "\"\nint main(void) {\n    printf(\"{\\\"size\\\":%zu,\\\"align\\\":%zu,\\\"fields\\\":{\", sizeof(");
    tk_buf_puts(&src, r->tag); tk_buf_putc(&src, ' '); tk_buf_puts(&src, r->name);
    tk_buf_puts(&src, "), _Alignof("); tk_buf_puts(&src, r->tag); tk_buf_putc(&src, ' '); tk_buf_puts(&src, r->name);
    tk_buf_puts(&src, "));\n    int first = 1;\n");
    for (size_t i = 0; i < r->field_count; ++i) {
        tk_buf_printf(&src,
                      "    printf(\"%%s\\\"%s\\\":%%zu\", first ? \"\" : \",\", offsetof(%s %s, %s)); first = 0;\n",
                      r->fields[i].name, r->tag, r->name, r->fields[i].name);
    }
    tk_buf_puts(&src, "    printf(\"}}\\n\");\n    return 0;\n}\n");
    char cfile[1024], cexe[1024];
    snprintf(cfile, sizeof(cfile), "%s/layout-c-%s.c", probe_dir, r->name);
    snprintf(cexe, sizeof(cexe), "%s/layout-c-%s.exe", probe_dir, r->name);
    char werr[256] = "";
    int ok = tk_write_atomic(cfile, src.data ? src.data : "", src.len, werr, sizeof(werr));
    tk_buf_free(&src); free(abs_header);
    if (!ok) return NULL;
    const char *argv[] = {zig, "cc", "-target", "x86_64-windows-gnu", "-std=c17", cfile, "-o", cexe, NULL};
    TkProcessResult compiled; memset(&compiled, 0, sizeof(compiled)); char cerr[256] = "";
    if (!tk_run_process(argv, 8, root, (const char *const *)env->names,
                        (const char *const *)env->values, env->count, 60000, &compiled, cerr, sizeof(cerr)) ||
        compiled.exit_code != 0 || compiled.timed_out) {
        char *tail = abi_tail(compiled.stderr_text.data ? compiled.stderr_text.data : "", 300);
        TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "cannot measure C layout for %s: %s", r->name,
                                               compiled.timed_out ? "probe compile timed out" : (tail[0] ? tail : "probe compile failed"));
        tk_proj_finding(f, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", r->header, d.data);
        tk_buf_free(&d); free(tail);
        if (compiled.stderr_text.data) tk_process_result_free(&compiled);
        return NULL;
    }
    tk_process_result_free(&compiled);
    const char *run_argv[] = {cexe, NULL};
    TkProcessResult proc; char err[256] = "";
    if (!tk_run_process(run_argv, 1, root, (const char *const *)env->names,
                        (const char *const *)env->values, env->count, 30000, &proc, err, sizeof(err)) ||
        proc.exit_code != 0) {
        TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "cannot run C layout probe for %s", r->name);
        tk_proj_finding(f, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", r->header, d.data); tk_buf_free(&d);
        if (proc.stderr_text.data) tk_process_result_free(&proc);
        return NULL;
    }
    TkJson *value = tk_json_parse(proc.stdout_text.data ? proc.stdout_text.data : "", proc.stdout_text.len,
                                  werr, sizeof(werr), 0);
    tk_process_result_free(&proc);
    return value;
}

int tk_proj_abi_layouts(const char *root_abs, const TkJson *config,
                        const TkJson *workspace_report, const char *zig_exe,
                        TkJson **layouts_out, TkFindings *findings) {
    *layouts_out = NULL;
    TkChildEnv env;
    char *lc = tk_proj_full_path(".tmp/abi-zig-local");
    char *gc = tk_proj_full_path(".tmp/abi-zig-global");
    int env_ok = lc && gc && tk_make_zig_env(lc, gc, &env);
    free(lc); free(gc);
    if (!env_ok) {
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", "truekeel.json",
                        "cannot prepare controlled compiler environment for ABI layout probes");
        return 0;
    }
    char *probe = tk_proj_full_path(".tmp/abi-probes");
    if (!probe || !tk_path_ensure_dir(probe)) {
        free(probe); tk_child_env_free(&env);
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", "truekeel.json",
                        "cannot prepare ABI layout probe directory");
        return 0;
    }
    AbiRecord *records = NULL;
    size_t record_count = 0;
    abi_collect_c_records(root_abs, config, zig_exe, &env, &records, &record_count, findings);
    TkJson *layouts = tk_json_new_object(5);
    TkJson *c_measured = tk_json_new_object(record_count);
    TkJson *z_measured = tk_json_new_object(record_count);
    TkJson *compared = tk_json_new_array(record_count);
    if (!layouts || !c_measured || !z_measured || !compared) goto fail;
    for (size_t i = 0; i < record_count; ++i) {
        AbiRecord *r = &records[i];
        if (r->has_bitfield) {
            TkBuf d; tk_buf_init(&d);
            tk_buf_printf(&d, "record %s uses bitfields; layout stays INCOMPLETE", r->name);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", r->header, d.data);
            tk_buf_free(&d);
        }
        r->measured = abi_measure_c(root_abs, zig_exe, r, &env, probe, findings);
        if (r->measured) tk_json_object_set_z(c_measured, r->name, "");
    }
    // Rebuild the measured-c map with real objects (set_z above only creates placeholders).
    tk_json_free(c_measured);
    c_measured = tk_json_new_object(record_count);
    for (size_t i = 0; i < record_count; ++i) {
        if (records[i].measured)
            tk_json_object_set(c_measured, records[i].name, tk_json_deep_copy(records[i].measured));
    }
    AbiBinding *bindings = NULL;
    size_t binding_count = 0;
    const TkJson *units = tk_json_get(workspace_report, "units");
    for (size_t ui = 0; units && units->kind == TK_JSON_OBJECT && ui < units->as.object.len; ++ui) {
        const TkJson *unit = units->as.object.members[ui].value;
        if (strcmp(tk_json_get_str(unit, "language", ""), "Zig")) continue;
        const TkJson *nodes = tk_json_get(unit, "nodes");
        const char *target = tk_json_get_str(unit, "target", "");
        for (size_t ni = 0; nodes && nodes->kind == TK_JSON_ARRAY && ni < nodes->as.array.len; ++ni) {
            const TkJson *node = nodes->as.array.items[ni];
            if (strcmp(tk_json_get_str(node, "kind", ""), "binding")) continue;
            const char *name = tk_json_get_str(node, "name", "");
            const char *file = tk_json_get_str(node, "file", "");
            if (abi_record_index(records, record_count, name) < 0) continue;
            if (!*file || abi_binding_index(bindings, binding_count, name, file) >= 0) continue;
            AbiBinding *nb = (AbiBinding *)tk_realloc(bindings, (binding_count + 1) * sizeof(AbiBinding));
            if (!nb) continue;
            bindings = nb;
            AbiBinding *b = &bindings[binding_count++];
            memset(b, 0, sizeof(*b));
            b->name = tk_strdup(name); b->file = tk_strdup(file); b->target = tk_strdup(target);
            b->line = (long)tk_json_get_int(node, "line", -1);
        }
    }
    for (size_t bi = 0; bi < binding_count; ++bi) {
        AbiBinding *b = &bindings[bi];
        AbiRecord *r = &records[abi_record_index(records, record_count, b->name)];
        // Labels are unique when the same named type is declared in several module files.
        size_t total_files = 0;
        for (size_t x = 0; x < binding_count; ++x)
            if (!strcmp(bindings[x].name, b->name) && abi_binding_index(bindings, x, b->name, bindings[x].file) == (int)x) ++total_files;
        char label[512];
        if (total_files > 1) snprintf(label, sizeof(label), "%s@%s", b->name, b->target ? b->target : "zig");
        else snprintf(label, sizeof(label), "%s", b->name);
        b->label = tk_strdup(label);
        b->measured = abi_zig_probe(root_abs, zig_exe, probe, r, b, &env, findings);
        if (b->measured) tk_json_object_set(z_measured, b->label, tk_json_deep_copy(b->measured));
    }
    for (size_t i = 0; i < record_count; ++i) {
        AbiRecord *r = &records[i];
        int has_binding = 0;
        for (size_t bi = 0; bi < binding_count; ++bi)
            if (!strcmp(bindings[bi].name, r->name)) has_binding = 1;
        if (!has_binding) {
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "layout for %s is missing on Zig side", r->name);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.ABI.LAYOUT_GAP", r->name, d.data);
            tk_buf_free(&d);
            continue;
        }
        if (!r->measured) continue;
        for (size_t bi = 0; bi < binding_count; ++bi) {
            AbiBinding *b = &bindings[bi];
            if (strcmp(b->name, r->name)) continue;
            if (!b->measured) continue;
            TkJson *item = tk_json_new_object(7);
            TkJson *diffs = tk_json_new_array(0);
            TkBuf ds; tk_buf_init(&ds);
            long long csize = tk_json_get_int(r->measured, "size", -1);
            long long zsize = tk_json_get_int(b->measured, "size", -2);
            long long calign = tk_json_get_int(r->measured, "align", -1);
            long long zalign = tk_json_get_int(b->measured, "align", -2);
            if (csize != zsize) {
                char buf[128]; snprintf(buf, sizeof(buf), "size C %lld vs Zig %lld", csize, zsize);
                tk_json_array_push(diffs, tk_json_new_string_z(buf)); tk_buf_puts(&ds, buf); tk_buf_putc(&ds, ';');
            }
            if (calign != zalign) {
                char buf[128]; snprintf(buf, sizeof(buf), "align C %lld vs Zig %lld", calign, zalign);
                tk_json_array_push(diffs, tk_json_new_string_z(buf)); tk_buf_puts(&ds, buf); tk_buf_putc(&ds, ';');
            }
            const TkJson *cf = tk_json_get(r->measured, "fields");
            const TkJson *zf = tk_json_get(b->measured, "fields");
            for (size_t fi = 0; fi < r->field_count; ++fi) {
                const char *fn = r->fields[fi].name;
                const TkJson *cv = tk_json_get(cf, fn);
                const TkJson *zv = tk_json_get(zf, fn);
                if (!cv || !zv) continue;
                long long co2 = cv->kind == TK_JSON_INT ? cv->as.integer : -1;
                long long zo2 = zv->kind == TK_JSON_INT ? zv->as.integer : -2;
                if (co2 != zo2) {
                    char buf[160]; snprintf(buf, sizeof(buf), "field %s offset C %lld vs Zig %lld", fn, co2, zo2);
                    tk_json_array_push(diffs, tk_json_new_string_z(buf)); tk_buf_puts(&ds, buf); tk_buf_putc(&ds, ';');
                }
            }
            const TkJson *ztypes = tk_json_get(b->measured, "types");
            for (size_t fi = 0; fi < r->field_count; ++fi) {
                const char *fn = r->fields[fi].name;
                const char *zname = ztypes ? tk_json_get_str(ztypes, fn, NULL) : NULL;
                if (!zname) continue;
                char ccanon[128] = "";
                if (!abi_field_type_canon(r->fields[fi].type, ccanon, sizeof(ccanon))) continue;
                if (strcmp(ccanon, zname)) {
                    char buf[200];
                    snprintf(buf, sizeof(buf), "field %s type C %s vs Zig %s", fn, ccanon, zname);
                    tk_json_array_push(diffs, tk_json_new_string_z(buf));
                    tk_buf_puts(&ds, buf); tk_buf_putc(&ds, ';');
                }
            }
            int di = diffs->as.array.len;
            int status = di ? TK_VIOLATED : (r->has_bitfield ? TK_INCOMPLETE : TK_PASSED);
            tk_json_object_set_z(item, "type", b->label);
            tk_json_object_set(item, "c", tk_json_deep_copy(r->measured));
            tk_json_object_set(item, "zig", tk_json_deep_copy(b->measured));
            TkJson *csrc = tk_json_new_object(3);
            tk_json_object_set_z(csrc, "file", r->header);
            tk_json_object_set_int(csrc, "line", r->line);
            tk_json_object_set_z(csrc, "target", "c");
            tk_json_object_set(item, "c_source", csrc);
            TkJson *zsrc = tk_json_new_object(3);
            tk_json_object_set_z(zsrc, "file", b->file);
            tk_json_object_set_int(zsrc, "line", b->line);
            tk_json_object_set_z(zsrc, "target", b->target ? b->target : "");
            tk_json_object_set(item, "zig_source", zsrc);
            tk_json_object_set_z(item, "status", tk_status_name(status));
            tk_json_object_set(item, "differences", diffs);
            tk_json_array_push(compared, item);
            if (di) {
                TkBuf d; tk_buf_init(&d);
                tk_buf_printf(&d, "target layout mismatch for %s: %s", b->label, ds.data ? ds.data : "");
                TkBuf fpath; tk_buf_init(&fpath); tk_buf_printf(&fpath, "%s|%s", r->header, b->file);
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "type %s at C %s:%ld and Zig %s:%ld: %s", b->label,
                              r->header, r->line, b->file, b->line, ds.data ? ds.data : "");
                tk_proj_finding(findings, TK_VIOLATED, "TK.ABI.LAYOUT_MISMATCH", r->header, detail.data);
                tk_buf_free(&detail); tk_buf_free(&fpath); tk_buf_free(&d);
            }
            tk_buf_free(&ds);
        }
    }
    int status = tk_findings_status(findings, TK_PASSED);
    // Only the overall report uses this status; layout findings are already in the caller list.
    tk_json_object_set_z(layouts, "status", tk_status_name(status));
    tk_json_object_set(layouts, "c", c_measured);
    c_measured = NULL;
    tk_json_object_set(layouts, "zig", z_measured);
    z_measured = NULL;
    tk_json_object_set(layouts, "compared", compared);
    compared = NULL;
    *layouts_out = layouts;
    layouts = NULL;
    for (size_t i = 0; i < binding_count; ++i) {
        free(bindings[i].name); free(bindings[i].file); free(bindings[i].target);
        free(bindings[i].label); tk_json_free(bindings[i].measured);
    }
    free(bindings);
    abi_free_records(records, record_count);
    free(probe);
    tk_child_env_free(&env);
    return 1;
fail:
    tk_json_free(layouts); tk_json_free(c_measured); tk_json_free(z_measured); tk_json_free(compared);
    abi_free_records(records, record_count);
    free(probe);
    tk_child_env_free(&env);
    return 0;
}
