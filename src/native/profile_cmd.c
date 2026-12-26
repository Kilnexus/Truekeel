#include "proj_internal.h"
#include "cli_util.h"

static int pf_dir(const char *p) { return tk_path_is_dir(p); }

static int pf_count_children(const char *dir) {
    char *pat = tk_path_join(dir, "*"); wchar_t *wp = NULL; int n = 0;
    if (pat && tk_utf8_to_wide(pat, &wp)) {
        WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(wp, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) ++n; } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    free(wp); free(pat); return n;
}

static TkJson *pf_audit(const char *profile, const char *col, const char *q) {
    TkJson *o = tk_json_new_object(6); tk_json_object_set_z(o, "profile", profile);
    TkJson *fs = tk_json_new_array(0); tk_json_object_set(o, "findings", fs);
    TkJson *inv = tk_json_new_object(8); tk_json_object_set(o, "inventory", inv);
    int ok = 1;
    if (!strcmp(profile, "col6forge") || !strcmp(profile, "all")) {
        if (col && pf_dir(col)) {
            tk_json_object_set_z(inv, "col6forge_path", col);
            tk_json_object_set_int(inv, "col6forge_top_level_entries", pf_count_children(col));
        } else ok = 0;
        TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", "INCOMPLETE"); tk_json_object_set_z(f, "rule", "TK.PROFILE.NOT_MIGRATED");
        tk_json_object_set_z(f, "path", "Col6Forge"); tk_json_object_set_z(f, "detail", ok ? "native read-only inventory only; full legacy profile rules not ported" : "Col6Forge workspace missing or not supplied"); tk_json_array_push(fs, f);
    }
    if (!strcmp(profile, "quirewise") || !strcmp(profile, "all")) {
        int n = 0;
        if (q && pf_dir(q)) {
            tk_json_object_set_z(inv, "quirewise_path", q);
            { char *ck = tk_path_join(q, "tools\\quirewise-check"); tk_json_object_set_bool(inv, "quirewise_checker", tk_path_is_dir(ck)); free(ck); }
            char lib[1200], prod[1200]; snprintf(lib, sizeof(lib), "%s\\libraries", q); snprintf(prod, sizeof(prod), "%s\\products", q);
            for (int p = 0; p < 2; ++p) {
                char *dir = p ? prod : lib; char *pat = tk_path_join(dir, "quirewise-*"); wchar_t *wp = NULL;
                if (pat && tk_utf8_to_wide(pat, &wp)) { WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(wp, &fd); free(wp);
                    if (h != INVALID_HANDLE_VALUE) { do { if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ++n; } while (FindNextFileW(h, &fd)); FindClose(h); } }
                free(pat);
            }
            tk_json_object_set_int(inv, "quirewise_pilot_dirs", n);
        } else ok = 0;
        TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", "INCOMPLETE"); tk_json_object_set_z(f, "rule", "TK.PROFILE.NOT_MIGRATED");
        tk_json_object_set_z(f, "path", "Quirewise"); tk_json_object_set_z(f, "detail", ok ? "native read-only inventory only; full legacy profile rules not ported" : "Quirewise workspace missing or not supplied"); tk_json_array_push(fs, f);
    }
    tk_json_object_set_z(o, "status", "INCOMPLETE");
    return o;
}

int tk_cmd_check_profile(int argc, char **argv) {
    const char *profile = argv[0], *col = NULL, *q = NULL, *report = NULL;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--col6forge") && i + 1 < argc) col = argv[++i];
        else if (!strcmp(argv[i], "--quirewise") && i + 1 < argc) q = argv[++i];
        else if (!strcmp(argv[i], "--report") && i + 1 < argc) report = argv[++i];
        else if (!strcmp(argv[i], "--policy") && i + 1 < argc) ++i;
        else { fprintf(stderr, "INCOMPLETE TK.CLI: profile options: --col6forge DIR --quirewise DIR [--report FILE]\n"); return TK_INCOMPLETE; }
    }
    TkJson *out = pf_audit(profile, col, q); char err[256] = "";
    if (report) tk_proj_write_json(report, out, err, sizeof(err));
    printf("Check %s  INCOMPLETE  native profile audit only; full policy comparison not migrated\n", profile);
    tk_json_free(out); return TK_INCOMPLETE;
}
