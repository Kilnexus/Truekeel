#include "safe_internal.h"

/* Compile small, guarded C field operations into effect descriptions.
   Capture names are bound once, including repeated guards and subscripts.
   A partial parse never produces an effect. */
typedef struct {
    const SafeTokens *tokens;
    size_t pos, end;
    const char *slot[26];
} Cursor;

static int take(Cursor *c, const char *pattern) {
    Cursor next = *c;
    while (*pattern) {
        if (next.pos >= next.end) return 0;
        const SafeTok *tok = &next.tokens->items[next.pos++];
        size_t len = strcspn(pattern, " ");
        if (*pattern == '$') {
            unsigned k = (unsigned)(pattern[1] - 'a');
            if (k >= 26 || tok->kind != SAFE_ST_IDENT || strlen(tok->text) >= 64) return 0;
            if (next.slot[k] && strcmp(next.slot[k], tok->text)) return 0;
            next.slot[k] = tok->text;
        } else if (strlen(tok->text) != len || strncmp(tok->text, pattern, len)) return 0;
        pattern += len;
        if (*pattern) ++pattern;
    }
    *c = next;
    return 1;
}
#define SLOT(c,x) ((c).slot[(x)-'a'])

static int guard(Cursor *c, const char *test, const char *action) {
    Cursor branch = *c;
    if (!take(&branch,"if (") || !take(&branch,test) || !take(&branch,")")) return 0;
    int block = take(&branch,"{");
    if (!take(&branch,action) || (block && !take(&branch,"}"))) return 0;
    *c = branch;
    return 1;
}

static const TkJson *nested(const TkJson *list, const TkJson *providers, const TkJson *caller,
                            const char *name, const char *op) {
    SafeCtx view = {0};
    view.file = tk_json_get_str(caller,"file","");
    view.target = tk_json_get_str(caller,"target","");
    const TkJson *provider = NULL;
    for (size_t i = 0; i < providers->as.array.len; ++i) {
        const TkJson *p = providers->as.array.items[i];
        if (strcmp(tk_json_get_str(p,"symbol",""),name) || !safe_provider_visible(&view,p)) continue;
        if (provider) return NULL;
        provider = p;
    }
    if (!provider) return NULL;
    for (size_t i = 0; list && i < list->as.array.len; ++i) {
        const TkJson *e = list->as.array.items[i];
        if (strcmp(tk_json_get_str(e,"symbol",""),name) ||
            strcmp(tk_json_get_str(e,"target",""),tk_json_get_str(provider,"target","")) ||
            strcmp(tk_json_get_str(e,"file",""),tk_json_get_str(provider,"file","")) ||
            tk_json_get_int(e,"line",-1) != tk_json_get_int(provider,"line",-2)) continue;
        const TkJson *effect = tk_json_get(e,"field_effect");
        if (effect && !strcmp(tk_json_get_str(effect,"op",""),op)) return effect;
    }
    return NULL;
}

static const TkJson *allocation(const TkJson *summary) {
    const TkJson *exits = tk_json_get(summary,"exits"), *desc = NULL;
    int failure = 0;
    for (size_t i = 0; i < exits->as.array.len; ++i) {
        const TkJson *e = exits->as.array.items[i];
        if (!strcmp(tk_json_get_str(e,"return_kind",""),"null")) { failure = 1; continue; }
        if (desc || !(desc = tk_json_get(e,"return_resource"))) return NULL;
    }
    return failure ? desc : NULL;
}

static const char *operation(Cursor *c, size_t n, const char **via) {
    /* a,b,c are formals. d is the base object, f the child buffer,
       l the length, m the allocation bound, i a scalar cursor. */
    if (n == 1 && guard(c,"$a <= 0","return 0 ;") &&
        take(c,"$t * $d = calloc ( 1 , sizeof ( * $d ) ) ;") &&
        guard(c,"$d == 0","return 0 ;") &&
        take(c,"$d -> $f = calloc ( ( size_t ) $a , sizeof ( int ) ) ;") &&
        take(c,"if ( $d -> $f == 0 ) { free ( $d ) ; return 0 ; }") &&
        take(c,"$d -> $m = $a ;") && take(c,"return $d ;")) return "allocate";
    if (n == 2 && guard(c,"$a == 0 || $a -> $l >= $a -> $m","return - 1 ;") &&
        take(c,"$a -> $f [ $a -> $l ++ ] = $b ;") && take(c,"return 0 ;")) return "append";
    if (n == 3 && guard(c,"$a == 0 || $c == 0 || $b < 0 || $b >= $a -> $l","return - 1 ;") &&
        take(c,"* $c = $a -> $f [ $b ] ;") && take(c,"return 0 ;")) return "read";
    if (n == 1 && guard(c,"$a == 0","return ;")) {
        if (take(c,"free ( $a -> $f ) ;") && take(c,"free ( $a ) ;")) return "release";
        if (take(c,"$g ( $a -> $o ) ;") && take(c,"$a -> $o = 0 ;") && take(c,"$a -> $i = 0 ;")) {
            *via = "release"; return "reset";
        }
    }
    if (n != 2) return NULL;
    if (guard(c,"$a == 0","return - 1 ;") && take(c,"$a -> $o = $g ( $b ) ;") &&
        guard(c,"$a -> $o == 0","return - 1 ;") && take(c,"$a -> $i = 0 ;") && take(c,"return 0 ;")) {
        *via = "allocate"; return "initialize";
    }
    if (guard(c,"$a == 0 || $a -> $o == 0","return - 1 ;") &&
        take(c,"return $g ( $a -> $o , $b ) ;")) {
        *via = "append"; return "forward";
    }
    if (guard(c,"$a == 0 || $a -> $o == 0 || $b == 0","return - 1 ;") &&
        guard(c,"$g ( $a -> $o , $a -> $i , $b ) != 0","return - 1 ;") &&
        take(c,"$a -> $i += 1 ;") && take(c,"return 0 ;")) {
        *via = "read"; return "advance";
    }
    return NULL;
}

static int buffer_premise(const TkJson *summary, const char *kind, const char *param, const char *field) {
    const TkJson *exits = tk_json_get(summary,"exits");
    int seen = 0;
    for (size_t i = 0; i < exits->as.array.len; ++i) {
        const TkJson *e = exits->as.array.items[i];
        if (!tk_json_get_int(e,"return_range_known",0) ||
            tk_json_get_int(e,"return_lo",1) != tk_json_get_int(e,"return_hi",2)) return 0;
        const TkJson *pp = tk_json_get(e,"pointer_preconditions");
        if (tk_json_get_int(e,"return_lo",1) == -1 && !pp) continue;
        if (!pp || pp->as.array.len != 1 || tk_json_get_int(e,"return_lo",1)) return 0;
        const TkJson *p = pp->as.array.items[0];
        if (strcmp(tk_json_get_str(p,"kind",""),kind) || strcmp(tk_json_get_str(p,"param",""),param) ||
            strcmp(tk_json_get_str(p,"field",""),field) || tk_json_get_int(p,"elem_bytes",0) != 4) return 0;
        ++seen;
    }
    return seen == 1;
}

void safe_field_plan(const SafeTokens *t, const SafeFunc *fn, TkJson *summary,
                     const TkJson *previous, const TkJson *providers) {
    const TkJson *sig = tk_json_get(summary,"signature"), *params = tk_json_get(sig,"params");
    size_t n = params->as.array.len;
    if (!n || n > 3 || tk_json_get_bool(sig,"variadic",1)) return;
    Cursor c = { t, fn->body_start + 1, fn->body_end, {0} };
    for (size_t i = 0; i < n; ++i) c.slot[i] = tk_json_get_str(params->as.array.items[i],"name","");
    const char *via = NULL, *op = operation(&c,n,&via);
    if (!op || c.pos != c.end) return;
    const TkJson *child = via ? nested(previous,providers,summary,SLOT(c,'g'),via) : NULL;
    if (via && !child) return;
    if (!strcmp(op,"append") && !buffer_premise(summary,"field_buffer_write",SLOT(c,'a'),SLOT(c,'f'))) return;
    if (!strcmp(op,"read") && !buffer_premise(summary,"field_buffer_read",SLOT(c,'a'),SLOT(c,'f'))) return;
    int alloc = !strcmp(op,"allocate");
    const TkJson *desc = alloc ? allocation(summary) : NULL;
    if (alloc && (!desc || strcmp(tk_json_get_str(desc,"type",""),SLOT(c,'t')))) return;
    const char *ret = tk_json_get_str(sig,"return_type","");
    if (!strncmp(ret,"static ",7)) ret += 7;
    if (!alloc && strcmp(ret,(!strcmp(op,"reset") || !strcmp(op,"release")) ? "void" : "int")) return;
    int output = !strcmp(op,"read") || !strcmp(op,"advance");
    for (size_t i = 0; i < n; ++i) {
        const TkJson *p = params->as.array.items[i];
        if (!i && !alloc) {
            const char *type = tk_json_get_str(p,"type","");
            const char *star = strchr(type,'*');
            if (!tk_json_get_bool(p,"is_pointer",0) || !star || star[1]) return;
        } else if (strcmp(tk_json_get_str(p,"type",""),output && i == n-1 ? "int *" : "int")) return;
    }
    TkJson *effect = tk_json_new_object(9);
    tk_json_object_set_z(effect,"op",op);
    tk_json_object_set_z(effect,"type",alloc ? SLOT(c,'t') : tk_json_get_str(params->as.array.items[0],"canon",""));
    const char *slots = "flmoig";
    const char *keys[] = {"buffer","length","bound","object","cursor","via"};
    for (size_t i = 0; slots[i]; ++i)
        if (SLOT(c,slots[i])) tk_json_object_set_z(effect,keys[i],SLOT(c,slots[i]));
    if (child) tk_json_object_set(effect,"nested",tk_json_deep_copy(child));
    if (desc) tk_json_object_set(effect,"resource",tk_json_deep_copy(desc));
    tk_json_object_set(summary,"field_effect",effect);
}
