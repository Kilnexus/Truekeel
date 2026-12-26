#include "safe_internal.h"

#define STR(j,k) tk_json_get_str((j),(k),"")
static int exact(SafeVal v) {
    return v.kind == SAFE_V_INT && v.range_known && v.lo == v.hi &&
           v.lo >= INT32_MIN && v.hi <= INT32_MAX;
}

static SafeVal number(long long n) { return safe_val_int(n,n,32,0,1); }

static int field(SafeState *s, int id, const char *name) {
    char key[192];
    if (!*name || strlen(name) >= 64) return -1;
    snprintf(key,sizeof(key),"@r%d.%s",id,name);
    return safe_var_find(s,key);
}

static SafeRes *live(SafeState *s, SafeVal v, const char *type) {
    if (v.kind != SAFE_V_PTR || v.ptr_state != SAFE_P_RESOURCE || v.maybe_null ||
        v.view || v.view_offset || v.view_readonly) return NULL;
    int ri = safe_res_find(s,v.res_id);
    if (ri < 0) return NULL;
    SafeRes *r = &s->resources[ri];
    if (!r->alive || r->escaped || r->refcount != 1 || r->pending_transfer ||
        r->thread_pending || r->callback_registered || strcmp(r->type_name,type)) return NULL;
    for (size_t i = 0; i < s->borrow_count; ++i) if (s->borrows[i].res_id == r->id) return NULL;
    return r;
}

/* An opaque input carries the obligation to its caller. It never supplies a
   concrete capacity or an initialized output. Only a composed effect can
   subsequently discharge the obligation. */
static int defer_access(SafeCtx *ctx, SafeState *s, const TkJson *effect, const SafeVal *args,
                        size_t argc, long line, SafeVal *result) {
    int ri = safe_res_find(s,args[0].res_id);
    if (ri < 0 || args[0].ptr_state != SAFE_P_RESOURCE) return 0;
    SafeRes *r = &s->resources[ri];
    if (!r->alive || !r->symbolic_input || !r->owner_var || strncmp(r->owner_var,"@p",2) ||
        strcmp(r->type_name,STR(effect,"type")) || args[1].kind != SAFE_V_INT) return 0;
    if (argc == 3) {
        const SafeVal *out = &args[2];
        int oi = safe_res_find(s,out->res_id);
        if (out->ptr_state == SAFE_P_RESOURCE && oi >= 0 && s->resources[oi].param_index >= 0 &&
            s->resources[oi].alive && s->resources[oi].capacity >= 4 &&
            !strcmp(s->resources[oi].type_name,"int32")) safe_res_note_write(&s->resources[oi],0,4);
        else if (out->ptr_state == SAFE_P_UNKNOWN && out->param_origin && out->stack_name &&
                 !safe_param_released(ctx,out->stack_name) && !strcmp(out->ptr_type,"int"))
            safe_note_param_write(ctx,out,0,4,line);
        else return 0;
    }
    if (!ctx->pointer_preconditions) ctx->pointer_preconditions = tk_json_new_array(0);
    TkJson *p = tk_json_new_object(5);
    tk_json_object_set_z(p,"kind","nested_field");
    tk_json_object_set_z(p,"path",r->owner_var);
    tk_json_object_set_int(p,"line",line);
    tk_json_object_set(p,"requires",tk_json_deep_copy(effect));
    tk_json_array_push(ctx->pointer_preconditions,p);
    *result = safe_val_int(-1,0,32,0,1);
    return 1;
}

static int initialize(SafeCtx *ctx, SafeState *s, const TkJson *summary, const TkJson *ctor,
                      int object, int cursor, SafeVal size, long line, SafeVal *result) {
    size_t a = ctx->guard_start, b = ctx->guard_end;
    const SafeTokens *t = ctx->tokens;
    if (b <= a+4 || strcmp(t->items[a].text,STR(summary,"symbol")) ||
        safe_match_delim(t,a+1,b) != b-3 || strcmp(t->items[b-1].text,"0") ||
        (strcmp(t->items[b-2].text,"==") && strcmp(t->items[b-2].text,"!=")) ||
        !exact(size) || size.lo <= 0 || s->init_root) return 0;
    SafeVal old = s->vars[object].val;
    if (old.ptr_state != SAFE_P_UNINIT && old.ptr_state != SAFE_P_NULL) return 0;
    int id;
    if (!safe_materialize_resource(ctx,s,tk_json_get(ctor,"resource"),line,&id)) return 0;
    int buffer = field(s,id,STR(ctor,"buffer")), bound = field(s,id,STR(ctor,"bound"));
    if (buffer < 0 || bound < 0 || s->vars[bound].val.kind != SAFE_V_INT) return 0;
    SafeRes *child = live(s,s->vars[buffer].val,"int32");
    if (!child || !child->zeroed || child->elem_bytes != 4) return 0;
    child->capacity = size.lo * 4;
    s->vars[bound].val = size;
    SafeVal v = safe_val_unknown();
    v.kind = SAFE_V_PTR; v.ptr_state = SAFE_P_RESOURCE; v.res_id = id; v.nonzero = 1;
    snprintf(v.ptr_type,sizeof(v.ptr_type),"%s",STR(ctor,"type"));
    s->vars[object].val = v;
    s->init_root = id; s->init_child = child->id; s->init_cursor = cursor; s->init_object = object;
    *result = safe_val_int(-1,0,32,0,1);
    return 1;
}

static int apply(SafeCtx *ctx, SafeState *s, const TkJson *summary, const SafeVal *args,
                 size_t argc, long line, SafeVal *result) {
    const TkJson *plan = tk_json_get(summary,"field_effect"), *child = tk_json_get(plan,"nested");
    if (!child) return argc >= 2 && defer_access(ctx,s,plan,args,argc,line,result);
    const char *base = args[0].stack_name, *op = STR(plan,"op");
    if (args[0].ptr_state != SAFE_P_STACK || !base || strlen(base) >= 64 || args[0].view) return 0;
    int vi = safe_var_find(s,base);
    if (vi < 0 || strcmp(s->vars[vi].type_name,STR(plan,"type"))) return 0;
    char key[192], canon[80];
    snprintf(key,sizeof(key),"%s.%s",base,STR(plan,"object"));
    int object = safe_var_find(s,key), cursor = -1;
    int ptr, width, uns;
    if (object < 0 || !safe_type_from_text(s->vars[object].type_name,0,canon,sizeof(canon),&ptr,&width,&uns) ||
        !ptr || strcmp(canon,STR(child,"type"))) return 0;
    if (*STR(plan,"cursor")) {
        snprintf(key,sizeof(key),"%s.%s",base,STR(plan,"cursor"));
        cursor = safe_var_find(s,key);
        if (cursor < 0 || strcmp(s->vars[cursor].type_name,"int")) return 0;
    }
    if (!strcmp(op,"initialize"))
        return initialize(ctx,s,summary,child,object,cursor,args[1],line,result);
    SafeVal v = s->vars[object].val;
    if (v.ptr_state == SAFE_P_NULL) {
        if (!strcmp(op,"reset")) s->vars[cursor].val = number(0);
        *result = number(-1); return 1;
    }
    SafeRes *r = live(s,v,STR(child,"type"));
    if (!r) return 0;
    int buf = field(s,r->id,STR(child,"buffer"));
    if (buf < 0) return 0;
    SafeRes *data = live(s,s->vars[buf].val,"int32");
    if (!data || data->elem_bytes != 4 || !data->owner_var ||
        strcmp(data->owner_var,s->vars[buf].name)) return 0;
    if (!strcmp(op,"reset")) {
        r->alive = data->alive = 0;
        r->may_release = data->may_release = 1;
        s->vars[object].val = safe_val_null(); s->vars[cursor].val = number(0);
        *result = safe_val_unknown(); return 1;
    }
    int len = field(s,r->id,STR(child,"length"));
    if (len < 0 || !exact(s->vars[len].val)) return 0;
    long long count = s->vars[len].val.lo;
    if (count < 0 || count > data->capacity/4) return 0;
    if (!strcmp(op,"forward")) {
        int bound = field(s,r->id,STR(child,"bound"));
        if (bound < 0 || !exact(s->vars[bound].val) || args[1].kind != SAFE_V_INT ||
            s->vars[bound].val.lo != data->capacity/4 || !exact(args[1])) return 0;
        if (count >= s->vars[bound].val.lo) { *result = number(-1); return 1; }
        safe_res_note_write(data,count*4,count*4+4);
        snprintf(key,sizeof(key),"@r%d[%lld]",data->id,count);
        if (!safe_state_add_var(s,key,"int",args[1])) return 0;
        s->vars[len].val = number(count+1);
    } else if (!strcmp(op,"advance")) {
        if (args[1].ptr_state != SAFE_P_STACK || args[1].view || !args[1].stack_name ||
            !exact(s->vars[cursor].val)) return 0;
        int out = safe_var_find(s,args[1].stack_name);
        if (out < 0 || out == cursor || out == len || strcmp(s->vars[out].type_name,"int")) return 0;
        long long index = s->vars[cursor].val.lo;
        if (index < 0 || index >= count) { *result = number(-1); return 1; }
        snprintf(key,sizeof(key),"@r%d[%lld]",data->id,index);
        int item = safe_var_find(s,key);
        if (item < 0 || !exact(s->vars[item].val)) return 0;
        safe_res_note_read(data,index*4,index*4+4);
        s->vars[out].val = s->vars[item].val;
        s->vars[cursor].val = number(index+1);
    } else return 0;
    *result = number(0); return 1;
}

int safe_field_apply(SafeCtx *ctx, SafeState *state, const TkJson *summary,
                     const SafeVal *args, size_t argc, long line, SafeVal *result) {
    SafeState next;
    if (!safe_state_clone(state,&next)) return 0;
    int ok = apply(ctx,&next,summary,args,argc,line,result);
    if (ok) { safe_state_free(state); *state = next; }
    else safe_state_free(&next);
    return ok;
}
