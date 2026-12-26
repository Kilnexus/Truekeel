pub const TkQueue = extern struct {
    owned: ?*i32,
};

extern fn tk_release_opt(p: ?*i32) void;
extern fn tk_queue_release(q: *TkQueue) void;
extern fn tk_acquire_maybe(n: i32) ?*i32;

export fn tk_z_acquire_maybe(n: i32) ?*i32 {
    if (n <= 0) {
        return null;
    }
    return tk_acquire_maybe(n);
}

export fn tk_z_borrow_read(p: *i32, offset: i32, length: i32) *i32 {
    if (offset < 0) {
        return p;
    }
    if (length <= 0) {
        return p;
    }
    return p;
}

export fn tk_queue_push(q: *TkQueue, item: *i32) i32 {
    if (q.owned != null) {
        return -1;
    }
    q.owned = item;
    return 0;
}

export fn tk_queue_take(q: *TkQueue) ?*i32 {
    const item = q.owned;
    if (item == null) {
        return null;
    }
    q.owned = null;
    return item;
}

export fn tk_queue_clear(q: *TkQueue) void {
    tk_release_opt(q.owned);
    q.owned = null;
    tk_queue_release(q);
}
