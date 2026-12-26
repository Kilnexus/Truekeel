pub const TkQueue = extern struct {
    owned: ?*i32,
};

extern fn tk_acquire(n: i32) *i32;
extern fn tk_acquire_maybe(n: i32) ?*i32;
extern fn tk_release(p: ?*i32) void;
extern fn tk_release_opt(p: ?*i32) void;
extern fn tk_queue_new() *TkQueue;
extern fn tk_queue_push(q: *TkQueue, item: *i32) i32;
extern fn tk_queue_clear(q: *TkQueue) void;
extern fn tk_c_queue_new() *TkQueue;
extern fn tk_c_queue_push(q: *TkQueue, item: *i32) i32;
extern fn tk_c_queue_clear(q: *TkQueue) void;
extern fn tk_z_acquire_maybe(n: i32) ?*i32;
extern fn tk_z_borrow_read(p: *i32, offset: i32, length: i32) *i32;
extern fn tk_c_borrow_read(p: *i32, offset: i32, length: i32) *i32;
extern fn tk_read_first(view: *i32) i32;
extern fn tk_z_unknown_touch(p: *i32) void;
extern fn tk_c_unknown_touch(p: *i32) void;

export fn z_calls_c(mode: i32) i32 {
    const q = tk_queue_new();
    const first = tk_acquire(4);
    const second = tk_acquire(4);
    if (tk_queue_push(q, first) != 0) {
        tk_release(first);
        tk_release(second);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push(q, second) == 0) {
        tk_queue_clear(q);
    } else {
        tk_release(second);
        tk_queue_clear(q);
    }
    if (mode == 0) {
        return 0;
    }
    return 0;
}

export fn z_acquire_maybe(n: i32) i32 {
    const p = tk_acquire_maybe(n);
    tk_release_opt(p);
    if (p == null) {
        return 0;
    }
    return 1;
}

export fn z_calls_c_queue(mode: i32) i32 {
    const q = tk_c_queue_new();
    const first = tk_acquire(4);
    const second = tk_acquire(4);
    if (tk_c_queue_push(q, first) != 0) {
        tk_release(first);
        tk_release(second);
        tk_c_queue_clear(q);
        return -1;
    }
    if (tk_c_queue_push(q, second) == 0) {
        tk_c_queue_clear(q);
    } else {
        tk_release(second);
        tk_c_queue_clear(q);
    }
    if (mode == 0) {
        return 0;
    }
    return 0;
}

export fn z_calls_c_queue_bad_alias() i32 {
    const q = tk_c_queue_new();
    const first = tk_acquire(4);
    if (tk_c_queue_push(q, first) != 0) {
        tk_release(first);
        tk_c_queue_clear(q);
        return -1;
    }
    tk_release(first);
    tk_c_queue_clear(q);
    return 0;
}

export fn z_calls_c_queue_bad_leak() i32 {
    const q = tk_c_queue_new();
    const first = tk_acquire(4);
    const second = tk_acquire(4);
    if (tk_c_queue_push(q, first) != 0) {
        tk_release(first);
        tk_release(second);
        tk_c_queue_clear(q);
        return -1;
    }
    if (tk_c_queue_push(q, second) != 0) {
        tk_c_queue_clear(q);
        return 0;
    }
    tk_c_queue_clear(q);
    return 0;
}

export fn z_calls_z_acquire_maybe(n: i32) i32 {
    const p = tk_z_acquire_maybe(n);
    tk_release_opt(p);
    if (p == null) {
        return 0;
    }
    return 1;
}

export fn z_calls_z_acquire_maybe_bad(n: i32) i32 {
    const p = tk_z_acquire_maybe(n);
    if (p != null) {
        return 1;
    }
    return 0;
}

export fn z_calls_z_acquire_maybe_known() i32 {
    return z_calls_z_acquire_maybe(4);
}

export fn z_calls_z_acquire_maybe_null_release(n: i32) i32 {
    const p = tk_z_acquire_maybe(n);
    tk_release(p);
    if (p == null) {
        return 0;
    }
    return 1;
}

export fn z_calls_c_acquire_maybe_null_release(n: i32) i32 {
    const p = tk_acquire_maybe(n);
    tk_release(p);
    if (p == null) {
        return 0;
    }
    return 1;
}

export fn z_calls_c_borrow_read() i32 {
    const p = tk_acquire(4);
    const v = tk_c_borrow_read(p, 0, 2);
    const x = tk_read_first(v);
    tk_release(p);
    if (x < 0) {
        return 0;
    }
    return 0;
}

export fn z_calls_c_borrow_bad_view() i32 {
    const p = tk_acquire(4);
    const v = tk_c_borrow_read(p, 0, 2);
    tk_release(p);
    const x = tk_read_first(v);
    if (x < 0) {
        return 0;
    }
    return 0;
}

export fn z_calls_c_borrow_unknown() i32 {
    const p = tk_acquire(4);
    const v = tk_c_borrow_read(p, 0, 2);
    tk_c_unknown_touch(p);
    const x = tk_read_first(v);
    tk_release(p);
    if (x < 0) {
        return 0;
    }
    return 0;
}

export fn z_calls_z_borrow_read() i32 {
    const p = tk_acquire(4);
    const v = tk_z_borrow_read(p, 0, 2);
    const x = tk_read_first(v);
    tk_release(p);
    if (x < 0) {
        return 0;
    }
    return 0;
}

export fn z_calls_z_borrow_bad_view() i32 {
    const p = tk_acquire(4);
    const v = tk_z_borrow_read(p, 0, 2);
    tk_release(p);
    const x = tk_read_first(v);
    if (x < 0) {
        return 0;
    }
    return 0;
}

export fn z_calls_z_borrow_unknown() i32 {
    const p = tk_acquire(4);
    const v = tk_z_borrow_read(p, 0, 2);
    tk_z_unknown_touch(p);
    const x = tk_read_first(v);
    tk_release(p);
    if (x < 0) {
        return 0;
    }
    return 0;
}

export fn main() c_int {
    return 0;
}
