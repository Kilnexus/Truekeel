pub const TkBuf = i32;

extern fn tk_acquire(n: i32) *TkBuf;
extern fn tk_release(p: *TkBuf) void;

pub fn good_defer(fail: bool) i32 {
    const p = tk_acquire(4);
    defer tk_release(p);
    if (fail) {
        return -1;
    }
    p[0] = 1;
    return 0;
}

pub fn bad_defer_leak(fail: bool) i32 {
    const p = tk_acquire(4);
    if (fail) {
        return -1;
    }
    p[0] = 1;
    tk_release(p);
    return 0;
}

pub fn bad_cleanup_leak(fail: bool) i32 {
    const p = tk_acquire(4);
    if (fail) {
        return -1;
    }
    tk_release(p);
    return 0;
}

pub fn errdefer_case(fail: bool) !i32 {
    const p = tk_acquire(4);
    errdefer tk_release(p);
    if (fail) {
        return error.Failed;
    }
    p[0] = 1;
    tk_release(p);
    return 0;
}

pub fn bad_errdefer_success_leak(fail: bool) !i32 {
    const p = tk_acquire(4);
    errdefer tk_release(p);
    if (fail) {
        return error.Failed;
    }
    p[0] = 1;
    return 0;
}

fn may_fail(fail: bool) !void {
    if (fail) {
        return error.Bad;
    }
    return;
}

pub fn try_case(fail: bool) !i32 {
    const p = tk_acquire(4);
    defer tk_release(p);
    try may_fail(fail);
    p[0] = 1;
    return 0;
}

pub fn bad_double_release(fail: bool) i32 {
    const p = tk_acquire(4);
    tk_release(p);
    if (fail) {
        tk_release(p);
    }
    return 0;
}

pub fn bad_zig_bounds() i32 {
    const p = tk_acquire(4);
    defer tk_release(p);
    p[4] = 1;
    return 0;
}

pub fn bad_zig_overflow() i32 {
    var x: i32 = 2147483647;
    x = x + 1;
    return x;
}

pub fn good_zig_wrap() i32 {
    var x: i32 = 2147483647;
    x = x +% 1;
    if (x == -2147483648) {
        return 0;
    }
    return 1;
}

pub fn good_zig_loop(limit: i32) i32 {
    var i: i32 = 0;
    while (i < limit) {
        const p = tk_acquire(4);
        defer tk_release(p);
        p[0] = i;
        i = i + 1;
    }
    return 0;
}

pub fn good_zig_loop_three() i32 {
    return good_zig_loop(3);
}
