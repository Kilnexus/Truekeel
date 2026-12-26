const packet = @import("packet");

extern fn tk_c_packet_sum(value: packet.TkPacket) i32;
extern fn tk_c_invoke_cb(
    callback: *const fn (value: i32, ctx: *anyopaque) callconv(.c) i32,
    value: i32,
    ctx: *anyopaque,
) i32;

fn add_one(value: i32, ctx: *anyopaque) callconv(.c) i32 {
    const extra: *i32 = @ptrCast(@alignCast(ctx));
    return value + extra.*;
}

export fn main() c_int {
    const value = packet.TkPacket{ .len = 40, .kind = 2, .flags = 0 };
    var extra: i32 = 1;
    const first = tk_c_packet_sum(value);
    const second = tk_c_invoke_cb(add_one, 41, @ptrCast(&extra));
    if (first == 42 and second == 42) return 0;
    return 1;
}
