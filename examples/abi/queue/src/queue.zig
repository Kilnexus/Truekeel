const packet = @import("packet");

export fn tk_z_packet_sum(value: packet.TkPacket) i32 {
    return @as(i32, @intCast(value.len)) + @as(i32, value.kind) + @as(i32, value.flags);
}

export fn tk_z_invoke(
    callback: *const fn (value: i32, ctx: *anyopaque) callconv(.c) i32,
    value: i32,
    ctx: *anyopaque,
) i32 {
    return callback(value, ctx);
}
