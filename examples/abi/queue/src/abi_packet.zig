pub const TkPacket = extern struct {
    len: u32,
    kind: u8,
    flags: u16,
};
