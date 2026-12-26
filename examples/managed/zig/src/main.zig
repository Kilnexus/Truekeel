const std = @import("std");
const values = @import("values");
export fn main() c_int {
    if (values.answer == 42) return 0;
    return 1;
}
