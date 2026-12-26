extern fn c_double(x: i32) i32;
export fn main() c_int {
    if (c_double(21) == 42) return 0;
    return 1;
}
