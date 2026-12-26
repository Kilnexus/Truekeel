const std = @import("std");
const Ast = std.zig.Ast;

const Emit = *const fn (kind: u32, start: usize, end: usize, name: usize, len: usize, flags: u32) callconv(.c) void;

fn emitNode(tree: Ast, node: Ast.Node.Index, name: Ast.TokenIndex, kind: u32, flags: u32, emit: Emit) void {
    const last = tree.lastToken(node);
    emit(kind, tree.tokenStart(tree.firstToken(node)), tree.tokenStart(last) + tree.tokenSlice(last).len, tree.tokenStart(name), tree.tokenSlice(name).len, flags);
}

// Offsets refer to the caller's original bytes. Imports describe syntax only.
export fn tk_zig_nodes(data_opt: ?[*:0]const u8, size: usize, emit: ?Emit) c_int {
    const data = data_opt orelse return 2;
    const emitter = emit orelse return 2;
    const alloc = std.heap.c_allocator;
    var tree = Ast.parse(alloc, data[0..size :0], .{}) catch return 2;
    defer tree.deinit(alloc);
    if (tree.errors.len != 0) {
        const token = tree.errors[0].token;
        const pos = tree.tokenStart(token);
        emitter(0, pos, pos, pos, 0, 0);
        return 1;
    }
    for (tree.rootDecls()) |node| {
        var buffer: [1]Ast.Node.Index = undefined;
        if (tree.fullFnProto(&buffer, node)) |proto| {
            const name = proto.name_token orelse continue;
            var flags: u32 = @intFromBool(proto.visib_token != null);
            if (proto.extern_export_inline_token) |tok| {
                if (tree.tokenTag(tok) == .keyword_export) flags |= 2;
                if (tree.tokenTag(tok) == .keyword_extern) flags |= 4;
            }
            emitNode(tree, proto.ast.proto_node, name, 1, flags, emitter);
        } else if (tree.fullVarDecl(node)) |v| {
            emitNode(tree, node, v.ast.mut_token + 1, 2, @intFromBool(v.visib_token != null), emitter);
        }
    }
    for (1..tree.nodes.len) |idx| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(idx));
        switch (tree.nodeTag(node)) {
            .builtin_call, .builtin_call_comma, .builtin_call_two, .builtin_call_two_comma => {},
            else => continue,
        }
        const token = tree.nodeMainToken(node);
        if (!std.mem.eql(u8, tree.tokenSlice(token), "@import")) continue;
        var buffer: [2]Ast.Node.Index = undefined;
        const params = tree.builtinCallParams(&buffer, node) orelse continue;
        if (params.len != 1 or tree.nodeTag(params[0]) != .string_literal) {
            emitNode(tree, node, token, 4, 0, emitter);
            continue;
        }
        emitNode(tree, node, tree.nodeMainToken(params[0]), 3, 0, emitter);
    }
    return 0;
}

const zig_facts = extern struct {
    syntax: usize = 0,
    implementation: usize = 0,
    type_spec: usize = 0,
    route: usize = 0,
    decls: usize = 0,
};

fn line(tree: Ast, token: Ast.TokenIndex) usize {
    return 1 + std.mem.countScalar(u8, tree.source[0..tree.tokenStart(token)], '\n');
}

fn matches(tree: Ast, node: Ast.Node.Index, parts: []const []const u8) bool {
    const first = tree.firstToken(node);
    if (tree.lastToken(node) + 1 - first != parts.len) return false;
    for (parts, 0..) |part, i| {
        if (!std.mem.eql(u8, part, tree.tokenSlice(first + @as(u32, @intCast(i))))) return false;
    }
    return true;
}

// Input is a NUL-terminated UTF-8 buffer owned by the caller.
export fn tk_parse_zig(data_opt: ?[*:0]const u8, size: usize, expected_opt: ?[*:0]const u8, out_opt: ?*zig_facts) c_int {
    const data = data_opt orelse return 2;
    const expected = expected_opt orelse return 2;
    const out = out_opt orelse return 2;
    out.* = .{};
    const alloc = std.heap.c_allocator;
    var tree = Ast.parse(alloc, data[0..size :0], .{}) catch return 2;
    defer tree.deinit(alloc);
    if (tree.errors.len != 0) {
        out.syntax = line(tree, tree.errors[0].token);
        return 1;
    }
    var shared = false;
    var valid_alias = false;
    var binding: usize = 0;
    for (tree.rootDecls()) |node| {
        out.decls += 1;
        if (tree.nodeTag(node) == .fn_decl) {
            const token = tree.nodeMainToken(node);
            if (out.implementation == 0) out.implementation = line(tree, token);
            if (std.mem.eql(u8, tree.tokenSlice(token + 1), "validatedArrayActual"))
                out.route = line(tree, token);
        }
        const variable = tree.fullVarDecl(node) orelse continue;
        const init = variable.ast.init_node.unwrap() orelse continue;
        const name_token = variable.ast.mut_token + 1;
        const name = tree.tokenSlice(name_token);
        var buf: [2]Ast.Node.Index = undefined;
        if (tree.fullContainerDecl(&buf, init) != null) {
            if (out.implementation == 0) out.implementation = line(tree, name_token);
            if (std.mem.eql(u8, name, "TypeSpec") and tree.tokenTag(tree.nodeMainToken(init)) == .keyword_struct)
                out.type_spec = line(tree, name_token);
        }
        if (std.mem.eql(u8, name, "shared"))
            shared = matches(tree, init, &.{ "@import", "(", std.mem.span(expected), ")" });
        if (std.mem.eql(u8, name, "validatedArrayActual")) {
            binding = line(tree, name_token);
            valid_alias = matches(tree, init, &.{ "shared", ".", "validatedArrayActual" });
        }
    }
    if (binding != 0 and !(shared and valid_alias)) out.route = binding;
    return 0;
}
