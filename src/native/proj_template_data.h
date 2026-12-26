#ifndef TRUEKEEL_NATIVE_PROJ_TEMPLATE_DATA_H
#define TRUEKEEL_NATIVE_PROJ_TEMPLATE_DATA_H

static const char tk_tpl_c_0[] = "[\n  {\n    \"directory\": \".\",\n    \"file\": \"src/main.c\",\n    \"arguments\": [\n      \"zig\",\n      \"clang\",\n      \"-std=c11\",\n      \"-c\",\n      \"src/main.c\"\n    ]\n  }\n]\n";
static const char tk_tpl_c_0_path[] = "compile_commands.json";
static const char tk_tpl_c_1[] = "#include <stdio.h>\nint main(void) {\n    puts(\"c-starter-ok\");\n    return 0;\n}\n";
static const char tk_tpl_c_1_path[] = "src/main.c";
static const char tk_tpl_c_2[] = "{\n  \"project\": {\n    \"name\": \"c-starter\",\n    \"version\": \"1.0.0\",\n    \"tests\": [\n      {\n        \"id\": \"c-starter-smoke\",\n        \"target\": \"app\",\n        \"required\": true,\n        \"expect_exit\": 0,\n        \"expect_stdout\": \"c-starter-ok\\n\"\n      }\n    ]\n  },\n  \"targets\": {\n    \"app\": {\n      \"kind\": \"c-executable\",\n      \"compile_commands\": \"compile_commands.json\",\n      \"smoke\": {\n        \"expect_exit\": 0,\n        \"expect_stdout\": \"c-starter-ok\\n\"\n      }\n    }\n  },\n  \"policy\": {\n    \"max_lines\": 80,\n    \"max_bytes\": 4000\n  }\n}\n";
static const char tk_tpl_c_2_path[] = "truekeel.json";
static const struct tk_tpl_file tk_tpl_files_c[] = {
    {tk_tpl_c_0_path, tk_tpl_c_0, sizeof(tk_tpl_c_0) - 1},
    {tk_tpl_c_1_path, tk_tpl_c_1, sizeof(tk_tpl_c_1) - 1},
    {tk_tpl_c_2_path, tk_tpl_c_2, sizeof(tk_tpl_c_2) - 1},
};

static const char tk_tpl_zig_0[] = "export fn main() c_int {\n    return 0;\n}\n";
static const char tk_tpl_zig_0_path[] = "src/main.zig";
static const char tk_tpl_zig_1[] = "{\n  \"project\": {\n    \"name\": \"zig-starter\",\n    \"version\": \"1.0.0\",\n    \"tests\": [\n      {\n        \"id\": \"zig-starter-smoke\",\n        \"target\": \"app\",\n        \"required\": true,\n        \"expect_exit\": 0\n      }\n    ]\n  },\n  \"targets\": {\n    \"app\": {\n      \"kind\": \"zig-executable\",\n      \"zig\": \"src/main.zig\",\n      \"smoke\": {\n        \"expect_exit\": 0\n      }\n    }\n  },\n  \"policy\": {\n    \"max_lines\": 80,\n    \"max_bytes\": 4000\n  }\n}\n";
static const char tk_tpl_zig_1_path[] = "truekeel.json";
static const struct tk_tpl_file tk_tpl_files_zig[] = {
    {tk_tpl_zig_0_path, tk_tpl_zig_0, sizeof(tk_tpl_zig_0) - 1},
    {tk_tpl_zig_1_path, tk_tpl_zig_1, sizeof(tk_tpl_zig_1) - 1},
};

static const char tk_tpl_mixed_0[] = "[\n  {\n    \"directory\": \".\",\n    \"file\": \"src/main.c\",\n    \"arguments\": [\n      \"zig\",\n      \"clang\",\n      \"-std=c11\",\n      \"-Iinclude/ziglib\",\n      \"-c\",\n      \"src/main.c\"\n    ]\n  }\n]\n";
static const char tk_tpl_mixed_0_path[] = "app.json";
static const char tk_tpl_mixed_1[] = "#ifndef TK_ZIGLIB_H\n#define TK_ZIGLIB_H\n#include <stdint.h>\nint32_t zig_add(int32_t a, int32_t b);\n#endif\n";
static const char tk_tpl_mixed_1_path[] = "include/ziglib/ziglib.h";
static const char tk_tpl_mixed_2[] = "export fn zig_add(a: i32, b: i32) i32 {\n    return a + b;\n}\n";
static const char tk_tpl_mixed_2_path[] = "src/lib.zig";
static const char tk_tpl_mixed_3[] = "#include <stdio.h>\n#include <ziglib.h>\nint main(void) {\n    printf(\"mixed-starter-ok:%d\\n\", (int)zig_add(40, 2));\n    return 0;\n}\n";
static const char tk_tpl_mixed_3_path[] = "src/main.c";
static const char tk_tpl_mixed_4[] = "{\n  \"project\": {\n    \"name\": \"mixed-starter\",\n    \"version\": \"1.0.0\",\n    \"tests\": [\n      {\n        \"id\": \"mixed-starter-smoke\",\n        \"target\": \"app\",\n        \"required\": true,\n        \"expect_exit\": 0,\n        \"expect_stdout\": \"mixed-starter-ok:42\\n\"\n      }\n    ]\n  },\n  \"targets\": {\n    \"ziglib\": {\n      \"kind\": \"zig-object\",\n      \"zig\": \"src/lib.zig\"\n    },\n    \"app\": {\n      \"kind\": \"c-executable\",\n      \"compile_commands\": \"app.json\",\n      \"links\": [\n        \"ziglib\"\n      ],\n      \"smoke\": {\n        \"expect_exit\": 0,\n        \"expect_stdout\": \"mixed-starter-ok:42\\n\"\n      }\n    }\n  },\n  \"providers\": {\n    \"ziglib\": \"include/ziglib\"\n  },\n  \"policy\": {\n    \"max_lines\": 80,\n    \"max_bytes\": 4000\n  }\n}\n";
static const char tk_tpl_mixed_4_path[] = "truekeel.json";
static const struct tk_tpl_file tk_tpl_files_mixed[] = {
    {tk_tpl_mixed_0_path, tk_tpl_mixed_0, sizeof(tk_tpl_mixed_0) - 1},
    {tk_tpl_mixed_1_path, tk_tpl_mixed_1, sizeof(tk_tpl_mixed_1) - 1},
    {tk_tpl_mixed_2_path, tk_tpl_mixed_2, sizeof(tk_tpl_mixed_2) - 1},
    {tk_tpl_mixed_3_path, tk_tpl_mixed_3, sizeof(tk_tpl_mixed_3) - 1},
    {tk_tpl_mixed_4_path, tk_tpl_mixed_4, sizeof(tk_tpl_mixed_4) - 1},
};

#endif
