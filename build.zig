const std = @import("std");

pub fn build(b: *std.Build) void {
    const cflags = &[_][]const u8{
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-D_CRT_SECURE_NO_WARNINGS",
    };

    const library_module = b.createModule(.{
        .root_source_file = b.path("src/zig_frontend.zig"),
        .target = b.graph.host,
        .optimize = .ReleaseSafe,
        .link_libc = true,
    });
    library_module.addCSourceFile(.{
        .file = b.path("src/core.c"),
        .flags = cflags,
    });
    const engine = b.addLibrary(.{
        .name = "truekeel",
        .linkage = .dynamic,
        .root_module = library_module,
    });
    b.installArtifact(engine);

    const native_sources = [_][]const u8{
        "src/native/util.c",
        "src/native/sha256.c",
        "src/native/fsio.c",
        "src/native/json.c",
        "src/native/json_parse.c",
        "src/native/process.c",
    };
    const workspace_sources = [_][]const u8{
        "src/native/snapshot.c",
        "src/native/toolchain.c",
        "src/native/cunit.c",
        "src/native/cargs.c",
        "src/native/cast.c",
        "src/native/cast_filter.c",
        "src/native/zunit.c",
        "src/native/zigresolve.c",
        "src/native/manifest.c",
        "src/native/policy.c",
        "src/native/workspace.c",
        "src/native/wsreport.c",
        "src/native/wsrules.c",
        "src/native/rules.c",
        "src/native/rules_public.c",
        "src/native/rules_sig.c",
        "src/native/proj_base64.c",
        "src/native/proj_util.c",
        "src/native/proj_settings.c",
        "src/native/proj_eval.c",
        "src/native/proj_targets.c",
        "src/native/proj_generators.c",
        "src/native/proj_packages.c",
        "src/native/proj_lock.c",
        "src/native/proj_lock_validate.c",
        "src/native/proj_lock_diff.c",
        "src/native/proj_restore.c",
        "src/native/proj_template.c",
        "src/native/proj_cmd.c",
        "src/native/proj_cmd_extra.c",
        "src/native/managed_exec.c",
        "src/native/managed_exec_util.c",
        "src/native/managed_exec_run.c",
        "src/native/managed_exec_cmd.c",
        "src/native/managed_gate.c",
        "src/native/delivery_native.c",
        "src/native/delivery_dispatch.c",
        "src/native/delivery_consume.c",
        "src/native/delivery_benchmark.c",
        "src/native/delivery_core.c",
        "src/native/delivery_proof.c",
        "src/native/proj_headers.c",
        "src/native/abi_compare.c",
        "src/native/abi_signature.c",
        "src/native/abi_layout.c",
        "src/native/abi_zigprobe.c",
        "src/native/abi_cfacts.c",
        "src/native/abi_fieldtype.c",
        "src/native/abi_contract.c",
        "src/native/abi_contract_validate.c",
        "src/native/abi_cmd.c",
        "src/native/abi_pairs.c",
        "src/native/safe_lex.c",
        "src/native/safe_contract.c",
        "src/native/safe_state.c",
        "src/native/safe_eval.c",
        "src/native/safe_call.c",
        "src/native/safe_call_ext.c",
        "src/native/safe_preproc.c",
        "src/native/safe_prepass.c",
        "src/native/safe_initializer.c",
        "src/native/safe_layout.c",
        "src/native/safe_frontend.c",
        "src/native/safe_zig_build.c",
        "src/native/safe_field_apply.c",
        "src/native/safe_field_plan.c",
        "src/native/safe_call_helpers.c",
        "src/native/safe_recursion_apply.c",
        "src/native/safe_recursion.c",
        "src/native/safe_primary.c",
        "src/native/safe_walk.c",
        "src/native/safe_assign_ext.c",
        "src/native/safe_struct.c",
        "src/native/safe_array_index.c",
        "src/native/safe_sizeof.c",
        "src/native/safe_ternary.c",
        "src/native/safe_condition_call.c",
        "src/native/safe_walk_decl.c",
        "src/native/safe_analysis.c",
        "src/native/safe_scope.c",
        "src/native/safe_scope_load.c",
        "src/native/safe_scope_finish.c",
        "src/native/safe_protocol_support.c",
        "src/native/safety_cache.c",
    };
    const test_sources = [_][]const u8{
        "src/native/util.c",
        "src/native/sha256.c",
        "src/native/fsio.c",
        "src/native/json.c",
        "src/native/json_parse.c",
        "src/native/process.c",
        "src/native/selftest.c",
    };

    const executable_module = b.createModule(.{
        .target = b.graph.host,
        .optimize = .ReleaseSafe,
        .link_libc = true,
    });
    executable_module.addCSourceFiles(.{
        .files = &(native_sources ++ workspace_sources ++ [_][]const u8{
            "src/native/cli_util.c",
            "src/native/safety_builtin.c",
            "src/native/safety_cmd.c",
        "src/native/cmd_check.c",
        "src/native/profile_cmd.c",
            "src/main.c",
        }),
        .flags = cflags,
    });
    const executable = b.addExecutable(.{
        .name = "truekeel",
        .root_module = executable_module,
    });
    executable_module.linkLibrary(engine);
    b.installArtifact(executable);

    const test_module = b.createModule(.{
        .target = b.graph.host,
        .optimize = .ReleaseSafe,
        .link_libc = true,
    });
    test_module.addCSourceFiles(.{
        .files = &test_sources,
        .flags = cflags,
    });
    const tests = b.addExecutable(.{
        .name = "truekeel-selftest",
        .root_module = test_module,
    });
    const run_tests = b.addRunArtifact(tests);
    run_tests.setCwd(b.path("."));
    run_tests.addFileArg(engine.getEmittedBin());
    const test_step = b.step("test", "Build and run native C tests against the six-export truekeel.dll");
    test_step.dependOn(&run_tests.step);

    const col6forge = b.option([]const u8, "col6forge-root", "Read-only Col6Forge source tree for frontend regression");
    const frontend_tests = b.option(bool, "frontend-tests", "Run local frontend regressions with PowerShell 7") orelse false;
    if (frontend_tests or col6forge != null) {
        const frontend = b.addSystemCommand(&.{ "pwsh", "-NoProfile", "-File" });
        frontend.setCwd(b.path("."));
        frontend.addFileArg(b.path("tests/native_frontend.ps1"));
        frontend.addArg("-Exe");
        frontend.addArtifactArg(executable);
        frontend.addArg("-Engine");
        frontend.addFileArg(engine.getEmittedBin());
        if (col6forge) |root| frontend.addArgs(&.{ "-Col6ForgeRoot", root });
        test_step.dependOn(&frontend.step);
    }
}
