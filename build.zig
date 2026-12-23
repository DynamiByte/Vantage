const std = @import("std");

pub fn build(b: *std.Build) void {
    const optimize = b.option(std.builtin.Optimize, "optimize", "Build optimization mode") orelse .small;
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .x86_64,
            .cpu_model = .baseline,
            .os_tag = .windows,
        },
    });

    const launcher = b.addExecutable(.{
        .name = "VantageLauncher",
        .win32_manifest = b.path("win32.manifest"),
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/launcher.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const patch = b.addLibrary(.{
        .name = "Vantage",
        .linkage = .dynamic,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/patch.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });

    b.installArtifact(launcher);
    b.installArtifact(patch);
}
