const std = @import("std");
const windows = std.os.windows;
const Hook = @import("hook.zig").Hook;
const camera = @import("camera.zig");
const reflection = @import("reflection.zig");

extern "kernel32" fn OutputDebugStringA([*:0]const u8) callconv(.winapi) void;
extern "kernel32" fn CreateThread(?*anyopaque, usize, *const fn (?*anyopaque) callconv(.winapi) u32, ?*anyopaque, u32, ?*u32) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn SetThreadPriority(windows.HANDLE, i32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn Sleep(u32) callconv(.winapi) void;

const CreateDxgiFactory = *const fn (?*const anyopaque, ?*?*anyopaque) callconv(.winapi) i32;
const packed_check = [_]u8{ 0x8e, 0xa4, 0x4a, 0xbe, 0x2c, 0x58, 0xb7, 0xda, 0x88, 0xc5, 0x15, 0x16, 0xa9, 0xeb, 0x56, 0x6d, 0xba, 0x61, 0x6c, 0x30, 0x94, 0xad, 0xcd, 0x83, 0x3f, 0x80, 0x17, 0xb0, 0x29, 0x27, 0x44, 0xd9 };
var startup_hook: Hook = undefined;

pub export fn DllMain(_: windows.HINSTANCE, reason: u32, _: ?*anyopaque) callconv(.winapi) windows.BOOL {
    if (reason != 1) return .TRUE;

    var dxgi: windows.HANDLE = undefined;
    if (windows.ntdll.LdrLoadDll(null, null, &.initZ(&.{ 'd', 'x', 'g', 'i', '.', 'd', 'l', 'l' }), &dxgi) != .SUCCESS)
        return .FALSE;

    var factory_address: usize = undefined;
    if (windows.ntdll.LdrGetProcedureAddress(dxgi, &.init("CreateDXGIFactory"), 0, @ptrCast(&factory_address)) != .SUCCESS)
        return .FALSE;

    startup_hook = Hook.install(factory_address, @intFromPtr(&createDxgiFactory)) orelse return .FALSE;
    return .TRUE;
}

fn createDxgiFactory(riid: ?*const anyopaque, factory: ?*?*anyopaque) callconv(.winapi) i32 {
    if (!startup_hook.restore()) {
        OutputDebugStringA("vantage: failed to restore DXGI hook\n");
        return -1;
    }
    if (installLaunchCheck()) {
        const worker = CreateThread(null, 0, &scanCameraConfig, null, 0, null);
        if (worker) |thread| windows.CloseHandle(thread);
    } else {
        OutputDebugStringA("vantage: launch check hook failed\n");
    }
    const original: CreateDxgiFactory = @ptrFromInt(startup_hook.address);
    return original(riid, factory);
}

// launch check

fn installLaunchCheck() bool {
    const image = reflection.Image.current() orelse return false;
    const rva = reflection.packedCode(&packed_check) orelse return false;
    if (rva >= image.size) return false;
    return Hook.install(image.base + rva, @intFromPtr(&checkReplacement)) != null;
}

fn checkReplacement(_: usize) callconv(.c) bool {
    return true;
}

// camera worker

fn scanCameraConfig(_: ?*anyopaque) callconv(.winapi) u32 {
    _ = SetThreadPriority(windows.GetCurrentThread(), -2);
    var found_normal = false;
    var found_zoom = false;
    var center_hooked = false;
    var found_dither = false;
    var found_npc = false;
    while (true) {
        _ = camera.discoverDither();
        _ = camera.discoverNPCFade();
        const count = camera.scanConfig();
        if (count.normal != 0 and !found_normal) {
            OutputDebugStringA("vantage: camera pitch limit patched\n");
            found_normal = true;
        }
        if (count.zoom != 0 and !found_zoom) {
            OutputDebugStringA("vantage: close zoom pitch limit patched\n");
            found_zoom = true;
        }
        if (found_normal and !center_hooked and camera.installCenter()) {
            OutputDebugStringA("vantage: low-angle centering installed\n");
            center_hooked = true;
        }
        if (camera.hasDitherSystem() and !found_dither) {
            OutputDebugStringA("vantage: camera dither suppression installed\n");
            found_dither = true;
        }
        if (count.npc != 0 and !found_npc) {
            OutputDebugStringA("vantage: npc fade suppression installed\n");
            found_npc = true;
        }
        Sleep(if (found_normal and found_zoom and center_hooked and found_dither and found_npc) 30_000 else 5_000);
    }
}
