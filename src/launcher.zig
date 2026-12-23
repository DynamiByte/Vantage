const std = @import("std");
const windows = std.os.windows;

const client_name = std.unicode.utf8ToUtf16LeStringLiteral("SilverPalaceClient-Win64-Shipping.exe");
const patch_name = std.unicode.utf8ToUtf16LeStringLiteral("Vantage.dll");

extern "kernel32" fn GetModuleFileNameW(?windows.HINSTANCE, [*]u16, u32) callconv(.winapi) u32;
extern "kernel32" fn VirtualAllocEx(windows.HANDLE, ?*anyopaque, usize, u32, u32) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn VirtualFreeEx(windows.HANDLE, ?*anyopaque, usize, u32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn WriteProcessMemory(windows.HANDLE, ?*anyopaque, *const anyopaque, usize, ?*usize) callconv(.winapi) windows.BOOL;
extern "kernel32" fn GetModuleHandleW([*:0]const u16) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn GetProcAddress(windows.HANDLE, [*:0]const u8) callconv(.winapi) ?*const anyopaque;
extern "kernel32" fn CreateRemoteThread(windows.HANDLE, ?*anyopaque, usize, *const anyopaque, ?*anyopaque, u32, ?*u32) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn WaitForSingleObject(windows.HANDLE, u32) callconv(.winapi) u32;
extern "kernel32" fn GetExitCodeThread(windows.HANDLE, *u32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn ResumeThread(windows.HANDLE) callconv(.winapi) u32;
extern "kernel32" fn TerminateProcess(windows.HANDLE, u32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn GetLastError() callconv(.winapi) u32;
extern "kernel32" fn GetStdHandle(u32) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn WriteFile(windows.HANDLE, [*]const u8, u32, *u32, ?*anyopaque) callconv(.winapi) windows.BOOL;

const mem_commit = 0x1000;
const mem_reserve = 0x2000;
const mem_release = 0x8000;
const page_readwrite = 0x04;
const wait_object_0 = 0;
const infinite = 0xffffffff;
const std_error_handle = 0xfffffff4;

pub fn main() void {
    var executable_path: [32768]u16 = undefined;
    const path_length = GetModuleFileNameW(null, &executable_path, executable_path.len);
    if (path_length == 0) fail("Could not locate launcher", GetLastError());
    if (path_length == executable_path.len) fail("Launcher path is too long", null);
    const separator = std.mem.lastIndexOfAny(u16, executable_path[0..path_length], &.{ '\\', '/' }) orelse
        fail("Could not locate launcher directory", null);

    var client_path: [32768]u16 = undefined;
    var patch_path: [32768]u16 = undefined;
    const directory_length = separator + 1;
    if (directory_length + client_name.len + 1 > client_path.len or
        directory_length + patch_name.len + 1 > patch_path.len) fail("Launcher directory is too long", null);
    executable_path[directory_length] = 0;
    @memcpy(client_path[0..directory_length], executable_path[0..directory_length]);
    @memcpy(client_path[directory_length..][0..client_name.len], client_name);
    client_path[directory_length + client_name.len] = 0;
    @memcpy(patch_path[0..directory_length], executable_path[0..directory_length]);
    @memcpy(patch_path[directory_length..][0..patch_name.len], patch_name);
    patch_path[directory_length + patch_name.len] = 0;

    var startup = std.mem.zeroes(windows.STARTUPINFOW);
    startup.cb = @sizeOf(windows.STARTUPINFOW);
    var process: windows.PROCESS.INFORMATION = undefined;
    if (windows.kernel32.CreateProcessW(@ptrCast(client_path[0..].ptr), null, null, null, .FALSE, .{ .create_suspended = true }, null, @ptrCast(executable_path[0..].ptr), &startup, &process) == .FALSE)
        fail("Could not start Silver Palace", GetLastError());
    defer windows.CloseHandle(process.hProcess);
    defer windows.CloseHandle(process.hThread);

    const patch_bytes = (directory_length + patch_name.len + 1) * @sizeOf(u16);
    const remote = VirtualAllocEx(process.hProcess, null, patch_bytes, mem_commit | mem_reserve, page_readwrite) orelse {
        abort(process.hProcess, "Could not allocate patch path", GetLastError());
    };
    defer _ = VirtualFreeEx(process.hProcess, remote, 0, mem_release);

    if (WriteProcessMemory(process.hProcess, remote, &patch_path, patch_bytes, null) == .FALSE) {
        abort(process.hProcess, "Could not write patch path", GetLastError());
    }

    const kernel32 = GetModuleHandleW(std.unicode.utf8ToUtf16LeStringLiteral("kernel32.dll")) orelse unreachable;
    const load_library = GetProcAddress(kernel32, "LoadLibraryW") orelse unreachable;
    const thread = CreateRemoteThread(process.hProcess, null, 0, load_library, remote, 0, null) orelse {
        abort(process.hProcess, "Could not load patch", GetLastError());
    };
    defer windows.CloseHandle(thread);
    const wait_result = WaitForSingleObject(thread, infinite);
    if (wait_result != wait_object_0)
        abort(process.hProcess, "Patch loader did not finish", if (wait_result == infinite) GetLastError() else null);
    var load_result: u32 = 0;
    if (GetExitCodeThread(thread, &load_result) == .FALSE)
        abort(process.hProcess, "Could not read patch loader result", GetLastError());
    if (load_result == 0) abort(process.hProcess, "Patch DLL did not load", null);
    if (ResumeThread(process.hThread) == infinite)
        abort(process.hProcess, "Could not resume game", GetLastError());
}

fn abort(process: windows.HANDLE, comptime message: [:0]const u8, error_code: ?u32) noreturn {
    _ = TerminateProcess(process, 1);
    fail(message, error_code);
}

fn fail(comptime message: [:0]const u8, error_code: ?u32) noreturn {
    var buffer: [message.len + 20]u8 = undefined;
    const line: []const u8 = if (error_code) |code|
        std.fmt.bufPrint(&buffer, message ++ " (Win32 {d})\n", .{code}) catch unreachable
    else
        message ++ "\n";
    if (GetStdHandle(std_error_handle)) |stderr| {
        var written: u32 = 0;
        _ = WriteFile(stderr, line.ptr, @intCast(line.len), &written, null);
    }
    std.process.exit(1);
}
