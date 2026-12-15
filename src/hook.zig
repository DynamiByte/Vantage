// patch and restore function entry points

const std = @import("std");
const windows = std.os.windows;

extern "kernel32" fn VirtualProtect(?*anyopaque, usize, u32, *u32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn FlushInstructionCache(windows.HANDLE, ?*const anyopaque, usize) callconv(.winapi) windows.BOOL;

const page_execute_readwrite = 0x40;

pub const Hook = struct {
    address: usize,
    original: [12]u8,

    pub fn install(address: usize, replacement: usize) ?Hook {
        var hook: Hook = .{
            .address = address,
            .original = @as(*const [12]u8, @ptrFromInt(address)).*,
        };
        std.mem.doNotOptimizeAway(&hook.original);

        var jump: [12]u8 = .{ 0x48, 0xb8 } ++ @as([8]u8, @bitCast(@as(u64, replacement))) ++ .{ 0x50, 0xc3 };
        if (!write(address, &jump)) return null;
        return hook;
    }

    pub fn restore(hook: *const Hook) bool {
        return write(hook.address, &hook.original);
    }
};

fn write(address: usize, bytes: []const u8) bool {
    const destination: *anyopaque = @ptrFromInt(address);
    var old_protection: u32 = 0;
    if (VirtualProtect(destination, bytes.len, page_execute_readwrite, &old_protection) == .FALSE) return false;
    @memcpy(@as([*]u8, @ptrCast(destination))[0..bytes.len], bytes);
    _ = FlushInstructionCache(windows.GetCurrentProcess(), destination, bytes.len);
    var ignored: u32 = 0;
    return VirtualProtect(destination, bytes.len, old_protection, &ignored) != .FALSE;
}
