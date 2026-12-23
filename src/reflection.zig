// locate client code and generated Unreal property data

const std = @import("std");
const windows = std.os.windows;

extern "kernel32" fn GetModuleHandleW(?[*:0]const u16) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn GetModuleFileNameW(?windows.HINSTANCE, [*]u16, u32) callconv(.winapi) u32;
extern "kernel32" fn CreateFileW([*:0]const u16, u32, u32, ?*anyopaque, u32, u32, ?windows.HANDLE) callconv(.winapi) windows.HANDLE;
extern "kernel32" fn GetFileSizeEx(windows.HANDLE, *i64) callconv(.winapi) windows.BOOL;
extern "kernel32" fn CreateFileMappingW(windows.HANDLE, ?*anyopaque, u32, u32, u32, ?[*:0]const u16) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn MapViewOfFile(windows.HANDLE, u32, u32, u32, usize) callconv(.winapi) ?*const anyopaque;
extern "kernel32" fn UnmapViewOfFile(*const anyopaque) callconv(.winapi) windows.BOOL;
extern "kernel32" fn ReadProcessMemory(windows.HANDLE, ?*const anyopaque, *anyopaque, usize, ?*usize) callconv(.winapi) windows.BOOL;

pub const Image = struct {
    base: usize,
    size: usize,

    pub fn current() ?Image {
        const module = GetModuleHandleW(null) orelse return null;
        const base = @intFromPtr(module);
        if (@as(*align(1) const u16, @ptrFromInt(base)).* != 0x5a4d) return null;
        const pe = @as(*align(1) const u32, @ptrFromInt(base + 0x3c)).*;
        if (@as(*align(1) const u32, @ptrFromInt(base + pe)).* != 0x00004550) return null;
        return .{ .base = base, .size = @as(*align(1) const u32, @ptrFromInt(base + pe + 0x50)).* };
    }

    pub fn contains(self: Image, address: usize, length: usize) bool {
        return address >= self.base and address - self.base <= self.size and length <= self.size - (address - self.base);
    }

    pub fn read(self: Image, address: usize, output: []u8) bool {
        if (!self.contains(address, output.len)) return false;
        return ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address), output.ptr, output.len, null) != .FALSE;
    }

    pub fn value(self: Image, comptime T: type, address: usize) ?T {
        var result: T = undefined;
        if (!self.read(address, std.mem.asBytes(&result))) return null;
        return result;
    }

    pub fn find(self: Image, start: usize, needle: []const u8) ?usize {
        const max_needle_length = 64;
        if (needle.len == 0 or needle.len > max_needle_length) return null;
        var chunk: [4096 + max_needle_length - 1]u8 = undefined;
        var carry_len: usize = 0;
        var address = @max(start, self.base);
        while (self.contains(address, 1)) {
            const length = @min(4096 - address % 4096, self.base + self.size - address);
            if (self.read(address, chunk[carry_len..][0..length])) {
                const available = carry_len + length;
                if (std.mem.indexOf(u8, chunk[0..available], needle)) |at| return address - carry_len + at;
                carry_len = @min(needle.len - 1, available);
                std.mem.copyForwards(u8, chunk[0..carry_len], chunk[available - carry_len .. available]);
            } else carry_len = 0;
            address += length;
        }
        return null;
    }

    pub fn findPointer(self: Image, start: usize, pointer: usize) ?usize {
        const bytes: [8]u8 = @bitCast(@as(u64, pointer));
        var address = start;
        while (self.find(address, &bytes)) |found| {
            if (found % @alignOf(usize) == 0) return found;
            address = found + 1;
        }
        return null;
    }
};

test "find signature across page boundary" {
    var bytes: [8192]u8 align(4096) = @splat(0);
    const needle = "SetIgnoreDither\x00";
    @memcpy(bytes[4090..][0..needle.len], needle);
    var image: Image = .{ .base = @intFromPtr(&bytes), .size = bytes.len };
    try std.testing.expectEqual(image.base + 4090, image.find(image.base, needle).?);
    image.size = 4090 + needle.len;
    try std.testing.expectEqual(image.base + 4090, image.find(image.base, needle).?);
}

pub fn packedCode(signature: []const u8) ?usize {
    var path: [32768]u16 = undefined;
    const length = GetModuleFileNameW(null, &path, path.len);
    if (length == 0 or length == path.len) return null;
    path[length] = 0;
    const file = CreateFileW(@ptrCast(&path), 0x80000000, 1, null, 3, 0x80, null);
    if (@intFromPtr(file) == std.math.maxInt(usize)) return null;
    defer windows.CloseHandle(file);
    var file_size: i64 = 0;
    if (GetFileSizeEx(file, &file_size) == .FALSE or file_size <= 0) return null;
    const mapping = CreateFileMappingW(file, null, 2, 0, 0, null) orelse return null;
    defer windows.CloseHandle(mapping);
    const view = MapViewOfFile(mapping, 4, 0, 0, 0) orelse return null;
    defer _ = UnmapViewOfFile(view);

    const bytes = @as([*]const u8, @ptrCast(view))[0..@intCast(file_size)];
    if (bytes.len < 0x40 or std.mem.readInt(u16, bytes[0..2], .little) != 0x5a4d) return null;
    const pe: usize = std.mem.readInt(u32, bytes[0x3c..0x40], .little);
    if (pe > bytes.len or bytes.len - pe < 24 or std.mem.readInt(u32, bytes[pe..][0..4], .little) != 0x00004550) return null;
    const count: usize = std.mem.readInt(u16, bytes[pe + 6 ..][0..2], .little);
    const header_size: usize = std.mem.readInt(u16, bytes[pe + 20 ..][0..2], .little);
    const sections = pe + 24 + header_size;
    if (count == 0 or count > 128 or sections > bytes.len or count * 40 > bytes.len - sections) return null;

    var result: ?usize = null;
    for (0..count) |index| {
        const header = bytes[sections + index * 40 ..][0..40];
        const virtual_address: usize = std.mem.readInt(u32, header[12..16], .little);
        const raw_size: usize = std.mem.readInt(u32, header[16..20], .little);
        const raw_address: usize = std.mem.readInt(u32, header[20..24], .little);
        if (raw_address > bytes.len or raw_size > bytes.len - raw_address) continue;
        const section = bytes[raw_address..][0..raw_size];
        if (std.mem.indexOf(u8, section, signature)) |at| {
            if (result != null or std.mem.indexOf(u8, section[at + 1 ..], signature) != null) return null;
            result = virtual_address + at;
        }
    }
    return result;
}

pub const CameraConfig = struct {
    probe: usize,
    socket_y: usize,
    spring: usize,
    fov: usize,
    yaw: usize,
    pitch: usize,
    span: usize,
};

pub fn cameraConfig(image: Image) ?CameraConfig {
    var search = image.base;
    while (image.find(search, "CameraBasicConfig\x00")) |name| {
        search = name + 1;
        var reference = image.base;
        while (image.findPointer(reference, name)) |found| {
            reference = found + 8;
            const properties = image.value(usize, found + 8) orelse continue;
            const property_info = image.value(u64, found + 0x10) orelse continue;
            const count: usize = @as(u16, @truncate(property_info));
            if (count < 6 or count > 128 or !image.contains(properties, count * 8)) continue;

            var result: CameraConfig = undefined;
            var seen: u8 = 0;
            for (0..count) |index| {
                const property = image.value(usize, properties + index * 8) orelse break;
                const property_name = image.value(usize, property) orelse continue;
                const encoded = image.value(u64, property + 0x30) orelse continue;
                if (@as(u16, @truncate(encoded)) != 1) continue;
                const offset: usize = @as(u16, @truncate(encoded >> 16));
                if (offset >= 0x1000) continue;
                const names = [_][]const u8{ "DitherProbeSize\x00", "SocketOffset\x00", "SpringLength\x00", "DefaultFOV\x00", "YawLimit\x00", "PitchLimit\x00" };
                inline for (names, 0..) |property_text, bit| {
                    var bytes: [property_text.len]u8 = undefined;
                    if (image.read(property_name, &bytes) and std.mem.eql(u8, &bytes, property_text)) {
                        switch (bit) {
                            0 => result.probe = offset,
                            1 => result.socket_y = offset + 8,
                            2 => result.spring = offset,
                            3 => result.fov = offset,
                            4 => result.yaw = offset,
                            5 => result.pitch = offset,
                            else => unreachable,
                        }
                        seen |= @as(u8, 1) << @intCast(bit);
                    }
                }
            }
            if (seen == 0x3f) {
                result.span = @max(result.probe + 4, result.socket_y + 8, result.spring + 4, result.fov + 4, result.yaw + 16, result.pitch + 16);
                if (result.span <= 512) return result;
            }
        }
    }
    return null;
}

pub const NpcFadeConfig = struct { collision: usize, camera_hide: usize };

pub fn npcFadeConfig(image: Image) ?NpcFadeConfig {
    const collision_name = image.find(image.base, "CollisionFadeRatio\x00") orelse return null;
    var search = image.base;
    while (image.findPointer(search, collision_name)) |property| {
        search = property + 8;
        const encoded = image.value(u64, property + 0x30) orelse continue;
        if (@as(u16, @truncate(encoded)) != 1) continue;
        const collision: usize = @as(u16, @truncate(encoded >> 16));
        if (collision < 0x18 or collision > 0x3ffc) continue;

        var entries = image.base;
        while (image.findPointer(entries, property)) |entry| {
            entries = entry + 8;
            for (1..33) |ahead| {
                const candidate = image.value(usize, entry + ahead * 8) orelse break;
                const name = image.value(usize, candidate) orelse continue;
                var found: ["CameraHideFadeRatio\x00".len]u8 = undefined;
                if (!image.read(name, &found) or !std.mem.eql(u8, &found, "CameraHideFadeRatio\x00")) continue;
                const camera_encoded = image.value(u64, candidate + 0x30) orelse continue;
                if (@as(u16, @truncate(camera_encoded)) != 1) continue;
                const camera_hide: usize = @as(u16, @truncate(camera_encoded >> 16));
                if (camera_hide <= collision or camera_hide - collision > 0x100 or camera_hide > 0x3ffc) continue;
                return .{ .collision = collision, .camera_hide = camera_hide };
            }
        }
    }
    return null;
}
