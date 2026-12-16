// extend camera pitch, center low angles, and suppress dither

const std = @import("std");
const windows = std.os.windows;
const reflection = @import("reflection.zig");
const Image = reflection.Image;

extern "kernel32" fn VirtualQuery(?*const anyopaque, *MemoryRegion, usize) callconv(.winapi) usize;
extern "kernel32" fn ReadProcessMemory(windows.HANDLE, ?*const anyopaque, *anyopaque, usize, ?*usize) callconv(.winapi) windows.BOOL;
extern "kernel32" fn WriteProcessMemory(windows.HANDLE, ?*anyopaque, *const anyopaque, usize, ?*usize) callconv(.winapi) windows.BOOL;
extern "kernel32" fn VirtualProtect(?*anyopaque, usize, u32, *u32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn AcquireSRWLockExclusive(*usize) callconv(.winapi) void;
extern "kernel32" fn ReleaseSRWLockExclusive(*usize) callconv(.winapi) void;
extern "kernel32" fn CreateEventW(?*anyopaque, windows.BOOL, windows.BOOL, ?[*:0]const u16) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn SetEvent(windows.HANDLE) callconv(.winapi) windows.BOOL;
extern "kernel32" fn WaitForSingleObject(windows.HANDLE, u32) callconv(.winapi) u32;
extern "kernel32" fn Sleep(u32) callconv(.winapi) void;

// camera configs

const MemoryRegion = extern struct {
    base: ?*anyopaque,
    allocation_base: ?*anyopaque,
    allocation_protect: u32,
    size: usize,
    state: u32,
    protect: u32,
    kind: u32,
};

const mem_commit = 0x1000;
const mem_private = 0x20000;
const page_readwrite = 0x04;
const page_guard = 0x100;
const scan_size = 256 * 1024;
const overlap = 512;
const widened_pitch: f64 = 89.9;

var buffer: [scan_size]u8 align(8) = undefined;
var config_layout: ?reflection.CameraConfig = null;
const OffsetSlot = struct { address: usize, original: f64, probe: f32, spring: f32, fov: f32 };
var offset_slots: [128]OffsetSlot = undefined;
var offset_count: usize = 0;
var offset_lock: usize = 0;
var applied_center_factor: f64 = 0;
var scan_event: usize = 0;

pub fn prepareScanWake() void {
    const event = CreateEventW(null, .FALSE, .FALSE, null) orelse return;
    @atomicStore(usize, &scan_event, @intFromPtr(event), .release);
}

pub fn waitForScan(timeout: u32) void {
    const event = @atomicLoad(usize, &scan_event, .acquire);
    if (event == 0) return Sleep(timeout);
    _ = WaitForSingleObject(@ptrFromInt(event), timeout);
}

pub const Counts = struct { normal: usize = 0, zoom: usize = 0, npc: usize = 0 };

pub fn scanConfig() Counts {
    if (config_layout == null) {
        const image = Image.current() orelse return .{};
        config_layout = reflection.cameraConfig(image) orelse return .{};
    }
    const layout = config_layout.?;
    pruneOffsetSlots();
    var patched: Counts = .{};
    var address: usize = 0x10000;
    while (true) {
        var region: MemoryRegion = undefined;
        if (VirtualQuery(@ptrFromInt(address), &region, @sizeOf(MemoryRegion)) == 0) break;
        const base = @intFromPtr(region.base);
        const end = std.math.add(usize, base, region.size) catch break;
        if (end <= address) break;
        address = end;

        if (region.state != mem_commit or region.kind != mem_private or
            region.protect & page_guard != 0 or region.protect & 0xff != page_readwrite) continue;

        var offset: usize = 0;
        while (offset < region.size) {
            const size = @min(scan_size, region.size - offset);
            var read: usize = 0;
            if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(base + offset), &buffer, size, &read) != .FALSE) {
                const count = scanChunk(base + offset, buffer[0..read], layout);
                patched.normal += count.normal;
                patched.zoom += count.zoom;
                patched.npc += count.npc;
            }
            if (size <= overlap) break;
            offset += size - overlap;
        }
    }
    return patched;
}

fn scanChunk(base: usize, bytes: []const u8, layout: reflection.CameraConfig) Counts {
    const span = layout.span;
    if (bytes.len < span) return .{};
    var patched: Counts = .{};
    var offset: usize = (8 - base % 8) % 8;
    const dither_class = classAddress();
    const npc_class = @atomicLoad(usize, &npc_config_class, .acquire);
    while (offset + span <= bytes.len) : (offset += 8) {
        const class = std.mem.readInt(usize, bytes[offset..][0..8], .little);
        if (dither_class != 0 and class == dither_class) observeObject(base + offset - 0x10);
        if (npc_class != 0 and class == npc_class and patchNPCConfig(base + offset - 0x10)) patched.npc += 1;
        const minimum = float64(bytes, offset + layout.pitch);
        const maximum = float64(bytes, offset + layout.pitch + 8);
        const normal = minimum == -60.0 and (maximum == 35.0 or maximum == widened_pitch);
        const zoom = minimum == -50.0 and (maximum == 20.0 or maximum == widened_pitch);
        if (!normal and !zoom) continue;
        if (!(@abs(float64(bytes, offset + layout.yaw) + 180.0) <= 0.01 and
            @abs(float64(bytes, offset + layout.yaw + 8) - 180.0) <= 0.01)) continue;

        const probe = float32(bytes, offset + layout.probe);
        const spring = float32(bytes, offset + layout.spring);
        const fov = float32(bytes, offset + layout.fov);
        if (normal and !(probe >= 1.0 and probe <= 15.0 and spring >= 100.0 and spring <= 400.0 and fov >= 60.0 and fov <= 120.0)) continue;
        if (zoom and !(probe >= 0.08 and probe <= 0.12 and spring >= 140.0 and spring <= 210.0 and fov >= 55.0 and fov <= 70.0)) continue;

        const upper_address = base + offset + layout.pitch + 8;
        var current: f64 = undefined;
        if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(upper_address), &current, @sizeOf(f64), null) == .FALSE or current != maximum) continue;
        if (maximum != widened_pitch and
            WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(upper_address), &widened_pitch, @sizeOf(f64), null) == .FALSE) continue;
        if (normal) {
            patched.normal += 1;
            const y = float64(bytes, offset + layout.socket_y);
            if ((y == 40.0 and spring == 150.0 and fov == 80.0) or
                (y == 70.0 and spring == 220.0 and fov == 90.0))
                addOffsetSlot(base + offset, y, probe, spring, fov);
        } else patched.zoom += 1;
    }
    return patched;
}

fn addOffsetSlot(address: usize, original: f64, probe: f32, spring: f32, fov: f32) void {
    AcquireSRWLockExclusive(&offset_lock);
    defer ReleaseSRWLockExclusive(&offset_lock);
    for (offset_slots[0..offset_count]) |slot| if (slot.address == address) return;
    if (offset_count == offset_slots.len) return;
    const slot: OffsetSlot = .{ .address = address, .original = original, .probe = probe, .spring = spring, .fov = fov };
    offset_slots[offset_count] = slot;
    offset_count += 1;
    if (applied_center_factor != 0) writeOffset(slot, original * (1 - applied_center_factor));
}

pub fn setCenterFactor(factor: f64) void {
    AcquireSRWLockExclusive(&offset_lock);
    defer ReleaseSRWLockExclusive(&offset_lock);
    if (applied_center_factor == factor) return;
    applied_center_factor = factor;
    for (offset_slots[0..offset_count]) |slot| writeOffset(slot, slot.original * (1 - factor));
}

fn pruneOffsetSlots() void {
    AcquireSRWLockExclusive(&offset_lock);
    defer ReleaseSRWLockExclusive(&offset_lock);
    var index: usize = 0;
    while (index < offset_count) {
        if (readOffset(offset_slots[index]) != null) {
            index += 1;
        } else {
            offset_count -= 1;
            offset_slots[index] = offset_slots[offset_count];
        }
    }
}

fn readOffset(slot: OffsetSlot) ?f64 {
    const layout = config_layout orelse return null;
    var bytes: [512]u8 = undefined;
    const length = layout.span;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(slot.address), &bytes, length, null) == .FALSE) return null;
    if (!(@abs(float64(&bytes, layout.yaw) + 180.0) <= 0.01 and
        @abs(float64(&bytes, layout.yaw + 8) - 180.0) <= 0.01) or
        float64(&bytes, layout.pitch) != -60.0 or float64(&bytes, layout.pitch + 8) != widened_pitch or
        float32(&bytes, layout.probe) != slot.probe or
        float32(&bytes, layout.spring) != slot.spring or float32(&bytes, layout.fov) != slot.fov) return null;
    const current = float64(&bytes, layout.socket_y);
    if (!(current >= 0 and current <= slot.original)) return null;
    return current;
}

fn writeOffset(slot: OffsetSlot, value: f64) void {
    const layout = config_layout orelse return;
    const current = readOffset(slot) orelse return;
    if (current == value) return;
    _ = WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(slot.address + layout.socket_y), &value, @sizeOf(f64), null);
}

fn float32(bytes: []const u8, offset: usize) f32 {
    return @bitCast(std.mem.readInt(u32, bytes[offset..][0..4], .little));
}

fn float64(bytes: []const u8, offset: usize) f64 {
    return @bitCast(std.mem.readInt(u64, bytes[offset..][0..8], .little));
}

// camera centering

const UpdateCamera = *const fn (*anyopaque, f32) callconv(.winapi) void;
const signature = [_]u8{ 0x40, 0x55, 0x53, 0x56, 0x48, 0x8d, 0xac, 0x24, 0xd0, 0xd5, 0xff, 0xff, 0xb8, 0x30, 0x2b, 0x00, 0x00 };
const center_start: f64 = 40.0;
const center_stop: f64 = 35.0;
const scan_start: f64 = 30.0;
const scan_stop: f64 = 25.0;
const transition_duration: f64 = 1.0;

var original_update: UpdateCamera = undefined;
var view_offset: usize = 0;
var center_factor: f64 = 0;
var transition_from: f64 = 0;
var transition_target: f64 = 0;
var transition_elapsed: f64 = transition_duration;
var scan_armed = true;

pub fn installCenter() bool {
    const image = Image.current() orelse return false;
    const update = image.find(image.base, &signature) orelse return false;
    if (image.find(update + 1, &signature) != null) return false;
    const slot = image.findPointer(image.base, update) orelse return false;
    if (image.findPointer(slot + 8, update) != null) return false;
    const offset = findViewOffset(image, update) orelse return false;

    var old_protection: u32 = 0;
    if (VirtualProtect(@ptrFromInt(slot), @sizeOf(usize), page_readwrite, &old_protection) == .FALSE) return false;
    view_offset = offset;
    original_update = @ptrFromInt(update);
    @atomicStore(usize, @as(*usize, @ptrFromInt(slot)), @intFromPtr(&updateCamera), .release);
    var ignored: u32 = 0;
    _ = VirtualProtect(@ptrFromInt(slot), @sizeOf(usize), old_protection, &ignored);
    return true;
}

fn findViewOffset(image: Image, update: usize) ?usize {
    var code: [page_size]u8 = undefined;
    const code_page = update & ~@as(usize, page_size - 1);
    if (!image.read(code_page, &code)) return null;
    const Candidate = struct { offset: usize, target: usize, count: usize };
    var candidates: [64]Candidate = undefined;
    var count: usize = 0;
    for (0..code.len - 19) |at| {
        if (!std.mem.eql(u8, code[at..][0..3], &.{ 0x48, 0x8d, 0x96 }) or
            !std.mem.eql(u8, code[at + 7 ..][0..3], &.{ 0x48, 0x8d, 0x8d }) or
            code[at + 14] != 0xe8) continue;
        const offset: usize = std.mem.readInt(u32, code[at + 3 ..][0..4], .little);
        if (offset < 0x100 or offset > 0x10000) continue;
        const target = relativeAddress(code_page + at + 19, code[at + 15 ..][0..4]) orelse continue;
        var matched = false;
        for (candidates[0..count]) |*candidate| {
            if (candidate.offset == offset and candidate.target == target) {
                candidate.count += 1;
                matched = true;
                break;
            }
        }
        if (!matched and count < candidates.len) {
            candidates[count] = .{ .offset = offset, .target = target, .count = 1 };
            count += 1;
        }
    }
    var found: ?usize = null;
    for (candidates[0..count]) |candidate| {
        if (candidate.count < 2) continue;
        if (found != null) return null;
        found = candidate.offset;
    }
    return found;
}

fn updateCamera(manager: *anyopaque, delta: f32) callconv(.winapi) void {
    const address = @intFromPtr(manager);
    const position: *align(1) const [3]f64 = @ptrFromInt(address + view_offset);
    const pitch: *align(1) const f64 = @ptrFromInt(address + view_offset + @sizeOf([3]f64));
    if ((position.*[0] != 0 or position.*[1] != 0 or position.*[2] != 0) and
        std.math.isFinite(pitch.*) and std.math.isFinite(delta) and delta > 0)
    {
        if (pitch.* <= scan_stop) scan_armed = true;
        if (pitch.* >= scan_start and scan_armed) {
            scan_armed = false;
            const event = @atomicLoad(usize, &scan_event, .acquire);
            if (event != 0) _ = SetEvent(@ptrFromInt(event));
        }
        const target: f64 = if (pitch.* >= center_start) 1 else if (pitch.* <= center_stop) 0 else transition_target;
        if (target != transition_target) {
            transition_from = center_factor;
            transition_target = target;
            transition_elapsed = 0;
        }
        if (transition_elapsed < transition_duration) {
            transition_elapsed = @min(transition_duration, transition_elapsed + @as(f64, delta));
            const t = transition_elapsed / transition_duration;
            const eased = t * t * (3.0 - 2.0 * t);
            center_factor = transition_from + (transition_target - transition_from) * eased;
            setCenterFactor(center_factor);
        }
    }
    enforceDither();
    original_update(manager, delta);
}

// camera dither

const class_name = std.unicode.utf8ToUtf16LeStringLiteral("SPCameraGameSystem");
const class_name_bytes = std.mem.sliceAsBytes(class_name[0 .. class_name.len + 1]);
const page_size = 4096;
const patch_reason: u8 = 0x80;
const SetIgnoreDither = *const fn (*anyopaque, bool, *const u8) callconv(.winapi) void;

var page: [page_size]u8 = undefined;
var image_base: usize = 0;
var client_image_size: usize = 0;
var camera_class: usize = 0;
var active_system: usize = 0;
var set_ignore_address: usize = 0;
var ignore_mask_offset: usize = 0;

pub fn discoverDither() bool {
    if (@atomicLoad(usize, &set_ignore_address, .acquire) == 0) {
        const method = findIgnoreDither() orelse return false;
        @atomicStore(usize, &set_ignore_address, @intFromPtr(method), .release);
    }
    if (@atomicLoad(usize, &camera_class, .acquire) != 0) return true;
    const image = Image.current() orelse return false;
    const class = findClass(image, class_name_bytes) orelse return false;
    image_base = image.base;
    client_image_size = image.size;
    @atomicStore(usize, &camera_class, class, .release);
    return true;
}

fn findClass(image: Image, name_bytes: []const u8) ?usize {
    if (name_bytes.len > 64) return null;
    const base = image.base;
    const size = image.size;

    var offset: usize = 0;
    while (offset < size) : (offset += page_size) {
        const address = base + offset;
        const length = @min(page_size, size - offset);
        var read: usize = 0;
        if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address), &page, length, &read) == .FALSE) continue;
        var cursor: usize = 0;
        while (std.mem.indexOfPos(u8, page[0..read], cursor, &.{ 0x48, 0x8d, 0x15 })) |index| {
            cursor = index + 1;
            if (index < 0x12 or index + 7 > read or !std.mem.eql(u8, page[index - 0x12 ..][0..3], &.{ 0x4c, 0x8d, 0x05 })) continue;
            const name_address = relativeAddress(address + index + 7, page[index + 3 ..][0..4]) orelse continue;
            if (!image.contains(name_address, name_bytes.len)) continue;
            var found_name: [64]u8 = undefined;
            if (!image.read(name_address, found_name[0..name_bytes.len]) or
                !std.mem.eql(u8, found_name[0..name_bytes.len], name_bytes)) continue;

            const global_address = relativeAddress(address + index - 0x12 + 7, page[index - 0x12 + 3 ..][0..4]) orelse continue;
            const class = image.value(usize, global_address) orelse continue;
            if (class != 0) return class;
        }
    }
    return null;
}

fn findIgnoreDither() ?SetIgnoreDither {
    const image = Image.current() orelse return null;
    const name = image.find(image.base, "SetIgnoreDither\x00") orelse return null;
    var reference = image.base;
    while (image.findPointer(reference, name)) |entry| {
        reference = entry + 8;
        const thunk = image.value(usize, entry + 8) orelse continue;
        if (!image.contains(thunk, 512)) continue;
        var code: [512]u8 = undefined;
        if (!image.read(thunk, &code)) continue;
        for (0..code.len - 5) |at| {
            if (code[at] != 0xe8) continue;
            const target = relativeAddress(thunk + at + 5, code[at + 1 ..][0..4]) orelse continue;
            var body: [32]u8 = undefined;
            if (!image.read(target, &body) or
                !std.mem.eql(u8, body[0..6], &.{ 0x45, 0x0f, 0xb6, 0x08, 0x8b, 0x81 }) or
                !std.mem.eql(u8, body[10..13], &.{ 0x84, 0xd2, 0x74 }) or
                !std.mem.eql(u8, body[25..27], &.{ 0x89, 0x81 })) continue;
            const mask_offset = std.mem.readInt(u32, body[6..10], .little);
            if (mask_offset < 0x10 or mask_offset > 0x4000 or
                mask_offset != std.mem.readInt(u32, body[27..31], .little)) continue;
            ignore_mask_offset = mask_offset;
            return @ptrFromInt(target);
        }
    }
    return null;
}

fn relativeAddress(next: usize, displacement: []const u8) ?usize {
    const delta = std.mem.readInt(i32, displacement[0..4], .little);
    const signed = @as(i64, @intCast(next)) + delta;
    if (signed < 0) return null;
    return @intCast(signed);
}

fn classAddress() usize {
    return @atomicLoad(usize, &camera_class, .acquire);
}

fn observeObject(address: usize) void {
    var header: [0x18]u8 = undefined;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address), &header, header.len, null) == .FALSE) return;
    const vtable = std.mem.readInt(usize, header[0..8], .little);
    const flags = std.mem.readInt(u32, header[8..12], .little);
    const class = std.mem.readInt(usize, header[0x10..0x18], .little);
    if (class != classAddress() or vtable < image_base or vtable >= image_base + client_image_size or flags & 0x10 != 0) return;
    @atomicStore(usize, &active_system, address, .release);
}

pub fn hasDitherSystem() bool {
    return @atomicLoad(usize, &set_ignore_address, .acquire) != 0 and @atomicLoad(usize, &active_system, .acquire) != 0;
}

fn enforceDither() void {
    const method_address = @atomicLoad(usize, &set_ignore_address, .acquire);
    if (method_address == 0) return;
    const method: SetIgnoreDither = @ptrFromInt(method_address);
    const address = @atomicLoad(usize, &active_system, .acquire);
    if (address == 0) return;
    var header: [0x18]u8 = undefined;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address), &header, header.len, null) == .FALSE or
        std.mem.readInt(usize, header[0x10..0x18], .little) != classAddress()) return;
    var mask: u32 = 0;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + ignore_mask_offset), &mask, @sizeOf(u32), null) == .FALSE or
        mask & patch_reason != 0) return;
    method(@ptrFromInt(address), true, &patch_reason);
}

// npc fade

const npc_class_name = std.unicode.utf8ToUtf16LeStringLiteral("NPCFlowConfig");
const npc_class_name_bytes = std.mem.sliceAsBytes(npc_class_name[0 .. npc_class_name.len + 1]);
const visible_ratio: f32 = 1.0;

var npc_config_class: usize = 0;
var npc_layout: reflection.NpcFadeConfig = undefined;

pub fn discoverNPCFade() bool {
    if (@atomicLoad(usize, &npc_config_class, .acquire) != 0) return true;
    const image = Image.current() orelse return false;
    const layout = reflection.npcFadeConfig(image) orelse return false;
    const class = findClass(image, npc_class_name_bytes) orelse return false;
    npc_layout = layout;
    image_base = image.base;
    client_image_size = image.size;
    @atomicStore(usize, &npc_config_class, class, .release);
    return true;
}

fn patchNPCConfig(address: usize) bool {
    var header: [0x18]u8 = undefined;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address), &header, header.len, null) == .FALSE) return false;
    const vtable = std.mem.readInt(usize, header[0..8], .little);
    const flags = std.mem.readInt(u32, header[8..12], .little);
    const class = std.mem.readInt(usize, header[0x10..0x18], .little);
    if (class != @atomicLoad(usize, &npc_config_class, .acquire) or
        vtable < image_base or vtable >= image_base + client_image_size or flags & 0x10 != 0) return false;

    var collision: f32 = undefined;
    var camera_hide: f32 = undefined;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + npc_layout.collision), &collision, @sizeOf(f32), null) == .FALSE or
        ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + npc_layout.camera_hide), &camera_hide, @sizeOf(f32), null) == .FALSE) return false;
    if (!std.math.isFinite(collision) or collision < 0 or collision > 1 or
        !std.math.isFinite(camera_hide) or camera_hide < 0 or camera_hide > 1) return false;
    if (collision != visible_ratio and
        WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + npc_layout.collision), &visible_ratio, @sizeOf(f32), null) == .FALSE) return false;
    if (camera_hide != visible_ratio and
        WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + npc_layout.camera_hide), &visible_ratio, @sizeOf(f32), null) == .FALSE) return false;
    return true;
}
