// extend camera pitch, center low angles, and suppress dither

const std = @import("std");
const windows = std.os.windows;

extern "kernel32" fn VirtualQuery(?*const anyopaque, *MemoryRegion, usize) callconv(.winapi) usize;
extern "kernel32" fn GetModuleHandleW(?[*:0]const u16) callconv(.winapi) ?windows.HANDLE;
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
const overlap = 256;
const widened_pitch: f64 = 89.9;

var buffer: [scan_size]u8 align(8) = undefined;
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
                const count = scanChunk(base + offset, buffer[0..read]);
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

fn scanChunk(base: usize, bytes: []const u8) Counts {
    if (bytes.len < 0x88) return .{};
    var patched: Counts = .{};
    var offset: usize = (8 - base % 8) % 8;
    const dither_class = classAddress();
    const npc_class = @atomicLoad(usize, &npc_config_class, .acquire);
    while (offset + 0x88 <= bytes.len) : (offset += 8) {
        const class = std.mem.readInt(usize, bytes[offset..][0..8], .little);
        if (dither_class != 0 and class == dither_class) observeObject(base + offset - 0x10);
        if (npc_class != 0 and class == npc_class and patchNPCConfig(base + offset - 0x10)) patched.npc += 1;
        const minimum = float64(bytes, offset + 0x78);
        const maximum = float64(bytes, offset + 0x80);
        const normal = minimum == -60.0 and (maximum == 35.0 or maximum == widened_pitch);
        const zoom = minimum == -50.0 and (maximum == 20.0 or maximum == widened_pitch);
        if (!normal and !zoom) continue;
        if (!(@abs(float64(bytes, offset + 0x68) + 180.0) <= 0.01 and
            @abs(float64(bytes, offset + 0x70) - 180.0) <= 0.01)) continue;

        const probe = float32(bytes, offset + 0x10);
        const spring = float32(bytes, offset + 0x60);
        const fov = float32(bytes, offset + 0x64);
        if (normal and !(probe >= 1.0 and probe <= 15.0 and spring >= 100.0 and spring <= 400.0 and fov >= 60.0 and fov <= 120.0)) continue;
        if (zoom and !(probe >= 0.08 and probe <= 0.12 and spring >= 140.0 and spring <= 210.0 and fov >= 55.0 and fov <= 70.0)) continue;

        const upper_address = base + offset + 0x80;
        var current: f64 = undefined;
        if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(upper_address), &current, @sizeOf(f64), null) == .FALSE or current != maximum) continue;
        if (maximum != widened_pitch and
            WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(upper_address), &widened_pitch, @sizeOf(f64), null) == .FALSE) continue;
        if (normal) {
            patched.normal += 1;
            const y = float64(bytes, offset + 0x20);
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
    var bytes: [0x88]u8 = undefined;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(slot.address), &bytes, bytes.len, null) == .FALSE) return null;
    if (!(@abs(float64(&bytes, 0x68) + 180.0) <= 0.01 and
        @abs(float64(&bytes, 0x70) - 180.0) <= 0.01) or
        float64(&bytes, 0x78) != -60.0 or float64(&bytes, 0x80) != widened_pitch or
        float32(&bytes, 0x10) != slot.probe or
        float32(&bytes, 0x60) != slot.spring or float32(&bytes, 0x64) != slot.fov) return null;
    const current = float64(&bytes, 0x20);
    if (!(current >= 0 and current <= slot.original)) return null;
    return current;
}

fn writeOffset(slot: OffsetSlot, value: f64) void {
    const current = readOffset(slot) orelse return;
    if (current == value) return;
    _ = WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(slot.address + 0x20), &value, @sizeOf(f64), null);
}

fn float32(bytes: []const u8, offset: usize) f32 {
    return @bitCast(std.mem.readInt(u32, bytes[offset..][0..4], .little));
}

fn float64(bytes: []const u8, offset: usize) f64 {
    return @bitCast(std.mem.readInt(u64, bytes[offset..][0..8], .little));
}

// camera centering

const UpdateCamera = *const fn (*anyopaque, f32) callconv(.winapi) void;
const update_slot_rva = 0xa83c140;
const center_start: f64 = 40.0;
const center_stop: f64 = 35.0;
const scan_start: f64 = 30.0;
const scan_stop: f64 = 25.0;
const transition_duration: f64 = 1.0;

var original_update: UpdateCamera = undefined;
var center_factor: f64 = 0;
var transition_from: f64 = 0;
var transition_target: f64 = 0;
var transition_elapsed: f64 = transition_duration;
var scan_armed = true;

pub fn installCenter() bool {
    const module = GetModuleHandleW(null) orelse return false;
    const base = @intFromPtr(module);
    if (@as(*align(1) const u16, @ptrFromInt(base)).* != 0x5a4d) return false;
    const pe_offset = @as(*align(1) const u32, @ptrFromInt(base + 0x3c)).*;
    if (@as(*align(1) const u32, @ptrFromInt(base + pe_offset)).* != 0x00004550) return false;
    const image_size = @as(*align(1) const u32, @ptrFromInt(base + pe_offset + 0x50)).*;
    if (update_slot_rva + @sizeOf(usize) > image_size) return false;
    const slot = base + update_slot_rva;
    var update: usize = 0;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(slot), &update, @sizeOf(usize), null) == .FALSE or
        update < base or update >= base + image_size) return false;

    var old_protection: u32 = 0;
    if (VirtualProtect(@ptrFromInt(slot), @sizeOf(usize), page_readwrite, &old_protection) == .FALSE) return false;
    original_update = @ptrFromInt(update);
    @atomicStore(usize, @as(*usize, @ptrFromInt(slot)), @intFromPtr(&updateCamera), .release);
    var ignored: u32 = 0;
    _ = VirtualProtect(@ptrFromInt(slot), @sizeOf(usize), old_protection, &ignored);
    return true;
}

fn updateCamera(manager: *anyopaque, delta: f32) callconv(.winapi) void {
    const address = @intFromPtr(manager);
    const position: *align(1) const [3]f64 = @ptrFromInt(address + 0x330);
    const pitch: *align(1) const f64 = @ptrFromInt(address + 0x348);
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

const class_global_rva = 0xc8baec8;
const ignore_mask_offset = 0x6d0;
const patch_reason: u32 = 0x80;

var image_base: usize = 0;
var client_image_size: usize = 0;
var camera_class: usize = 0;
var active_system: usize = 0;

pub fn discoverDither() bool {
    if (@atomicLoad(usize, &camera_class, .acquire) != 0) return true;
    const resolved = classAtRva(class_global_rva) orelse return false;
    image_base = resolved.base;
    client_image_size = resolved.size;
    @atomicStore(usize, &camera_class, resolved.address, .release);
    return true;
}

const ClientClass = struct { base: usize, size: usize, address: usize };

fn classAtRva(rva: usize) ?ClientClass {
    const module = GetModuleHandleW(null) orelse return null;
    const base = @intFromPtr(module);
    if (@as(*align(1) const u16, @ptrFromInt(base)).* != 0x5a4d) return null;
    const pe_offset = @as(*align(1) const u32, @ptrFromInt(base + 0x3c)).*;
    if (@as(*align(1) const u32, @ptrFromInt(base + pe_offset)).* != 0x00004550) return null;
    const size = @as(*align(1) const u32, @ptrFromInt(base + pe_offset + 0x50)).*;
    if (rva + @sizeOf(usize) > size) return null;
    var class: usize = 0;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(base + rva), &class, @sizeOf(usize), null) == .FALSE or class == 0) return null;
    return .{ .base = base, .size = size, .address = class };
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
    return @atomicLoad(usize, &active_system, .acquire) != 0;
}

fn enforceDither() void {
    const address = @atomicLoad(usize, &active_system, .acquire);
    if (address == 0) return;
    var header: [0x18]u8 = undefined;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address), &header, header.len, null) == .FALSE or
        std.mem.readInt(usize, header[0x10..0x18], .little) != classAddress()) return;
    var mask: u32 = 0;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + ignore_mask_offset), &mask, @sizeOf(u32), null) == .FALSE) return;
    if (mask & patch_reason != 0) return;
    mask |= patch_reason;
    _ = WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + ignore_mask_offset), &mask, @sizeOf(u32), null);
}

// npc fade

const npc_class_global_rva = 0xc8ad450;
const collision_fade_offset = 0x1dc;
const camera_hide_fade_offset = 0x1f4;
const visible_ratio: f32 = 1.0;

var npc_config_class: usize = 0;

pub fn discoverNPCFade() bool {
    if (@atomicLoad(usize, &npc_config_class, .acquire) != 0) return true;
    const resolved = classAtRva(npc_class_global_rva) orelse return false;
    image_base = resolved.base;
    client_image_size = resolved.size;
    @atomicStore(usize, &npc_config_class, resolved.address, .release);
    return true;
}

fn patchNPCConfig(address: usize) bool {
    var bytes: [camera_hide_fade_offset + @sizeOf(f32)]u8 = undefined;
    if (ReadProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address), &bytes, bytes.len, null) == .FALSE) return false;
    const vtable = std.mem.readInt(usize, bytes[0..8], .little);
    const flags = std.mem.readInt(u32, bytes[8..12], .little);
    const class = std.mem.readInt(usize, bytes[0x10..0x18], .little);
    if (class != @atomicLoad(usize, &npc_config_class, .acquire) or
        vtable < image_base or vtable >= image_base + client_image_size or flags & 0x10 != 0) return false;

    const collision = float32(&bytes, collision_fade_offset);
    const camera_hide = float32(&bytes, camera_hide_fade_offset);
    if (!std.math.isFinite(collision) or collision < 0 or collision > 1 or
        !std.math.isFinite(camera_hide) or camera_hide < 0 or camera_hide > 1) return false;
    if (collision != visible_ratio and
        WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + collision_fade_offset), &visible_ratio, @sizeOf(f32), null) == .FALSE) return false;
    if (camera_hide != visible_ratio and
        WriteProcessMemory(windows.GetCurrentProcess(), @ptrFromInt(address + camera_hide_fade_offset), &visible_ratio, @sizeOf(f32), null) == .FALSE) return false;
    return true;
}
