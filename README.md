# Vantage

A Silver Palace client patch that extends the lower camera orbit limit to 89.9 degrees, centers the camera at low angles, and disables character dithering.

![Version](https://img.shields.io/badge/version-0.1.0-blue)
![License](https://img.shields.io/badge/license-AGPL--3.0-green)

## Building

Vantage uses Zig 0.17.1.

- [Windows x86_64](https://ziglang.org/download/0.17.1/zig-x86_64-windows-0.17.1.zip)
- [Linux x86_64](https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz)

[Other Zig 0.17.1 downloads](https://zig.dynamibyte.com/#0.17.1)

Build with:

```sh
zig build
```

Place `zig-out/bin/VantageLauncher.exe` and `zig-out/bin/Vantage.dll` beside `SilverPalaceClient-Win64-Shipping.exe`, then run the launcher.
