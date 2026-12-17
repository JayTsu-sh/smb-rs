# Releases of the JayTsu-sh fork

## 0.14.0

- Publish `smb-rs` and its seven Rust dependencies separately from upstream.
  Rust users keep `use smb::...` and select the package `smb-rs`.
- Add synchronous and asyncio Python clients (`smb_rs`) for signed and
  encrypted NTLM shares on CPython 3.11+ (Linux x86_64, glibc 2.28+).
- Preserve acknowledged byte counts and uncertain outcomes across deadlines;
  drain admitted work on close.
