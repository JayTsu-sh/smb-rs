# Releases of the JayTsu-sh fork

## 0.14.0

- Publish `smb-rs` and its seven Rust dependencies separately from upstream.
  Rust users keep `use smb::...` and select the package `smb-rs`.
- Upgrade SSPI to 0.24 to resolve RustSec findings. Building the Rust client
  or Python extension from source requires Rust 1.93+. Callers constructing
  SSPI identities directly should use `sspi` 0.24 and `password.into()`.
- Add synchronous and asyncio Python clients (`smb_rs`) for signed and
  encrypted NTLM shares on CPython 3.11+ (Linux x86_64, glibc 2.28+).
- Preserve acknowledged byte counts and uncertain outcomes across deadlines;
  drain admitted work on close.
