# smb-rs: The SMB2 Client in Rust

[![Build](https://github.com/JayTsu-sh/smb-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/JayTsu-sh/smb-rs/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/smb-rs)](https://crates.io/crates/smb-rs)
[![PyPI](https://img.shields.io/pypi/v/smb-rs)](https://pypi.org/project/smb-rs/)

This is the MIT-licensed [JayTsu-sh fork](https://github.com/JayTsu-sh/smb-rs)
of [afiffon/smb-rs](https://github.com/afiffon/smb-rs). Its Rust package is
`smb-rs`, distinct from the upstream `smb` package. The library import remains `smb`.

This project is the first rust implementation of
[SMB2 & 3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5606ad47-5ee0-437a-817e-70c366052962) client --
the protocol that powers Windows file sharing and remote services.
The project is designed as a Rust library crate with an asynchronous domain interface.

Unlike bindings to libsmb2, Samba, or Windows' SMB libraries, the SMB protocol
implementation lives in Rust. The AES-CMAC signer uses a pure-Rust four-lane
RustCrypto backend and does not depend on OpenSSL or AES-NI.

## Getting started

Run `cargo add smb-rs` in an asynchronous Rust application and use the public
`Client -> Session -> Share -> File / Directory / Pipe` object hierarchy.

## Features

- ✅ All SMB 2.X & 3.X dialects support.
- ✅ Wire message parsing is fully safe, using the `binrw` crate.
- ✅ Async (`tokio`), Multi-threaded, or Single-threaded client.
- ✅ Compression & Encryption support.
- ✅ Transport using SMB over TCP (445) and NetBIOS (139).
- ✅ NTLM & Kerberos authentication (using the [`sspi`](https://crates.io/crates/sspi) crate).
- ✅ Cross-platform (Windows, Linux, MacOS).

You are welcome to see the project's roadmap in the [GitHub Project](https://github.com/users/afiffon/projects/2).

## Using the crate

Check out the `Client` struct, exported from the `smb` crate, to initiate a connection to an SMB server:

```rust,no_run
use smb::{Client, Credentials, FileOpenOptions, SharePath, ShareTarget};

#[tokio::main]
async fn main() -> smb::Result<()> {
    let client = Client::new();
    let target = ShareTarget::new("server", "share")?;
    let share = client
        .connect_share(&target, Credentials::ntlm("username", "password"))
        .await?;
    let file = share
        .open_file(&SharePath::new("file.txt")?, FileOpenOptions::open_existing())
        .await?;
    let data = file.read_at(0, 4096).await?;
    println!("read {} bytes", data.len());
    file.close().await?;
    share.close().await?;
    client.close().await.map(|_| ())
}
```

See [docs.rs](https://docs.rs/smb-rs/latest/smb/) for the Rust API.

## Python

Install with `python -m pip install smb-rs` and import `smb_rs`.
The [Python client guide](python/README.md) covers wheel builds and the
synchronous and asyncio APIs for NTLM-authenticated shares.

## Development

Maintainers: see the [release guide](docs/releasing.md) for validation and publishing.

To set up a development environment, you may use any supported rust version.

- It is highly recommended to use rust nightly, and install pre-commit hooks (using `pip install pre-commit && pre-commit install`)
- Before committing your changes, run `cargo fmt` to format the code, and `cargo clippy` to check for linting issues.
- Run crate tests once you are ready to commit. Read tests' README.md before proceeding!

Use `Error::network_failure()` to distinguish `ConnectionLost`, `TimedOut`, and
`SessionInvalidated` without parsing diagnostic text. Timeouts do not prove the
peer disconnected; malformed protocol and permission failures return `None`.

`NetworkOutcomeUnknown` preserves a network cause together with uncertain operation
effects. Inspect `outcome_unknown()` before deciding whether a write can be retried.

Network classification also applies to requests rejected after a generation has
closed: the recorded shutdown cause distinguishes transport loss from timeout.
Explicit close, dropped handles, malformed frames, and internal task failures do
not manufacture network evidence. A sent request without a definitive response
still has an unknown effect; check `outcome_unknown()` before retrying mutations.
