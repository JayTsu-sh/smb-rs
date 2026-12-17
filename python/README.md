# smb-rs Python client

Connect directly to an SMB 2 or SMB 3 share from CPython 3.11+ on Linux x86_64
(glibc). The client uses named NTLM authentication with signing or encryption.

Install with `python -m pip install smb-rs`. This package is built from the
[JayTsu-sh fork](https://github.com/JayTsu-sh/smb-rs) of
[afiffon/smb-rs](https://github.com/afiffon/smb-rs). Set `user` and `password`
to your account credentials before running the example.

```python
from smb_rs import Client

with Client.connect(
    "smb://server/documents", username=user, password=password
) as client:
    with client.open_file("upload.txt", "x") as file:
        file.write_at(0, b"hello")
        file.flush()
        assert file.read_at(0, 100) == b"hello"
    print(client.listdir())
    print(client.stat("upload.txt").size)
```

Use `AsyncClient` with the same methods, adding `await` to operation calls and
using `async with` for both clients and files. Build a wheel with
`maturin build --release` from the repository root.

## asyncio

```python
from smb_rs import AsyncClient


async def upload(user: str, password: str) -> None:
    async with await AsyncClient.connect(
        "smb://server:445/documents",
        username=user,
        password=password,
        domain="WORKGROUP",
    ) as client:
        async with await client.open_file("upload.txt", "x") as file:
            await file.write_at(0, b"hello")
            await file.flush()
```

`Client` can be shared across threads. Share an `AsyncClient` and its files
among tasks on the event loop that created it. Coordinate concurrent writes
to overlapping ranges in the caller.

## Paths and operations

- `connect(url, *, username, password, domain=None, connect_timeout=10,
  operation_timeout=30)` connects to one share. Specify credentials in keyword
  arguments and use `smb://server[:port]/share` for the target.
- File and directory paths are strings with `/` separators, relative to the
  share. Spaces, Unicode, and percent signs in these paths are literal.
- `listdir(path="")` returns the names of direct children. `stat(path)`
  returns a `Stat` with `kind`, `size`, `created`, `accessed`, and
  `modified`. The empty path addresses the share root. Times are UTC
  `datetime` objects or `None` when absent.
- `open_file(path, mode="r")` reads an existing file. Use `"r+"` to open an
  existing file for reading and writing, or `"x"` to create a new file for
  both. `"x"` fails if the name is already in use.
- `read_at(offset, size)` returns up to `size` bytes, continuing across short
  reads until EOF. A read that fails partway raises an exception.
- `write_at(offset, data)` returns `len(data)` after all bytes are acknowledged.
  It accepts `bytes`, `bytearray`, and `memoryview`. Use `flush()` to
  explicitly request that the server flush the file.
- `rename(src, dst, *, replace=False)` renames a file and rejects an existing
  destination by default. `unlink(path)` deletes a file. Directories are
  supported by `listdir` and `stat`.
- `close()` is idempotent. Closing a client drains admitted work, closes
  outstanding file handles, and disconnects the share. Both client and file
  handles support context management.

## Deadlines, errors, and cancellation

Time limits are in seconds. The connection limit includes negotiation, login,
and share connection. The operation limit applies to an entire positioned read
or write, including asyncio executor queue time and all SMB requests.

Catch `SmbError` for SMB failures. Missing files, collisions, permission
failures, directory targets supplied to file operations, and timeouts can also
be caught using the corresponding Python standard exceptions. Exceptions carry
`operation`, `path`, and `ntstatus` when available. Write errors report
`completed_bytes` acknowledged by the server and `outcome_unknown` for
requests whose results could not be established. Check remote state before
retrying an uncertain write.

If the server confirms a rename and the temporary handle then fails to close,
`rename()` raises `SmbCleanupError`. Its `operation_completed` is `True`,
and `cleanup_error` describes the close failure. The destination name has
already been confirmed by the server.

Cancelling an asyncio task releases its wait immediately. Queued work may be
cancelled before it starts. Mutations already admitted to Rust continue to
settle and may change the server. Closing the client waits for admitted work
and reports unresolved outcomes through `SmbCloseError.errors`. If the body
of a context manager raises, a simultaneous SMB close error is attached to
the original exception as `smb_close_error`.

An async client or file stops accepting operations as soon as its close
coroutine starts. Rust checks for closure when an operation enters the
native client. An operation still waiting to enter Rust cannot start SMB
requests on that handle. Close drains admitted operations and keeps any
uncertain results available to the caller.

## Validate an installed wheel

Build with `maturin build --release`, or use
`maturin build --release --zig --compatibility manylinux_2_28` with
`maturin[zig]` installed to target glibc 2.28 or later. Install the generated
wheel in a clean CPython 3.11+ virtual environment.
Maturin enables the native extension feature. Ordinary Rust workspace
checks leave that feature disabled and do not require Python.

Run the suite against a disposable, writable Samba share that requires
signing. Set `SMB_TEST_URL`, `SMB_TEST_USERNAME`, and `SMB_TEST_PASSWORD`
in the test environment, then run:

```bash
python -m unittest discover -s python/tests -v
```

On a Linux machine with Samba installed, the CI fixture also runs locally.
Pass one or more interpreter paths from environments that have installed the
same wheel:

```bash
bash python/tests/run-samba.sh /path/to/venv311/bin/python /path/to/venv312/bin/python
```

Set `SMB_TEST_RUN_RUST_CREDIT_ROLLBACK=1` when running the fixture to also
run the Rust transport regression. It parks already-admitted writes before
any bytes are sent, then verifies reads and writes on the same Samba
connection with eight credits.

Optional environment variables exercise additional acceptance cases.
`SMB_TEST_DOMAIN` supplies the NTLM domain, `SMB_TEST_DIRECTORY` names an
existing empty child directory, `SMB_TEST_GUEST_URL` selects a share on a
server with guest mapping, and `SMB_TEST_ENCRYPTED_URL` selects a writable
share that requires SMB encryption. For the permissions regression, set
`SMB_TEST_LOCAL_SHARE_DIR` to the writable local backing directory of
`SMB_TEST_URL`. The SMB test account must be unable to read a file with mode
`000` and able to rename and remove that file through its parent directory.
Use an ordinary signed, unencrypted share for `SMB_TEST_URL` so the timeout
test can identify WRITE replies while relaying the frames unchanged.
`SMB_TEST_LOW_CREDITS_URL` selects a signed share on a server configured with
`smb2 max credits = 8` for the unsent-write timeout regression.
