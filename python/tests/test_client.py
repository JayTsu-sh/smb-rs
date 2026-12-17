"""Run against a wheel installed in a clean environment and an SMB test share."""

import asyncio
import os
import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, asynccontextmanager
from datetime import UTC
from pathlib import Path
from threading import Event
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from smb_rs import AsyncClient, Client, SmbCloseError, SmbError
from smb_rs import _client as client_module
from smb_rs._native import NativeError

URL = os.environ.get("SMB_TEST_URL")
USERNAME = os.environ.get("SMB_TEST_USERNAME")
PASSWORD = os.environ.get("SMB_TEST_PASSWORD")
GUEST_URL = os.environ.get("SMB_TEST_GUEST_URL")
ENCRYPTED_URL = os.environ.get("SMB_TEST_ENCRYPTED_URL")
LOW_CREDITS_URL = os.environ.get("SMB_TEST_LOW_CREDITS_URL")
DOMAIN = os.environ.get("SMB_TEST_DOMAIN")
DIRECTORY = os.environ.get("SMB_TEST_DIRECTORY")
LOCAL_SHARE_DIR = os.environ.get("SMB_TEST_LOCAL_SHARE_DIR")


def connect(url=URL, **kwargs):
    return Client.connect(url, username=USERNAME, password=PASSWORD, **kwargs)


def unique_path():
    return f"python-{uuid4()} % 年报.txt"


class OwnedPaths:
    def __init__(self):
        self.paths = set()

    def opened(self, path, file):
        self.paths.add(path)
        return file

    def renamed(self, src, dst):
        self.paths.remove(src)
        self.paths.add(dst)

    def remove(self, client):
        for path in tuple(self.paths):
            try:
                client.unlink(path)
            except FileNotFoundError:
                pass
            self.paths.remove(path)

    async def remove_async(self, client):
        for path in tuple(self.paths):
            try:
                await client.unlink(path)
            except FileNotFoundError:
                pass
            self.paths.remove(path)


def smb_frames(traffic, direction, command, *, success=False):
    return (
        data
        for kind, data in traffic
        if kind == direction
        and data[:4] == b"\xfeSMB"
        and int.from_bytes(data[12:14], "little") == command
        and (not success or data[8:12] == bytes(4))
    )


async def wait_for_successful_close(traffic, file_id):
    while True:
        close_ids = {
            data[24:32]
            for data in smb_frames(traffic, "request", 6)
            if data[72:88] == file_id
        }
        if any(
            data[24:32] in close_ids
            for data in smb_frames(traffic, "response", 6, success=True)
        ):
            return
        await asyncio.sleep(0.01)


def exclusive_create_requests(traffic, candidates):
    requests = {}
    for request in smb_frames(traffic, "request", 5):
        if request[100:104] != (2).to_bytes(4, "little"):
            continue
        start = int.from_bytes(request[108:110], "little")
        length = int.from_bytes(request[110:112], "little")
        name = request[start : start + length].decode("utf-16-le")
        if name in candidates:
            requests[request[24:32]] = name
    return requests


@asynccontextmanager
async def delay_reply(
    url,
    *,
    command=9,
    hold=2,
    traffic=None,
    accepted=None,
    additional_holds=None,
    pause_response=None,
):
    """Forward Samba traffic intact, withholding selected successful replies."""
    upstream = urlsplit(url)
    counts = []
    withheld = asyncio.Event()
    release = asyncio.Event()
    holds = {hold: (withheld, release), **(additional_holds or {})}
    connections = set()

    async def relay(reader, writer):
        while True:
            header = await reader.readexactly(4)
            data = await reader.readexactly(int.from_bytes(header, "big"))
            if traffic is not None:
                traffic.append(("request", data))
            writer.writelines((header, data))
            await writer.drain()

    async def replies(reader, writer):
        while True:
            header = await reader.readexactly(4)
            data = await reader.readexactly(int.from_bytes(header, "big"))
            if traffic is not None:
                traffic.append(("response", data))
            if pause_response is not None:
                await pause_response(data)
            # SMB2 Command 9 is WRITE. Its Count follows the four-byte
            # prefix of WriteResponse after the 64-byte SMB header.
            if (
                len(data) >= 64
                and data[:4] == b"\xfeSMB"
                and data[8:12] == bytes(4)
                and int.from_bytes(data[12:14], "little") == command
            ):
                counts.append(
                    int.from_bytes(data[68:72], "little") if command == 9 else 0
                )
                if len(counts) in holds:
                    reply_held, reply_release = holds[len(counts)]
                    reply_held.set()
                    await reply_release.wait()
            writer.writelines((header, data))
            await writer.drain()

    async def accept(reader, writer):
        task = asyncio.current_task()
        connections.add(task)
        if accepted is not None:
            accepted.append(task)
        try:
            server_reader, server_writer = await asyncio.open_connection(
                upstream.hostname, upstream.port or 445
            )
            try:
                pumps = (
                    asyncio.create_task(relay(reader, server_writer)),
                    asyncio.create_task(replies(server_reader, writer)),
                )
                try:
                    await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for pump in pumps:
                        pump.cancel()
                    await asyncio.gather(*pumps, return_exceptions=True)
            finally:
                server_writer.close()
                await server_writer.wait_closed()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            finally:
                connections.remove(task)

    server = await asyncio.start_server(accept, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        async with server:
            yield f"smb://127.0.0.1:{port}{upstream.path}", counts, withheld, release
    finally:
        for _, reply_release in holds.values():
            reply_release.set()
        tasks = tuple(connections)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@unittest.skipUnless(URL and USERNAME and PASSWORD, "requires a Samba share")
class SambaTests(unittest.TestCase):
    def test_open_files_do_not_hold_background_cleanup_slots(self):
        owned = OwnedPaths()
        path = unique_path()
        with connect() as client:
            try:
                with owned.opened(path, client.open_file(path, "x")):
                    pass
                with ExitStack() as files:
                    for _ in range(65):
                        files.enter_context(client.open_file(path))
                    self.assertEqual(client.stat(path).size, 0)
            finally:
                owned.remove(client)

    def test_sync_file_operations(self):
        owned = OwnedPaths()
        src, dst, child = unique_path(), unique_path(), unique_path()
        payload = b"0123456789abcdef" * 600_000
        with connect() as client:
            try:
                self.assertEqual(client.stat("").kind, "directory")
                with owned.opened(src, client.open_file(src, "x")) as file:
                    self.assertEqual(file.write_at(0, payload), len(payload))
                    file.flush()
                    self.assertEqual(file.read_at(0, len(payload) + 8192), payload)
                    self.assertEqual(file.read_at(len(payload), 1), b"")
                    self.assertEqual(file.read_at(len(payload) + 20, 1), b"")
                self.assertIn(src, client.listdir())
                metadata = client.stat(src)
                self.assertEqual((metadata.kind, metadata.size), ("file", len(payload)))
                self.assertIs(metadata.modified.tzinfo, UTC)
                with self.assertRaises(FileExistsError) as collision:
                    client.open_file(src, "x")
                self.assertIsInstance(collision.exception, SmbError)
                self.assertEqual(collision.exception.ntstatus, 0xC0000035)
                self.assertEqual(collision.exception.path, src)
                with client.open_file(src, "r") as file:
                    with self.assertRaises(PermissionError) as read_only:
                        file.write_at(0, b"x")
                    self.assertEqual(read_only.exception.completed_bytes, 0)
                with client.open_file(src, "r+") as file:
                    with ThreadPoolExecutor(2) as workers:
                        a = workers.submit(file.write_at, 0, b"abcd")
                        b = workers.submit(file.write_at, 8, b"efgh")
                        self.assertEqual((a.result(), b.result()), (4, 4))
                    self.assertEqual(file.read_at(0, 12), b"abcd4567efgh")
                with owned.opened(dst, client.open_file(dst, "x")):
                    pass
                with self.assertRaises(FileExistsError):
                    client.rename(src, dst)
                client.rename(src, child)
                owned.renamed(src, child)
                client.rename(child, dst, replace=True)
                owned.renamed(child, dst)
                self.assertNotIn(child, client.listdir())
                self.assertEqual(client.stat(dst).size, len(payload))
                client.unlink(dst)
                owned.paths.discard(dst)
                with self.assertRaises(FileNotFoundError):
                    client.stat(dst)
            finally:
                owned.remove(client)

    def test_exclusive_create_collision_does_not_transfer_cleanup_ownership(self):
        path = unique_path()
        fixture = OwnedPaths()
        attempted = OwnedPaths()
        with connect() as client:
            try:
                with fixture.opened(path, client.open_file(path, "x")) as file:
                    file.write_at(0, b"original")
                try:
                    with self.assertRaises(FileExistsError):
                        attempted.opened(path, client.open_file(path, "x"))
                finally:
                    attempted.remove(client)
                with client.open_file(path) as file:
                    self.assertEqual(file.read_at(0, 8), b"original")
            finally:
                fixture.remove(client)

    def test_client_closes_descendants(self):
        owned = OwnedPaths()
        path = unique_path()
        with connect() as cleanup, connect() as client:
            try:
                file = owned.opened(path, client.open_file(path, "x"))
                client.close()
                client.close()
                file.close()
                with self.assertRaises(SmbError):
                    file.read_at(0, 1)
                with self.assertRaises(SmbError):
                    client.listdir()
            finally:
                owned.remove(cleanup)

    def test_invalid_paths_and_modes(self):
        with connect() as client:
            for path in ("../outside", "/rooted", "a//b", "a\\b", "a/../b", "a\0b"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    client.stat(path)
            with self.assertRaises(ValueError):
                client.open_file("whatever", "w")
            with self.assertRaises(ValueError):
                client.unlink("")

    @unittest.skipUnless(DIRECTORY, "requires a directory inside the share")
    def test_directories_can_only_be_listed_and_statted(self):
        with connect() as client:
            self.assertIn(DIRECTORY, client.listdir())
            self.assertEqual(client.stat(DIRECTORY).kind, "directory")
            self.assertEqual(client.listdir(DIRECTORY), [])
            with self.assertRaises(IsADirectoryError):
                client.unlink(DIRECTORY)
            with self.assertRaises(IsADirectoryError):
                client.rename(DIRECTORY, unique_path())
            self.assertEqual(client.stat(DIRECTORY).kind, "directory")

    @unittest.skipUnless(
        LOCAL_SHARE_DIR, "requires the local backing directory of Samba"
    )
    def test_rename_and_unlink_without_file_read_access(self):
        source = Path(LOCAL_SHARE_DIR) / unique_path()
        destination = source.with_name(unique_path())
        owned = set()
        try:
            with source.open("xb") as file:
                owned.add(source)
                file.write(b"not readable by the SMB account")
            source.chmod(0)
            with connect() as client:
                with self.assertRaises(PermissionError):
                    client.open_file(source.name)
                client.rename(source.name, destination.name)
                owned.remove(source)
                owned.add(destination)
                self.assertFalse(source.exists())
                self.assertTrue(destination.exists())
                client.unlink(destination.name)
                owned.remove(destination)
                self.assertFalse(destination.exists())
        finally:
            for path in owned:
                path.unlink(missing_ok=True)

    @unittest.skipUnless(DOMAIN, "requires a test NTLM domain")
    def test_domain(self):
        with connect(domain=DOMAIN) as client:
            self.assertIsInstance(client.listdir(), list)

    def test_bad_password(self):
        with self.assertRaises(PermissionError) as error:
            Client.connect(URL, username=USERNAME, password="not-the-test-password")
        self.assertEqual(error.exception.operation, "connect")
        self.assertIsNotNone(error.exception.ntstatus)

    @unittest.skipUnless(GUEST_URL, "requires a share with guest mapping")
    def test_guest_downgrade_is_rejected(self):
        with self.assertRaises(SmbError):
            Client.connect(
                GUEST_URL, username="absent-" + uuid4().hex, password="unused"
            )

    @unittest.skipUnless(ENCRYPTED_URL, "requires an encryption-only share")
    def test_encrypted_share(self):
        owned = OwnedPaths()
        path = unique_path()
        with connect(ENCRYPTED_URL) as client:
            try:
                with owned.opened(path, client.open_file(path, "x")) as file:
                    self.assertEqual(file.write_at(0, b"encrypted"), 9)
                    self.assertEqual(file.read_at(0, 20), b"encrypted")
            finally:
                owned.remove(client)


@unittest.skipUnless(URL and USERNAME and PASSWORD, "requires a Samba share")
class AsyncSambaTests(unittest.IsolatedAsyncioTestCase):
    async def test_expired_write_paused_before_native_entry_is_not_sent(self):
        owned = OwnedPaths()
        path = unique_path()
        paused, release = Event(), Event()
        native_call = client_module._native_call

        def pause_write(operation, name, call, *args):
            if operation == "write_at" and name == path:
                paused.set()
                if not release.wait(5):
                    raise RuntimeError("test did not release the write")
            return native_call(operation, name, call, *args)

        with (
            connect() as observer,
            patch.object(client_module, "_native_call", pause_write),
        ):
            try:
                async with (
                    await AsyncClient.connect(
                        URL, username=USERNAME, password=PASSWORD, operation_timeout=0.2
                    ) as client,
                    owned.opened(path, await client.open_file(path, "x")) as file,
                ):
                    write = asyncio.create_task(file.write_at(0, b"too late"))
                    try:
                        self.assertTrue(await asyncio.to_thread(paused.wait, 2))
                        await asyncio.sleep(0.25)
                    finally:
                        release.set()
                    with self.assertRaises(TimeoutError) as expired:
                        await write
                    self.assertEqual(expired.exception.completed_bytes, 0)
                    self.assertFalse(expired.exception.outcome_unknown)
                self.assertEqual(observer.stat(path).size, 0)
            finally:
                release.set()
                owned.remove(observer)

    @unittest.skipUnless(
        LOW_CREDITS_URL, "requires a Samba server restricted to 8 credits"
    )
    async def test_large_positioned_io_splits_to_fit_the_server_credit_limit(self):
        owned = OwnedPaths()
        path = unique_path()
        payload = bytes(range(256)) * 8192
        with connect(LOW_CREDITS_URL) as observer:
            try:
                async with (
                    await AsyncClient.connect(
                        LOW_CREDITS_URL,
                        username=USERNAME,
                        password=PASSWORD,
                        operation_timeout=1,
                    ) as client,
                    owned.opened(path, await client.open_file(path, "x")) as file,
                ):
                    self.assertEqual(await file.write_at(17, payload), len(payload))
                    self.assertEqual(await file.read_at(17, len(payload)), payload)
                    self.assertEqual((await client.stat(path)).size, 17 + len(payload))
            finally:
                owned.remove(observer)

    async def test_late_create_closes_its_file_id_on_the_same_connection(self):
        owned = OwnedPaths()
        path = unique_path()
        traffic = []
        accepted = []
        with connect() as observer:
            try:
                async with delay_reply(
                    URL, command=5, hold=1, traffic=traffic, accepted=accepted
                ) as (
                    url,
                    _,
                    withheld,
                    release,
                ):
                    client = await AsyncClient.connect(
                        url, username=USERNAME, password=PASSWORD, operation_timeout=0.4
                    )
                    try:
                        operation = asyncio.create_task(client.open_file(path, "x"))
                        await asyncio.wait_for(withheld.wait(), 3)
                        owned.paths.add(path)
                        with self.assertRaises(TimeoutError) as timeout:
                            await asyncio.wait_for(operation, 3)
                        self.assertTrue(timeout.exception.outcome_unknown)
                        create_reply = next(
                            smb_frames(traffic, "response", 5, success=True)
                        )
                        file_id = create_reply[128:144]
                        self.assertEqual(len(file_id), 16)
                        release.set()
                        await asyncio.wait_for(
                            wait_for_successful_close(traffic, file_id), 2
                        )
                        self.assertIn(path, await client.listdir())
                        self.assertEqual(len(accepted), 1)
                        self.assertEqual(observer.stat(path).size, 0)
                    finally:
                        release.set()
                        try:
                            await client.close()
                        except SmbCloseError:
                            pass
            finally:
                owned.remove(observer)

    @unittest.skipUnless(LOW_CREDITS_URL, "requires an eight-credit Samba share")
    async def test_expired_creates_waiting_for_credits_never_reach_the_wire(self):
        names = {unique_path() for _ in range(15)}
        owned = OwnedPaths()
        traffic = []
        # Give every CREATE a worker so they can contend for SMB credits.
        with (
            ThreadPoolExecutor(max_workers=len(names)) as executor,
            patch.object(client_module, "_EXECUTOR", executor),
            connect(LOW_CREDITS_URL) as observer,
        ):
            try:
                async with delay_reply(
                    LOW_CREDITS_URL, command=5, hold=1, traffic=traffic
                ) as (
                    url,
                    _,
                    held,
                    release,
                ):
                    client = await AsyncClient.connect(
                        url,
                        username=USERNAME,
                        password=PASSWORD,
                        operation_timeout=0.5,
                    )
                    try:
                        tasks = [
                            asyncio.create_task(client.open_file(name, "x"))
                            for name in names
                        ]
                        await asyncio.wait_for(held.wait(), 3)
                        results = await asyncio.wait_for(
                            asyncio.gather(*tasks, return_exceptions=True),
                            3,
                        )
                        self.assertTrue(
                            all(isinstance(result, TimeoutError) for result in results)
                        )
                        sent = set(exclusive_create_requests(traffic, names).values())
                        self.assertEqual(len(sent), 8)
                        release.set()
                        # A successful operation on the same connection proves
                        # that held replies have reached the owner and restored credits.
                        await client.listdir()
                        self.assertEqual(
                            set(exclusive_create_requests(traffic, names).values()),
                            sent,
                        )
                        self.assertEqual(set(observer.listdir()) & names, sent)
                        self.assertEqual(
                            sum(error.outcome_unknown for error in results), 8
                        )
                    finally:
                        release.set()
                        try:
                            await client.close()
                        except SmbCloseError:
                            pass
                        requests = exclusive_create_requests(traffic, names)
                        for reply in smb_frames(traffic, "response", 5, success=True):
                            if reply[24:32] in requests:
                                owned.paths.add(requests[reply[24:32]])
            finally:
                owned.remove(observer)

    @unittest.skipUnless(LOW_CREDITS_URL, "requires an eight-credit Samba share")
    async def test_temporary_handles_close_after_credit_starvation(self):
        operations = (
            ("stat", 16, 0),
            ("listdir", 14, 0x80000006),  # STATUS_NO_MORE_FILES
            ("rename", 17, 0),
            ("rename_replace", 17, 0),
            ("unlink", 17, 0),
        )
        for operation, command, status in operations:
            with self.subTest(operation=operation):
                await self._check_temporary_close(operation, command, status)

    @unittest.skipUnless(LOW_CREDITS_URL, "requires an eight-credit Samba share")
    async def test_unsettled_temporary_close_retires_connection(self):
        for operation, command, status in (
            ("stat", 16, 0),
            ("listdir", 14, 0x80000006),  # STATUS_NO_MORE_FILES
            ("unlink", 17, 0),
        ):
            with self.subTest(operation=operation):
                await self._check_temporary_close(
                    operation, command, status, expect_disconnect=True
                )

    @unittest.skipUnless(LOW_CREDITS_URL, "requires an eight-credit Samba share")
    async def test_unsettled_file_close_retires_connection(self):
        await self._check_temporary_close("file_close", 7, 0, expect_disconnect=True)

    async def _check_temporary_close(
        self, operation, command, status, *, expect_disconnect=False
    ):
        owned = OwnedPaths()
        src, dst, other = unique_path(), unique_path(), unique_path()
        traffic, accepted = [], []
        business_held, release_business = asyncio.Event(), asyncio.Event()

        async def pause_response(data):
            if (
                data[:4] == b"\xfeSMB"
                and int.from_bytes(data[12:14], "little") == command
                and int.from_bytes(data[8:12], "little") == status
                and not business_held.is_set()
            ):
                business_held.set()
                await release_business.wait()

        async def wait_for_creates(count):
            while sum(1 for _ in smb_frames(traffic, "request", 5)) < count:
                await asyncio.sleep(0.005)

        async def open_readonly(client):
            async with await client.open_file(other, "r"):
                pass

        with (
            ThreadPoolExecutor(max_workers=9) as executor,
            patch.object(client_module, "_EXECUTOR", executor),
            connect(LOW_CREDITS_URL) as observer,
        ):
            try:
                for path in (
                    src,
                    other,
                    *((dst,) if operation == "rename_replace" else ()),
                ):
                    with owned.opened(path, observer.open_file(path, "x")):
                        pass
                async with delay_reply(
                    LOW_CREDITS_URL,
                    command=5,
                    hold=2,
                    traffic=traffic,
                    accepted=accepted,
                    pause_response=pause_response,
                ) as (url, _, opens_held, release_opens):
                    client = await AsyncClient.connect(
                        url, username=USERNAME, password=PASSWORD, operation_timeout=1
                    )
                    file = None
                    if operation == "file_close":
                        file = await client.open_file(src, "r+")
                        call = file.flush()
                    elif operation in ("rename", "rename_replace"):
                        call = client.rename(
                            src, dst, replace=operation == "rename_replace"
                        )
                    elif operation == "listdir":
                        call = client.listdir()
                    else:
                        call = getattr(client, operation)(src)
                    target = asyncio.create_task(call)
                    opens = []
                    try:
                        await asyncio.wait_for(business_held.wait(), 3)
                        # The blockers must keep their credit reservations beyond the target timeout.
                        client._client._timeout = 20 if expect_disconnect else 4
                        file_id = next(
                            smb_frames(traffic, "response", 5, success=True)
                        )[128:144]
                        self.assertEqual(len(file_id), 16)
                        if operation == "rename":
                            # SET_INFO has already succeeded on the server.
                            owned.renamed(src, dst)
                        opens = [
                            asyncio.create_task(open_readonly(client)) for _ in range(8)
                        ]
                        await asyncio.wait_for(wait_for_creates(8), 3)
                        release_business.set()
                        await asyncio.wait_for(opens_held.wait(), 3)
                        await asyncio.wait_for(wait_for_creates(9), 3)
                        if file is not None:
                            await asyncio.wait_for(target, 3)
                            client._client._timeout = 1
                            target = asyncio.create_task(file.close())
                        with self.assertRaises(SmbError) as expired:
                            await asyncio.wait_for(target, 3)
                        if operation in ("rename", "rename_replace"):
                            self.assertTrue(expired.exception.operation_completed)
                        if operation == "unlink":
                            self.assertTrue(expired.exception.outcome_unknown)

                        def temporary_close_sent():
                            return any(
                                data[72:88] == file_id
                                for data in smb_frames(traffic, "request", 6)
                            )

                        self.assertFalse(temporary_close_sent())
                        if expect_disconnect:
                            # Keep Credits withheld past the runtime's 10-second
                            # CLOSE deadline, even after the caller has timed out.
                            retired, _ = await asyncio.wait(accepted, timeout=12)
                            self.assertTrue(
                                retired,
                                "cleanup expired with the connection still open",
                            )
                            self.assertFalse(temporary_close_sent())
                            return
                        release_opens.set()
                        await asyncio.gather(*opens, return_exceptions=True)
                        await asyncio.wait_for(
                            wait_for_successful_close(traffic, file_id), 2
                        )
                        self.assertIn(other, await client.listdir())
                        self.assertEqual(len(accepted), 1)
                        if operation == "unlink":
                            self.assertNotIn(src, observer.listdir())
                        if operation in ("rename", "rename_replace"):
                            self.assertNotIn(src, observer.listdir())
                            self.assertIn(dst, observer.listdir())
                    finally:
                        release_business.set()
                        release_opens.set()
                        await asyncio.gather(target, *opens, return_exceptions=True)
                        try:
                            await client.close()
                        except SmbCloseError:
                            if operation != "unlink" and not expect_disconnect:
                                raise
            finally:
                owned.remove(observer)

    @unittest.skipUnless(LOW_CREDITS_URL, "requires an eight-credit Samba share")
    async def test_expired_rename_and_unlink_waiting_for_credits_never_send_set_info(
        self,
    ):
        concurrent_opens = 8
        for mutation in ("rename", "unlink"):
            with self.subTest(mutation=mutation):
                src, dst, other = unique_path(), unique_path(), unique_path()
                owned = OwnedPaths()
                traffic = []
                more_held, release_more = asyncio.Event(), asyncio.Event()
                # The mutation holds one worker while the opens consume credits.
                with (
                    ThreadPoolExecutor(max_workers=concurrent_opens + 1) as executor,
                    patch.object(client_module, "_EXECUTOR", executor),
                    connect(LOW_CREDITS_URL) as observer,
                ):
                    try:
                        for path in (src, other):
                            with owned.opened(path, observer.open_file(path, "x")):
                                pass
                        async with delay_reply(
                            LOW_CREDITS_URL,
                            command=5,
                            hold=1,
                            traffic=traffic,
                            additional_holds={2: (more_held, release_more)},
                        ) as (url, _, held, release):
                            client = await AsyncClient.connect(
                                url,
                                username=USERNAME,
                                password=PASSWORD,
                                operation_timeout=0.75,
                            )
                            opens = []

                            async def wait_for_creates(traffic, count):
                                while (
                                    sum(1 for _ in smb_frames(traffic, "request", 5))
                                    < count
                                ):
                                    await asyncio.sleep(0.005)

                            async def open_readonly(client, path):
                                async with await client.open_file(path, "r"):
                                    pass

                            change = asyncio.create_task(
                                client.rename(src, dst)
                                if mutation == "rename"
                                else client.unlink(src)
                            )
                            try:
                                await asyncio.wait_for(held.wait(), 3)
                                opens = [
                                    asyncio.create_task(open_readonly(client, other))
                                    for _ in range(concurrent_opens)
                                ]
                                await asyncio.wait_for(wait_for_creates(traffic, 8), 3)
                                release.set()
                                await asyncio.wait_for(more_held.wait(), 3)
                                await asyncio.wait_for(wait_for_creates(traffic, 9), 3)
                                with self.assertRaises(TimeoutError) as expired:
                                    await asyncio.wait_for(change, 3)
                                self.assertFalse(
                                    list(smb_frames(traffic, "request", 17))
                                )
                                release_more.set()
                                await asyncio.gather(*opens, return_exceptions=True)
                                await client.listdir()
                                self.assertFalse(
                                    list(smb_frames(traffic, "request", 17))
                                )
                                self.assertEqual(observer.stat(src).size, 0)
                                self.assertNotIn(dst, observer.listdir())
                                self.assertFalse(expired.exception.outcome_unknown)
                            finally:
                                release.set()
                                release_more.set()
                                await asyncio.gather(
                                    change, *opens, return_exceptions=True
                                )
                                try:
                                    await client.close()
                                except SmbCloseError:
                                    pass
                                # A successful SET_INFO on this relay can only have
                                # renamed our exclusively created source to this name.
                                if mutation == "rename" and any(
                                    smb_frames(traffic, "response", 17, success=True)
                                ):
                                    owned.paths.add(dst)
                    finally:
                        owned.remove(observer)

    @unittest.skipUnless(LOW_CREDITS_URL, "requires an eight-credit Samba share")
    async def test_expired_flush_waiting_for_credits_never_reaches_the_wire(self):
        path = unique_path()
        owned = OwnedPaths()
        traffic = []
        with (
            ThreadPoolExecutor(max_workers=9) as executor,
            patch.object(client_module, "_EXECUTOR", executor),
            connect(LOW_CREDITS_URL) as observer,
        ):
            try:
                with owned.opened(path, observer.open_file(path, "x")):
                    pass
                async with delay_reply(
                    LOW_CREDITS_URL, command=5, hold=2, traffic=traffic
                ) as (url, _, held, release):
                    client = await AsyncClient.connect(
                        url,
                        username=USERNAME,
                        password=PASSWORD,
                        operation_timeout=0.55,
                    )
                    opens = []
                    try:
                        writable = await client.open_file(path, "r+")

                        async def open_readonly():
                            async with await client.open_file(path, "r"):
                                pass

                        async def wait_for_credits_to_be_spent():
                            while sum(1 for _ in smb_frames(traffic, "request", 5)) < 9:
                                await asyncio.sleep(0.005)

                        opens = [asyncio.create_task(open_readonly()) for _ in range(8)]
                        await asyncio.wait_for(held.wait(), 3)
                        await asyncio.wait_for(wait_for_credits_to_be_spent(), 3)
                        with self.assertRaises(TimeoutError) as expired:
                            await writable.flush()
                        self.assertEqual(
                            sum(1 for _ in smb_frames(traffic, "request", 7)), 0
                        )
                        release.set()
                        await asyncio.gather(*opens, return_exceptions=True)
                        await client.listdir()
                        self.assertEqual(
                            sum(1 for _ in smb_frames(traffic, "request", 7)), 0
                        )
                        self.assertFalse(expired.exception.outcome_unknown)
                        await writable.flush()
                        self.assertEqual(
                            sum(1 for _ in smb_frames(traffic, "request", 7)), 1
                        )
                    finally:
                        release.set()
                        await asyncio.gather(*opens, return_exceptions=True)
                        try:
                            await client.close()
                        except SmbCloseError:
                            pass
            finally:
                owned.remove(observer)

    async def test_sent_flush_with_delayed_response_is_uncertain(self):
        path = unique_path()
        owned = OwnedPaths()
        with connect() as observer:
            try:
                with owned.opened(path, observer.open_file(path, "x")):
                    pass
                async with delay_reply(URL, command=7, hold=1) as (
                    url,
                    _,
                    held,
                    release,
                ):
                    client = await AsyncClient.connect(
                        url, username=USERNAME, password=PASSWORD, operation_timeout=0.4
                    )
                    try:
                        writable = await client.open_file(path, "r+")
                        with self.assertRaises(TimeoutError) as expired:
                            await writable.flush()
                        self.assertTrue(held.is_set())
                        self.assertTrue(expired.exception.outcome_unknown)
                    finally:
                        release.set()
                        with self.assertRaises(SmbCloseError):
                            await client.close()
            finally:
                owned.remove(observer)

    async def test_sent_unlink_with_delayed_set_info_response_is_uncertain(self):
        path = unique_path()
        owned = OwnedPaths()
        with connect() as observer:
            try:
                with owned.opened(path, observer.open_file(path, "x")):
                    pass
                async with delay_reply(URL, command=17, hold=1) as (
                    url,
                    _,
                    held,
                    release,
                ):
                    client = await AsyncClient.connect(
                        url,
                        username=USERNAME,
                        password=PASSWORD,
                        operation_timeout=0.4,
                    )
                    try:
                        with self.assertRaises(TimeoutError) as expired:
                            await client.unlink(path)
                        self.assertTrue(held.is_set())
                        self.assertTrue(expired.exception.outcome_unknown)
                    finally:
                        release.set()
                        with self.assertRaises(SmbCloseError):
                            await client.close()
            finally:
                owned.remove(observer)

    async def test_stat_timeout_closes_handle_during_metadata_probe(self):
        for close_immediately in (False, True):
            with self.subTest(close_immediately=close_immediately):
                path = unique_path()
                owned = OwnedPaths()
                traffic = []
                accepted = []
                with connect() as observer:
                    try:
                        with owned.opened(path, observer.open_file(path, "x")):
                            pass
                        async with (
                            delay_reply(
                                URL,
                                command=16,
                                hold=1,
                                traffic=traffic,
                                accepted=accepted,
                            ) as (url, _, held, release),
                            await AsyncClient.connect(
                                url,
                                username=USERNAME,
                                password=PASSWORD,
                                operation_timeout=0.4,
                            ) as client,
                        ):
                            stat = asyncio.create_task(client.stat(path))
                            closing = None
                            try:
                                await asyncio.wait_for(held.wait(), 3)
                                with self.assertRaises(TimeoutError):
                                    await asyncio.wait_for(stat, 3)
                                create_reply = next(
                                    smb_frames(traffic, "response", 5, success=True)
                                )
                                file_id = create_reply[128:144]
                                self.assertEqual(len(file_id), 16)
                                if close_immediately:
                                    closing = asyncio.create_task(client.close())
                                    await asyncio.sleep(0)
                            finally:
                                release.set()
                            try:
                                await asyncio.wait_for(
                                    wait_for_successful_close(traffic, file_id), 2
                                )
                                if not close_immediately:
                                    self.assertEqual((await client.stat(path)).size, 0)
                                self.assertEqual(len(accepted), 1)
                            finally:
                                if closing is not None:
                                    await closing
                    finally:
                        owned.remove(observer)

    async def test_rename_acknowledged_before_close_timeout_reports_completion(self):
        owned = OwnedPaths()
        src, dst = unique_path(), unique_path()
        with connect() as observer:
            try:
                with owned.opened(src, observer.open_file(src, "x")) as file:
                    file.write_at(0, b"rename data")
                # SMB2 Command 6 is CLOSE. The preceding SET_INFO reaches
                # the client and confirms the rename.
                async with (
                    delay_reply(URL, command=6, hold=1) as (url, _, withheld, release),
                    await AsyncClient.connect(
                        url, username=USERNAME, password=PASSWORD, operation_timeout=0.5
                    ) as client,
                ):
                    try:
                        with self.assertRaises(SmbError) as cleanup:
                            await asyncio.wait_for(client.rename(src, dst), 4)
                        error = cleanup.exception
                        completed = getattr(error, "operation_completed", False)
                        if completed:
                            owned.renamed(src, dst)
                        self.assertTrue(withheld.is_set())
                        self.assertTrue(completed)
                        self.assertFalse(error.outcome_unknown)
                        self.assertEqual((error.operation, error.path), ("rename", src))
                        self.assertIsInstance(error.cleanup_error, TimeoutError)
                    finally:
                        release.set()
                with self.assertRaises(FileNotFoundError):
                    observer.stat(src)
                with observer.open_file(dst) as file:
                    self.assertEqual(file.read_at(0, 20), b"rename data")
            finally:
                owned.remove(observer)

    async def test_close_rejects_write_paused_before_rust(self):
        owned = OwnedPaths()
        for close_client in (True, False):
            with self.subTest(close_client=close_client):
                path = unique_path()
                entered, release = Event(), Event()
                native_call = client_module._native_call

                def before_native(
                    operation,
                    name,
                    call,
                    *args,
                    path=path,
                    entered=entered,
                    release=release,
                    native_call=native_call,
                ):
                    if operation == "write_at" and name == path:
                        entered.set()
                        if not release.wait(5):
                            raise RuntimeError(
                                "test did not release the pre-Rust write"
                            )
                    return native_call(operation, name, call, *args)

                with (
                    connect() as observer,
                    patch.object(client_module, "_native_call", before_native),
                ):
                    client = await AsyncClient.connect(
                        URL, username=USERNAME, password=PASSWORD
                    )
                    try:
                        file = owned.opened(path, await client.open_file(path, "x"))
                        target = client if close_client else file
                        write = asyncio.create_task(
                            file.write_at(0, b"must not reach Samba")
                        )
                        closing = None
                        try:
                            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
                            closing = asyncio.create_task(target.close())
                            await asyncio.wait_for(asyncio.shield(closing), 2)
                            self.assertFalse(write.done())
                            release.set()
                            with self.assertRaises(SmbError) as rejected:
                                await write
                            self.assertEqual(rejected.exception.operation, "write_at")
                            self.assertEqual(rejected.exception.completed_bytes, 0)
                            self.assertFalse(rejected.exception.outcome_unknown)
                            self.assertEqual(observer.stat(path).size, 0)
                        finally:
                            release.set()
                            await asyncio.gather(write, return_exceptions=True)
                            if closing is not None:
                                await closing
                    finally:
                        await client.close()
                        owned.remove(observer)

    async def test_close_bypasses_queued_operations_and_rejects_new_ones(self):
        owned = OwnedPaths()
        for close_client in (True, False):
            with self.subTest(close_client=close_client):
                path = unique_path()
                with (
                    connect() as observer,
                    ThreadPoolExecutor(1) as executor,
                    patch.object(client_module, "_EXECUTOR", executor),
                ):
                    client = await AsyncClient.connect(
                        URL, username=USERNAME, password=PASSWORD
                    )
                    release = Event()
                    try:
                        file = owned.opened(path, await client.open_file(path, "x"))
                        target = client if close_client else file
                        blocker = executor.submit(release.wait)
                        queued = asyncio.create_task(file.write_at(0, b"queued write"))
                        await asyncio.sleep(0)
                        closing = asyncio.create_task(target.close())
                        await asyncio.sleep(0)
                        try:
                            with self.assertRaises(SmbError):
                                await asyncio.wait_for(target.__aenter__(), 2)
                            with self.assertRaises(SmbError):
                                await asyncio.wait_for(
                                    file.write_at(0, b"late write"), 2
                                )
                            await asyncio.wait_for(asyncio.shield(closing), 2)
                            self.assertFalse(blocker.done())
                        finally:
                            release.set()
                            await asyncio.gather(
                                queued, closing, return_exceptions=True
                            )
                        self.assertIsInstance(queued.exception(), SmbError)
                        self.assertEqual(observer.stat(path).size, 0)
                    finally:
                        release.set()
                        await client.close()
                        owned.remove(observer)

    async def test_async_file_operations_and_loop_affinity(self):
        owned = OwnedPaths()
        src, dst = unique_path(), unique_path()
        async with await AsyncClient.connect(
            URL, username=USERNAME, password=PASSWORD
        ) as client:
            try:
                async with owned.opened(src, await client.open_file(src, "x")) as file:
                    self.assertEqual(
                        await asyncio.gather(
                            file.write_at(0, bytearray(b"abc")),
                            file.write_at(3, memoryview(b"def")),
                        ),
                        [3, 3],
                    )
                    await file.flush()
                    self.assertEqual(await file.read_at(0, 20), b"abcdef")
                    self.assertEqual(await file.read_at(6, 1), b"")
                self.assertIn(src, await client.listdir())
                self.assertEqual((await client.stat(src)).size, 6)
                await client.rename(src, dst)
                owned.renamed(src, dst)
                await client.unlink(dst)
                owned.paths.discard(dst)
                with self.assertRaises(FileNotFoundError):
                    await client.stat(dst)
                with self.assertRaisesRegex(RuntimeError, "event loop"):
                    await asyncio.to_thread(lambda: asyncio.run(client.listdir()))
            finally:
                await owned.remove_async(client)

    async def test_cancelled_admitted_write_settles_before_close(self):
        owned = OwnedPaths()
        name = unique_path()
        with connect() as observer:
            try:
                async with delay_reply(URL, hold=1) as (
                    url,
                    _,
                    withheld,
                    release,
                ):
                    client = await AsyncClient.connect(
                        url, username=USERNAME, password=PASSWORD
                    )
                    try:
                        file = owned.opened(name, await client.open_file(name, "x"))
                        task = asyncio.create_task(file.write_at(0, b"settled"))
                        try:
                            await asyncio.wait_for(withheld.wait(), 2)
                        finally:
                            task.cancel()
                            with self.assertRaises(asyncio.CancelledError):
                                await task
                        closing = asyncio.create_task(client.close())
                        try:
                            done, _ = await asyncio.wait((closing,), timeout=0.1)
                            self.assertFalse(done)
                        finally:
                            release.set()
                            await closing
                    finally:
                        release.set()
                        await client.close()
                with observer.open_file(name) as opened:
                    self.assertEqual(opened.read_at(0, 10), b"settled")
            finally:
                owned.remove(observer)

    async def test_queued_read_and_write_expire_without_admission(self):
        owned = OwnedPaths()
        path = unique_path()
        with (
            ThreadPoolExecutor(1) as executor,
            patch.object(client_module, "_EXECUTOR", executor),
        ):
            async with await AsyncClient.connect(
                URL, username=USERNAME, password=PASSWORD, operation_timeout=0.1
            ) as client:
                release = Event()
                try:
                    async with owned.opened(
                        path, await client.open_file(path, "x")
                    ) as file:
                        blocker = executor.submit(release.wait)
                        try:
                            for call, operation in (
                                (lambda: file.write_at(0, b"never sent"), "write_at"),
                                (lambda: file.read_at(0, 1), "read_at"),
                            ):
                                with self.assertRaises(TimeoutError) as expired:
                                    await asyncio.wait_for(call(), 2)
                                error = expired.exception
                                self.assertIsInstance(error, SmbError)
                                self.assertEqual(
                                    (error.operation, error.path), (operation, path)
                                )
                                self.assertFalse(error.outcome_unknown)
                                self.assertEqual(
                                    error.completed_bytes,
                                    0 if operation == "write_at" else None,
                                )
                                self.assertFalse(blocker.done())
                        finally:
                            release.set()
                    self.assertEqual((await client.stat(path)).size, 0)
                finally:
                    await owned.remove_async(client)

    async def test_real_write_timeout_after_an_acknowledged_chunk(self):
        owned = OwnedPaths()
        path = unique_path()
        payload = b"abcdef0123456789" * (1536 * 1024)
        with connect() as observer:
            try:
                async with delay_reply(URL) as (url, counts, withheld, release):
                    client = await AsyncClient.connect(
                        url, username=USERNAME, password=PASSWORD, operation_timeout=2
                    )
                    try:
                        file = owned.opened(path, await client.open_file(path, "x"))
                        with self.assertRaises(TimeoutError) as timed_out:
                            await asyncio.wait_for(file.write_at(0, payload), 6)
                        failure = timed_out.exception
                        self.assertIsInstance(failure, SmbError)
                        self.assertTrue(withheld.is_set())
                        self.assertEqual(
                            (failure.operation, failure.path), ("write_at", path)
                        )
                        self.assertEqual(len(counts), 2)
                        self.assertGreater(counts[0], 0)
                        self.assertGreater(counts[1], 0)
                        self.assertLess(counts[0], len(payload))
                        self.assertEqual(failure.completed_bytes, counts[0])
                        self.assertTrue(failure.outcome_unknown)
                        release.set()
                        with self.assertRaises(SmbCloseError) as close:
                            await client.close()
                        self.assertTrue(close.exception.outcome_unknown)
                        self.assertEqual(
                            close.exception.errors[0].completed_bytes, counts[0]
                        )
                    finally:
                        release.set()
                        try:
                            await client.close()
                        except SmbCloseError:
                            pass
            finally:
                owned.remove(observer)


class ContractTests(unittest.TestCase):
    def test_connect_timeout_includes_negotiation(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            port = listener.getsockname()[1]
            with self.assertRaises(TimeoutError) as error:
                Client.connect(
                    f"smb://127.0.0.1:{port}/files",
                    username="fixture",
                    password="fixture",
                    connect_timeout=0.1,
                )
            self.assertIsInstance(error.exception, SmbError)
            self.assertEqual(error.exception.operation, "connect")

    def test_unconfirmed_progress_is_reported_by_write_and_close(self):
        class Handle:
            def stop_admission(self):
                pass

            def drain(self):
                pass

            def close(self, *args):
                pass

        class ClientHandle(Handle):
            def open_file(self, path, mode, timeout, operation):
                return FileHandle()

        class FileHandle(Handle):
            def write_at(self, offset, data, timeout, operation):
                raise NativeError("timeout", "write timed out", None, True, 3)

        client = Client(ClientHandle(), 30)
        file = client.open_file("example", "x")
        with self.assertRaises(TimeoutError) as write:
            file.write_at(0, b"abcdef")
        self.assertEqual(write.exception.completed_bytes, 3)
        self.assertTrue(write.exception.outcome_unknown)
        with self.assertRaises(SmbCloseError) as file_close:
            file.close()
        self.assertEqual(file_close.exception.path, "example")
        self.assertTrue(file_close.exception.outcome_unknown)
        with self.assertRaises(SmbCloseError) as close:
            client.close()
        self.assertEqual(close.exception.errors[0].completed_bytes, 3)
        self.assertTrue(close.exception.outcome_unknown)

    def test_interrupted_close_can_resume_for_client_and_file(self):
        class NativeHandle:
            def __init__(self):
                self.closes = 0

            def open_file(self, path, mode, timeout, operation):
                return NativeHandle()

            def stop_admission(self):
                pass

            def drain(self):
                pass

            def close(self, *args):
                self.closes += 1

        for close_client in (True, False):
            with self.subTest(close_client=close_client):
                native = NativeHandle()
                client = Client(native, 30)
                file = client.open_file("x", "x")
                target = client if close_client else file
                with (
                    patch.object(
                        target._native, "drain", side_effect=KeyboardInterrupt
                    ),
                    self.assertRaises(KeyboardInterrupt),
                ):
                    target.close()
                with self.assertRaises(SmbError):
                    target.__enter__()
                with patch.object(
                    client._condition,
                    "wait",
                    side_effect=AssertionError("close still stuck"),
                ):
                    target.close()
                    target.close()
                    client.close()
                self.assertEqual(native.closes, 1)
                self.assertEqual(file._native.closes, 1)
