#!/usr/bin/env bash
# Run the installed-wheel suite against disposable local Samba servers.
set -euo pipefail

if (( $# == 0 )); then
    printf 'Usage: %s <Python with the wheel installed> [<another Python> ...]\n' "$0" >&2
    exit 2
fi

root=()
if (( EUID != 0 )); then
    root=(sudo -n)
fi
fixture=$(mktemp -d)
servers=()

cleanup() {
    for server in "${servers[@]}"; do
        if [[ -f "$server/smbd.pid" ]]; then
            "${root[@]}" kill "$(cat "$server/smbd.pid")" 2>/dev/null || true
        fi
    done
    wait || true
    "${root[@]}" rm -rf -- "$fixture"
}
trap cleanup EXIT

chmod 0755 "$fixture"
password=$("$1" -c 'import secrets; print(secrets.token_urlsafe())')
python=$1

start_samba() {
    local server="$fixture/$1" port=$2 signing=$3 credits=$4
    mkdir -p "$server"/{share,private,state,cache,lock,ncalrpc}
    mkdir "$server/share/test-directory"
    chmod 0777 "$server/share"
    chmod 0755 "$server/share/test-directory"

    cat > "$server/smb.conf" <<CONFIG
[global]
    server role = standalone server
    workgroup = WORKGROUP
    server min protocol = SMB2
    interfaces = 127.0.0.1
    bind interfaces only = yes
    smb ports = $port
    server signing = $signing
    smb2 max credits = $credits
    map to guest = Bad User
    pid directory = $server
    private dir = $server/private
    state directory = $server/state
    cache directory = $server/cache
    lock directory = $server/lock
    ncalrpc dir = $server/ncalrpc
    log file = $server/log.%m
    disable spoolss = yes

[files]
    path = $server/share
    read only = no
    valid users = daemon

[encrypted]
    path = $server/share
    read only = no
    valid users = daemon
    smb encrypt = required

[guest]
    path = $server/share
    guest ok = yes
CONFIG

    printf '%s\n' "$password" "$password" |
        "${root[@]}" smbpasswd -s -a daemon -c "$server/smb.conf"
    servers+=("$server")
    "${root[@]}" setsid --wait smbd --foreground --no-process-group --configfile="$server/smb.conf" &
    "$python" - "$port" "$server/smbd.pid" <<'PY'
import pathlib
import socket
import sys
import time

port = int(sys.argv[1])
pid_file = pathlib.Path(sys.argv[2])
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    if pid_file.exists():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                sys.exit(0)
        except OSError:
            pass
    time.sleep(0.05)
sys.exit(f"Samba did not start on port {port}")
PY
}

start_samba signed 1445 mandatory 8192
start_samba guest 1446 auto 8192
start_samba low-credits 1447 mandatory 8

export SMB_TEST_URL=smb://localhost:1445/files
export SMB_TEST_ENCRYPTED_URL=smb://localhost:1445/encrypted
export SMB_TEST_GUEST_URL=smb://localhost:1446/guest
export SMB_TEST_LOW_CREDITS_URL=smb://localhost:1447/files
export SMB_TEST_LOW_CREDITS_ADDRESS=127.0.0.1:1447
export SMB_TEST_USERNAME=daemon
export SMB_TEST_DOMAIN=WORKGROUP
export SMB_TEST_DIRECTORY=test-directory
export SMB_TEST_LOCAL_SHARE_DIR="$fixture/signed/share"
export SMB_TEST_PASSWORD="$password"

if [[ ${SMB_TEST_RUN_RUST_CREDIT_ROLLBACK:-0} == 1 ]]; then
    cargo test --locked -p smb --all-features --lib \
        connection::live_credit_rollback::repeatedly_reuse_unsent_ids_on_the_same_samba_connection \
        -- --ignored --exact
    cargo test --locked -p smb --all-features --lib \
        client::smb_client::tests::distinct_samba_ports_use_distinct_connections \
        -- --ignored --exact
    cargo test --locked -p smb --all-features --lib \
        domain::metadata::release_tests::parked_metadata_open_does_not_block_share_close \
        -- --ignored --exact
    cargo test --locked -p smb --all-features --lib domain::flush_tests:: \
        -- --ignored
fi

for interpreter in "$@"; do
    "$interpreter" -c 'import platform, smb_rs; print(platform.python_version(), smb_rs.__file__)'
    "$interpreter" -m unittest discover -s python/tests -v
done
