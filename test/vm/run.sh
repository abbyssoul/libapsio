#!/bin/bash
# Mount a server with the Linux kernel's client, and end programs while their requests wait. This runs as root in the
# virtual machine of 9p-serial, so that nobody has to be root here. It takes about half a minute.
#
#   usage: run.sh [name of a test, e.g. Waits.test_killed_in_read]...
#
#   DEVICE_9P    the server, default build/Release/bin/device-9p: cmake --build build/Release --target device-9p
#   SERIAL_9P    checkout of 9p-serial, default beside this one
#   KERNEL       kernel to boot, see tests/vm/run.sh there. Often only root can read /boot/vmlinuz-*: make a copy
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
server=$(realpath "${DEVICE_9P:-$here/../../build/Release/bin/device-9p}")
serial=${SERIAL_9P:-$here/../../../9p-serial}
[ -x "$server" ] || { echo "no $server: build the target device-9p" >&2; exit 2; }

COMMAND=$(printf '%q ' python3 "$here/waits.py" "$server" "$@") exec "$serial/tests/vm/run.sh"
