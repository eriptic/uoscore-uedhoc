#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Builds the Zephyr EDHOC + OSCORE samples for native_sim (64-bit) and runs them
# against each other over the host's loopback interface: the responder
# (server) in the background, then the initiator (client). Fails unless EDHOC
# completes and an OSCORE request gets its response.
#
# Usage (from any directory, inside the dev container):
#   bash test/ci_scripts/test_zephyr_samples.sh [build directory]

set -e

SCRIPT_DIR="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
ROOT_DIR="$SCRIPT_DIR/../.."
SAMPLES_DIR="$ROOT_DIR/samples/zephyr_edhoc_oscore"
BUILD_DIR="${1:-$ROOT_DIR/build/zephyr_samples}"

# 64-bit: 32-bit glibc opens sockets with the socketcall system call, which
# the seccomp profile of some Docker versions blocks (socket() fails with
# ENOSYS), e.g. on GitHub's runners: actions/runner-images#14790.
BOARD=native_sim/native/64

for app in responder_server initiator_client; do
	echo "=== build $app"
	west build -p always -b "$BOARD" -d "$BUILD_DIR/$app" "$SAMPLES_DIR/$app"
done

responder_log="$BUILD_DIR/responder_server.log"
initiator_log="$BUILD_DIR/initiator_client.log"

echo "=== run"
timeout 120 "$BUILD_DIR/responder_server/zephyr/zephyr.exe" > "$responder_log" 2>&1 &
responder_pid=$!
trap 'kill "$responder_pid" 2> /dev/null || true' EXIT

for _ in $(seq 1 50); do
	grep -q 'listening' "$responder_log" && break
	sleep 0.2
done

initiator_status=0
timeout 60 "$BUILD_DIR/initiator_client/zephyr/zephyr.exe" > "$initiator_log" 2>&1 \
	|| initiator_status=$?

# The responder logs its answer just after sending it.
for _ in $(seq 1 25); do
	grep -q 'response sent' "$responder_log" && break
	sleep 0.2
done

echo "--- initiator_client"
cat "$initiator_log"
echo "--- responder_server"
cat "$responder_log"

if [ "$initiator_status" -ne 0 ] ||
	! grep -q 'OSCORE request and response succeeded' "$initiator_log" ||
	! grep -q 'response sent' "$responder_log"; then
	echo "Zephyr samples FAILED"
	exit 1
fi
echo "Zephyr samples passed"
