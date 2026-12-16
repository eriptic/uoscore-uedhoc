# Zephyr EDHOC + OSCORE samples

Two Zephyr applications that use EDHOC to derive an OSCORE context and then
exchange an OSCORE-protected CoAP request and response:

- [initiator_client](initiator_client): EDHOC initiator and OSCORE client.
- [responder_server](responder_server): EDHOC responder and OSCORE server.

They use the same messages as the Linux samples in
[../linux_edhoc_oscore](../linux_edhoc_oscore), so a Zephyr app can also talk
to a Linux app. The credentials come from the test vectors in
[test_vectors/](../../test_vectors).

## Contents

- [How it works](#how-it-works)
- [Run on native_sim](#run-on-native_sim)
- [Run on a board](#run-on-a-board)

## How it works

1. The initiator sends EDHOC message_1 and message_3 in CoAP POST requests to
   `/.well-known/edhoc`. The responder sends message_2 in the response.
2. Both sides derive the OSCORE master secret and salt from PRK_out with
   `prk_out2exporter()` and `edhoc_exporter()`, then call
   `oscore_context_init()`.
3. The client sends `GET /tv1` protected with `coap2oscore()`. The server
   unprotects it with `oscore2coap()` and answers with a protected 2.05
   response. If the server answers the first request with 4.01 and an Echo
   option (RFC 9175), the client sends the request again with that Echo value.

The messages travel over UDP port 5683.

## Run on native_sim

On `native_sim` the apps use the host's sockets (native sim offloaded
sockets, see `boards/native_sim*.conf`), so they talk over the host's loopback
interface. No BLE, TAP device or root rights are needed.

Build both apps, from the repository root:

```bash
west build -b native_sim/native/64 -d build/zephyr_responder samples/zephyr_edhoc_oscore/responder_server
west build -b native_sim/native/64 -d build/zephyr_initiator samples/zephyr_edhoc_oscore/initiator_client
```

The 32-bit `native_sim` works as well, but not in a container whose seccomp
profile blocks the 32-bit `socketcall` system call (some Docker versions, see
[actions/runner-images#14790](https://github.com/actions/runner-images/issues/14790)):
`socket()` then fails with error 38 (`ENOSYS`).

Start the responder in one terminal and the initiator in another:

```bash
build/zephyr_responder/zephyr/zephyr.exe
build/zephyr_initiator/zephyr/zephyr.exe
```

The initiator prints `OSCORE request and response succeeded` and exits. The
responder keeps serving requests; stop it with `Ctrl+C`.

[test/ci_scripts/test_zephyr_samples.sh](../../test/ci_scripts/test_zephyr_samples.sh)
does the same and checks the output. CI runs it.

## Run on a board

The apps use only Zephyr's socket and CoAP APIs, so they run on any board
with a network interface:

1. Add a `boards/<board>.conf` with the board's network configuration, for
   example Ethernet or Wi-Fi and its IPv4 address.
2. Set the responder's address in the initiator with
   `CONFIG_SAMPLE_SERVER_ADDR` (default `127.0.0.1`).

The ephemeral keys come from the test vectors so that the result can be
compared with them. A real application generates fresh keys with
`ephemeral_dh_key_gen()` for every run, and uses its own credentials.
