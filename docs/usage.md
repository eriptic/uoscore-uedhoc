# Usage

The README has the short API overview, see [API](../README.md#api). This page
has the details.

## Contents

- [Background](#background)
- [OSCORE](#oscore)
  - [Security context](#security-context)
  - [Master secret as a PSA key](#master-secret-as-a-psa-key)
  - [Preventing nonce reuse](#preventing-nonce-reuse)
- [EDHOC](#edhoc)
  - [Ephemeral keys](#ephemeral-keys)
  - [Transport callbacks](#transport-callbacks)
  - [Message correlation](#message-correlation)
  - [EAD and error messages](#ead-and-error-messages)
  - [Deriving OSCORE keys](#deriving-oscore-keys)

## Background

The IETF made OSCORE and EDHOC as a lightweight alternative to (D)TLS for IoT
devices. (D)TLS protects the transport layer. OSCORE and EDHOC protect the
application layer, usually [CoAP](https://www.rfc-editor.org/rfc/rfc7252.html).
Because of that, messages stay protected end to end through CoAP proxies.

For measurements of speed, RAM and flash, see the paper
[The Cost of OSCORE and EDHOC for Constrained Devices](https://arxiv.org/pdf/2103.13832.pdf)
and [benchmarks.md](benchmarks.md).

## OSCORE

API: [include/oscore.h](../include/oscore.h).

| Function | Purpose |
|---|---|
| `oscore_context_init()` | Derives the security context from `struct oscore_init_params`. |
| `coap2oscore()` | Converts a CoAP message to an OSCORE message before sending. |
| `oscore2coap()` | Converts a received OSCORE message to a CoAP message. |
| `oscore_context_deinit()` | Destroys the PSA keys of a context. |

### Security context

Call `oscore_context_init()` once on the client and once on the server. Then
call `coap2oscore()` just before a message is sent and `oscore2coap()` just
after a message is received.

`oscore2coap()` returns `not_oscore_pkt` for a message that is not an OSCORE
message, for example an Empty ACK, Reset or ping. `coap2oscore()` sends these
messages unprotected.

### Master secret as a PSA key

With Mbed TLS, the master secret can be given as a PSA key ID in
`master_secret_id` instead of `master_secret`. The key must have:

- type `PSA_KEY_TYPE_DERIVE`,
- algorithm `PSA_ALG_HKDF(PSA_ALG_SHA_256)`,
- usage `PSA_KEY_USAGE_DERIVE`.

PSA must support HKDF (`PSA_WANT_ALG_HKDF`). In Zephyr, also set
`CONFIG_PSA_WANT_KEY_TYPE_DERIVE=y`.

The Sender and Recipient Keys are then derived into volatile PSA keys, so no
key bytes are held in RAM. Call `oscore_context_deinit()` to destroy them
before the context is initialized again (for example after a new EDHOC run)
or discarded. The master secret key belongs to the caller and is not
destroyed.

### Preventing nonce reuse

An AES key must never be used twice with the same nonce, see
[RFC 5084](https://datatracker.ietf.org/doc/html/rfc5084). Set
`fresh_master_secret_salt` in `struct oscore_init_params`:

- `true`: the master secret and salt are new, for example just derived with
  EDHOC.
- `false`: the same master secret and salt are used across reboots or
  reconnections. Then NVM support is required: `UOSCORE_UEDHOC_NVM_SUPPORT=ON`
  in CMake or `CONFIG_UOSCORE_NVM_SUPPORT=y` in Zephyr. Both define
  `OSCORE_NVM_SUPPORT`.

With NVM support, the library stores the Sender Sequence Number with two
functions that the application implements. In Zephyr, the module implements
them with the settings subsystem; set `CONFIG_UOSCORE_NVM_CUSTOM=y` to provide
your own.

```c
/* Stores the Sender Sequence Number in NVM. Called periodically when the same
 * master secret and salt are used across reboots. nvm_key identifies the
 * storage slot. */
enum err nvm_write_ssn(const struct nvm_key_t *nvm_key, uint64_t ssn);

/* Reads the Sender Sequence Number from NVM at each reboot. */
enum err nvm_read_ssn(const struct nvm_key_t *nvm_key, uint64_t *ssn);
```

NVM support is used whenever it is enabled, also for contexts derived with
EDHOC. Such a context can then be used again after a reboot. This helps a
device that keeps several sessions and also starts new ones with EDHOC.
Without NVM support, only fresh contexts are accepted.

## EDHOC

API: [include/edhoc.h](../include/edhoc.h).

| Function | Purpose |
|---|---|
| `ephemeral_dh_key_gen()` | Generates an ephemeral DH key pair from a random seed. |
| `ephemeral_dh_key_gen_psa()` | Generates an ephemeral P-256 key pair in PSA; the private key stays in the PSA key store. |
| `edhoc_initiator_run()`, `edhoc_initiator_run_extended()` | Runs EDHOC as initiator. The extended version also returns C_R. |
| `edhoc_responder_run()`, `edhoc_responder_run_extended()` | Runs EDHOC as responder. The extended version also returns C_I and the initiator's public key. |
| `prk_out2exporter()` | Computes PRK_exporter from PRK_out. |
| `edhoc_exporter()` | Derives the OSCORE master secret or master salt. |
| `edhoc_exporter_context()` | Derives key material for a label and context chosen by the application. |
| `prk_out_update()` | Computes a new PRK_out from the old one and a context. |
| `edhoc_error_encode()`, `edhoc_error_decode()` | Encode and decode an EDHOC error message, for applications that don't use the `edhoc_*_run` functions. |

### Ephemeral keys

Call `ephemeral_dh_key_gen()` before each run and put the keys in the
initiator or responder context. It needs a random seed that is good enough
for cryptography.

With Mbed TLS and P-256 (suites 2 and 3), the private keys can stay in the
PSA key store instead: `ephemeral_dh_key_gen_psa()` generates the ephemeral
key pair in PSA and returns its key ID. Leave the raw key (`x`, `y`, `i` or
`r`) empty and set the matching `x_key_id`, `y_key_id`, `i_key_id` or
`r_key_id` in the context. The caller destroys the keys with
`psa_destroy_key()`.

### Transport callbacks

EDHOC exchanges three messages, and optionally a fourth (`MESSAGE_4`). uEDHOC
does not depend on the transport. EDHOC over CoAP is one option, see
[RFC 9528 Appendix A.2](https://www.rfc-editor.org/rfc/rfc9528.html#appendix-A.2).
The application passes two callbacks to `edhoc_*_run()`:

```c
/* Sends data. sock identifies the channel, for example a socket. */
enum err tx(void *sock, struct byte_array *data);

/* Receives a message into data. On entry data->len is the size of the
 * buffer. Never write more than data->len bytes. On return data->len is the
 * length of the received message. */
enum err rx(void *sock, struct byte_array *data);
```

### Message correlation

uEDHOC does not correlate messages. If the transport can't tell which
session a message belongs to, prepend a connection identifier in `tx()` and
remove it in `rx()`.

### EAD and error messages

- `ead_process`: a callback that receives the EAD items of each message, or
  NULL. Without it, a critical EAD item fails the session with
  `not_supported_feature`.
- `err_msg`: a buffer, or empty. With a buffer, a failure is reported to the
  peer through `tx()`, and a received error message is returned in it with
  `error_message_received`.

### Deriving OSCORE keys

After a successful run, both sides have the same PRK_out:

1. `prk_out2exporter()` computes PRK_exporter.
2. `edhoc_exporter()` with `OSCORE_MASTER_SECRET` and `OSCORE_MASTER_SALT`
   derives the OSCORE master secret and master salt.
3. `oscore_context_init()` with `fresh_master_secret_salt = true` creates the
   OSCORE context.

The sample
[samples/linux_edhoc_oscore](../samples/linux_edhoc_oscore) shows these steps.
