# uOSCORE / uEDHOC

![GitHub CI](https://github.com/eriptic/uoscore-uedhoc/actions/workflows/ci.yml/badge.svg)

A C implementation of [OSCORE (RFC 8613)](https://www.rfc-editor.org/rfc/rfc8613.html)
and [EDHOC (RFC 9528)](https://www.rfc-editor.org/rfc/rfc9528.html) for
microcontrollers. It uses only stack memory, no heap. It does not depend on an
operating system, a specific crypto library or, for EDHOC, a transport
protocol.

## Contents

- [Features](#features)
- [Build](#build)
- [Use in a project](#use-in-a-project)
- [API](#api)
- [Configuration](#configuration)
- [Samples](#samples)
- [Tests](#tests)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security](#security)
- [Support](#support)
- [License](#license)

## Features

- OSCORE with AES-CCM-16-64-128 and SHA-256.
- EDHOC with methods 0 to 3, the cipher suites below and optional message_4.
- Stack memory only.
- Crypto: Mbed TLS (PSA Crypto). compact25519 and TinyCrypt can be added for
  some operations. Other libraries or hardware accelerators can be added, see
  [Crypto engines](docs/configuration.md#crypto-engines).
- Builds with CMake 3.28 or newer, and as a Zephyr module.

| EDHOC suite | Algorithms |
|---|---|
| 0 | AES-CCM-16-64-128, SHA-256, 8, X25519, EdDSA, AES-CCM-16-64-128, SHA-256 |
| 1 | AES-CCM-16-128-128, SHA-256, 16, X25519, EdDSA, AES-CCM-16-64-128, SHA-256 |
| 2 | AES-CCM-16-64-128, SHA-256, 8, P-256, ES256, AES-CCM-16-64-128, SHA-256 |
| 3 | AES-CCM-16-128-128, SHA-256, 16, P-256, ES256, AES-CCM-16-64-128, SHA-256 |

## Build

```bash
git clone --recurse-submodules https://github.com/eriptic/uoscore-uedhoc.git
cd uoscore-uedhoc
cmake --workflow --preset default
```

The result is `build/default/libuoscore-uedhoc.a`. `cmake --list-presets`
lists the other presets.

## Use in a project

**CMake:** add the repository and link the target. CMake passes the include
path, the compile definitions and the dependencies to your target.

```cmake
add_subdirectory(path/to/uoscore-uedhoc uoscore-uedhoc)
target_link_libraries(my_app PRIVATE uoscore-uedhoc::uoscore-uedhoc)
```

See [Dependencies](docs/configuration.md#dependencies) for how Mbed TLS,
zcbor and compact25519 are found.

**Zephyr:** the repository is a Zephyr module. Add it to your west manifest
(or to `ZEPHYR_EXTRA_MODULES`) and enable it in `prj.conf`:

```
CONFIG_UOSCORE=y
CONFIG_UEDHOC=y
```

## API

Full description: [docs/usage.md](docs/usage.md).

### OSCORE

Headers: [include/oscore.h](include/oscore.h).

1. `oscore_context_init()` creates the security context, once on each side.
2. `coap2oscore()` protects a CoAP message before it is sent.
3. `oscore2coap()` turns a received OSCORE message back into CoAP.

Never use the same master secret and salt twice without NVM support, see
[Preventing nonce reuse](docs/usage.md#preventing-nonce-reuse).

```mermaid
sequenceDiagram
    participant CA as Client application
    participant CL as uOSCORE client
    participant SL as uOSCORE server
    participant SA as Server application
    CA->>CL: oscore_context_init()
    SA->>SL: oscore_context_init()
    CA->>CL: coap2oscore(CoAP request)
    CL-->>CA: OSCORE request
    CA->>SA: send OSCORE request
    SA->>SL: oscore2coap(OSCORE request)
    SL-->>SA: CoAP request
    Note over SA: handle the request, create a CoAP response
    SA->>SL: coap2oscore(CoAP response)
    SL-->>SA: OSCORE response
    SA->>CA: send OSCORE response
    CA->>CL: oscore2coap(OSCORE response)
    CL-->>CA: CoAP response
```

### EDHOC

Headers: [include/edhoc.h](include/edhoc.h).

1. `ephemeral_dh_key_gen()` creates fresh ephemeral keys for each run.
2. `edhoc_initiator_run()` or `edhoc_responder_run()` runs the protocol and
   returns PRK_out. The application gives them the `tx()` and `rx()`
   callbacks, which send and receive the messages.
3. `prk_out2exporter()` and `edhoc_exporter()` derive the OSCORE master
   secret and salt from PRK_out.

```mermaid
sequenceDiagram
    participant IA as Initiator application
    participant I as uEDHOC initiator
    participant R as uEDHOC responder
    participant RA as Responder application
    IA->>I: ephemeral_dh_key_gen()
    RA->>R: ephemeral_dh_key_gen()
    RA->>R: edhoc_responder_run(..., tx, rx, ...)
    IA->>I: edhoc_initiator_run(..., tx, rx, ...)
    I->>R: message_1 (through tx and rx)
    R->>I: message_2
    I->>R: message_3
    opt MESSAGE_4
        R->>I: message_4
    end
    I-->>IA: PRK_out
    R-->>RA: PRK_out
    IA->>I: prk_out2exporter(), edhoc_exporter()
    RA->>R: prk_out2exporter(), edhoc_exporter()
    Note over IA,RA: OSCORE master secret and salt for oscore_context_init()
```

## Configuration

Options are CMake cache variables (`-D<name>=<value>`) or, in Zephyr, Kconfig
symbols. They select the features, the crypto engines and the buffer sizes.
See [docs/configuration.md](docs/configuration.md).

## Samples

[samples/](samples) has Linux samples for OSCORE, EDHOC, and EDHOC followed by
OSCORE, and Zephyr samples for EDHOC. Each Linux sample is a CMake project:

```bash
cmake -S samples/linux_oscore/server -B build/samples/linux_oscore_server -G Ninja
cmake --build build/samples/linux_oscore_server
```

## Tests

The tests are a Zephyr ztest application in [test/](test). Run them in the
[dev container](.devcontainer/README.md):

```bash
west twister -T test --integration
```

See [test/README.md](test/README.md) for details. Coverage reports:
[uOSCORE](https://eriptic.github.io/uoscore-uedhoc/src/oscore/index.html),
[uEDHOC](https://eriptic.github.io/uoscore-uedhoc/src/edhoc/index.html).

## Repository layout

| Folder | Content |
|---|---|
| [include/](include) | Header files. The API is `oscore.h` and `edhoc.h`. |
| [src/](src) | Library source files. |
| [cmake/](cmake) | Source list and CMake helpers. |
| [zephyr/](zephyr) | Zephyr module (`module.yml`, `Kconfig`, `CMakeLists.txt`). |
| [docs/](docs) | Documentation. |
| [samples/](samples) | Linux and Zephyr samples. |
| [test/](test) | Zephyr tests and Twister configurations. |
| [test_vectors/](test_vectors) | Test vectors for the tests and samples. |
| [cddl_models/](cddl_models) | CDDL models of the CBOR structures. |
| [scripts/](scripts) | Code generation and helper scripts. |
| [externals/](externals) | Third-party libraries (git submodules). |
| [.devcontainer/](.devcontainer) | Dev container used locally and in CI. |

## Documentation

- [docs/usage.md](docs/usage.md): API usage, callbacks, NVM, PSA keys.
- [docs/configuration.md](docs/configuration.md): options, buffer sizes,
  crypto engines, dependencies.
- [docs/benchmarks.md](docs/benchmarks.md): flash, RAM and bytes over the air
  compared with (D)TLS.
- [The Cost of OSCORE and EDHOC for Constrained Devices](https://arxiv.org/pdf/2103.13832.pdf)
  (paper).
- [CHANGELOG.md](CHANGELOG.md): changes in each version.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Support

[Eriptic Technologies](https://eriptic.com/) co-develops uOSCORE / uEDHOC and
offers integration, threat analysis, security architecture and custom
embedded security solutions. Contact: uoscore-uedhoc@eriptic.com.

## License

Apache License 2.0 or MIT license, at your option. See
[COPYRIGHT.md](COPYRIGHT.md), [LICENSE-APACHE](LICENSE-APACHE) and
[LICENSE-MIT](LICENSE-MIT).
