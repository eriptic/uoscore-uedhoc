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
- Crypto: Mbed TLS (PSA Crypto), and compact25519 for X25519 and Ed25519.
  Other libraries or hardware accelerators can be added, see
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

### EDHOC

Headers: [include/edhoc.h](include/edhoc.h).

1. `ephemeral_dh_key_gen()` creates fresh ephemeral keys for each run.
2. `edhoc_initiator_run()` or `edhoc_responder_run()` runs the protocol and
   returns PRK_out. The application gives them the `tx()` and `rx()`
   callbacks, which send and receive the messages.
3. `prk_out2exporter()` and `edhoc_exporter()` derive the OSCORE master
   secret and salt from PRK_out.

## Configuration

Options are CMake cache variables (`-D<name>=<value>`) or, in Zephyr, Kconfig
symbols. They select the features, the crypto engines and the buffer sizes.
See [docs/configuration.md](docs/configuration.md).

## Samples

[samples/](samples) has:

- Linux samples for OSCORE, EDHOC, and EDHOC followed by OSCORE. Each one is
  a CMake project:
  ```bash
  cmake -S samples/linux_oscore/server -B build/samples/linux_oscore_server -G Ninja
  cmake --build build/samples/linux_oscore_server
  ```
- Zephyr samples for EDHOC followed by OSCORE, see
  [samples/zephyr_edhoc_oscore](samples/zephyr_edhoc_oscore/README.md). On
  `native_sim` the initiator and the responder talk over the host's loopback
  interface.

## Tests

The tests are a Zephyr ztest application in [test/](test). Run them in the
[dev container](.devcontainer/README.md):

```bash
west twister -T test --integration --exclude-tag hw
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
| [.devcontainer/](.devcontainer) | Dev container; CI runs in its base image. |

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

Contact: uoscore-uedhoc@eriptic.com.

## License

Apache License 2.0 or MIT license, at your option. See
[COPYRIGHT.md](COPYRIGHT.md), [LICENSE-APACHE](LICENSE-APACHE) and
[LICENSE-MIT](LICENSE-MIT).
