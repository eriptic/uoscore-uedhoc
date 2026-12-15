# Configuration

## Contents

- [Options](#options)
- [Buffer sizes and limits](#buffer-sizes-and-limits)
- [Crypto engines](#crypto-engines)
- [Dependencies](#dependencies)
- [Linking the archive by hand](#linking-the-archive-by-hand)

## Options

The configuration is a set of named options. In the CMake build they are cache
variables (`-D<name>=<value>`, or a preset in
[CMakePresets.json](../CMakePresets.json)). In Zephyr they are Kconfig symbols,
see [zephyr/Kconfig](../zephyr/Kconfig).

Options that change public headers are passed to your application too, so the
application and the library always use the same values.

| CMake (`-D...`) | Zephyr Kconfig | Defines | CMake default |
|---|---|---|---|
| `UOSCORE_UEDHOC_WITH_OSCORE`, `UOSCORE_UEDHOC_WITH_EDHOC` | `CONFIG_UOSCORE`, `CONFIG_UEDHOC` | | ON |
| `UOSCORE_UEDHOC_COMPACT25519` | `CONFIG_UOSCORE_UEDHOC_COMPACT25519` | `COMPACT25519` | ON |
| `UOSCORE_UEDHOC_TINYCRYPT` (deprecated) | `CONFIG_UOSCORE_UEDHOC_TINYCRYPT` | `TINYCRYPT` | OFF |
| `UOSCORE_UEDHOC_DEBUG_PRINT` | `CONFIG_UOSCORE_DEBUG`, `CONFIG_UEDHOC_DEBUG` | `DEBUG_PRINT` | OFF |
| `UOSCORE_UEDHOC_NVM_SUPPORT` | `CONFIG_UOSCORE_NVM_SUPPORT` | `OSCORE_NVM_SUPPORT` | OFF |
| `UOSCORE_UEDHOC_VLA` | `CONFIG_UOSCORE_UEDHOC_VLA` | `VLA` | OFF |
| `UOSCORE_UEDHOC_MESSAGE_4` | `CONFIG_UEDHOC_MESSAGE_4` | `MESSAGE_4` | OFF |
| `UOSCORE_UEDHOC_UNIT_TEST` | `CONFIG_UOSCORE_UEDHOC_UNIT_TEST` | `UNIT_TEST` | OFF |
| `UOSCORE_UEDHOC_<SIZE>` | (header default) | `<SIZE>` | header default |
| `UOSCORE_UEDHOC_WARNINGS_AS_ERRORS`, `UOSCORE_UEDHOC_ASAN` | `CONFIG_COMPILER_WARNINGS_AS_ERRORS`, `CONFIG_ASAN` | | OFF |

`cmake --list-presets` lists the presets:

- `default`: the library with default options.
- `legacy-makefile-config`: an example of setting options. It reproduces the
  values of the former `makefile_config.mk`.
- `ci`: the CI check. Warnings are errors, and the API headers must be
  self-contained.

## Buffer sizes and limits

`<SIZE>` in the table above is one of:

- A buffer size in
  [include/edhoc/buffer_sizes.h](../include/edhoc/buffer_sizes.h):
  `EAD_SIZE`, `C_I_SIZE`, `C_R_SIZE`, `ID_CRED_I_SIZE`, `ID_CRED_R_SIZE`,
  `CRED_I_SIZE`, `CRED_R_SIZE`, `SUITES_I_SIZE`.
- An OSCORE limit: `OSCORE_MAX_PLAINTEXT_LEN`, `E_OPTIONS_BUFF_MAX_LEN`,
  `I_OPTIONS_BUFF_MAX_LEN`, `K_SSN_NVM_STORE_INTERVAL`,
  `F_NVM_MAX_WRITE_FAILURE`, `OSCORE_INTERACTIONS_COUNT`,
  `OSCORE_SERVER_REPLAY_WINDOW_SIZE`, `OSCORE_MAX_URI_PATH_LEN`,
  `MAX_KID_CONTEXT_LEN`.

Example with CMake:

```bash
cmake --preset default -DUOSCORE_UEDHOC_MAX_KID_CONTEXT_LEN=16
```

Zephyr has no Kconfig symbols for the sizes. Set them with `EXTRA_CFLAGS`:

```bash
west build ... -- -DEXTRA_CFLAGS=-DMAX_KID_CONTEXT_LEN=16
```

## Crypto engines

Mbed TLS (PSA Crypto) is always required. `TINYCRYPT` and `COMPACT25519` add
other implementations for some operations.

| Protocol | Suite | Method | Engines |
|---|---|---|---|
| OSCORE | | | MBEDTLS (optionally with TINYCRYPT) |
| EDHOC | 0/1 | 0/1/2 | MBEDTLS with COMPACT25519 (Ed25519 signatures) |
| EDHOC | 0/1 | 3 | MBEDTLS |
| EDHOC | 2/3 | 0/1/2/3 | MBEDTLS |

To use another crypto library or a hardware accelerator, implement the
functions of
[include/common/crypto_wrapper.h](../include/common/crypto_wrapper.h). The
Mbed TLS, TinyCrypt and compact25519 versions are in
[src/common/crypto_wrapper.c](../src/common/crypto_wrapper.c).

## Dependencies

The library links its dependencies by CMake target name:

| Target | Used for |
|---|---|
| `MbedTLS::mbedx509`, `MbedTLS::mbedcrypto` | Crypto (always) |
| `zcbor` | CBOR encoding and decoding (always) |
| `compact25519` | X25519 and Ed25519 (with `UOSCORE_UEDHOC_COMPACT25519`) |
| `tinycrypt` | With `UOSCORE_UEDHOC_TINYCRYPT` |

There are three ways to provide them:

1. Define the targets before `add_subdirectory()`.
2. Let the library find an installed Mbed TLS with `find_package`.
3. Set `UOSCORE_UEDHOC_VENDORED_DEPS=ON` to build them from `externals/`
   (git submodules). This is the default when the library is the top-level
   project.

[samples/linux_sample.cmake](../samples/linux_sample.cmake) shows the third
way.

The Zephyr module uses Zephyr's zcbor and Mbed TLS modules. It builds
compact25519 from `externals/compact25519`. With
`CONFIG_UOSCORE_UEDHOC_EXTERNAL_DEPS=y`, the application provides all
dependencies instead, see [test/CMakeLists.txt](../test/CMakeLists.txt).

## Linking the archive by hand

A standalone build (`cmake --workflow --preset default`) writes
`build/default/libuoscore-uedhoc.a`. The archive contains only
uoscore-uedhoc. The dependencies are separate archives in
`build/default/externals/`. If you link by hand, also link Mbed TLS
(`libmbedx509.a`, `libmbedcrypto.a`), zcbor and, by default, compact25519.
Compile your application with the same `Defines` as the library (see
[Options](#options)).
