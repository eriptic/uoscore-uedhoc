# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Changes before v3.1.0 can be found in the
[git history](https://github.com/eriptic/uoscore-uedhoc/commits/v3.0.5) of the
version tags.

## [Unreleased]

### Upgrade notes

- **Include directory:** the headers moved from `inc/` to `include/`. Projects
  that link the CMake target `uoscore-uedhoc::uoscore-uedhoc` or use the
  Zephyr module get the new path automatically. Projects that set the include
  path by hand (e.g. `-I uoscore-uedhoc/inc`) must change it to
  `uoscore-uedhoc/include`. The `#include` lines don't change.
- **Build system:** the top-level `Makefile`, `makefile_config.mk` and the
  Linux sample Makefiles are removed. Build the library with CMake
  (`cmake --preset default && cmake --build --preset default`, or
  `add_subdirectory()` and link `uoscore-uedhoc::uoscore-uedhoc`). The former
  `makefile_config.mk` settings are named options. Its old values were
  `DEBUG_PRINT`, `NVM_SUPPORT`, `EAD_SIZE=0`, `C_I_SIZE=1`, `C_R_SIZE=1`,
  `ID_CRED_I_SIZE=296`, `ID_CRED_R_SIZE=296`, `CRED_I_SIZE=293`,
  `CRED_R_SIZE=293`, `SUITES_I_SIZE=2`, `OSCORE_MAX_PLAINTEXT_LEN=1024`,
  `E_OPTIONS_BUFF_MAX_LEN=100` and `I_OPTIONS_BUFF_MAX_LEN=100`; set them
  with `-DUOSCORE_UEDHOC_<NAME>=<value>` if you need them. See "Build" and
  "Use in a project" in the README, and `docs/configuration.md`.
- **CMake 3.28** or newer is required, the same minimum as Zephyr.
- **C standard:** the standalone CMake build compiles the library as ISO C17
  without GNU extensions (`-std=c17`), the same as Zephyr. Applications that
  link the library need at least C17. The former Makefile used `-std=c11`.
- **Zephyr module:** the module's `CMakeLists.txt`, `Kconfig` and
  `uoscore_nvm.c` are now in this repository (`zephyr/`), and `zephyr/module.yml`
  no longer uses `cmake-ext`/`kconfig-ext`. The Kconfig symbols `UOSCORE`,
  `UEDHOC`, `UOSCORE_NVM_SUPPORT`, `UOSCORE_DEBUG` and `UEDHOC_DEBUG` are
  unchanged. The copy in the Zephyr tree (`modules/uoscore-uedhoc/`) is no
  longer used by this revision and can be removed there.
- **`CONFIG_UOSCORE_NVM_SUPPORT`** still requires `CONFIG_SETTINGS` and uses
  the settings-based `nvm_write_ssn()`/`nvm_read_ssn()`, unless the new
  `CONFIG_UOSCORE_NVM_CUSTOM=y` says that the application implements them.
- **Test debug output is off by default** (about 200 instead of 8,000 lines
  per run). Use `test/overlay-debug.conf` to turn it on.
- **Test options:** `-DCOMMAND_LINE_FLAGS="..."` is replaced by Kconfig
  options, e.g. `-DCONFIG_UOSCORE_UEDHOC_VLA=y -DCONFIG_UEDHOC_MESSAGE_4=y`.
  The test configurations are Twister scenarios in `test/tests.yaml`; run them
  with `west twister -T test --integration`.
- **TinyCrypt is no longer supported.** It was deprecated, is unmaintained and
  is no longer part of Zephyr, and the library needed Mbed TLS (PSA Crypto)
  with it anyway. Remove the `TINYCRYPT` define and any call to
  `uECC_set_rng()`; the library uses Mbed TLS for all operations it did with
  TinyCrypt.
- **Responder C_I output:** for an int C_I, `edhoc_responder_run_extended()`
  now returns its CBOR encoding (e.g. `0x2d` for -14, as in RFC 9528
  Appendix A.1) instead of the truncated raw value. Check code that derives
  OSCORE IDs from it.
- **Cipher suites:** the responder now rejects suites that aren't in
  `suites_r`.
- **Error messages:** an `edhoc_*_run` caller that passes a non-empty `err_msg`
  buffer now gets one extra `tx` when a session fails.
- **Observe value:** `oscore2coap()` now gives a notification an Observe value
  from the three least significant bytes of its Partial IV. When the server's
  Sender Sequence Number is at 0x7FFFFF or more in those bytes, which a uoscore
  server with the default `OSCORE_SSN_OVERFLOW_VALUE` never reaches, Zephyr's
  `coap_response_received()` drops the first notification and every later one
  until the value wraps below 0x7FFFFF. Before, it got only the first one.
- **EAD on the wire:** EAD_1 is sent as EAD items, no longer wrapped in a
  byte string, and a message_1 with a byte string in its place is rejected.
  `ead_1`, `ead_2`, `ead_3` and `ead_4` in the contexts must hold a sequence of
  EAD items; other bytes fail with `cbor_decoding_error` before the message is
  sent.
  If received EAD doesn't fit in the EAD buffer (always the case with
  `EAD_SIZE=0`), its non-critical items are ignored as long as the message fits
  the library's other buffers, and a critical item fails the session with
  `not_supported_feature`. Malformed EAD fails with `cbor_decoding_error`.
- **EAD callback:** `ead_process` may be NULL; a received critical EAD item
  then fails the session with `not_supported_feature`.

### Added

- EDHOC: error messages (RFC 9528 Section 6). With an `err_msg` buffer,
  `edhoc_*_run` sends error code 1 or 2 through `tx` and returns a received
  error message there. `edhoc_error_encode()` and `edhoc_error_decode()` are for
  callers that drive the steps themselves ([#107]).
- **Empty messages:** `coap2oscore()` now passes a Reset or ping through
  unprotected, as it already did for an Empty ACK, so the receiving
  `oscore2coap()` returns `not_oscore_pkt` for it. Handle that return for
  Empty messages.
- **prk_out on failure:** `edhoc_initiator_run()`, `edhoc_responder_run()` and
  their `_extended` versions clear `prk_out` when they return an error, also
  when only sending the last message failed.
- **Compatibility with drafts:** an int `kid` outside -24..23, the form of drafts
  before RFC 9528, is rejected. Earlier versions accepted it.
- EDHOC: optional `retrieve` callback in `struct cred_array`. It gives the
  application the received ID_CRED_x (RFC 9528 Section 3.5) and lets it
  provide CRED_x and the public key, e.g., after validating a certificate
  chain ([#95]).
- EDHOC: `edhoc_exporter_context()` derives key material for an exporter
  label and context chosen by the application (RFC 9528 Section 4.2.1).
  `edhoc_exporter()` takes only the labels of `enum export_label` and an
  empty context ([#103]).
- OSCORE: the master secret can be given as a PSA key ID
  (`master_secret_id` in `struct oscore_init_params`, Mbed TLS only). The
  Sender and Recipient Keys are then derived into volatile PSA keys, so no
  key bytes are held in RAM. New `oscore_context_deinit()` releases them.
  See `docs/usage.md` for the PSA configuration it needs ([#98]).
- EDHOC: the private ECDH keys (X, Y, I, R) can be given as PSA key IDs, so
  they never leave the PSA key store (Mbed TLS, P-256 only). Leave the raw
  key empty and set `x_key_id`, `y_key_id`, `i_key_id` or `r_key_id`. New
  `ephemeral_dh_key_gen_psa()` generates the ephemeral key pair in PSA
  ([#115]).
- OSCORE: `MAX_KID_CONTEXT_LEN` (default 8) can be set at build time, e.g. to
  16 for the ID Context of RFC 8613 Appendix B.2
  (`UOSCORE_UEDHOC_MAX_KID_CONTEXT_LEN` in CMake). `MAX_INFO_LEN` follows it.
  A value that makes the OSCORE option longer than 255 bytes fails the build
  ([#101]).
- CMake build: top-level `CMakeLists.txt` with one `uoscore-uedhoc` target,
  named configuration options and `CMakePresets.json` with the presets
  `default` and `ci`.
- Twister test scenarios in `test/tests.yaml`. CI runs them with
  `west twister -T test --integration --exclude-tag hw` on `native_sim`
  (32-bit): `default`, `asan`, `asan.all` (VLA, message_4 and
  `MAX_KID_CONTEXT_LEN=16` together) and the build-only `debug`. The hardware
  board, KIT_PSE84_AI, also runs `vla_message_4` (tag `hw`).
- `test/overlay-debug.conf`: turns on the debug output of the library and the
  tests for development, e.g.
  `west build ... -- -DEXTRA_CONF_FILE=overlay-debug.conf`.
- CI checks that the API headers `edhoc.h` and `oscore.h` are self-contained:
  a `.c` file that includes only that header must compile (CMake header set
  verification).
- `cmake/uoscore_uedhoc_sources.cmake`: the single list of library sources,
  used by the CMake and Zephyr builds; `cmake/check_source_list.cmake` checks it
  in CI.
- Zephyr Kconfig options `UOSCORE_UEDHOC_VLA`, `UEDHOC_MESSAGE_4`,
  `UOSCORE_UEDHOC_COMPACT25519`, `UOSCORE_UEDHOC_UNIT_TEST` and
  `UOSCORE_NVM_CUSTOM`.
- Zephyr samples `samples/zephyr_edhoc_oscore` (`initiator_client`,
  `responder_server`): EDHOC followed by an OSCORE request and response. On
  `native_sim` they talk over the host's loopback interface (native sim
  offloaded sockets), and they also work with the Linux samples. CI builds and
  runs them (`test/ci_scripts/test_zephyr_samples.sh`).
- CI also runs every Monday and can be started by hand, so that changes in
  Zephyr or the dev container that break the build show up.

### Changed

- The Zephyr tests and samples build the library through the Zephyr module
  instead of running `make` through `ExternalProject_Add`. The library and the
  test application now use the same compile definitions (previously the
  library used the `makefile_config.mk` buffer sizes and the test application
  the header defaults, and Mbed TLS was configured differently for the two).
- The Linux samples are standalone CMake projects. They no longer rename files
  in the `compact25519` submodule.
- CI no longer builds the dev container. Its jobs run in parallel in the
  dev container's base image,
  `ghcr.io/embeddedcontainers/zephyr:posix-1.0.1SDK` (Debian with the Zephyr
  SDK and the host tools for `native_sim`), and share one Zephyr workspace,
  cached per Zephyr commit. A run takes a few minutes instead of about 23.
- Dev container: built on the same `posix` image instead of Ubuntu 24.04. The
  SDK comes from the base image; the ARM toolchain is added to it. Rebuild the
  container to get this.
- Dev container: Ninja 1.13.2 from PyPI replaces Ubuntu's 1.11.1, so parallel
  Twister builds share the CPUs through Twister's job server. junit2html
  (pinned) and the Live Preview extension are installed to view Twister's
  test report as HTML (see `test/README.md`). Rebuild the container to get
  these.
- Dev container and tests: support for the Infineon KIT_PSE84_AI
  (`kit_pse84_ai/pse846gps2dbzc4a/m33`). The container fetches the
  `hal_infineon` and `mcuboot` (imgtool, signs the image) modules and installs
  Infineon OpenOCD 5.20.0 and probe-rs 0.32.0. It is the only hardware board
  in `platform_allow` of `test/tests.yaml`; CI runs on `native_sim` only.
- The Zephyr tests use Zephyr's zcbor and Mbed TLS 4 / TF-PSA-Crypto modules
  instead of `externals/`; only compact25519 is still built from
  `externals/compact25519`, now by the Zephyr module itself. The dev container
  fetches the
  `mbedtls`, `tf-psa-crypto`, `zcbor`, `trusted-firmware-m` and `tf-m-tests`
  modules.
- Zephyr Kconfig: with Zephyr's Mbed TLS, `UEDHOC` enables
  X.509 certificate parsing (`MBEDTLS_X509_CRT_PARSE_C`, `MBEDTLS_MD_C`),
  which `src/edhoc/cert.c` needs.
- Documentation: the README is shorter and has a table of contents. API
  usage is in `docs/usage.md`, the configuration options in
  `docs/configuration.md`, the changelog and release rules in
  `CONTRIBUTING.md`. `benchmarks.md` moved to `docs/`. The OSCORE usage
  picture (`oscore_usage.svg`) is removed. `README.MD`, `COPYRIGHT.MD` and the
  test and sample READMEs are renamed to `.md`.

### Removed

- `Makefile`, `makefile_config.mk` and the Linux sample Makefiles.
- `test/ci_scripts/test_build_options.sh`; its configurations are Twister
  scenarios now.
- `Doxyfile` (not used by any build or CI job) and `test_vectors/old/` (EDHOC
  draft v11 and v14 test vectors).
- The ROM report (`test/ci_scripts/flash_report_gen.sh`) in CI. CI builds only
  for `native_sim`. Run `west build -t rom_report` in the dev container
  instead.
- `.devcontainer/scripts/install_zephyr_sdk.sh`; the SDK comes from the base
  image.
- Nordic boards: `nrf52840dk/nrf52840` and `nrf9160dk/nrf9160` are no longer
  test boards, and the dev container no longer fetches `hal_nordic` and
  `segger`. Add them back as described in
  `.devcontainer/README.md` ("Adding hardware support") to build for them.
- TinyCrypt support: the `TINYCRYPT` code in `src/common/crypto_wrapper.c`,
  the `externals/tinycrypt` submodule and the `uoscore_uedhoc.tinycrypt` test
  scenario, with the files only it used (`test/overlay-external-deps.conf`,
  `test/entropy.c`, `test/mbedtls_config_uoscore_uedhoc.h`).
- The Zephyr samples `samples/zephyr_edhoc`, which used IPv6 over BLE and no
  longer built with current Zephyr, and `scripts/ble_connect.sh`. See
  `samples/zephyr_edhoc_oscore`.
- test: `MEASURE_LATENCY_ON` and `REPORT_STACK_USAGE`, the OSCORE latency test
  (`t800`) and `test/latency.h`. They were disabled and not built by CI.
- The stack report (`test/ci_scripts/stack_report_gen.sh`, `stack_watch.py`)
  and its CI artifact. It measured x86 code on `native_sim`, its values for
  the EDHOC functions were cut off at the measurement window, and on 32-bit
  `native_sim` it measured nothing. Measure stack usage on the target with
  Zephyr's thread analyzer (`CONFIG_THREAD_ANALYZER`) instead.

### Fixed
- `include/common/print_util.h` no longer defines the macros `RED` and `RESET`
  with `DEBUG_PRINT`. They broke the build together with headers that use
  these names, e.g. the Infineon HAL of the KIT_PSE84_AI. The macros are now
  `PRINT_UTIL_RED` and `PRINT_UTIL_RESET`.
- EDHOC: a static DH public key given as an uncompressed P-256 point (65
  bytes) in `other_party_cred.g` is now used as its x-coordinate. It was
  converted to a 33-byte compressed point, which the TinyCrypt backend misread
  as an x-coordinate and the Mbed TLS backend rejected, so the session
  failed.
- edhoc: the responder keeps an int C_I in its CBOR encoding and rejects ints
  outside -24..23 ([#87]).
- edhoc: check return values that were ignored in some places ([#87]).
- edhoc: add length checks to the built-in X.509 parser ([#87]).
- edhoc: the responder checks that it supports the selected cipher suite
  ([#87]).
- edhoc: `src/edhoc/cert.c` builds with Mbed TLS 4 (Zephyr's current Mbed TLS)
  as well as 3.6.
- test: the initiator/responder threads of the EDHOC interaction tests had
  7500-byte stacks; with Zephyr's Mbed TLS they need up to 8336 bytes
  (measured on the KIT_PSE84_AI), which overflowed. They now have 10240 bytes
  (`STACKSIZE`, can be overridden at build time).
- EDHOC: `PLAINTEXT2_SIZE` is computed from `ID_CRED_R_SIZE`. It used
  `ID_CRED_I_SIZE`, so a message_2 with an ID_CRED_R larger than
  `ID_CRED_I_SIZE` was rejected ([#93]).
- EDHOC: a map in ID_CRED_x is kept as sent. A map with a chain of several
  certificates (`x5chain`) or with an unknown label (e.g., `kccs`) made a
  message fail to decode or to encode, and other maps were lost or re-encoded
  ([#94]).
- EDHOC: the initiator now receives a non-empty EAD_4. It decoded EAD_4 as a
  byte string, while the responder sends EAD items, so message_4 failed to
  process ([#96]).
- EDHOC: the initiator now encodes a message_3 larger than the message_2 it
  received. It reported success but sent a truncated message_3 ([#89], [#92]).
- EDHOC: the responder now encodes a message_4 larger than the message_3 it
  received, e.g. one with a large EAD_4. It used the length of message_3 as
  the space for message_4, so encoding failed and the handshake ended with an
  error after message_3 ([#105]).
- OSCORE: with `VLA` defined, a buffer of size 0 is no longer declared as a
  zero-length array, which is undefined behavior in C. `coap_serialize()`
  declared one for a CoAP message without options ([#106]).
- OSCORE: the server replay window records the full sequence number of an
  accepted request. It recorded only the first byte of the Partial IV, so from
  sequence number 256 on nothing was recorded and replayed requests were
  accepted ([#91]).
- EDHOC: C_I, C_R and a `kid` sent as a byte string that has to be sent as an
  int, and an ID_CRED_x map holding only a `kid`, are rejected (RFC 9528
  Sections 3.3.2 and 3.5.3.2). They were accepted in that long form ([#104]).
- OSCORE: a message with an unknown CoAP version is now rejected (RFC 7252
  Section 3), and every Empty message (code 0.00) passes through
  `coap2oscore()` unprotected. Only an Empty ACK did; a Reset or ping was
  encrypted as a request. An Empty message with anything after the header is
  now rejected as a format error (RFC 7252 Section 4.1) ([#102]).
- OSCORE: `MAX_AAD_LEN` fits the longest `kid` and Partial IV. Encoding failed
  once together they exceeded 7 bytes.
- EDHOC: shared secrets and intermediate keys are cleared once used (RFC 9528
  Section 9.8).
- EDHOC: trailing bytes after message_2, message_3 and message_4, and a G_X of
  the wrong length are rejected (RFC 9528 Section 9.8).
- EDHOC: an int `kid` outside -24..23 is rejected (RFC 9528 Section 3.5.3.2).
- OSCORE: `oscore2coap()` sets the Observe option of a notification to the
  three least significant bytes of its Partial IV (RFC 8613 Section 4.1.3.5.2).
  It was always empty, so Observe clients that order notifications by it, such
  as Zephyr's `coap_response_received()`, dropped every notification after the
  first ([#41]).
- OSCORE: a message that already has an OSCORE option is refused, both by
  `coap2oscore()` and inside the decrypted message in `oscore2coap()`
  (RFC 8613 Section 4.1.3.7) ([#110]).
- EDHOC: EAD_1, EAD_2, EAD_3 and EAD_4 are handled as sequences of EAD items
  (RFC 9528 Section 3.8). The initiator wrapped EAD_1 in a byte string, the
  responder ignored an EAD_1 sent as items, and both sides dropped EAD_2 and
  EAD_3 items, so the application never saw them and Signature_or_MAC_2 or
  Signature_or_MAC_3 failed to verify. EAD_4 was passed on without being
  checked ([#108]).
- EDHOC: the responder receives an EAD_3 longer than the EAD_1 it received
  ([#108]).
- EDHOC: `edhoc/buffer_sizes.h` defines `MAX()` only if it is not defined
  yet. Including it after a platform header that defines `MAX()`, e.g.
  Zephyr's `sys/util.h`, caused a macro redefinition warning. This causes
  an error with `-Werror`.

## [3.2.0] - 2026-10-21

### Added

- VS Code dev container (`.devcontainer/`) with Zephyr, the Zephyr SDK and
  debug probe tools, plus Node.js/npm for release versioning ([#86]).

### Changed

- CI: build and test steps run inside the dev container ([#86]).

## [3.1.0] - 2026-10-21

### Upgrade notes

- **Warnings are errors:** the Makefiles and the sample `prj.conf` files now
  build with `-Wall -Werror` / `CONFIG_COMPILER_WARNINGS_AS_ERRORS=y`.
- **`SUITES_I_SIZE` defaults to 2**, which uses slightly more RAM. Set it back
  to `1` in `makefile_config.mk` if you only need one suite.
- **On-the-wire changes:** `kid` and `C_R` are encoded as in RFC 9528. The
  `{ 4 : int }` form of earlier drafts is still accepted on receipt. Retest
  interoperability with peers running older uEDHOC versions.
- **Zephyr:** use `native_sim` instead of `native_posix` and the board name
  `nrf9160dk/nrf9160`.

### Added

- edhoc: a responder accepts `SUITES_I = [6, 2]` as in RFC 9529 ([#85]).
- crypto: `crypto_p256_uncompress_point()` to parse compressed EC points
  ([#75]).
- samples: IPv6 zone identifiers (`%iface`) for link-local addresses ([#73]).
- samples: CoAP Content-Format `application/edhoc+cbor-seq` for EDHOC
  messages ([#72]).
- tests: RFC 9529 trace 2 tests, an empty `C_R` trace and `kid` encoding unit
  tests ([#85]); `coap2oscore` tests for two-byte option deltas/lengths
  ([#70]).
- CI: build all Linux samples ([#74]).

### Changed

- edhoc: `kid` in `ID_CRED_x` is encoded as in RFC 9528 ([#85]).
- build: `SUITES_I_SIZE` defaults to `2` ([#85]).
- build: compile with `-Wall -Werror`; `-Wpedantic` was removed because it
  conflicts with picolibc ([#77]).
- crypto: legacy Mbed TLS bignum/PK APIs and headers are no longer used, so
  the library is ready for TF-PSA-Crypto / Mbed TLS 4.x ([#75], [#79]).
- cbor: the generated CBOR functions no longer take `const` input pointers
  ([#77]).
- deps: Mbed TLS 3.6.5 (LTS), zcbor 0.9.1, compact25519 v1.1.0 and the latest
  cantcoap ([#72], [#75], [#77]).
- CI: `native_sim` replaces `native_posix`, updated Zephyr installation and
  GitHub Actions; deploy only on `main` ([#71], [#76]).

### Removed

- edhoc: internal helper `c_r_is_raw_int()` ([#85]).

### Fixed

- edhoc: `C_R` in `context_2` is encoded as in `message_2`, so MAC_2 matches
  other implementations ([#85]).
- edhoc: an empty `C_R` is kept in `context_2` instead of failing with
  `mac_authentication_failed` ([#82], [#85]).
- edhoc: left-pad short ECDSA `r`/`s` integers when verifying certificate
  signatures ([#83]).
- oscore: handle CoAP options with two-byte option deltas/lengths in
  `inner_outer_option_split()` ([#70]).
- oscore: treat the EDHOC option (21) as Class U ([#78]).
- samples: abort on an invalid IPv6 address ([#73]).
- samples: fix linker errors in the Linux OSCORE server ([#74]).
- CI: fix `No module named jsonschema` ([#84]).

[Unreleased]: https://github.com/eriptic/uoscore-uedhoc/compare/v3.1.1...HEAD
[3.1.1]: https://github.com/eriptic/uoscore-uedhoc/compare/v3.1.0...v3.1.1
[3.1.0]: https://github.com/eriptic/uoscore-uedhoc/compare/v3.0.5...v3.1.0
[#70]: https://github.com/eriptic/uoscore-uedhoc/pull/70
[#71]: https://github.com/eriptic/uoscore-uedhoc/pull/71
[#72]: https://github.com/eriptic/uoscore-uedhoc/pull/72
[#73]: https://github.com/eriptic/uoscore-uedhoc/pull/73
[#74]: https://github.com/eriptic/uoscore-uedhoc/pull/74
[#75]: https://github.com/eriptic/uoscore-uedhoc/pull/75
[#76]: https://github.com/eriptic/uoscore-uedhoc/pull/76
[#77]: https://github.com/eriptic/uoscore-uedhoc/pull/77
[#78]: https://github.com/eriptic/uoscore-uedhoc/pull/78
[#79]: https://github.com/eriptic/uoscore-uedhoc/pull/79
[#82]: https://github.com/eriptic/uoscore-uedhoc/issues/82
[#83]: https://github.com/eriptic/uoscore-uedhoc/pull/83
[#84]: https://github.com/eriptic/uoscore-uedhoc/pull/84
[#85]: https://github.com/eriptic/uoscore-uedhoc/pull/85
[#86]: https://github.com/eriptic/uoscore-uedhoc/pull/86
[#87]: https://github.com/eriptic/uoscore-uedhoc/pull/87
[#93]: https://github.com/eriptic/uoscore-uedhoc/pull/93
[#94]: https://github.com/eriptic/uoscore-uedhoc/pull/94
[#95]: https://github.com/eriptic/uoscore-uedhoc/pull/95
[#96]: https://github.com/eriptic/uoscore-uedhoc/pull/96
[#89]: https://github.com/eriptic/uoscore-uedhoc/issues/89
[#92]: https://github.com/eriptic/uoscore-uedhoc/pull/92
[#91]: https://github.com/eriptic/uoscore-uedhoc/pull/91
[#108]: https://github.com/eriptic/uoscore-uedhoc/pull/108
[#107]: https://github.com/eriptic/uoscore-uedhoc/pull/107
[#105]: https://github.com/eriptic/uoscore-uedhoc/pull/105
[#110]: https://github.com/eriptic/uoscore-uedhoc/pull/110
[#101]: https://github.com/eriptic/uoscore-uedhoc/pull/101
[#104]: https://github.com/eriptic/uoscore-uedhoc/pull/104
[#103]: https://github.com/eriptic/uoscore-uedhoc/pull/103
[#102]: https://github.com/eriptic/uoscore-uedhoc/pull/102
[#106]: https://github.com/eriptic/uoscore-uedhoc/pull/106
[#98]: https://github.com/eriptic/uoscore-uedhoc/pull/98
[#41]: https://github.com/eriptic/uoscore-uedhoc/issues/41
[#115]: https://github.com/eriptic/uoscore-uedhoc/pull/115
