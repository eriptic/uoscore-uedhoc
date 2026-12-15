# uOSCORE / uEDHOC -- A Lightweight IoT Security Protocol Stack

![GitHub CI](https://github.com/eriptic/uoscore-uedhoc/actions/workflows/ci.yml/badge.svg)

uOSCORE / uEDHOC is a lightweight C implementation of the IETF protocols [OSCORE (RFC8613)](https://www.rfc-editor.org/rfc/rfc8613.html) and [EDHOC (RFC9528)](https://www.rfc-editor.org/rfc/rfc9528.html), specifically designed for microcontrollers. This implementation is independent of the operating system, cryptographic engine, and, in the case of uEDHOC, the transport protocol. Notably, uOSCORE / uEDHOC operates using only stack memory, avoiding heap allocation.

The OSCORE and EDHOC protocols were developed by the IETF to provide a lightweight alternative to (D)TLS for IoT deployments. Unlike (D)TLS, OSCORE and EDHOC function at the application layer, which is typically [CoAP](https://www.rfc-editor.org/rfc/rfc7252.html) rather than at the transport layer. This allows for end-to-end authenticated and encrypted communication through CoAP proxies—a capability that transport layer security protocols like (D)TLS cannot achieve.

For detailed background information and performance evaluations in terms of speed, RAM, and flash memory requirements, refer to our paper, [The Cost of OSCORE and EDHOC for Constrained Devices](https://arxiv.org/pdf/2103.13832.pdf) and the [Benchmarks](benchmarks.md).

## Enterprise Support
[Eriptic Technologies](https://eriptic.com/) has co-developed uOSCORE / uEDHOC and provides enterprise support services centered around it. Our offerings encompass:
* Integration of uOSCORE / uEDHOC to designated customer platforms. 
* Tailored threat analysis for unique customer use cases.
* Designing security architecture for embedded systems.
* Developing custom embedded security solutions.

For more information visit our website [eriptic.com](https://eriptic.com/) or send us an email uoscore-uedhoc@eriptic.com 

## How to Build and Link

The library is built with CMake 3.28 or newer (the same minimum as Zephyr). The
source files are listed once, in
[cmake/uoscore_uedhoc_sources.cmake](cmake/uoscore_uedhoc_sources.cmake), and
used by every build below.

**Standalone** (for example to get `libuoscore-uedhoc.a`):

```bash
cmake --workflow --preset default # configure + build -> build/default/libuoscore-uedhoc.a
# or step by step:
cmake --preset default            # or: cmake -S . -B build/default -G Ninja
cmake --build --preset default
```

`cmake --list-presets` lists the three presets: `default`,
`legacy-makefile-config` (an example of setting options) and `ci` (the CI
check: warnings as errors, API headers self-contained). The library's test
configurations are Zephyr test scenarios in [test/tests.yaml](test/tests.yaml),
run with Twister (see [test/README.md](test/README.md)).

The archive contains only uoscore-uedhoc. A standalone build also builds its
dependencies from `externals/` as separate libraries (`build/default/externals/`).
If you link the archive by hand, also link Mbed TLS (`libmbedx509.a`,
`libmbedcrypto.a`), zcbor and, by default, compact25519.

**From another CMake project** (recommended): add the repository and link the
target. CMake then passes the library's include paths, its public compile
definitions and its dependencies to your target:

```cmake
add_subdirectory(path/to/uoscore-uedhoc uoscore-uedhoc)
target_link_libraries(my_app PRIVATE uoscore-uedhoc::uoscore-uedhoc)
```

The library links the dependencies by target name (`MbedTLS::mbedx509`,
`MbedTLS::mbedcrypto`, `zcbor`, `compact25519`, `tinycrypt`). Define them before
`add_subdirectory()`, let it find an installed Mbed TLS with `find_package`, or
set `UOSCORE_UEDHOC_VENDORED_DEPS=ON` to build them from `externals/`. The
Linux samples show this, see [samples/linux_sample.cmake](samples/linux_sample.cmake).

**Zephyr**: the repository is a Zephyr module. Add it to your west manifest
(or to `ZEPHYR_EXTRA_MODULES`) and enable it in `prj.conf`:

```
CONFIG_UOSCORE=y
CONFIG_UEDHOC=y
```

The module uses Zephyr's zcbor (`CONFIG_ZCBOR`, `CONFIG_ZCBOR_CANONICAL`) and
PSA Crypto/Mbed TLS modules. All options are in [zephyr/Kconfig](zephyr/Kconfig).

## Dev Container

The repository contains a VS Code dev container with Zephyr, the Zephyr SDK and debug probe tools preinstalled. Open the folder in VS Code and select **Reopen in Container** to build and run the tests without installing a local toolchain. The CI uses the same container. See [.devcontainer/README.md](.devcontainer/README.md) for details.

## Test coverage
* [Test coverage report uOSCORE](https://eriptic.github.io/uoscore-uedhoc/src/oscore/index.html)
* [Test coverage report uEDHOC](https://eriptic.github.io/uoscore-uedhoc/src/edhoc/index.html)


## Project (Folder) Structure

```
.
|---cddl_models/
|---externals/
|---include/
|---samples/
|---scripts/
|---src/
|---test/
|---test_vectors/
```
* The folder `cddl_models` contains CDDL models for all CBOR structures.
* The folder `externals` contains the external libraries and tools as git submodules.
* The folder `include` contains all header file.
* The folder `samples` contains some usage examples.
* The folder `scripts` contains scripts for generatinc C code from CDDL models and converting the json formatted EDHOC test vectors to a C header
* The folder `src` contains all source file.
* The folder `test` contains automated tests. 
* The folder `test_vectors` contains tests vectors. 

## API and Usage Model

#### uOSCORE

The API of uOSCORE consists of four functions: 
* `oscore_context_init()`,
* `oscore_context_deinit()`,
*  `coap2oscore()` and 
*  `oscore2coap()`.

`coap2oscore()` and `oscore2coap()` convert CoAP to OSCORE packets and vice versa. `oscore_context_init()` initializes the OSCORE security context. 

First, `oscore_context_init()` function needs to be called on the client and server side, then `coap2oscore()` and `oscore2coap()`  are called just before sending or receiving packets over the network.

With Mbed TLS, the master secret can be given as a PSA key ID in `master_secret_id` instead of `master_secret`. The key must be of type `PSA_KEY_TYPE_DERIVE` with the algorithm `PSA_ALG_HKDF(PSA_ALG_SHA_256)` and the usage `PSA_KEY_USAGE_DERIVE`, and PSA must support HKDF (`PSA_WANT_ALG_HKDF`). The Sender and Recipient Keys are then derived into volatile PSA keys. Call `oscore_context_deinit()` to destroy them before the context is initialized again, e.g., after a new EDHOC run, or discarded.

<img src="oscore_usage.svg" alt="drawing" width="600"/>


#### uEDHOC

The API of uEDHOC consists of four functions:
*  `ephemeral_dh_key_gen()`
* `edhoc_initiator_run()`,
* `edhoc_responder_run()`,
* `edhoc_exporter()`,

`ephemeral_dh_key_gen()` is used to generate fresh ephemeral DH keys before running the protocol. This function requires a random seed suable for cryptographic purposes. `edhoc_initiator_run()` and `edhoc_responder_run() ` has to be called on the initiator and responder side respectively. They return the External Authorization data `EAD_x`,  the derived shared secret `PRK_out`.   `PRK_out` is used as input for `edhoc_exporter()` to derive application specific keys, e.g., OSCORE master secret and OSCORE master salt.

The EDHOC protocol requires the exchange of three messages (and an optional message 4) which is independent of the underlying message transport protocol. For example [appendix-A.2 in the EDHOC specification](https://datatracker.ietf.org/doc/html/draft-ietf-lake-edhoc-15#appendix-A.2) describes how  EDHOC can be transferred over CoAP, however CoAP is not mandatory. In order to be independent of the transport protocol uEDHOC uses two callback functions which need to be implemented by the user for handling the sending and receiving of messages. These functions are:

```c
/**
 * @brief   The user should call inside this function its send function. 
 *
 * 
 * @param   sock a pointer used to identify the rx chanel, 
 *          e.g. a socket handler
 * @param   data data to be send
 */
enum err tx(void *sock, struct byte_array *data);

/**
 * @brief   The user should call inside this function its receive 
 *          function. The user should copy the received data in \p data.
 *          
 *          THE USER MUST MAKE SURE THAT HE/SHE IS NOT WRITING DATA OUTSIDE THE 
 *          RECEIVE BUFFER, I.E., THE LENGTH OF THE RECEIVED DATA IS SMALLER 
 *          THAN \p data->len. 
 * 
 *          After copying, the length of the received data should be written 
 *          in \p data->len.
 *
 * 
 * @param   sock a pointer used to identify the rx chanel, 
 *          e.g. a socket handler
 * @param   data the received message must be copied here
 */
enum err rx(void *sock, struct byte_array  *data);
```

Note that uEDHOC does not provide correlation of messages. Correlation may be handled on the transport layer completely or partially. In cases when the correlation cannot be handled by the transport protocol the edhoc message needs to be prepended with a connection identifier, that is used on the other side to determine to which session a given message belongs. In order to remain conform with the specification in the cases where the transport cannot handle correlation a connection identifier needs to be prepended in `tx()` function and removed in the `rx()` function.


## Supported Cipher Suites

##### uOSCORE

| Algorithms                  |
| --------------------------- |
| AES-CCM-16-64-128,  SHA-256 |

##### uEDHOC


| Suit | Algorithms                                                                 |
| ---- | -------------------------------------------------------------------------- |
| 0    | AES-CCM-16-64-128, SHA-256, 8, X25519, EdDSA, AES-CCM-16-64-128, SHA-256   |
| 1    | AES-CCM-16-128-128, SHA-256, 16, X25519, EdDSA, AES-CCM-16-64-128, SHA-256 |
| 2    | AES-CCM-16-64-128, SHA-256, 8, P-256, ES256, AES-CCM-16-64-128, SHA-256    |
| 3    | AES-CCM-16-128-128, SHA-256, 16, P-256, ES256, AES-CCM-16-64-128, SHA-256  |




## Using Different Cryptographic Libraries or Hardware Accelerators

The logic of uOSCORE and uEDHOC is independent form the cryptographic library, i.e., the cryptographic library can easily be exchanged by the user. For that the user needs to provide implementations for the functions specified in `crypto_wrapper.c`. 

## Preventing Nonce Reuse Attacks in OSCORE

AES keys should never be used more than once with a given nonce, see [RFC5084](https://datatracker.ietf.org/doc/html/rfc5084). In order to avoid this situation, the user has 2 options while creating context structure:
- setting `fresh_master_secret_salt = true`, when given context is new (freshly obtained e.g. with EDHOC)
- setting `fresh_master_secret_salt = false`, when the same context is used between reboots/reconnections. In this case, the user must enable Non-volatile Memory support (`UOSCORE_UEDHOC_NVM_SUPPORT=ON` in CMake, `CONFIG_UOSCORE_NVM_SUPPORT=y` in Zephyr; both define `OSCORE_NVM_SUPPORT`) and implement two functions that require access to NVM (see below). In Zephyr, the module implements them with the settings subsystem; set `CONFIG_UOSCORE_NVM_CUSTOM=y` to provide your own.

Note that using NVM support is independent of the parameter above. Although it is required for using the same context multiple times, it will also be utilized (if enabled) to store context obtained with EDHOC, enabling the user to reuse it after the reboot. This behaviour is useful in situations where multiple sessions need to be stored on a device, while at the same time being able to start a completely new session with EDHOC. When such feature is not needed, `OSCORE_NVM_SUPPORT` can be disabled so only fresh sessions are acceptable.

   ```c
   /**
   * @brief When the same OSCORE master secret and salt are reused through
   *        several reboots of the device, e.g., no fresh shared secret is
   *        derived through EDHOC (or some other method) the Sender Sequence 
   *        Number MUST be stored periodically in NVM. 
   * @param nvm_key part of the context that is permitted to be used for identifying the right store slot in NVM.
   * @param	ssn SSN to be written in NVM.
   * @retval ok or error code if storing the SSN was not possible.
   */
   enum err nvm_write_ssn(const struct nvm_key_t *nvm_key, uint64_t ssn);

   /**
   * @brief When the same OSCORE master secret and salt are reused through
   *        several reboots of the device, e.g., no fresh shared secret is
   *        derived through EDHOC (or some other method) the Sender Sequence 
   *        Number MUST be restored from NVM at each reboot. 
   * @param nvm_key part of the context that is permitted to be used for identifying the right store slot in NVM.
   * @param	ssn SSN to be read out from NVM.
   * @retval ok or error code if the retrieving the SSN was not possible.
   */
   enum err nvm_read_ssn(const struct nvm_key_t *nvm_key, uint64_t *ssn);
   ```  

## Additional configuration options

The configuration is a set of named options. In the standalone/CMake build they
are cache variables (`-D<name>=<value>` or a preset in
[CMakePresets.json](CMakePresets.json)); in Zephyr they are Kconfig symbols.
Options that change public headers are passed to your application as well, so
the application and the library always use the same values.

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

`<SIZE>` is one of the buffer sizes in `include/edhoc/buffer_sizes.h` (`EAD_SIZE`,
`C_I_SIZE`, `C_R_SIZE`, `ID_CRED_I_SIZE`, `ID_CRED_R_SIZE`, `CRED_I_SIZE`,
`CRED_R_SIZE`, `SUITES_I_SIZE`) or an OSCORE limit (`OSCORE_MAX_PLAINTEXT_LEN`,
`E_OPTIONS_BUFF_MAX_LEN`, `I_OPTIONS_BUFF_MAX_LEN`, `K_SSN_NVM_STORE_INTERVAL`,
`F_NVM_MAX_WRITE_FAILURE`, `OSCORE_INTERACTIONS_COUNT`,
`OSCORE_SERVER_REPLAY_WINDOW_SIZE`, `OSCORE_MAX_URI_PATH_LEN`,
`MAX_KID_CONTEXT_LEN`). In Zephyr, set them with `EXTRA_CFLAGS`, e.g.
`west build ... -- -DEXTRA_CFLAGS=-DMAX_KID_CONTEXT_LEN=16`. The preset
`legacy-makefile-config` reproduces the values of the former `makefile_config.mk`.

Mbed TLS (PSA Crypto) is always required; `TINYCRYPT` and `COMPACT25519` add
alternative implementations for some operations. Supported combinations:

| Protocol | Suite | Method | Engines |
|---|---|---|---|
| OSCORE | | | MBEDTLS (optionally with TINYCRYPT) |
| EDHOC | 0/1 | 0/1/2 | MBEDTLS with COMPACT25519 (Ed25519 signatures) |
| EDHOC | 0/1 | 3 | MBEDTLS |
| EDHOC | 2/3 | 0/1/2/3 | MBEDTLS |

## Changelog and Release Process
All notable changes are documented in [CHANGELOG.md](CHANGELOG.md), following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

* **With every pull request:** add a one-line entry with a link to the pull request under `## [Unreleased]` in the matching group (`Added`, `Changed`, `Removed`, `Fixed`, ...). Describe changes that require action from users under `Upgrade notes`.
* **To create a release:**
  1. Choose the version: `major` for incompatible API changes, `minor` for new backward-compatible functionality, `patch` for bug fixes only.
  2. In `CHANGELOG.md`, rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`, add a new empty `[Unreleased]` section, and update the compare links at the bottom of the file. Commit this change.
  3. Bump the version, which updates `package.json`, commits it and creates the tag `vX.Y.Z` (requires a clean working tree):
     ```bash
     npm version <major|minor|patch> -m "%s"
     ```
  4. Push the commit and the tag:
     ```bash
     git push --follow-tags
     ```
