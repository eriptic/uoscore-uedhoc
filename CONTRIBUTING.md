# Contributing

## Contents

- [Development environment](#development-environment)
- [Build and test](#build-and-test)
- [Code style](#code-style)
- [Adding or removing source files](#adding-or-removing-source-files)
- [Generated code](#generated-code)
- [Changelog](#changelog)
- [Release process](#release-process)

## Development environment

Use the dev container: open the repository in VS Code and select
**Reopen in Container**. It has Zephyr, the Zephyr SDK, the ARM toolchain and
the debug tools. See [.devcontainer/README.md](.devcontainer/README.md).

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs in the base
image of the dev container and builds only for `native_sim`. Its jobs run in
parallel: library and Linux samples, Twister tests, Zephyr samples, stack
report and test coverage. CI uses the newest commit of Zephyr's `main` branch,
also every Monday, so a change in Zephyr that breaks the build shows up.

## Build and test

Run these commands from the repository root:

```bash
# Library, as in CI (warnings as errors, API headers self-contained)
bash test/ci_scripts/test_library_standalone.sh

# Zephyr tests, all configurations in test/tests.yaml
west twister -T test --integration --exclude-tag hw

# Linux samples
bash test/ci_scripts/test_samples.sh

# Zephyr samples, built and run against each other on native_sim/native/64
bash test/ci_scripts/test_zephyr_samples.sh
```

See [test/README.md](test/README.md) for single configurations, hardware
boards and debug output.

## Code style

- Format C code with [.clang-format](.clang-format): tabs, 8 columns wide,
  80 characters per line.
- Write code comments only where the code needs explanation.

## Adding or removing source files

List every library source file in
[cmake/uoscore_uedhoc_sources.cmake](cmake/uoscore_uedhoc_sources.cmake). The
CMake build and the Zephyr module both use this list. CI checks it:

```bash
cmake -P cmake/check_source_list.cmake
```

Test files are listed in [test/CMakeLists.txt](test/CMakeLists.txt).

## Generated code

Don't edit these files by hand. Change the input and run the script from the
`scripts/` folder:

| Output | Input | Script |
|---|---|---|
| `src/cbor/*.c`, `include/cbor/*.h` | [cddl_models/](cddl_models) | `cd scripts && ./cddl2c.sh` |
| `test_vectors/edhoc_test_vectors_p256_v16.h` | `test_vectors/edhoc_test_vectors_p256_v16.json` | `cd scripts && python3 json2c.py` |

## Changelog

[CHANGELOG.md](CHANGELOG.md) follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/).

With every pull request, add a one-line entry with a link to the pull request
under `## [Unreleased]`, in the matching group (`Added`, `Changed`, `Removed`,
`Fixed`, ...). Describe changes that require action from users under
`Upgrade notes`.

## Release process

1. Choose the version: `major` for incompatible API changes, `minor` for new
   backward-compatible features, `patch` for bug fixes only.
2. In `CHANGELOG.md`, rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`, add a
   new empty `[Unreleased]` section, and update the compare links at the
   bottom of the file. Commit this change.
3. Bump the version. This updates `package.json`, commits it and creates the
   tag `vX.Y.Z`. The working tree must be clean.
   ```bash
   npm version <major|minor|patch> -m "%s"
   ```
4. Push the commit and the tag:
   ```bash
   git push --follow-tags
   ```
