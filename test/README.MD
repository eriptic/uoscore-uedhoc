# Tests

This folder holds the Zephyr ztest application for uoscore and uedhoc.
Twister runs the test configurations, which are listed in [tests.yaml](tests.yaml).

Run all commands from the repository root inside the dev container.

## Quick start

```bash
west twister -T test --integration
```

This command is the one CI runs. It builds and runs every configuration on
`native_sim` and `native_sim/native/64`. See [Check the results](#check-the-results).

## Test configurations

| Name                                 | What it tests                                        | Boards           |
|--------------------------------------|------------------------------------------------------|------------------|
| `uoscore_uedhoc.default`             | Default build                                        | all              |
| `uoscore_uedhoc.vla_message_4`       | Variable-length arrays and EDHOC message 4           | all              |
| `uoscore_uedhoc.tinycrypt`           | TinyCrypt instead of Mbed TLS                        | all              |
| `uoscore_uedhoc.asan`                | AddressSanitizer                                     | `native_sim` only |
| `uoscore_uedhoc.asan.vla`            | AddressSanitizer and variable-length arrays          | `native_sim` only |
| `uoscore_uedhoc.asan.message_4`      | AddressSanitizer and EDHOC message 4                 | `native_sim` only |
| `uoscore_uedhoc.asan.vla_message_4`  | AddressSanitizer, variable-length arrays, message 4  | `native_sim` only |
| `uoscore_uedhoc.asan.kid_context_16` | AddressSanitizer, `MAX_KID_CONTEXT_LEN=16`           | `native_sim` only |
| `uoscore_uedhoc.debug`               | Debug output (build only, not run)                   | all              |

## Run all configurations on a board

Pick the board with `-p`:

```bash
# native_sim, 64-bit
west twister -T test -p native_sim/native/64

# Build only, no hardware needed
west twister -T test -p nrf9160dk/nrf9160 --build-only

# Build, flash and run on a connected board
west twister -T test -p nrf9160dk/nrf9160 --device-testing --device-serial /dev/ttyACM0
west twister -T test -p kit_pse84_ai/pse846gps2dbzc4a/m33 --device-testing --device-serial /dev/ttyACM0
```

## Run one configuration

Use `-s <name>` to run only one configuration from the
[table](#test-configurations):

```bash
west twister -T test -s uoscore_uedhoc.default \
    -p kit_pse84_ai/pse846gps2dbzc4a/m33 \
    --device-testing --device-serial /dev/ttyACM0 \
    -i --clobber-output
```

- `-s uoscore_uedhoc.default` runs only this configuration. To run more than
  one, repeat `-s`.
- `-i` prints the build and test logs in the terminal when something fails.
- `--clobber-output` replaces the old `twister-out/` folder instead of keeping
  it as `twister-out.1`, `twister-out.2` and so on.

Twister skips the `asan*` configurations on hardware boards.

### Without Twister (for debugging)

`west build` can also build one configuration into a normal build folder.
Then you can run it, rebuild it or attach a debugger:

```bash
west build -p always -b native_sim -d build/test -T test/uoscore_uedhoc.default
west build -d build/test -t run
```

## Check the results

Twister writes all its output to `twister-out/` in the repository root.

**Failed configurations.** This command lists the failures from the last run
and gives the command to rerun each one:

```bash
west twister -T test --report-summary
```

**HTML report of all test cases:**

```bash
junit2html twister-out/twister_report.xml twister-out/report.html
```

To view the report, open `twister-out/report.html` in VS Code. Right-click
the file in the Explorer and choose **Show Preview**.

**Logs of one configuration.** Each configuration has its own folder, for
example `twister-out/native_sim_native/host_gnu/.../uoscore_uedhoc.default/`.
It holds two logs:

- `build.log`: the build output
- `handler.log`: the test output

**Crashes on a board.** When the firmware crashes, `handler.log` ends with
`ZEPHYR FATAL ERROR` and the faulting address (`pc`). Use `addr2line` to find
the function at that address:

```bash
arm-zephyr-eabi-addr2line -f -e twister-out/<board>/.../uoscore_uedhoc.default/test/zephyr/zephyr.elf <pc>
```

`arm-zephyr-eabi-addr2line` is in `/usr/local/zephyr-sdk-*/gnu/arm-zephyr-eabi/bin/`.

## Debug output

Debug output is off by default. To turn it on, add
[overlay-debug.conf](overlay-debug.conf):

```bash
west build -p always -b native_sim -d build/test -T test/uoscore_uedhoc.default \
    -- -DEXTRA_CONF_FILE=overlay-debug.conf
west build -d build/test -t run
```

## Dependencies

The library uses two Zephyr modules: zcbor and Mbed TLS (PSA Crypto). Only
compact25519 comes from `externals/`. It provides Ed25519 for EDHOC suites 0
and 1.

TinyCrypt is not part of Zephyr. Because of that, `uoscore_uedhoc.tinycrypt`
builds zcbor and Mbed TLS from `externals/` as well. See
[overlay-external-deps.conf](overlay-external-deps.conf).

## Add a test configuration

1. Add a new entry under `tests:` in [tests.yaml](tests.yaml).
2. Turn library options on or off with `extra_configs`. The options are
   Kconfig symbols, listed in [../zephyr/Kconfig](../zephyr/Kconfig).
3. Add the new entry to the [table](#test-configurations) above.
