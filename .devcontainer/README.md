# Zephyr Dev Container

A VS Code development container with Zephyr, the Zephyr SDK, the ARM toolchain
and debug probe tools preinstalled.

It is built on
[ghcr.io/embeddedcontainers/zephyr](https://github.com/embeddedcontainers/zephyr)
(`posix` image: Debian with the Zephyr SDK and the host tools for
`native_sim`). The GitHub CI workflow runs in that base image, so CI and the
dev container use the same SDK and host compiler. CI builds only for
`native_sim` and does not use this container.

## Requirements

- Docker
- Visual Studio Code with the **Dev Containers** extension (on Windows also the
  **WSL** extension; clone the repository inside WSL)
- `~/.ssh` on the host if you want to push via SSH from inside the container
  (it is mounted read-only; `~/.gitconfig` is mounted to reuse your git
  identity)

## Getting started

1. Clone the repository and open the folder in VS Code.
2. Click **Reopen in Container** in the notification (or run
   **Dev Containers: Reopen in Container** from the Command Palette, `F1`).
3. The first build takes a while because it downloads Zephyr, the ARM
   toolchain and the debug tools; later starts are fast. Git submodules in `externals/` are
   initialized automatically after the container is created.

The container user `ubuntu` is created with your host UID:GID (recorded in
`.devcontainer/host_ids` by `initializeCommand`), so files in the mounted
workspace keep their owner. If your UID changes or you copy the image to
another machine, rebuild the container.

## Building and running the tests

```sh
west twister -T test --integration --exclude-tag hw
```

See [test/README.md](../test/README.md) for other boards, single
configurations and debug output. The CI scripts in `test/ci_scripts/`
(standalone library check, Linux and Zephyr samples) can be run
the same way from inside the container.

The ROM report is no longer part of CI. To get the flash usage of a build, run
`west build -d <build dir> -t rom_report` in the container.

## Building for the board, flashing and debugging

The hardware board is the Infineon KIT_PSE84_AI (default runner: Infineon
OpenOCD; `-r probe-rs` also works):

```sh
west build -p always -b kit_pse84_ai/pse846gps2dbzc4a/m33 -d build/pse84 -T test/uoscore_uedhoc.default
west flash -d build/pse84
```

J-Link, pyOCD, Infineon OpenOCD and probe-rs are installed. Zephyr's files
for the KIT_PSE84_AI define only the `openocd` and `probe-rs` runners, so with
a J-Link probe use the J-Link tools directly (e.g. `JLinkExe`,
`JLinkGDBServerCLExe`). The container
mounts the host `/dev`, so a probe visible on the host is visible in the
container. udev rules must be installed on the host (Linux/WSL), not in the
container. For the KitProg3 probe of the KIT_PSE84_AI, run on the host, from
the [Infineon OpenOCD](https://github.com/Infineon/openocd/releases) archive:
`sudo openocd/udev_rules/install_rules.sh`. For probe-rs see
[probe-rs udev rules](https://probe.rs/docs/getting-started/probe-setup/#linux%3A-udev-rules).
On Windows/WSL forward
the probe to WSL first with [usbipd-win](https://github.com/dorssel/usbipd-win)
from a Windows terminal:

```powershell
usbipd list
usbipd bind --busid <busid>    # once, elevated
usbipd attach --wsl --busid <busid>
```

The container uses host networking, so the CoAP samples can talk to boards on
the host's network.

## Adding hardware support

Only the Zephyr modules needed for the tests and the Infineon KIT_PSE84_AI are
fetched. To build for other boards, add the required HAL to `name-allowlist` in
[west.yml](west.yml), install the board's debug tools in
[scripts/install_debuggers.sh](scripts/install_debuggers.sh) and rebuild the
container (**Dev Containers: Rebuild Container**).

## Tool versions

To upgrade a tool, change the version in the file listed below and rebuild the
container.

The SDK comes from the base image. When Zephyr's `SDK_VERSION` changes, update
the image tag and digest in the `FROM` line of the [Dockerfile](Dockerfile);
CI reads the image from there. Setting up the Zephyr workspace prints a
warning when the SDK and Zephyr don't match.

| Tool             | Version                     | Pinned in                                        |
| ---------------- | --------------------------- | ------------------------------------------------ |
| Zephyr           | `main` (development branch) | `west.yml` (`revision`)                          |
| Zephyr SDK       | 1.0.1                       | `Dockerfile` (base image tag and digest)         |
| west             | 1.5.0                       | `scripts/install_zephyr.sh`                      |
| Ninja            | 1.13.2                      | `scripts/install_zephyr.sh`                      |
| junit2html       | 31.1.4                      | `scripts/install_zephyr.sh`                      |
| J-Link           | V9.86a                      | `scripts/install_debuggers.sh`                   |
| pyOCD            | 0.46.0                      | `scripts/install_debuggers.sh`                   |
| Infineon OpenOCD | 5.20.0 (5.20.0.5177)        | `scripts/install_debuggers.sh`                   |
| probe-rs         | 0.32.0                      | `scripts/install_debuggers.sh`                   |
