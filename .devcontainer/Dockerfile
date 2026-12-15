# Dev container for uoscore-uedhoc, see README.md.
#
# Base image: Debian with the Zephyr SDK and the host tools for native_sim,
# from https://github.com/embeddedcontainers/zephyr. CI uses the same image
# (.github/workflows/ci.yml). It is pinned by digest; when Zephyr's
# SDK_VERSION changes, update the tag and the digest here and in ci.yml.
FROM ghcr.io/embeddedcontainers/zephyr:posix-1.0.1SDK@sha256:1b9b6338cb11b07fd8458027fa6da0d265a973d6397053a98b36e8bd46674045

ENV DEBIAN_FRONTEND=noninteractive

# User with the host's UID:GID (see devcontainer.json, initializeCommand)
COPY scripts/configure_user.sh host_ids* /scripts/
RUN chmod +x /scripts/configure_user.sh && \
    /scripts/configure_user.sh

COPY scripts/install_basic_tools.sh /scripts/install_basic_tools.sh
RUN /scripts/install_basic_tools.sh

# ARM toolchain for the board builds, added to the SDK of the base image
RUN "${ZEPHYR_SDK_INSTALL_DIR}/setup.sh" -t arm-zephyr-eabi -c

USER ubuntu
WORKDIR /home/ubuntu
ENV ZEPHYR_DIR=/home/ubuntu/zephyrproject

COPY west.yml /scripts/west.yml
COPY scripts/install_zephyr.sh /scripts/install_zephyr.sh
RUN /scripts/install_zephyr.sh

COPY scripts/install_debuggers.sh /scripts/install_debuggers.sh
RUN /scripts/install_debuggers.sh

ENV VIRTUAL_ENV=${ZEPHYR_DIR}/.venv
ENV ZEPHYR_BASE=${ZEPHYR_DIR}/zephyr
ENV PATH="${VIRTUAL_ENV}/bin:/opt/SEGGER/JLink:/opt/infineon/openocd/bin:/opt/probe-rs:${PATH}"

CMD ["/bin/bash"]
