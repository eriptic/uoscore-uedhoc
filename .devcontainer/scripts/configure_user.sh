#!/bin/bash
set -euo pipefail

# Define variables
USERNAME=ubuntu

apt update && apt install --no-install-recommends -y sudo

# Check if the user already exists
if id "${USERNAME}" &>/dev/null; then
    echo "User '${USERNAME}' already exists. Skipping user creation."
else
    # Create the user if it does not exist
    echo "Creating user '${USERNAME}' and configuring permissions..."
    useradd -ms /bin/bash "${USERNAME}"
fi

# Give the user the host UID:GID (written by initializeCommand in
# devcontainer.json) while the home directory is still empty. VS Code would
# otherwise remap it after the build with a `chown -R` over the whole Zephyr
# workspace, which takes very long.
HOST_IDS_FILE=/scripts/host_ids
if [ -s "${HOST_IDS_FILE}" ]; then
    IFS=: read -r HOST_UID HOST_GID < "${HOST_IDS_FILE}"
    if [ "${HOST_UID}" = "0" ]; then
        echo "Host user is root, keeping the UID of '${USERNAME}'."
    elif [ "${HOST_UID}" != "$(id -u "${USERNAME}")" ] && getent passwd "${HOST_UID}" >/dev/null; then
        echo "UID ${HOST_UID} is already used in the image, keeping the UID of '${USERNAME}'."
    else
        if [ "${HOST_GID}" != "$(id -g "${USERNAME}")" ]; then
            if getent group "${HOST_GID}" >/dev/null; then
                echo "GID ${HOST_GID} is already used in the image, keeping the GID of '${USERNAME}'."
            else
                groupmod -g "${HOST_GID}" "${USERNAME}"
            fi
        fi
        usermod -u "${HOST_UID}" "${USERNAME}"
        chown -R "${USERNAME}:${USERNAME}" "/home/${USERNAME}"
        echo "User '${USERNAME}' now has UID:GID $(id -u "${USERNAME}"):$(id -g "${USERNAME}")."
    fi
fi

usermod -aG sudo "${USERNAME}"
echo "${USERNAME} ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/${USERNAME}
chmod 0440 /etc/sudoers.d/${USERNAME}

# Setup SSH directory
echo "Setting up SSH directory for '${USERNAME}'..."
mkdir -p /home/${USERNAME}/.ssh
chmod 700 /home/${USERNAME}/.ssh
chown -R ${USERNAME}:${USERNAME} /home/${USERNAME}/.ssh

echo "User configuration complete."
