#!/bin/bash
set -euo pipefail

# Sets up the Zephyr workspace: a Python venv with west, Zephyr and the modules
# listed in west.yml, and Zephyr's Python packages. Used by the dev container
# (Dockerfile) and by CI (.github/workflows/ci.yml).
#
# Environment variables:
#   ZEPHYR_DIR       workspace directory (default /home/ubuntu/zephyrproject)
#   WEST_MANIFEST    west.yml to use (default /scripts/west.yml)
#   WEST_MODULES     Zephyr modules to fetch instead of the name-allowlist in
#                    west.yml, e.g. "mbedtls zcbor" (optional)
ZEPHYR_DIR="${ZEPHYR_DIR:-/home/ubuntu/zephyrproject}"
WEST_MANIFEST="${WEST_MANIFEST:-/scripts/west.yml}"
WEST_MODULES="${WEST_MODULES:-}"
VIRTUAL_ENV="${ZEPHYR_DIR}/.venv"
BASHRC_FILE="${HOME}/.bashrc"

# Append a line to ~/.bashrc only if it is not already present (idempotent).
add_to_bashrc() {
    local line="$1"
    if ! grep -qF -- "${line}" "${BASHRC_FILE}" 2>/dev/null; then
        echo "${line}" >> "${BASHRC_FILE}"
    fi
}

# Pinned Python tool versions for reproducible builds.
WEST_VERSION="1.5.0"
JSONSCHEMA_VERSION="4.21.1"
NINJA_VERSION="1.13.2"
JUNIT2HTML_VERSION="31.1.4"

# Install Python virtual environment
echo "Setting up Python virtual environment..."
python3 -m venv "${VIRTUAL_ENV}"
export PATH="${VIRTUAL_ENV}/bin:$PATH"

# Configure Git to improve cloning performance
git config --global http.postBuffer 52428800
git config --global http.version HTTP/1.1

# Install west and initialize Zephyr project
echo "Installing West and initializing Zephyr project..."
pip install "west==${WEST_VERSION}" "jsonschema==${JSONSCHEMA_VERSION}" "ninja==${NINJA_VERSION}" \
	"junit2html==${JUNIT2HTML_VERSION}"
mkdir -p "${ZEPHYR_DIR}/manifest-repo"
cp "${WEST_MANIFEST}" "${ZEPHYR_DIR}/manifest-repo/west.yml"
if [ -n "${WEST_MODULES}" ]; then
	# PyYAML comes with west
	python3 - "${ZEPHYR_DIR}/manifest-repo/west.yml" "${WEST_MODULES}" <<'PY'
import sys
import yaml

path, modules = sys.argv[1:]
with open(path) as f:
    manifest = yaml.safe_load(f)
zephyr = next(p for p in manifest["manifest"]["projects"] if p["name"] == "zephyr")
zephyr["import"]["name-allowlist"] = modules.split()
with open(path, "w") as f:
    yaml.safe_dump(manifest, f, sort_keys=False)
PY
fi
cd "${ZEPHYR_DIR}"
# An existing workspace (e.g. restored from the CI cache) is only updated
if [ ! -d .west ]; then
	west init -l manifest-repo
fi
# Retry west update to tolerate transient network drops during large clones
for attempt in 1 2 3 4 5; do
	if west -v update --fetch-opt="--progress"; then
		break
	fi
	if [ "${attempt}" -eq 5 ]; then
		echo "west update failed after ${attempt} attempts" >&2
		exit 1
	fi
	echo "west update attempt ${attempt} failed; retrying..." >&2
	sleep 5
done
west zephyr-export

# The SDK comes from the base image. Zephyr's build checks that it is
# compatible; this only makes a mismatch easy to spot.
SDK_NEEDED="$(cat "${ZEPHYR_DIR}/zephyr/SDK_VERSION")"
if [ -n "${ZEPHYR_SDK_INSTALL_DIR:-}" ] &&
	[ "$(basename "${ZEPHYR_SDK_INSTALL_DIR}")" != "zephyr-sdk-${SDK_NEEDED}" ]; then
	echo "WARNING: Zephyr asks for SDK ${SDK_NEEDED}, the image has" \
		"${ZEPHYR_SDK_INSTALL_DIR}. Update the image tag and digest" \
		"(.devcontainer/Dockerfile, .github/workflows/ci.yml)." >&2
fi

# Install Python dependencies for Zephyr
echo "Installing Zephyr Python dependencies..."
west packages pip --install

# Add environment configuration to .bashrc
echo "Configuring shell environment for Zephyr OS..."
add_to_bashrc "source ${VIRTUAL_ENV}/bin/activate"
add_to_bashrc "source ${ZEPHYR_DIR}/zephyr/zephyr-env.sh"

echo "Zephyr OS installation and configuration complete."
