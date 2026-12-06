#!/bin/sh
# Rebuilds every partition of a dynamic zip from its transfer list and new data
# (sdat2img style, .tbp decrypted with the key) and compares sha256 with the images.
# usage: scripts/ota-verify.sh ZIP IMAGES_DIR SCRATCH_DIR [KEY]   (KEY default: $TGZX_TBP_KEY)
set -e
cd "$(dirname "$0")/.."
exec cargo run -q --release -p tgzx-pipeline --example ota_verify -- "$@"
