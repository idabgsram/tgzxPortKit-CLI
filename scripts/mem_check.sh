#!/bin/sh
# Memory check: runs the main image paths on a real super image under a 1 GiB
# memory cap (no swap) and prints the peak RSS of each step.
#
#   scripts/mem_check.sh SUPER_IMG WORKDIR
#
# Linux only; needs systemd-run (user scope), /usr/bin/time and jq.
# WORKDIR needs about 4x the size of the super image free.
set -eu

[ $# -eq 2 ] || { echo "usage: $0 SUPER_IMG WORKDIR" >&2; exit 2; }
SUPER=$1
WORK=$2
ROOT=$(cd "$(dirname "$0")/.." && pwd)

cargo build --release --manifest-path "$ROOT/Cargo.toml" -p tgzx-cli >&2
TGZX=$ROOT/target/release/tgzx
mkdir -p "$WORK"
LOG=$WORK/mem_check.log
: > "$LOG"

# step NAME CMD... : run CMD under the cap, record time and max RSS
step() {
    name=$1
    shift
    tf=$WORK/.time.$$
    if ! systemd-run --user --scope -q -p MemoryMax=1G -p MemorySwapMax=0 \
        /usr/bin/time -v -o "$tf" "$@" > "$WORK/.out.$$" 2>"$WORK/.err.$$"; then
        echo "FAIL $name" | tee -a "$LOG" >&2
        cat "$WORK/.err.$$" >&2
        [ -f "$tf" ] && grep -E 'Maximum resident|Exit status|signal' "$tf" >&2
        exit 1
    fi
    rss=$(sed -n 's/.*Maximum resident set size (kbytes): //p' "$tf")
    el=$(sed -n 's/.*Elapsed (wall clock) time.*: //p' "$tf")
    printf '%-28s %8s KiB  %s\n' "$name" "$rss" "$el" | tee -a "$LOG"
    rm -f "$tf"
}

step "info" "$TGZX" utils info "$SUPER" --json
cp "$WORK/.out.$$" "$WORK/super.json"

step "lpunpack" "$TGZX" utils lpunpack "$SUPER" "$WORK/parts"

# The system partition: system, or system_a on A/B devices.
SYS=$(jq -r '[.partitions[] | select(.size > 0) | .name | select(test("^system(_a)?$"))][0]' "$WORK/super.json")
[ "$SYS" != null ] || { echo "no system partition" >&2; exit 1; }
"$TGZX" utils info "$WORK/parts/$SYS.img" --json > "$WORK/sys.json"
SYSTYPE=$(jq -r .type "$WORK/sys.json")

if [ "$SYSTYPE" = erofs ]; then
    step "convert erofs->ext4" "$TGZX" utils convert "$WORK/parts/$SYS.img" "$WORK/system.ext4.img" --to ext4
    step "convert ext4->erofs" "$TGZX" utils convert "$WORK/system.ext4.img" "$WORK/system.erofs.img" --to erofs
    NEWSYS=$WORK/system.erofs.img
else
    step "convert ext4->erofs" "$TGZX" utils convert "$WORK/parts/$SYS.img" "$WORK/system.erofs.img" --to erofs
    step "convert erofs->ext4" "$TGZX" utils convert "$WORK/system.erofs.img" "$WORK/system.ext4.img" --to ext4
    NEWSYS=$WORK/system.ext4.img
fi

# Workspace round trip of the original system image: unpack to tree/ + meta.db,
# then repack to EROFS.
rm -rf "$WORK/ws"
step "unpack (workspace)" "$TGZX" utils unpack "$WORK/parts/$SYS.img" "$WORK/ws"
step "repack ws->erofs" "$TGZX" utils repack "$WORK/ws" "$WORK/system.ws.erofs.img" --to erofs

# Rebuild a sparse super with the converted system image: same device size, slots,
# metadata size and groups; partitions sized to their (new) images, rounded to 1 MiB.
set -- --device-size "$(jq .size "$WORK/super.json")" \
    --metadata-size "$(jq .metadata_size "$WORK/super.json")" \
    --metadata-slots "$(jq .slots "$WORK/super.json")" --sparse \
    --output "$WORK/super.new.img"
for g in $(jq -r '.groups[] | "\(.name):\(.max_size)"' "$WORK/super.json"); do
    set -- "$@" --group "$g"
done
for row in $(jq -r '.partitions[] | "\(.name):\(.readonly):\(.group):\(.size)"' "$WORK/super.json"); do
    IFS=: read -r name ro group size <<EOT
$row
EOT
    attr=none
    [ "$ro" = true ] && attr=readonly
    if [ "$size" -gt 0 ]; then
        img=$WORK/parts/$name.img
        [ "$name" = "$SYS" ] && img=$NEWSYS
        bytes=$(stat -c %s "$img")
        size=$(( (bytes + 1048575) / 1048576 * 1048576 ))
        set -- "$@" --image "$name=$img"
    fi
    set -- "$@" --partition "$name:$attr:$size:$group"
done
step "lpmake (sparse)" "$TGZX" utils lpmake "$@"
step "info (new super)" "$TGZX" utils info "$WORK/super.new.img"

rm -f "$WORK/.out.$$" "$WORK/.err.$$"
echo "all steps passed under MemoryMax=1G; log: $LOG"
