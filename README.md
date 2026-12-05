# tgzxPortKit

tgzxPortKit ports Android ROMs between devices. It takes a **source ROM** (the firmware of
another phone) and a **target device** (the phone that will run it) and builds a flashable
`super.img` for the target, from the source's system-side partitions and the target's vendor
side, following per-ROM and per-device recipes.

It needs no root, no `mount` and no `sudo`, and is meant to run on Linux, macOS and Windows,
on machines with little RAM. Supported: Android 12 and newer, Treble/GKI devices.

## Status

Work in progress: the engine crates (image formats) are being built. See

## Build

```sh
cargo build --release      # binary: target/release/tgzx
cargo test --workspace
```

## License

MIT, see `LICENSE`.
