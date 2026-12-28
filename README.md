# tgzxPortKit

tgzxPortKit is a command line tool (`tgzx`) for porting Android ROMs from one phone to
another.

You give it two things:

- a **source ROM**: the firmware of another phone, whose system you want to run;
- a **target device**: the phone you want to run it on.

`tgzx` takes the system side of the source ROM (system, system_ext, product, ...) and the
vendor side of your phone (vendor, odm, kernel modules, ...). It runs the recipe scripts
that make them work together. Then it builds new partition images and, if you ask for it,
a zip you can flash.

It does not need root, `sudo` or `mount`. All image work (ext4, EROFS, sparse images,
super images, payload.bin, Samsung tar files, Sony `.sin`, LG `.kdz`) is built into the tool.

Supported: Android 12 and newer, on Treble/GKI devices.

## A few words first

These words come up a lot in this README.

- **Partition**: a named area of the phone's storage, like `system`, `vendor` or `boot`.
  A ROM is mostly a set of partition images.
- **Super partition**: on newer phones, `system`, `vendor`, `product` and friends are not
  separate partitions. They all live inside one big partition called `super`. The
  `super.img` file holds all of them plus a small table that says where each one is.
- **Slot A/B**: many phones keep two copies of each partition, slot A and slot B (for
  example `system_a` and `system_b`). The phone runs from one slot. An update can be
  written to the other one. Phones without this are called "non-A/B".
- **ext4** and **EROFS**: two file system formats for partition images. ext4 can be
  changed on the phone, which is handy while testing. EROFS is read-only and compressed,
  so it is smaller. Many recent stock ROMs use EROFS.
- **Sparse image**: an image file where long runs of empty space are left out. It is
  smaller on disk. `fastboot` can flash sparse images directly.
- **Flashable zip**: a zip that you install from a custom recovery (for example TWRP or
  OrangeFox). A small program inside the zip, the *updater*, writes the partitions.
- **Recipe**: a folder with a config file and shell scripts that tells `tgzx` how to
  handle one ROM or one device.

## Install

### Download

Get the zip for your computer from the
[releases page](https://github.com/idabgsram/tgzxPortKit-CLI/releases/latest):

| Your computer | File | Needs |
| --- | --- | --- |
| Windows, Intel or AMD | `tgzx-<version>-windows-x64.zip` | Windows 10 or newer, 64-bit |
| Windows on ARM | `tgzx-<version>-windows-arm64.zip` | Windows 11 |
| Linux, Intel or AMD | `tgzx-<version>-linux-x64.zip` | any 64-bit distribution |
| Linux on ARM | `tgzx-<version>-linux-arm64.zip` | any 64-bit distribution |

Unpack it and put `tgzx` (`tgzx.exe` on Windows) in a folder in your `PATH`. It is a
single program with everything built in: no installer and no extra libraries. On Windows
you do not need WSL, Cygwin, MSYS2 or the Visual C++ Redistributable, and no
administrator rights. `SHA256SUMS.txt` on the releases page has the checksum
of each zip.

Some recipe scripts also use a few Java tools, see
[External tools](#1-external-tools) below.

### Build it yourself

You need Rust (a recent stable version, from <https://rustup.rs>), git, a C compiler and
`protoc` (on Debian/Ubuntu: `sudo apt install build-essential protobuf-compiler`).

```sh
git clone https://github.com/idabgsram/tgzxPortKit-CLI.git tgzxPortKit-cli
cd tgzxPortKit-cli
cargo build --release
```

The program is now at `target/release/tgzx`. Copy it to a folder in your `PATH`, or
install it with cargo:

```sh
cargo install --path cli
```

### First check

Check that it works:

```sh
tgzx --version
tgzx --help
```

Every command has its own help, for example `tgzx make --help`.

You also need the **recipes**: a resources folder with your ROM and device recipes. Start
from the example resources. They have a commented sample source ROM and a sample device
that show every script and config key:

```sh
git clone -b cli-release https://github.com/idabgsram/tgzxPortKit_Public_Resources.git resources
tgzx sh --check resources
```

Its README explains how to make your own recipes from the samples. By default `tgzx`
looks for a folder called `resources` in the current folder. You can also point to it
with `--resources <dir>`, or set it once:

```sh
export TGZX_RESOURCES=/path/to/resources
```

## First-time setup

### 1. External tools

Most of the work is done by `tgzx` itself. But some recipe scripts patch Java code inside
the ROM (for example `services.jar`). For that they run a few Java tools: APKEditor,
apktool and smali/baksmali. They also need Java.

See what you have:

```sh
tgzx tools check
```

For each tool it shows whether it was found, its version, what needs it, and how to fix
it if it is missing. It also lists which recipe scripts use each tool.

Download the tools:

```sh
tgzx tools fetch
```

This downloads fixed, tested versions from the official project pages. It checks each
file against a known checksum (sha256) before using it. The files go to your cache folder,
and nowhere else:

- Linux: `~/.cache/tgzx/tools` (or `$XDG_CACHE_HOME/tgzx/tools`)
- macOS: `~/Library/Caches/tgzx/tools`
- Windows: `%LOCALAPPDATA%\tgzx\tools`

You can fetch only some tools: `tgzx tools fetch apkeditor smali`. Use `--force` to
download again.

Some tools are not downloaded by `tgzx`. You install them with your system's package
manager, and `tgzx tools check` tells you how:

- **Java 17 or newer** (needed). For example `sudo apt install openjdk-21-jre-headless`.
- zipalign, apksigner, 7z (optional; `tgzx make` does not need them).

**Android Image Kitchen** (AIK) cannot be downloaded automatically, because its download
site blocks scripts. If you need it, download `AIK-Linux-v3.8-ALL.tar.gz` in your browser
from the AIK thread on XDA, then run:

```sh
tgzx tools fetch aik --file ~/Downloads/AIK-Linux-v3.8-ALL.tar.gz
```

`tgzx` checks the file and unpacks it into the cache folder. AIK has no automatic
download, so if you already have an unpacked `AIK-Linux` folder, you can also simply use
it with `--tools` (see below).

### Use tools you already have (`--tools`)

If you keep some tools in a folder of your own, add that folder with `--tools <dir>`. It
works with `tgzx make` and with `tgzx tools check`. The folder must use the same layout
as the cache folder, for example:

```
my-tools/
  AIK-Linux/unpackimg.sh
  apkeditor/APKEditor.jar
```

`tgzx` looks for each tool on its own: first in your `--tools` folders, in the order you
gave them, and then in the cache folder. So you can take AIK from your own folder and
everything else from the cache. You can give `--tools` more than once, or give a list
separated by `:` (`;` on Windows), like `--tools ~/my-tools:/opt/android-tools`.

`tgzx tools check --tools ~/my-tools` shows which folder each tool was found in.

### 2. Your key

Release zips keep the ROM data in an encrypted format called `.tbp` (more on that below).
For this you need your own key. Create it once:

```sh
tgzx key init
```

The key is a small random file at `~/.config/tgzx/tbp.key` (or at the path in
`$TGZX_TBP_KEY`). Only you can read it.

**Back it up.** Copy the key file somewhere safe. If you lose it, you can make a new one,
but it will be a different key. Zips you already built keep working, because each zip
carries what it needs. But anything you build later will be made with the new key.

To see which key you have without showing the key itself:

```sh
tgzx key show
```

This prints a short fingerprint (8 characters). `tgzx key init --force` replaces your key;
only do that if you really mean it.

## Build a ROM

```sh
tgzx make <rom> <device> <build type>
```

- `<rom>` is a folder name under `resources/sources/`.
- `<device>` is a folder name under `resources/base_devices/sdk<N>/`.
- `<build type>` is `debug` (the default) or `release`.

For example:

```sh
tgzx make myrom myphone debug
```

Before it starts, `make` checks that the tools its recipe scripts need are there (in your
`--tools` folders or the cache folder). If one is missing, it stops right away and prints
the exact `tgzx tools fetch ...` command to run. You can also pass
`--tools <dir that contains it>` instead.

A build takes a while (often more than half an hour) and needs a lot of free disk space.
`make` prints one line for each step, with the time so far.

### debug or release?

- **debug** is for testing on your own phone. Images are built as **ext4** (as set in the
  device recipe), so you can still change files on the phone while you look for bugs.
  You flash the images or the super image yourself.
- **release** is for the public. Images are built as **EROFS**, which is smaller and
  read-only, and `make` also builds the package the device recipe asks for, usually a
  flashable zip.

Which file system each build type uses comes from the device recipe's `config`
(`DEVICE_IMAGE_OUTPUT_FILESYSTEM` for debug, `DEVICE_IMAGE_RELEASE_OUTPUT_FILESYSTEM` for
release).

### Where the output goes

Everything goes into the work folder, `./work` by default (change it with `--work <dir>`):

| Folder | What is in it |
| --- | --- |
| `work/out/<rom>_<device>_out/images/` | one image per partition, like `system.img` |
| `work/out/<rom>_<device>_out/super.img` | the super image, as a sparse image (when the device recipe builds one) |
| `work/out/<rom>_<device>_out/*.zip` | the release zip (release builds) |
| `work/inputs/` | partition images taken out of the firmware files, kept for the next build |
| `work/logs/` | logs, for example of the SELinux policy check |
| `work/build/` | temporary workspaces; removed after a good build (keep them with `--keep-work`) |
| `work/tools/<rom>_<device>_<build type>/` | the tools folder the recipe scripts get (see below); removed after a good build unless you use `--keep-work` |

At the end `make` prints the path of each image, the super image and the zip.

Other useful options: `--tools <dir>` to add a tools folder of your own (searched before
the cache folder), `--tbp-key <file>` to use another key, `--json` for output a script can
read.

### Faster first boot: reodex (optional)

A ROM comes with its Java code already compiled for the phone: a **boot image**
(`system/framework/<cpu>/boot*.art`, `.oat`, `.vdex`) and **odex** files next to jars and
apps (`.../oat/<cpu>/*.odex`, `.vdex`). When your recipes patch a jar or an app, for
example `framework.jar` or `services.jar`, those compiled files no longer match. The phone
notices, throws them away and compiles everything again. You see this as a very slow first
boot, sometimes with an "Optimizing apps" screen, and the phone stays slower until it is
done.

The reodex step fixes this during the build. It is **off** unless you turn it on.

| Setting | What it does |
| --- | --- |
| `DEVICE_REODEX=true` in the device `config` (or `SOURCE_REODEX=true` in the ROM `config`) | compile the out-of-date files again |
| `DEVICE_REODEX=deodex` | only delete the out-of-date files: the phone compiles them on its first boot. Slow, but always safe |
| `DEVICE_REODEX=false`, or no setting | do nothing (the default) |

`tgzx make ... --reodex` does the same for one build without changing a recipe
(`--reodex=deodex` and `--reodex=false` work too). The command line wins over the device
`config`, and the device `config` wins over the ROM `config`.

What it does:

1. It compares every jar and app of the built partitions with the ones in the source ROM.
   Only the dex code counts, so a change in an app's resources or manifest does not make
   anything out of date.
2. If a jar of the boot image changed, it builds the boot image again, and then every
   odex file, because they all depend on it. If only `services.jar` or an app changed, it
   only rebuilds the odex files of those (and of the jars that load them).
3. It compiles with the ROM's own `dex2oat`, the exact one the phone has, taken from the
   built images (`/system/bin` on Android 8.1 and 9, the ART module on Android 10 and
   newer). It uses the same settings the ROM was built with: the compiler filter of each
   old file, the boot image profile when the ROM has one, the boot image address, and
   the CPU settings from the ROM (`dalvik.vm.isa.<cpu>.variant` / `.features`).
4. It checks every new odex file: each one must point at the new boot image. If one does
   not, the build stops.

Files that were already out of date in the source ROM itself (this happens with some
prebuilt apps) are left as they are.

Requirements:

- **Linux.** On Windows, use `DEVICE_REODEX=deodex` instead.
- **qemu user-mode emulation.** The ROM's `dex2oat` is a phone program, so it runs through
  `qemu-aarch64`. Install it once: `sudo apt install qemu-user-static` on Debian/Ubuntu,
  `sudo dnf install qemu-user-static` on Fedora, `sudo pacman -S qemu-user-static` on Arch.
  If you keep qemu somewhere else, set `TGZX_QEMU` to the path of `qemu-aarch64`. Without
  qemu, `make` stops at the start with a message; use `DEVICE_REODEX=deodex` instead.
- Time and space: it compiles hundreds of files. Expect it to add several minutes to a
  build (more for a full boot image rebuild).

Supported: Android 8.1 up to 16.

If the CPU settings found in the ROM do not suit your phone, set them in the device
`config`, for example `DEVICE_REODEX_ARM64_VARIANT=cortex-a55` and
`DEVICE_REODEX_ARM64_FEATURES=default` (`ARM_` for 32-bit).

Every `dex2oat` run writes its full output to `work/logs/<rom>_<device>/reodex/`. If the
step fails, look there first. When in doubt, switch to `DEVICE_REODEX=deodex`: the ROM then
boots slower the first time, but it boots.

## The release zip

With `release`, and when the device recipe says `DEVICE_BUILD_OUTPUT=dynamic_zip`, `make`
builds a flashable zip named like `<rom>_<date>_<device>_release_ota.zip`.

In simple terms, the zip contains:

- the **updater**, the program that runs in recovery and does the work;
- the **updater script**, which checks that the phone is the right model and then lists
  what to write;
- for each partition, a **transfer list** (which blocks to write) and the partition data;
- a list of changes for the super partition (it removes the old partitions of the slot and
  adds the new ones with their new sizes);
- extra images from the recipe, like `boot.img`, that are written as they are.

**The `.tbp` data.** By default the partition data is stored as `.tbp` files. That is
compressed data, encrypted with your key. The key is stored inside the zip's own updater,
so **the `.tbp` data can only be installed with the updater of that same zip**. Common
tools that unpack ROM zips cannot open it. This keeps people from simply taking the
images out of your zip and reusing them. It is not unbreakable: someone with enough time
and skill could still get the data out. Think of it as a lock on the door, not a safe.

Because each zip is built with your key, **a zip you build is yours**. It also means you
should keep your key to yourself and keep a backup (see above).

If a device recipe sets `DEVICE_RELEASE_NEW_DATA_FORMAT=br`, the data is stored as plain
brotli files (`.new.dat.br`) instead, with no key.

**Slots.** By default the zip does not name a slot. The updater finds out which slot the
phone is running when you flash it, and writes that slot (or no slot on a non-A/B phone).
A device recipe can name a fixed slot with `DEVICE_RELEASE_TARGET_SLOT=a` or `b`.

**Your own texts in recovery.** While the zip is being flashed, the recovery shows a logo,
a short notice and a last line. You can replace each of them with a plain text file in a
folder called `updater_text`:

| File | Replaces |
| --- | --- |
| `header.txt` | the TGZX logo at the top |
| `notice.txt` | the lines under it ("WARNING: THIS ROM IS FREE ...") |
| `footer.txt` | the last line, after "Flash done!" (for example `Visit example.org`) |

A text without a file keeps its default. An empty file removes the text. Put the folder
in one of these places. If the same file exists in more than one, the first in this list
is used:

1. `sources/<rom>/release/<device>/updater_text/`: this ROM on this device
2. `sources/<rom>/release/updater_text/`: this ROM on every device
3. `base_devices/sdk<N>/<device>/release/updater_text/`: every ROM on this device
4. `common/global/release/updater_text/`: everything you build

Keep lines short (about 45 characters) and use plain letters: many recoveries cut long
lines and cannot show every symbol.

Some device recipes ask for `super_zip` instead. Then the zip simply contains the output
folder (images and super image) plus the files in the device recipe's
`release/super_zip/` folder.

## Update a single partition: `tgzx ota-zip`

Sometimes you only changed one partition, for example `vendor`, and do not want to flash
the whole ROM again. `ota-zip` builds a small flashable zip that rewrites only the
partitions you name. It does not change the super partition's table, so each partition
must already exist on the phone and be big enough for the new image.

```sh
tgzx ota-zip myphone --only vendor=work/out/myrom_myphone_out/images/vendor.img --out vendor-update.zip
```

- The first argument is the device recipe (used for the model check and the data format).
- `--only NAME=IMAGE` names a partition and its raw image. You can repeat it.
- `--out` is the zip to write.
- `--slot auto|a|b`: by default (`auto`) the updater writes the slot the phone is running.
  With `a` or `b` it writes that slot, whichever slot is running.
- `--format tbp|br`: the data format (default: the device recipe's, else `tbp`, which
  uses your key).

## Run a recipe script: `tgzx sh`

Recipe scripts are written in shell, but `tgzx` runs them with its own built-in shell.
This works the same on every system and only lets a script change the folders you allow.
You can run one script by hand, which is handy when you write or fix a patch:

```sh
tgzx sh path/to/script.sh arg1 arg2 --ws <workspace dir> --resources <resources dir>
```

- `--ws <dir>`: a workspace the script may change (repeatable). Make one from an image with
  `tgzx utils unpack`.
- `--resources <dir>`: a read-only folder that scripts may read from and run other scripts
  from, like the recipes folder or the tools folder (repeatable).
- `--cwd <dir>`: the folder the script starts in.

To only check scripts for mistakes, without running them:

```sh
tgzx sh --check resources/sources/myrom
```

This reports syntax errors and commands the built-in shell does not have.

### Making a program load one more library: `patchelf`

Besides the usual commands (`cp`, `sed`, `grep`, `chmod`, ...), the built-in shell has a
small `patchelf` for one job: adding a library to the list of libraries a program or
library loads when it starts.

```sh
patchelf --add-needed libmyfix.so "$projectDir/bin/hw/some-service"   # add it, in front
patchelf --print-needed "$projectDir/bin/hw/some-service"             # show the list
```

- The new library is put first in the list, so it is loaded before the others. If the
  file already names the library, nothing is changed, so a script can run twice safely.
- The file keeps its owner, permissions and SELinux label.
- It works on 32-bit and 64-bit Android programs and libraries. A file that is not such
  a program, or a static one (it loads no libraries at all), gives an error.
- Only these two options exist. The syntax is the same as the `patchelf` tool for Linux,
  so the same script line also works in a normal shell that has that tool.

Why this is useful: an init service can load an extra library with
`setenv LD_PRELOAD ...`, but Android ignores that line for most services once SELinux is
enforcing. A library the program itself asks for is always loaded.

To make a script work with an older `tgzx` too, ask first whether the command is there:

```sh
if command -v patchelf > /dev/null 2>&1; then
    patchelf --add-needed libmyfix.so "$projectDir/bin/hw/some-service"
fi
```

## Image tools: `tgzx utils`

Small tools for working with images by hand:

| Command | What it does |
| --- | --- |
| `info` | shows what an image or firmware file is (super, ext4, EROFS, payload.bin, OTA zip, Sony `.sin`, LG `.kdz`/`.dz`; raw or sparse) and lists its partitions |
| `extract` | takes the partition images out of a firmware file (see below) |
| `lpunpack` | takes the partitions out of a super image |
| `lpmake` | builds a super image (same options as AOSP `lpmake`) |
| `simg2img` / `img2simg` | turns a sparse image into a raw one, and back |
| `convert` | converts an image between ext4 and EROFS |
| `ls` / `cat` | lists a folder of an image / prints one file of it |
| `unpack` / `repack` | unpacks an ext4 or EROFS image into a workspace folder, and builds an image from it again |

Run `tgzx utils <command> --help` for the options.

### Firmware files

Phone makers pack their firmware in different ways. `tgzx utils extract` reads these
directly and writes one `<partition>.img` per partition into a folder:

| Firmware | What is inside | Example |
| --- | --- | --- |
| `payload.bin`, or the OTA zip that holds it | every partition of an A/B update | `tgzx utils extract ota.zip out/` |
| Sony `.sin` (what XperiFirm downloads) | one image per file, for example the super image | `tgzx utils extract super_X-FLASH-ALL-25B1.sin out/` |
| LG `.kdz` or `.dz` | all partitions of the phone | `tgzx utils extract firmware.kdz out/ --partition super` |
| super image | the dynamic partitions (same as `lpunpack`) | `tgzx utils extract super.img out/` |

Add `--partition NAME` (more than once if you like) to take out only some partitions.
`tgzx utils info <file>` shows the partitions and their sizes first.

Good to know:

- The files are checked while they are read: Sony parts against the SHA-256 list in the
  `.sin`, LG chunks against their MD5, payload partitions against the SHA-256 in the
  payload. A damaged download stops with an error instead of giving a broken image.
- Areas the firmware leaves empty are not written, so a 20 GB super image only uses the
  disk space of its real content.
- An LG image has the full size of its partition. A partition without data in the
  firmware (for example `userdata` on some models) is not listed.
- Not read yet: LG files with zstd-compressed chunks and KDZ files with an older header
  (the error says which it is), and the old Sony `.sin` format from before the tar-based
  one (reported as an unknown file).

A recipe can name such a file as its image file, the same way it names a super image:

```text
# sources/myrom/config, with the file (or a link to it) in sources/myrom/images/
SOURCE_IMAGE_FILE=super_X-FLASH-ALL-25B1.sin    # Sony: the .sin of the super image
SOURCE_IMAGE_FILE=firmware.kdz                  # LG: the whole KDZ
SOURCE_IMAGE_FILE=ota.zip                       # A/B OTA zip with payload.bin
```

`tgzx make` takes the super image out once, keeps it in its work folder, and reuses it
until the firmware file changes.

## How the recipes folder is laid out

```text
resources/
  sources/<rom>/                 the source ROM
    config                       SOURCE_* settings
    images/                      the source firmware (or its partition images)
    <partition>.sh               scripts for each partition, e.g. system.sh
    <partition>.<device>.sh      scripts only for one target device
    excludes/                    lists of files to remove, e.g. system.list
  base_devices/sdk<N>/<device>/  the target device (N = Android SDK level of the source)
    config                       DEVICE_* settings (super size, slots, file systems, output)
    images/                      the stock firmware of your phone
    <partition>.sh               device scripts
    release/                     extra files for the release zip
  common/
    global/                      scripts that run for every build, and the zip template
    sdk<N>/                      scripts for one Android version
    patches/                     shared patch scripts that recipes call
```

Recipe scripts get the tools folder as an argument and call tools by their path inside it,
for example `$toolsDirectory/apkeditor/APKEditor.jar`. The cache folder that
`tgzx tools fetch` fills uses exactly these paths.

During `tgzx make`, `$toolsDirectory` is a folder made for that build:
`work/tools/<rom>_<device>_<build type>/`. It holds one link per tool (`apkeditor/`,
`apktool/`, `smali/`, `AIK-Linux/`, ...). Each link points to the first folder that has
that tool: your `--tools` folders first, then the cache folder. Other files and folders in
your `--tools` folders are linked there too, so a script can use them the same way.

## When something goes wrong

**"tools needed by this build are missing"**
A recipe script uses a tool that is in none of your tools folders. Run the
`tgzx tools fetch ...` command printed at the end of the message, or add a folder that has
the tool with `--tools <dir>`. AIK has no automatic download: download it by hand as
shown above, or point `--tools` at a folder that has `AIK-Linux/`. If it says Java is
missing or too old, install Java 17 or newer. `tgzx tools check` shows the full picture.

**"no tbp key. ... run `tgzx key init`"**
You are building a release zip (or an `ota-zip`) with `.tbp` data, but you have no key
yet. Run `tgzx key init`, back up the key file, and build again. If your key is somewhere
else, use `--tbp-key <file>` or set `TGZX_TBP_KEY`.

**"built partitions need N bytes of super ..., more than DEVICE_SUPER_SIZE"** (or
"partitions need ... more than DEVICE_SUPER_SIZE")
The new images do not fit in your phone's super partition. The number after
`DEVICE_SUPER_SIZE` is how much space there is. Some ways to make the images smaller:

- build with `release`: EROFS images are much smaller than ext4;
- remove apps and files you do not need, by adding them to the exclude lists in
  `sources/<rom>/excludes/`;
- check that `DEVICE_SUPER_SIZE` in the device `config` matches your phone's real super
  partition size.

**"names cannot be stored on this host filesystem"**
Android treats `App` and `app` as two names; Windows usually does not. If a ROM
has such a pair, `tgzx` stops and lists it; build that ROM on Linux.

**"configuration not found"**
`tgzx` could not find the ROM or device recipe. Check the names, and check that
`--resources` (or `TGZX_RESOURCES`) points to your recipes folder.

**A patch script fails**
Run that script alone with `tgzx sh` (see above) to see its full output. Make sure
`tgzx tools check` shows all tools as `ok`.

## For developers

```sh
cargo test --workspace
```

Some tests need `mkfs.erofs` (`sudo apt install erofs-utils`).

Every push to `main` is built and tested on Windows and Linux. When that passes, the
commit messages since the last release decide whether there is a new one, and its number:

| Commit message | New version (from 0.1.0) |
| --- | --- |
| `fix: ...` or `perf: ...` | 0.1.1 |
| `feat: ...` | 0.2.0 |
| `feat!: ...`, or a `BREAKING CHANGE:` line | 0.2.0 (from 1.0 on: 2.0.0) |
| `docs: ...`, `test: ...` and others | no release |

`tgzx --version` in a release shows that number. The number in `Cargo.toml` is only used
for the first release and for programs you build yourself.

## License

MIT, see `LICENSE`. Notices for code from other projects are in `THIRD_PARTY.md`.
