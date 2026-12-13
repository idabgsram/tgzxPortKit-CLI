//! dex2oat command lines per Android release, following what the platform build does
//! (build/make/core/dex_preopt_libart*.mk for 8.1 and 9, build/soong dexpreopt for 10+)
//! for the files it installs on /system. Pure functions: everything comes in through
//! [`Common`], [`BootJob`] and [`OdexJob`].

/// Android 8.1 is SDK 27; the first release this stage knows.
pub const MIN_SDK: u32 = 27;

/// Device paths of the ROM's own dex2oat, best first.
pub fn dex2oat_paths(sdk: u32) -> Vec<&'static str> {
    match sdk {
        ..=28 => vec!["/system/bin/dex2oat64", "/system/bin/dex2oat"],
        29 => vec!["/apex/com.android.runtime/bin/dex2oat"],
        _ => vec!["/apex/com.android.art/bin/dex2oat64", "/apex/com.android.art/bin/dex2oat"],
    }
}

/// Device paths of oatdump from the same ART (only in some builds: userdebug system
/// images, debug ART modules).
pub fn oatdump_paths(sdk: u32) -> Vec<&'static str> {
    match sdk {
        ..=28 => vec!["/system/bin/oatdump"],
        29 => vec!["/apex/com.android.runtime/bin/oatdump"],
        _ => vec!["/apex/com.android.art/bin/oatdump"],
    }
}

/// APEXes dex2oat needs mounted to start (its libraries, bionic, ICU).
pub fn runtime_apexes(sdk: u32) -> Vec<&'static str> {
    match sdk {
        ..=28 => vec![],
        29 => vec!["com.android.runtime", "com.android.conscrypt"],
        _ => vec!["com.android.art", "com.android.runtime", "com.android.i18n", "com.android.tzdata", "com.android.conscrypt"],
    }
}

/// Library search path for the bionic linker inside the sysroot.
pub fn ld_library_path(sdk: u32, lib: &str) -> String {
    let mut v = Vec::new();
    if sdk >= 30 {
        v.push(format!("/apex/com.android.art/{lib}"));
        v.push(format!("/apex/com.android.i18n/{lib}"));
    }
    if sdk >= 29 {
        v.push(format!("/apex/com.android.runtime/{lib}"));
        v.push(format!("/apex/com.android.runtime/{lib}/bionic"));
    }
    v.push(format!("/system/{lib}"));
    v.join(":")
}

/// Environment of a dex2oat run (device paths; the sysroot makes them resolve).
pub fn environment(sdk: u32, bootclasspath: &[String], dex2oat_bootclasspath: &[String], data_dir: &str, lib: &str) -> Vec<(String, String)> {
    let mut e = vec![
        ("ANDROID_ROOT".to_string(), "/system".to_string()),
        ("ANDROID_DATA".to_string(), data_dir.to_string()),
        ("ANDROID_LOG_TAGS".to_string(), "*:e".to_string()),
        ("LD_LIBRARY_PATH".to_string(), ld_library_path(sdk, lib)),
    ];
    if sdk == 29 {
        e.push(("ANDROID_RUNTIME_ROOT".into(), "/apex/com.android.runtime".into()));
        e.push(("ANDROID_TZDATA_ROOT".into(), "/apex/com.android.tzdata".into()));
    }
    if sdk >= 30 {
        e.push(("ANDROID_ART_ROOT".into(), "/apex/com.android.art".into()));
        e.push(("ANDROID_I18N_ROOT".into(), "/apex/com.android.i18n".into()));
        e.push(("ANDROID_TZDATA_ROOT".into(), "/apex/com.android.tzdata".into()));
    }
    if !bootclasspath.is_empty() {
        e.push(("BOOTCLASSPATH".into(), bootclasspath.join(":")));
    }
    if !dex2oat_bootclasspath.is_empty() {
        e.push(("DEX2OATBOOTCLASSPATH".into(), dex2oat_bootclasspath.join(":")));
    }
    e
}

/// Filter used for an app whose odex was profile-guided when no profile is shipped:
/// AOSP's own default for apps without a profile.
pub fn app_fallback_filter(sdk: u32) -> &'static str {
    if sdk <= 30 {
        "quicken"
    } else {
        "verify"
    }
}

/// Settings shared by every dex2oat run of one ISA.
#[derive(Debug, Clone)]
pub struct Common {
    pub sdk: u32,
    pub isa: String,
    pub variant: String,
    pub features: String,
    /// `--android-root`: `/system` before Android 10, an empty dir after (like the build).
    pub android_root: String,
    /// Android 14+: `CMC` or `CC`, the collector the existing files were built for
    /// (`concurrent-copying` key).
    pub gc: Option<String>,
    pub mini_debug_info: bool,
    pub threads: u32,
}

impl Common {
    fn isa_args(&self, v: &mut Vec<String>) {
        v.push(format!("--instruction-set={}", self.isa));
        if !self.variant.is_empty() {
            v.push(format!("--instruction-set-variant={}", self.variant));
        }
        if !self.features.is_empty() {
            v.push(format!("--instruction-set-features={}", self.features));
        }
        v.push(format!("--android-root={}", self.android_root));
    }

    fn tail(&self, v: &mut Vec<String>) {
        if let Some(gc) = &self.gc {
            v.push("--runtime-arg".into());
            v.push(format!("-Xgc:{gc}"));
        }
        if self.threads > 0 {
            v.push(format!("-j{}", self.threads));
        }
    }
}

fn rt(v: &mut Vec<String>, a: String) {
    v.push("--runtime-arg".into());
    v.push(a);
}

/// One boot image (one primary image or one extension) for one ISA.
#[derive(Debug, Clone)]
pub struct BootJob {
    /// Device paths of the jars compiled into this image, in order.
    pub jars: Vec<String>,
    /// Extensions: every jar of the images below this one followed by `jars`.
    pub classpath: Vec<String>,
    /// Extensions: locations of the images below (`/system/framework/boot.art`, no ISA dir).
    pub base_images: Vec<String>,
    /// Primary image: load address from the existing image header.
    pub base: Option<u32>,
    pub filter: String,
    /// Device paths of boot image profiles.
    pub profiles: Vec<String>,
    pub dirty_image_objects: Option<String>,
    /// `/system/etc/preloaded-classes`, when present.
    pub preloaded_classes: Option<String>,
    /// 8.1 / 9: `/system/etc/compiled-classes`, when present.
    pub compiled_classes: Option<String>,
    /// Compile all jars into one file (`--single-image`).
    pub single_image: bool,
    /// Host paths of the outputs.
    pub out_image: String,
    pub out_oat: String,
    /// Device path of the oat file (`--oat-location`).
    pub oat_location: String,
    pub xms: String,
    pub xmx: String,
}

pub fn boot_args(c: &Common, j: &BootJob) -> Vec<String> {
    let sdk = c.sdk;
    let mut v = Vec::new();
    if sdk >= 29 {
        v.push("--avoid-storing-invocation".into());
    }
    rt(&mut v, format!("-Xms{}", j.xms));
    rt(&mut v, format!("-Xmx{}", j.xmx));
    let profiles: Vec<&String> = if sdk >= 31 { j.profiles.iter().collect() } else { j.profiles.iter().take(1).collect() };
    v.push(format!("--compiler-filter={}", j.filter));
    if j.filter == "speed-profile" {
        for p in &profiles {
            v.push(format!("--profile-file={p}"));
        }
    }
    let profiled = j.filter == "speed-profile" && !profiles.is_empty();
    if !profiled && sdk <= 29 {
        if let Some(p) = &j.preloaded_classes {
            v.push(format!("--image-classes={p}"));
        }
    }
    if sdk <= 28 {
        if let Some(p) = &j.compiled_classes {
            v.push(format!("--compiled-classes={p}"));
        }
    }
    if let Some(p) = &j.dirty_image_objects {
        v.push(format!("--dirty-image-objects={p}"));
    }
    if j.base_images.is_empty() {
        if let Some(b) = j.base {
            v.push(format!("--base=0x{b:08x}"));
        }
        if sdk >= 33 {
            if let Some(p) = &j.preloaded_classes {
                v.push(format!("--preloaded-classes={p}"));
            }
        }
    } else {
        rt(&mut v, format!("-Xbootclasspath:{}", j.classpath.join(":")));
        rt(&mut v, format!("-Xbootclasspath-locations:{}", j.classpath.join(":")));
        v.push(format!("--boot-image={}", j.base_images.join(":")));
    }
    for d in &j.jars {
        v.push(format!("--dex-file={d}"));
    }
    for d in &j.jars {
        v.push(format!("--dex-location={d}"));
    }
    v.push(format!("--oat-file={}", j.out_oat));
    v.push(format!("--oat-location={}", j.oat_location));
    v.push(format!("--image={}", j.out_image));
    c.isa_args(&mut v);
    v.push("--no-inline-from=core-oj.jar".into());
    v.push("--abort-on-hard-verifier-error".into());
    if sdk <= 28 {
        rt(&mut v, "-Xnorelocate".into());
        v.push("--compile-pic".into());
        v.push("--no-generate-debug-info".into());
        v.push("--generate-build-id".into());
        v.push("--multi-image".into());
        v.push("--abort-on-soft-verifier-error".into());
    } else {
        v.push("--generate-debug-info".into());
        v.push("--strip".into());
        v.push("--generate-build-id".into());
        if sdk == 29 && !j.single_image {
            v.push("--multi-image".into());
        }
        if sdk >= 31 {
            v.push("--image-format=lz4hc".into());
            v.push("--force-determinism".into());
        }
        if j.single_image {
            v.push("--single-image".into());
        }
    }
    if c.mini_debug_info && sdk <= 28 {
        v.push("--generate-mini-debug-info".into());
    }
    c.tail(&mut v);
    v
}

/// One odex/vdex (and maybe app image) for one dex container and ISA.
#[derive(Debug, Clone)]
pub struct OdexJob {
    /// Device path of the jar or apk (`--dex-file` and `--dex-location`).
    pub dex: String,
    /// Android 10+: the runtime boot class path (device paths).
    pub bootclasspath: Vec<String>,
    /// Locations of the boot images to compile against.
    pub boot_images: Vec<String>,
    /// `--class-loader-context` without checksums; `None` leaves dex2oat's default.
    pub context: Option<String>,
    pub filter: String,
    /// Device path of a profile (`speed-profile` only).
    pub profile: Option<String>,
    /// Host paths of the outputs: the odex (its vdex is written next to it) and the app
    /// image when one is made.
    pub out_oat: String,
    pub out_app_image: Option<String>,
    pub xms: String,
    pub xmx: String,
}

pub fn odex_args(c: &Common, j: &OdexJob) -> Vec<String> {
    let sdk = c.sdk;
    let mut v = Vec::new();
    if sdk >= 29 {
        v.push("--avoid-storing-invocation".into());
    }
    rt(&mut v, format!("-Xms{}", j.xms));
    rt(&mut v, format!("-Xmx{}", j.xmx));
    if sdk >= 29 && !j.bootclasspath.is_empty() {
        rt(&mut v, format!("-Xbootclasspath:{}", j.bootclasspath.join(":")));
        rt(&mut v, format!("-Xbootclasspath-locations:{}", j.bootclasspath.join(":")));
    }
    if let Some(ctx) = &j.context {
        v.push(format!("--class-loader-context={ctx}"));
    }
    v.push(format!("--boot-image={}", j.boot_images.join(":")));
    v.push(format!("--dex-file={}", j.dex));
    v.push(format!("--dex-location={}", j.dex));
    v.push(format!("--oat-file={}", j.out_oat));
    c.isa_args(&mut v);
    if sdk <= 28 {
        rt(&mut v, "-Xnorelocate".into());
        v.push("--compile-pic".into());
        v.push("--no-generate-debug-info".into());
    } else if sdk <= 30 {
        v.push("--no-generate-debug-info".into());
    } else {
        v.push("--generate-debug-info".into());
        v.push("--strip".into());
    }
    v.push("--generate-build-id".into());
    v.push("--abort-on-hard-verifier-error".into());
    v.push("--force-determinism".into());
    v.push("--no-inline-from=core-oj.jar".into());
    v.push(format!("--compiler-filter={}", j.filter));
    v.push(if c.mini_debug_info { "--generate-mini-debug-info" } else { "--no-generate-mini-debug-info" }.into());
    if sdk >= 28 {
        v.push("--compilation-reason=prebuilt".into());
    }
    if let Some(img) = &j.out_app_image {
        v.push(format!("--app-image-file={img}"));
        v.push("--image-format=lz4".into());
        if sdk >= 29 {
            v.push("--resolve-startup-const-strings=true".into());
        }
    }
    if let Some(p) = &j.profile {
        v.push(format!("--profile-file={p}"));
    }
    c.tail(&mut v);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn common(sdk: u32) -> Common {
        Common {
            sdk,
            isa: "arm64".into(),
            variant: "cortex-a55".into(),
            features: "default".into(),
            android_root: if sdk <= 28 { "/system".into() } else { "/w/empty".into() },
            gc: (sdk >= 34).then(|| "CMC".to_string()),
            mini_debug_info: true,
            threads: 4,
        }
    }

    fn primary() -> BootJob {
        BootJob {
            jars: vec!["/system/framework/core-oj.jar".into(), "/system/framework/framework.jar".into()],
            classpath: vec![],
            base_images: vec![],
            base: Some(0x70000000),
            filter: "speed-profile".into(),
            profiles: vec!["/apex/com.android.art/etc/boot-image.prof".into(), "/system/etc/boot-image.prof".into()],
            dirty_image_objects: Some("/system/etc/dirty-image-objects".into()),
            preloaded_classes: Some("/system/etc/preloaded-classes".into()),
            compiled_classes: Some("/system/etc/compiled-classes".into()),
            single_image: false,
            out_image: "/w/out/boot.art".into(),
            out_oat: "/w/out/boot.oat".into(),
            oat_location: "/system/framework/arm64/boot.oat".into(),
            xms: "64m".into(),
            xmx: "64m".into(),
        }
    }

    fn has(v: &[String], s: &str) -> bool {
        v.iter().any(|a| a == s)
    }

    /// Per release: (sdk, flags that must be there, flags that must not).
    #[test]
    fn primary_boot_image_per_release() {
        let table: &[(u32, &[&str], &[&str])] = &[
            (27, &["--multi-image", "--compile-pic", "--compiled-classes=/system/etc/compiled-classes", "--abort-on-soft-verifier-error", "--profile-file=/apex/com.android.art/etc/boot-image.prof"], &["--avoid-storing-invocation", "--strip", "--single-image", "--image-format=lz4hc"]),
            (28, &["--multi-image", "--compile-pic", "-Xnorelocate", "--base=0x70000000", "--generate-mini-debug-info"], &["--avoid-storing-invocation", "--preloaded-classes=/system/etc/preloaded-classes"]),
            (29, &["--avoid-storing-invocation", "--multi-image", "--strip", "--generate-debug-info"], &["--compile-pic", "--image-format=lz4hc", "--force-determinism", "--compiled-classes=/system/etc/compiled-classes"]),
            (30, &["--avoid-storing-invocation", "--strip"], &["--multi-image", "--image-format=lz4hc", "--image-classes=/system/etc/preloaded-classes"]),
            (31, &["--image-format=lz4hc", "--force-determinism", "--profile-file=/system/etc/boot-image.prof"], &["--multi-image", "--preloaded-classes=/system/etc/preloaded-classes"]),
            (33, &["--preloaded-classes=/system/etc/preloaded-classes", "--base=0x70000000"], &["--image-classes=/system/etc/preloaded-classes"]),
            (34, &["-Xgc:CMC", "--preloaded-classes=/system/etc/preloaded-classes"], &["--single-image"]),
            (35, &["-Xgc:CMC", "--dirty-image-objects=/system/etc/dirty-image-objects"], &[]),
            (36, &["-Xgc:CMC", "--oat-location=/system/framework/arm64/boot.oat", "--instruction-set-variant=cortex-a55"], &["--compile-pic"]),
        ];
        for (sdk, yes, no) in table {
            let v = boot_args(&common(*sdk), &primary());
            for y in *yes {
                assert!(has(&v, y), "sdk {sdk}: missing {y} in {v:?}");
            }
            for n in *no {
                assert!(!has(&v, n), "sdk {sdk}: unexpected {n} in {v:?}");
            }
            // both profiles only where dex2oat takes several
            let profiles = v.iter().filter(|a| a.starts_with("--profile-file=")).count();
            assert_eq!(profiles, if *sdk >= 31 { 2 } else { 1 }, "sdk {sdk}");
            assert!(has(&v, "--dex-file=/system/framework/core-oj.jar") && has(&v, "--dex-location=/system/framework/framework.jar"));
        }
    }

    #[test]
    fn unprofiled_boot_image_uses_image_classes_up_to_android_10() {
        let mut j = primary();
        j.filter = "speed".into();
        j.profiles.clear();
        assert!(has(&boot_args(&common(28), &j), "--image-classes=/system/etc/preloaded-classes"));
        assert!(has(&boot_args(&common(29), &j), "--image-classes=/system/etc/preloaded-classes"));
        assert!(!boot_args(&common(30), &j).iter().any(|a| a.starts_with("--image-classes")));
        assert!(!boot_args(&common(30), &j).iter().any(|a| a.starts_with("--profile-file")));
    }

    #[test]
    fn extension_takes_base_images_not_a_base_address() {
        let mut j = primary();
        j.jars = vec!["/apex/com.android.adservices/javalib/framework-adservices.jar".into()];
        j.classpath = vec!["/system/framework/framework.jar".into(), j.jars[0].clone()];
        j.base_images = vec!["/system/framework/boot.art".into()];
        j.single_image = true;
        j.filter = "verify".into();
        for sdk in [31, 34, 36] {
            let v = boot_args(&common(sdk), &j);
            assert!(has(&v, "--boot-image=/system/framework/boot.art"));
            assert!(has(&v, "--single-image"));
            assert!(has(&v, "-Xbootclasspath:/system/framework/framework.jar:/apex/com.android.adservices/javalib/framework-adservices.jar"));
            assert!(!v.iter().any(|a| a.starts_with("--base=")));
            assert!(!v.iter().any(|a| a.starts_with("--preloaded-classes")));
            assert!(!v.iter().any(|a| a.starts_with("--profile-file")), "verify takes no profile");
        }
    }

    fn odex(ctx: Option<&str>) -> OdexJob {
        OdexJob {
            dex: "/system/framework/services.jar".into(),
            bootclasspath: vec!["/apex/com.android.art/javalib/core-oj.jar".into(), "/system/framework/framework.jar".into()],
            boot_images: vec!["/system/framework/boot.art".into(), "/system/framework/boot-framework-adservices.art".into()],
            context: ctx.map(String::from),
            filter: "speed-profile".into(),
            profile: Some("/system/framework/services.jar.prof".into()),
            out_oat: "/w/out/services.odex".into(),
            out_app_image: Some("/w/out/services.art".into()),
            xms: "64m".into(),
            xmx: "512m".into(),
        }
    }

    #[test]
    fn odex_per_release() {
        let table: &[(u32, &[&str], &[&str])] = &[
            (27, &["--class-loader-context=&", "--compile-pic", "-Xnorelocate", "--no-generate-debug-info"], &["--compilation-reason=prebuilt", "--avoid-storing-invocation", "--resolve-startup-const-strings=true"]),
            (28, &["--class-loader-context=&", "--compilation-reason=prebuilt", "--app-image-file=/w/out/services.art", "--image-format=lz4"], &["--avoid-storing-invocation", "--strip"]),
            (29, &["--avoid-storing-invocation", "--no-generate-debug-info", "--resolve-startup-const-strings=true"], &["--compile-pic", "--strip"]),
            (30, &["-Xbootclasspath:/apex/com.android.art/javalib/core-oj.jar:/system/framework/framework.jar"], &["--strip"]),
            (31, &["--generate-debug-info", "--strip"], &["--no-generate-debug-info"]),
            (33, &["--profile-file=/system/framework/services.jar.prof"], &[]),
            (34, &["-Xgc:CMC"], &[]),
            (35, &["--compiler-filter=speed-profile"], &[]),
            (36, &["--boot-image=/system/framework/boot.art:/system/framework/boot-framework-adservices.art", "--dex-location=/system/framework/services.jar"], &["--oat-location=/system/framework/oat/arm64/services.odex"]),
        ];
        for (sdk, yes, no) in table {
            let ctx = if *sdk <= 28 { "&" } else { "PCL[/system/framework/com.android.location.provider.jar]" };
            let v = odex_args(&common(*sdk), &odex(Some(ctx)));
            for y in *yes {
                assert!(has(&v, y), "sdk {sdk}: missing {y} in {v:?}");
            }
            for n in *no {
                assert!(!has(&v, n), "sdk {sdk}: unexpected {n} in {v:?}");
            }
            assert!(has(&v, &format!("--class-loader-context={ctx}")));
            assert_eq!(v.iter().any(|a| a.starts_with("-Xbootclasspath:")), *sdk >= 29, "sdk {sdk}");
        }
    }

    #[test]
    fn odex_without_context_or_profile() {
        let mut j = odex(None);
        j.profile = None;
        j.out_app_image = None;
        j.filter = app_fallback_filter(36).into();
        let v = odex_args(&common(36), &j);
        assert!(!v.iter().any(|a| a.starts_with("--class-loader-context")));
        assert!(!v.iter().any(|a| a.starts_with("--profile-file") || a.starts_with("--app-image-file")));
        assert!(has(&v, "--compiler-filter=verify"));
        assert_eq!(app_fallback_filter(28), "quicken");
    }

    #[test]
    fn binaries_and_environment() {
        assert_eq!(dex2oat_paths(28)[1], "/system/bin/dex2oat");
        assert_eq!(dex2oat_paths(29), vec!["/apex/com.android.runtime/bin/dex2oat"]);
        assert_eq!(dex2oat_paths(36)[0], "/apex/com.android.art/bin/dex2oat64");
        assert!(runtime_apexes(28).is_empty());
        assert!(runtime_apexes(33).contains(&"com.android.art"));
        let e = environment(36, &["/a.jar".into()], &[], "/w/data", "lib64");
        let get = |k: &str| e.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone());
        assert_eq!(get("ANDROID_ART_ROOT").as_deref(), Some("/apex/com.android.art"));
        assert_eq!(get("BOOTCLASSPATH").as_deref(), Some("/a.jar"));
        assert!(get("LD_LIBRARY_PATH").unwrap().starts_with("/apex/com.android.art/lib64:"));
        let e = environment(29, &[], &[], "/w/data", "lib64");
        assert!(e.iter().any(|(k, v)| k == "ANDROID_RUNTIME_ROOT" && v == "/apex/com.android.runtime"));
        assert!(!e.iter().any(|(k, _)| k == "ANDROID_ART_ROOT"));
        assert_eq!(ld_library_path(28, "lib64"), "/system/lib64");
    }
}
