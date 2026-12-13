//! Running the ROM's own ART tools (dex2oat, oatdump, patchoat) on the host: under qemu
//! user-mode emulation with the sysroot as the guest root.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{io, PError, PResult};

/// CPU of an ELF file (`e_machine`), as the qemu-user name for it.
pub fn elf_qemu_arch(head: &[u8]) -> Option<&'static str> {
    if head.len() < 20 || &head[..4] != b"\x7fELF" {
        return None;
    }
    match u16::from_le_bytes([head[18], head[19]]) {
        0xB7 => Some("aarch64"),
        0x28 => Some("arm"),
        0x3E => Some("x86_64"),
        0x03 => Some("i386"),
        0xF3 => Some("riscv64"),
        _ => None,
    }
}

/// Packages that provide qemu user-mode emulators, for the error message.
pub const QEMU_HINT: &str = "install the qemu user-mode emulators (Debian/Ubuntu: `sudo apt install qemu-user-static`, \
Fedora: `sudo dnf install qemu-user-static`, Arch: `sudo pacman -S qemu-user-static`), or point $TGZX_QEMU at the \
emulator binary; or set DEVICE_REODEX=deodex to only remove the stale files";

/// `qemu-<arch>-static` or `qemu-<arch>` on PATH; `$TGZX_QEMU` wins when set.
pub fn find_qemu(arch: &str) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("TGZX_QEMU").map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    let path = std::env::var_os("PATH")?;
    for name in [format!("qemu-{arch}-static"), format!("qemu-{arch}")] {
        for d in std::env::split_paths(&path) {
            let p = d.join(&name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// A tool of the ROM run through qemu.
#[derive(Debug, Clone)]
pub struct Runner {
    pub qemu: PathBuf,
    /// Guest root (`-L`).
    pub sysroot: PathBuf,
    pub env: Vec<(String, String)>,
}

/// What one run printed.
#[derive(Debug, Clone)]
pub struct RunOutput {
    pub ok: bool,
    pub code: Option<i32>,
    pub output: String,
}

impl Runner {
    /// The command line that runs device binary `bin` (its host path inside the sysroot is
    /// `host_bin`) with `args`.
    pub fn command(&self, bin: &str, host_bin: &Path, args: &[String]) -> Command {
        let mut c = Command::new(&self.qemu);
        c.arg("-L").arg(&self.sysroot).arg("-0").arg(bin).arg(host_bin).args(args);
        c.env_clear();
        if let Some(p) = std::env::var_os("PATH") {
            c.env("PATH", p);
        }
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c.stdin(Stdio::null());
        c
    }

    /// Runs and logs to `log` (command line, then everything the tool printed).
    pub fn run(&self, bin: &str, host_bin: &Path, args: &[String], log: &Path) -> PResult<RunOutput> {
        let mut c = self.command(bin, host_bin, args);
        let out = c.output().map_err(|e| PError::Reodex(format!("cannot start {}: {e}", self.qemu.display())))?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        if let Some(d) = log.parent() {
            io(d, std::fs::create_dir_all(d))?;
        }
        let mut body = format!("{} {}\n\n", bin, args.join(" "));
        body.push_str(&text);
        io(log, std::fs::write(log, body))?;
        Ok(RunOutput { ok: out.status.success(), code: out.status.code(), output: text })
    }
}

/// Last `n` lines of tool output, for an error message.
pub fn tail(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_machines() {
        let mut h = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        h.resize(18, 0);
        h.extend_from_slice(&0xB7u16.to_le_bytes());
        assert_eq!(elf_qemu_arch(&h), Some("aarch64"));
        h[18] = 0x28;
        assert_eq!(elf_qemu_arch(&h), Some("arm"));
        assert_eq!(elf_qemu_arch(b"#!/bin/sh"), None);
    }

    #[test]
    fn command_line_shape() {
        let r = Runner { qemu: "/usr/bin/qemu-aarch64-static".into(), sysroot: "/w/root".into(), env: vec![("ANDROID_ROOT".into(), "/system".into())] };
        let c = r.command("/apex/com.android.art/bin/dex2oat64", Path::new("/w/root/apex/com.android.art/bin/dex2oat64"), &["--help".into()]);
        let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(args, vec!["-L", "/w/root", "-0", "/apex/com.android.art/bin/dex2oat64", "/w/root/apex/com.android.art/bin/dex2oat64", "--help"]);
        assert!(c.get_envs().any(|(k, v)| k == "ANDROID_ROOT" && v.is_some_and(|v| v == "/system")));
    }

    #[test]
    fn tails() {
        assert_eq!(tail("a\nb\n\nc\n", 2), "b\nc");
    }
}
