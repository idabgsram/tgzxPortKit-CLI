//! `patchelf`, the two forms recipes use: `--add-needed LIB FILE...` and
//! `--print-needed FILE...`. The file is rewritten in place, so its owner, mode and
//! labels in meta.db stay as they are.

use super::io::{fail, usage, Io, R};

pub(crate) fn patchelf(io: &mut Io, args: &[String]) -> R<i32> {
    let mut add: Vec<String> = Vec::new();
    let mut print = false;
    let mut files: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--add-needed" => add.push(it.next().cloned().ok_or_else(|| usage("--add-needed needs a library name"))?),
            "--print-needed" => print = true,
            "--" => {
                files.extend(it.cloned());
                break;
            }
            s if s.len() > 1 && s.starts_with('-') => {
                return Err(usage(format!("unsupported option {s} (only --add-needed LIB and --print-needed)")));
            }
            _ => files.push(a.clone()),
        }
    }
    if files.is_empty() {
        return Err(usage("missing file"));
    }
    if add.is_empty() && !print {
        return Err(usage("nothing to do: give --add-needed LIB or --print-needed"));
    }
    let mut st = 0;
    for f in &files {
        let r = (|| -> R<()> {
            let mut data = io.read(f)?;
            let mut changed = false;
            // each one goes in front: the last given first, so they end up in the order given
            for lib in add.iter().rev() {
                if let Some(new) = crate::elf::add_needed(&data, lib).map_err(|e| fail(format!("{f}: {e}")))? {
                    data = new;
                    changed = true;
                }
            }
            if changed {
                io.write(f, &data, false)?;
            }
            if print {
                for n in crate::elf::needed(&data).map_err(|e| fail(format!("{f}: {e}")))? {
                    io.out.extend(n.as_bytes());
                    io.out.push(b'\n');
                }
            }
            Ok(())
        })();
        if let Err(e) = r {
            st = io.soft(e)?;
        }
    }
    Ok(st)
}
