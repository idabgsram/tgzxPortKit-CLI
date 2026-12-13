//! Class loader contexts as ART stores them in an odex (`classpath` key), e.g.
//! `PCL[/system/framework/a.jar*1570284764:/system/framework/b.jar*42]` or
//! `PCL[]{PCL[/system/framework/org.apache.http.legacy.jar*9]}`; `&` means "not checked".

/// The context without the `*<checksum>` suffixes dex2oat adds: what is passed back to
/// `--class-loader-context`.
pub fn strip_checksums(ctx: &str) -> String {
    let mut out = String::with_capacity(ctx.len());
    let mut skipping = false;
    for c in ctx.chars() {
        if c == '*' {
            skipping = true;
            continue;
        }
        if skipping && c.is_ascii_digit() {
            continue;
        }
        skipping = false;
        out.push(c);
    }
    out
}

/// Every dex container named in the context (absolute paths only), in order.
pub fn jars(ctx: &str) -> Vec<String> {
    let s = strip_checksums(ctx);
    s.split(['[', ']', ':', ';', '{', '}', '#'])
        .map(str::trim)
        .filter(|p| p.starts_with('/'))
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_checksums() {
        assert_eq!(strip_checksums("PCL[/a.jar*1570284764:/b.jar*42]"), "PCL[/a.jar:/b.jar]");
        assert_eq!(strip_checksums("PCL[];PCL[/x/y.jar*1]"), "PCL[];PCL[/x/y.jar]");
        assert_eq!(strip_checksums("&"), "&");
        assert_eq!(strip_checksums("PCL[]"), "PCL[]");
    }

    #[test]
    fn lists_jars() {
        assert_eq!(jars("PCL[/a.jar*1:/b.jar*2]"), vec!["/a.jar", "/b.jar"]);
        assert_eq!(jars("PCL[]{PCL[/system/framework/org.apache.http.legacy.jar*9]#PCL[/c.apk*3]}"), vec!["/system/framework/org.apache.http.legacy.jar", "/c.apk"]);
        assert!(jars("&").is_empty());
        assert!(jars("PCL[]").is_empty());
    }
}
