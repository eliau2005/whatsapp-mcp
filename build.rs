//! Embeds a build identifier (`WAMCP_BUILD`): the environment variable when
//! set (Docker builds pass the commit), otherwise the git commit of the tree.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=WAMCP_BUILD");
    if std::path::Path::new(".git").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
        println!("cargo:rerun-if-changed=.git/refs/heads");
    }
    let id = std::env::var("WAMCP_BUILD").ok().filter(|s| !s.trim().is_empty()).or_else(|| {
        let out = Command::new("git").args(["rev-parse", "--short=10", "HEAD"]).output().ok()?;
        let sha = String::from_utf8(out.stdout).ok()?.trim().to_string();
        let dirty = Command::new("git")
            .args(["status", "--porcelain", "--untracked-files=no"])
            .output()
            .map(|o| !o.stdout.is_empty())
            .unwrap_or(false);
        (!sha.is_empty()).then(|| if dirty { format!("{sha}-modified") } else { sha })
    });
    println!("cargo:rustc-env=WAMCP_BUILD={}", id.unwrap_or_else(|| "unknown".into()));
}
