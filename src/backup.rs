//! Encrypted backups.
//!
//! A backup is a tar archive of consistent SQLCipher exports of both databases,
//! the (already encrypted) media files and a manifest, encrypted as a whole with
//! the chunked XChaCha20-Poly1305 format. The archive key is either derived from
//! the master database key (default) or from a separate passphrase (Argon2id).
//! Restoring requires the same database key, since the databases inside stay
//! SQLCipher-encrypted with it.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::crypto::{self, Key32, Keys};

const MAGIC: &[u8; 8] = b"WAMCPBK1";
const MODE_MASTER: u8 = 0;
const MODE_PASSPHRASE: u8 = 1;

pub const MESSAGES_DB: &str = "messages.db";
pub const SESSION_DB: &str = "session.db";

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    format: u32,
    created_at: String,
    tool_version: String,
    media_files: u64,
}

fn archive_key(keys: &Keys, passphrase: Option<&str>, salt: &[u8; 16]) -> Result<Key32> {
    match passphrase {
        Some(p) => crypto::passphrase_key(p, salt),
        None => Ok(keys.backup.clone()),
    }
}

fn tmp_dir(data_dir: &Path, label: &str) -> Result<PathBuf> {
    let dir = data_dir.join(format!(".{label}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Create an encrypted backup at `output`. Safe to run while the server is running.
pub fn create(data_dir: &Path, keys: &Keys, output: &Path, passphrase: Option<&str>) -> Result<u64> {
    if output.exists() {
        bail!("{} already exists", output.display());
    }
    let work = tmp_dir(data_dir, "backup")?;
    let result = (|| -> Result<u64> {
        // 1. Consistent encrypted snapshots of both databases.
        let messages = crate::db::open_connection(&data_dir.join(MESSAGES_DB), &keys.messages_db)?;
        crate::db::export_encrypted(&messages, &work.join(MESSAGES_DB), &keys.messages_db)?;
        drop(messages);
        let session_path = data_dir.join(SESSION_DB);
        if session_path.exists() {
            let session = crate::db::open_connection(&session_path, &keys.session_db)?;
            crate::db::export_encrypted(&session, &work.join(SESSION_DB), &keys.session_db)?;
        }

        // 2. Tar: databases, media (already encrypted at rest), manifest.
        let tar_path = work.join("backup.tar");
        let mut media_files = 0u64;
        {
            let mut tar = tar::Builder::new(BufWriter::new(File::create(&tar_path)?));
            tar.follow_symlinks(false);
            tar.append_path_with_name(work.join(MESSAGES_DB), MESSAGES_DB)?;
            if work.join(SESSION_DB).exists() {
                tar.append_path_with_name(work.join(SESSION_DB), SESSION_DB)?;
            }
            let media_root = data_dir.join("media");
            if media_root.exists() {
                for shard in std::fs::read_dir(&media_root)? {
                    let shard = shard?;
                    if !shard.file_type()?.is_dir() {
                        continue;
                    }
                    for f in std::fs::read_dir(shard.path())? {
                        let f = f?;
                        let name = f.file_name().to_string_lossy().to_string();
                        if f.file_type()?.is_file() && name.ends_with(".enc") {
                            let rel = format!("media/{}/{}", shard.file_name().to_string_lossy(), name);
                            tar.append_path_with_name(f.path(), rel)?;
                            media_files += 1;
                        }
                    }
                }
            }
            let manifest = serde_json::to_vec_pretty(&Manifest {
                format: 1,
                created_at: chrono::Utc::now().to_rfc3339(),
                tool_version: env!("CARGO_PKG_VERSION").into(),
                media_files,
            })?;
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o600);
            header.set_mtime(chrono::Utc::now().timestamp() as u64);
            header.set_cksum();
            tar.append_data(&mut header, "manifest.json", manifest.as_slice())?;
            tar.into_inner()?.flush()?;
        }

        // 3. Encrypt the archive.
        let salt: [u8; 16] = rand::random();
        let key = archive_key(keys, passphrase, &salt)?;
        let tmp_out = output.with_extension("partial");
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut out = BufWriter::new(opts.open(&tmp_out).with_context(|| format!("creating {}", tmp_out.display()))?);
            out.write_all(MAGIC)?;
            out.write_all(&[if passphrase.is_some() { MODE_PASSPHRASE } else { MODE_MASTER }])?;
            out.write_all(&salt)?;
            crypto::encrypt_stream(&key, BufReader::new(File::open(&tar_path)?), &mut out)?;
            out.flush()?;
            out.get_ref().sync_all()?;
        }
        std::fs::rename(&tmp_out, output)?;
        Ok(media_files)
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

/// Read the header and report whether a passphrase is required.
pub fn needs_passphrase(input: &Path) -> Result<bool> {
    let mut f = File::open(input).with_context(|| format!("opening {}", input.display()))?;
    let mut head = [0u8; 9];
    f.read_exact(&mut head).context("not a whatsapp-mcp backup")?;
    if &head[..8] != MAGIC {
        bail!("not a whatsapp-mcp backup");
    }
    Ok(head[8] == MODE_PASSPHRASE)
}

/// Restore a backup into `data_dir`. The server must be stopped. Existing data is
/// moved aside to `<data_dir>/pre-restore-<timestamp>/` when `force` is set.
pub fn restore(data_dir: &Path, keys: &Keys, input: &Path, passphrase: Option<&str>, force: bool) -> Result<PathBuf> {
    std::fs::create_dir_all(data_dir)?;
    let mut f = BufReader::new(File::open(input).with_context(|| format!("opening {}", input.display()))?);
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).context("not a whatsapp-mcp backup")?;
    if &magic != MAGIC {
        bail!("not a whatsapp-mcp backup");
    }
    let mut mode = [0u8; 1];
    f.read_exact(&mut mode)?;
    let mut salt = [0u8; 16];
    f.read_exact(&mut salt)?;
    let passphrase = match (mode[0], passphrase) {
        (MODE_PASSPHRASE, None) => bail!("this backup is protected by a passphrase"),
        (MODE_PASSPHRASE, p) => p,
        (MODE_MASTER, _) => None,
        _ => bail!("unknown backup mode"),
    };
    let key = archive_key(keys, passphrase, &salt)?;

    let work = tmp_dir(data_dir, "restore")?;
    let result = (|| -> Result<PathBuf> {
        let tar_path = work.join("backup.tar");
        {
            let mut out = BufWriter::new(File::create(&tar_path)?);
            crypto::decrypt_stream(&key, &mut f, &mut out)
                .context("cannot decrypt backup (wrong database key or passphrase?)")?;
            out.flush()?;
        }
        let extract = work.join("data");
        std::fs::create_dir_all(&extract)?;
        let mut archive = tar::Archive::new(File::open(&tar_path)?);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?.to_path_buf();
            let s = path.to_string_lossy().to_string();
            let allowed = s == MESSAGES_DB
                || s == SESSION_DB
                || s == "manifest.json"
                || (s.starts_with("media/") && s.ends_with(".enc") && !s.contains(".."));
            if !allowed || path.is_absolute() {
                bail!("unexpected entry in backup: {s}");
            }
            entry.unpack_in(&extract)?;
        }
        let manifest: Manifest = serde_json::from_slice(&std::fs::read(extract.join("manifest.json"))?)
            .context("backup manifest missing")?;
        if manifest.format != 1 {
            bail!("unsupported backup format {}", manifest.format);
        }
        // Verify the databases open with the current key before touching live data.
        crate::db::open_connection(&extract.join(MESSAGES_DB), &keys.messages_db)
            .context("backup databases do not match the configured database key")?;
        if extract.join(SESSION_DB).exists() {
            crate::db::open_connection(&extract.join(SESSION_DB), &keys.session_db)?;
        }

        let existing = [MESSAGES_DB, SESSION_DB, "media"]
            .iter()
            .any(|n| data_dir.join(n).exists());
        let mut moved_to = PathBuf::new();
        if existing {
            if !force {
                bail!("{} already contains data; pass --force to replace it (it will be moved aside)", data_dir.display());
            }
            moved_to = data_dir.join(format!("pre-restore-{}", chrono::Utc::now().format("%Y%m%dT%H%M%SZ")));
            std::fs::create_dir_all(&moved_to)?;
            for name in [MESSAGES_DB, SESSION_DB, "media"] {
                for suffix in ["", "-wal", "-shm"] {
                    let p = data_dir.join(format!("{name}{suffix}"));
                    if p.exists() {
                        std::fs::rename(&p, moved_to.join(format!("{name}{suffix}")))?;
                    }
                }
            }
        }
        for name in [MESSAGES_DB, SESSION_DB, "media"] {
            let p = extract.join(name);
            if p.exists() {
                std::fs::rename(&p, data_dir.join(name))?;
            }
        }
        tracing::info!(created = %manifest.created_at, media = manifest.media_files, "backup restored");
        Ok(moved_to)
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, NewMessage, insert_message, read_chat};

    fn setup() -> (tempfile::TempDir, Keys) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("backup test master secret that is long enough");
        let db = Db::open(&dir.path().join(MESSAGES_DB), &keys.messages_db).unwrap();
        db.with(|c| {
            insert_message(c, &NewMessage {
                chat_jid: "1@s.whatsapp.net".into(),
                id: "M1".into(),
                ts: 5,
                kind: "text".into(),
                text: Some("backed up".into()),
                source: "live".into(),
                ..Default::default()
            })
        })
        .unwrap();
        std::fs::create_dir_all(dir.path().join("media/ab")).unwrap();
        std::fs::write(dir.path().join("media/ab/abcd.enc"), b"ciphertext").unwrap();
        (dir, keys)
    }

    #[test]
    fn roundtrip_with_master_key_and_passphrase() {
        for pass in [None, Some("correct horse battery staple")] {
            let (src, keys) = setup();
            let out = src.path().join("b.wamcp");
            let n = create(src.path(), &keys, &out, pass).unwrap();
            assert_eq!(n, 1);
            assert_eq!(needs_passphrase(&out).unwrap(), pass.is_some());
            let raw = std::fs::read(&out).unwrap();
            assert!(!raw.windows(9).any(|w| w == b"backed up"));

            let dst = tempfile::tempdir().unwrap();
            if pass.is_some() {
                assert!(restore(dst.path(), &keys, &out, None, false).is_err());
                assert!(restore(dst.path(), &keys, &out, Some("wrong"), false).is_err());
            }
            restore(dst.path(), &keys, &out, pass, false).unwrap();
            let db = Db::open(&dst.path().join(MESSAGES_DB), &keys.messages_db).unwrap();
            let rows = db.with(|c| read_chat(c, "1@s.whatsapp.net", None, None, 5)).unwrap();
            assert_eq!(rows[0].text.as_deref(), Some("backed up"));
            assert_eq!(std::fs::read(dst.path().join("media/ab/abcd.enc")).unwrap(), b"ciphertext");

            // Existing data requires --force and is moved aside.
            assert!(restore(dst.path(), &keys, &out, pass, false).is_err());
            let moved = restore(dst.path(), &keys, &out, pass, true).unwrap();
            assert!(moved.join(MESSAGES_DB).exists());
        }
    }

    #[test]
    fn wrong_master_key_cannot_restore() {
        let (src, keys) = setup();
        let out = src.path().join("b.wamcp");
        create(src.path(), &keys, &out, None).unwrap();
        let other = Keys::derive("some other master key that is also long enough");
        let dst = tempfile::tempdir().unwrap();
        assert!(restore(dst.path(), &other, &out, None, false).is_err());
    }
}
