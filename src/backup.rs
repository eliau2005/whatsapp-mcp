//! Encrypted backups.
//!
//! A backup is a tar archive of consistent SQLCipher exports of the server
//! registry (`server.db`) and of every account's databases, the (already
//! encrypted) media files of every account and a manifest, encrypted as a
//! whole with the chunked XChaCha20-Poly1305 format. The archive key is either
//! derived from the master database key (default) or from a separate
//! passphrase (Argon2id). Restoring requires the same database key, since the
//! databases inside stay SQLCipher-encrypted with keys derived from it.
//!
//! Archive layout (format 2):
//! `server.db`, `accounts/<id>/messages.db`, `accounts/<id>/session.db`,
//! `accounts/<id>/media/<shard>/<file>.enc`, `manifest.json`.
//! Format 1 (single-account: `messages.db`, `session.db`, `media/...`) can
//! still be restored; the server migrates it into account "main" on start.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::accounts::{self, SERVER_DB};
use crate::crypto::{self, Key32, Keys};

const MAGIC: &[u8; 8] = b"WAMCPBK1";
const MODE_MASTER: u8 = 0;
const MODE_PASSPHRASE: u8 = 1;
const FORMAT: u32 = 2;

pub const MESSAGES_DB: &str = accounts::MESSAGES_DB;
pub const SESSION_DB: &str = accounts::SESSION_DB;

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    format: u32,
    created_at: String,
    tool_version: String,
    media_files: u64,
    #[serde(default)]
    accounts: Vec<ManifestAccount>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ManifestAccount {
    id: String,
    label: String,
}

/// What a backup contains.
#[derive(Debug)]
pub struct Summary {
    pub accounts: usize,
    pub media_files: u64,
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

/// Add `<media_root>/<shard>/<file>.enc` files as `<prefix>/<shard>/<file>.enc`.
fn append_media<W: Write>(tar: &mut tar::Builder<W>, media_root: &Path, prefix: &str) -> Result<u64> {
    let mut n = 0;
    if !media_root.exists() {
        return Ok(0);
    }
    for shard in std::fs::read_dir(media_root)? {
        let shard = shard?;
        if !shard.file_type()?.is_dir() {
            continue;
        }
        for f in std::fs::read_dir(shard.path())? {
            let f = f?;
            let name = f.file_name().to_string_lossy().to_string();
            if f.file_type()?.is_file() && name.ends_with(".enc") {
                let rel = format!("{prefix}/{}/{}", shard.file_name().to_string_lossy(), name);
                tar.append_path_with_name(f.path(), rel)?;
                n += 1;
            }
        }
    }
    Ok(n)
}

/// Create an encrypted backup of the server registry and every account at
/// `output`. Safe to run while the server is running.
pub fn create(data_dir: &Path, keys: &Keys, output: &Path, passphrase: Option<&str>) -> Result<Summary> {
    if output.exists() {
        bail!("{} already exists", output.display());
    }
    let server_path = data_dir.join(SERVER_DB);
    if !server_path.exists() {
        bail!("no server database in {} (start the server once first)", data_dir.display());
    }
    let work = tmp_dir(data_dir, "backup")?;
    let result = (|| -> Result<Summary> {
        // 1. Consistent encrypted snapshots of every database.
        let server = crate::db::open_connection(&server_path, &keys.server_db)?;
        let rows = accounts::list(&server)?;
        crate::db::export_encrypted(&server, &work.join(SERVER_DB), &keys.server_db)?;
        drop(server);
        let mut members: Vec<String> = vec![SERVER_DB.into()];
        for a in &rows {
            let ak = keys.account(&a.id, a.key_scheme);
            let src = accounts::account_dir(data_dir, &a.id);
            let dst = work.join("accounts").join(&a.id);
            std::fs::create_dir_all(&dst)?;
            for (name, key) in [(MESSAGES_DB, &ak.messages_db), (SESSION_DB, &ak.session_db)] {
                if src.join(name).exists() {
                    let conn = crate::db::open_connection(&src.join(name), key)
                        .with_context(|| format!("account '{}'", a.label))?;
                    crate::db::export_encrypted(&conn, &dst.join(name), key)?;
                    members.push(format!("accounts/{}/{name}", a.id));
                }
            }
        }

        // 2. Tar: databases, media (already encrypted at rest), manifest.
        let tar_path = work.join("backup.tar");
        let mut media_files = 0u64;
        {
            let mut tar = tar::Builder::new(BufWriter::new(File::create(&tar_path)?));
            tar.follow_symlinks(false);
            for m in &members {
                tar.append_path_with_name(work.join(m), m)?;
            }
            for a in &rows {
                let root = accounts::account_dir(data_dir, &a.id).join("media");
                media_files += append_media(&mut tar, &root, &format!("accounts/{}/media", a.id))?;
            }
            let manifest = serde_json::to_vec_pretty(&Manifest {
                format: FORMAT,
                created_at: chrono::Utc::now().to_rfc3339(),
                tool_version: env!("CARGO_PKG_VERSION").into(),
                media_files,
                accounts: rows
                    .iter()
                    .map(|a| ManifestAccount { id: a.id.clone(), label: a.label.clone() })
                    .collect(),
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
        seal(keys, passphrase, &tar_path, output)?;
        Ok(Summary { accounts: rows.len(), media_files })
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

/// Encrypt a tar archive into the backup file format.
fn seal(keys: &Keys, passphrase: Option<&str>, tar_path: &Path, output: &Path) -> Result<()> {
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
        crypto::encrypt_stream(&key, BufReader::new(File::open(tar_path)?), &mut out)?;
        out.flush()?;
        out.get_ref().sync_all()?;
    }
    std::fs::rename(&tmp_out, output)?;
    Ok(())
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

/// Whether an archive member may be extracted.
fn allowed_entry(s: &str) -> bool {
    if s.contains("..") || s.starts_with('/') || s.contains('\\') {
        return false;
    }
    let media_file = |rest: &str| {
        let parts: Vec<&str> = rest.split('/').collect();
        parts.len() == 2 && !parts[0].is_empty() && parts[1].ends_with(".enc") && parts[1].len() > 4
    };
    if matches!(s, MESSAGES_DB | SESSION_DB | SERVER_DB | "manifest.json") {
        return true;
    }
    if let Some(rest) = s.strip_prefix("media/") {
        return media_file(rest);
    }
    if let Some(rest) = s.strip_prefix("accounts/")
        && let Some((id, rest)) = rest.split_once('/')
        && accounts::valid_account_id(id)
    {
        return matches!(rest, MESSAGES_DB | SESSION_DB) || rest.strip_prefix("media/").is_some_and(media_file);
    }
    false
}

/// Top-level names of the data directory that a restore replaces.
const DATA_NAMES: &[&str] = &[SERVER_DB, "accounts", MESSAGES_DB, SESSION_DB, "media", "staging"];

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
            if !allowed_entry(&s) || path.is_absolute() {
                bail!("unexpected entry in backup: {s}");
            }
            entry.unpack_in(&extract)?;
        }
        let manifest: Manifest = serde_json::from_slice(&std::fs::read(extract.join("manifest.json"))?)
            .context("backup manifest missing")?;
        // Verify the databases open with the current key before touching live data.
        match manifest.format {
            1 => {
                crate::db::open_connection(&extract.join(MESSAGES_DB), &keys.messages_db)
                    .context("backup databases do not match the configured database key")?;
                if extract.join(SESSION_DB).exists() {
                    crate::db::open_connection(&extract.join(SESSION_DB), &keys.session_db)?;
                }
            }
            2 => {
                let server = crate::db::open_connection(&extract.join(SERVER_DB), &keys.server_db)
                    .context("backup databases do not match the configured database key")?;
                for a in accounts::list(&server)? {
                    let ak = keys.account(&a.id, a.key_scheme);
                    let dir = extract.join("accounts").join(&a.id);
                    for (name, key) in [(MESSAGES_DB, &ak.messages_db), (SESSION_DB, &ak.session_db)] {
                        if dir.join(name).exists() {
                            crate::db::open_connection(&dir.join(name), key)
                                .with_context(|| format!("account '{}' in the backup", a.label))?;
                        }
                    }
                }
            }
            n => bail!("unsupported backup format {n}"),
        }

        let existing = DATA_NAMES.iter().any(|n| data_dir.join(n).exists());
        let mut moved_to = PathBuf::new();
        if existing {
            if !force {
                bail!("{} already contains data; pass --force to replace it (it will be moved aside)", data_dir.display());
            }
            moved_to = data_dir.join(format!("pre-restore-{}", chrono::Utc::now().format("%Y%m%dT%H%M%SZ")));
            std::fs::create_dir_all(&moved_to)?;
            for name in DATA_NAMES {
                for suffix in ["", "-wal", "-shm"] {
                    let p = data_dir.join(format!("{name}{suffix}"));
                    if p.exists() {
                        std::fs::rename(&p, moved_to.join(format!("{name}{suffix}")))?;
                    }
                }
            }
        }
        for name in DATA_NAMES {
            let p = extract.join(name);
            if p.exists() {
                std::fs::rename(&p, data_dir.join(name))?;
            }
        }
        tracing::info!(created = %manifest.created_at, format = manifest.format, media = manifest.media_files, "backup restored");
        Ok(moved_to)
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, NewMessage, insert_message, read_chat};

    fn message(text: &str) -> NewMessage {
        NewMessage {
            chat_jid: "1@s.whatsapp.net".into(),
            id: format!("M-{text}"),
            ts: 5,
            kind: "text".into(),
            text: Some(text.into()),
            source: "live".into(),
            ..Default::default()
        }
    }

    /// A data directory with two accounts ("main" and "work"), one message each.
    fn setup() -> (tempfile::TempDir, Keys, String) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("backup test master secret that is long enough");
        let server = accounts::open_registry(dir.path(), &keys).unwrap();
        let work = server.with(|c| accounts::create(c, "work")).unwrap();
        for (row, text) in server
            .with(|c| accounts::list(c))
            .unwrap()
            .into_iter()
            .zip(["backed up", "work data"])
        {
            let db = accounts::open_account_db(dir.path(), &keys, &row).unwrap();
            db.with(|c| insert_message(c, &message(text))).unwrap();
        }
        let media = accounts::account_dir(dir.path(), &work.id).join("media/ab");
        std::fs::create_dir_all(&media).unwrap();
        std::fs::write(media.join("abcd.enc"), b"ciphertext").unwrap();
        (dir, keys, work.id)
    }

    fn read_text(dir: &Path, keys: &Keys, id: &str) -> String {
        let server = Db::open_server(&dir.join(SERVER_DB), &keys.server_db).unwrap();
        let row = server.with(|c| accounts::get(c, id)).unwrap().unwrap();
        let db = accounts::open_account_db(dir, keys, &row).unwrap();
        let rows = db.with(|c| read_chat(c, "1@s.whatsapp.net", None, None, 5)).unwrap();
        rows[0].text.clone().unwrap()
    }

    #[test]
    fn roundtrip_with_master_key_and_passphrase() {
        for pass in [None, Some("correct horse battery staple")] {
            let (src, keys, work) = setup();
            let out = src.path().join("b.wamcp");
            let s = create(src.path(), &keys, &out, pass).unwrap();
            assert_eq!((s.accounts, s.media_files), (2, 1));
            assert_eq!(needs_passphrase(&out).unwrap(), pass.is_some());
            let raw = std::fs::read(&out).unwrap();
            assert!(!raw.windows(9).any(|w| w == b"backed up"));

            let dst = tempfile::tempdir().unwrap();
            if pass.is_some() {
                assert!(restore(dst.path(), &keys, &out, None, false).is_err());
                assert!(restore(dst.path(), &keys, &out, Some("wrong"), false).is_err());
            }
            restore(dst.path(), &keys, &out, pass, false).unwrap();
            assert_eq!(read_text(dst.path(), &keys, accounts::MAIN), "backed up");
            assert_eq!(read_text(dst.path(), &keys, &work), "work data");
            let media = accounts::account_dir(dst.path(), &work).join("media/ab/abcd.enc");
            assert_eq!(std::fs::read(media).unwrap(), b"ciphertext");

            // Existing data requires --force and is moved aside.
            assert!(restore(dst.path(), &keys, &out, pass, false).is_err());
            let moved = restore(dst.path(), &keys, &out, pass, true).unwrap();
            assert!(moved.join(SERVER_DB).exists() && moved.join("accounts").exists());
        }
    }

    #[test]
    fn wrong_master_key_cannot_restore() {
        let (src, keys, _) = setup();
        let out = src.path().join("b.wamcp");
        create(src.path(), &keys, &out, None).unwrap();
        let other = Keys::derive("some other master key that is also long enough");
        let dst = tempfile::tempdir().unwrap();
        assert!(restore(dst.path(), &other, &out, None, false).is_err());
    }

    #[test]
    fn single_account_backups_still_restore() {
        // A format-1 archive as written by earlier versions.
        let src = tempfile::tempdir().unwrap();
        let keys = Keys::derive("backup test master secret that is long enough");
        let db = Db::open(&src.path().join("old.db"), &keys.messages_db).unwrap();
        db.with(|c| insert_message(c, &message("old layout"))).unwrap();
        drop(db);
        let conn = crate::db::open_connection(&src.path().join("old.db"), &keys.messages_db).unwrap();
        crate::db::export_encrypted(&conn, &src.path().join(MESSAGES_DB), &keys.messages_db).unwrap();
        let tar_path = src.path().join("v1.tar");
        {
            let mut tar = tar::Builder::new(File::create(&tar_path).unwrap());
            tar.append_path_with_name(src.path().join(MESSAGES_DB), MESSAGES_DB).unwrap();
            let manifest = br#"{"format":1,"created_at":"x","tool_version":"0","media_files":0}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, "manifest.json", manifest.as_slice()).unwrap();
            tar.finish().unwrap();
        }
        let out = src.path().join("v1.wamcp");
        seal(&keys, None, &tar_path, &out).unwrap();

        let dst = tempfile::tempdir().unwrap();
        restore(dst.path(), &keys, &out, None, false).unwrap();
        // The next start migrates it into account "main".
        drop(accounts::open_registry(dst.path(), &keys).unwrap());
        assert_eq!(read_text(dst.path(), &keys, accounts::MAIN), "old layout");
    }

    #[test]
    fn archive_entries_are_restricted() {
        for ok in [
            "server.db",
            "manifest.json",
            "messages.db",
            "media/ab/x.enc",
            "accounts/main/messages.db",
            "accounts/a1b2c3d4/session.db",
            "accounts/a1/media/ab/x.enc",
        ] {
            assert!(allowed_entry(ok), "{ok}");
        }
        for bad in [
            "accounts/../x/messages.db",
            "accounts/Main/messages.db",
            "accounts/a1/other.db",
            "accounts/a1/media/x.enc",
            "/etc/passwd",
            "media/../../x.enc",
            "config.toml",
        ] {
            assert!(!allowed_entry(bad), "{bad}");
        }
    }
}
