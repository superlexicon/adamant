use anyhow::Context;
use base64::Engine as _;
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use nix::cmsg_space;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg,
};
use nix::unistd::getuid;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const VAULT_MAGIC: &[u8; 8] = b"ADMVLT01";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// Declarative mount & handshake specification passed to `jail-exec` for private `CLONE_NEWNS`
/// RAM-backed `tmpfs` local storage backed by an on-disk `ChaCha20-Poly1305` sealed vault file.
///
/// Crucially, the 32-byte encryption key is NEVER stored in this struct (so it never appears in
/// `/proc/<pid>/cmdline`); it is delivered once over `handshake_unix_socket` and zeroized in the
/// child prior to `execve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultMountSpec {
    pub mount_dir: PathBuf,
    pub vault_file: PathBuf,
    pub app_name: String,
    pub tmpfs_size_mb: usize,
    pub handshake_unix_socket: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultSnapshotPayload {
    version: u32,
    sealed_at_unix: i64,
    entries: Vec<VaultEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum VaultEntry {
    Dir {
        rel_path: String,
        mode: u32,
    },
    File {
        rel_path: String,
        mode: u32,
        data_b64: String,
    },
}

/// Derives the 32-byte master storage vault key either from an explicit 64-hex-char secret in
/// `server-secrets.toml` (`storage_vault_key_hex`) or via domain-separated `HKDF-SHA256` from the
/// capsule's `server_x25519_secret_key_hex`.
pub fn derive_vault_master_key(
    explicit_vault_key_hex: Option<&str>,
    fallback_x25519_secret_hex: &str,
    app_name: &str,
) -> anyhow::Result<[u8; 32]> {
    if let Some(hex_str) = explicit_vault_key_hex {
        let raw = hex::decode(hex_str.trim())
            .context("invalid hex in storage_vault_key_hex (expected 64 hex chars)")?;
        anyhow::ensure!(
            raw.len() == 32,
            "storage_vault_key_hex must decode to exactly 32 bytes (got {})",
            raw.len()
        );
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }

    let ikm = hex::decode(fallback_x25519_secret_hex.trim())
        .context("failed decoding server_x25519_secret_hex for HKDF vault key derivation")?;
    let hk = Hkdf::<Sha256>::new(Some(b"adamant-state-vault-master-salt-v1"), &ikm);
    let info = format!("adamant-encrypted-state-vault-v1:{app_name}");
    let mut out = [0u8; 32];
    hk.expand(info.as_bytes(), &mut out)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed for vault master key"))?;
    Ok(out)
}

fn derive_per_seal_subkey(master_key: &[u8; 32], salt: &[u8; SALT_LEN]) -> anyhow::Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), master_key);
    let mut subkey = [0u8; 32];
    hk.expand(b"adamant-state-vault-per-seal-aead-v1", &mut subkey)
        .map_err(|_| anyhow::anyhow!("HKDF subkey expand failed"))?;
    Ok(subkey)
}

fn vault_aad(app_name: &str) -> String {
    format!("adamant-state-vault-v1:{app_name}")
}

/// Recursively snapshots a directory tree (typically `/proc/self/fd/<tmpfs_dir_fd>`) and encrypts
/// it into an authenticated `ADMVLT01` `ChaCha20-Poly1305` ciphertext blob.
pub fn seal_directory_to_vault_bytes(
    root_dir: &Path,
    master_key: &[u8; 32],
    app_name: &str,
) -> anyhow::Result<(Vec<u8>, usize)> {
    let mut entries = Vec::new();
    collect_vault_entries(root_dir, root_dir, &mut entries)?;
    let count = entries.len();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let snapshot = VaultSnapshotPayload {
        version: 1,
        sealed_at_unix: now,
        entries,
    };
    let plain_bytes = serde_json::to_vec(&snapshot).context("serialize vault snapshot")?;

    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);

    let mut subkey = derive_per_seal_subkey(master_key, &salt)?;
    let cipher = ChaCha20Poly1305::new((&subkey).into());
    subkey.fill(0);

    let aad = vault_aad(app_name);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain_bytes,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("ChaCha20-Poly1305 vault encryption failed"))?;

    let mut blob = Vec::with_capacity(VAULT_MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(VAULT_MAGIC);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok((blob, count))
}

/// Atomically seals `root_dir` into `vault_file` (`0600`, `fsync` + atomic `rename`) so power loss
/// mid-checkpoint never corrupts the prior encrypted state vault.
pub fn seal_directory_to_vault_file(
    root_dir: &Path,
    vault_file: &Path,
    master_key: &[u8; 32],
    app_name: &str,
) -> anyhow::Result<usize> {
    if let Some(parent) = vault_file.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let (blob, count) = seal_directory_to_vault_bytes(root_dir, master_key, app_name)?;

    let mut rand_tag = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut rand_tag);
    let tmp_name = format!(
        ".{}.tmp.{}",
        vault_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("state.vault.enc"),
        hex::encode(rand_tag)
    );
    let tmp_path = vault_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);

    {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .with_context(|| format!("failed creating temp vault {}", tmp_path.display()))?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(&blob)?;
        f.sync_all()?;
    }

    std::fs::rename(&tmp_path, vault_file)
        .with_context(|| format!("failed atomic rename onto {}", vault_file.display()))?;
    std::fs::set_permissions(vault_file, std::fs::Permissions::from_mode(0o600))?;
    Ok(count)
}

/// Authenticates and decrypts an `ADMVLT01` `ChaCha20-Poly1305` vault blob into `target_dir`
/// (typically the newly mounted private `CLONE_NEWNS` RAM `tmpfs`). Fails closed on any tampering,
/// wrong key, wrong `app_name` AAD, or path-traversal entry.
pub fn unseal_vault_bytes_to_directory(
    vault_bytes: &[u8],
    target_dir: &Path,
    master_key: &[u8; 32],
    app_name: &str,
) -> anyhow::Result<usize> {
    let min_len = VAULT_MAGIC.len() + SALT_LEN + NONCE_LEN + 16;
    anyhow::ensure!(
        vault_bytes.len() >= min_len && &vault_bytes[..VAULT_MAGIC.len()] == VAULT_MAGIC,
        "invalid or truncated ADMVLT01 encrypted state vault header"
    );

    let salt_start = VAULT_MAGIC.len();
    let nonce_start = salt_start + SALT_LEN;
    let ct_start = nonce_start + NONCE_LEN;

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&vault_bytes[salt_start..nonce_start]);
    let nonce = &vault_bytes[nonce_start..ct_start];
    let ciphertext = &vault_bytes[ct_start..];

    let mut subkey = derive_per_seal_subkey(master_key, &salt)?;
    let cipher = ChaCha20Poly1305::new((&subkey).into());
    subkey.fill(0);

    let aad = vault_aad(app_name);
    let plain_bytes = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            anyhow::anyhow!(
                "ChaCha20-Poly1305 vault authentication FAILED (tampered ciphertext, wrong key, or mismatched app AAD)"
            )
        })?;

    let snapshot: VaultSnapshotPayload =
        serde_json::from_slice(&plain_bytes).context("corrupt decrypted vault JSON archive")?;
    anyhow::ensure!(
        snapshot.version == 1,
        "unsupported encrypted vault version {}",
        snapshot.version
    );

    let count = snapshot.entries.len();
    for entry in snapshot.entries {
        match entry {
            VaultEntry::Dir { rel_path, mode } => {
                let safe_rel = validate_safe_relative_path(&rel_path)?;
                let dst = target_dir.join(safe_rel);
                std::fs::create_dir_all(&dst)?;
                let safe_mode = (mode & 0o700).max(0o700);
                std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(safe_mode))?;
            }
            VaultEntry::File {
                rel_path,
                mode,
                data_b64,
            } => {
                let safe_rel = validate_safe_relative_path(&rel_path)?;
                let dst = target_dir.join(safe_rel);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(&data_b64)
                    .with_context(|| format!("invalid base64 data in vault entry {rel_path}"))?;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&dst)?;
                let safe_mode = (mode & 0o700).max(0o600);
                f.set_permissions(std::fs::Permissions::from_mode(safe_mode))?;
                f.write_all(&raw)?;
            }
        }
    }

    Ok(count)
}

pub fn unseal_vault_file_to_directory(
    vault_file: &Path,
    target_dir: &Path,
    master_key: &[u8; 32],
    app_name: &str,
) -> anyhow::Result<usize> {
    let bytes = std::fs::read(vault_file)
        .with_context(|| format!("failed reading encrypted vault {}", vault_file.display()))?;
    unseal_vault_bytes_to_directory(&bytes, target_dir, master_key, app_name)
}

fn validate_safe_relative_path(rel: &str) -> anyhow::Result<&Path> {
    anyhow::ensure!(
        !rel.is_empty() && !rel.contains('\0') && !rel.contains('\\'),
        "invalid vault entry path '{rel}'"
    );
    let p = Path::new(rel);
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => anyhow::bail!("unsafe path traversal component in vault entry '{rel}'"),
        }
    }
    Ok(p)
}

fn collect_vault_entries(
    root: &Path,
    current: &Path,
    out: &mut Vec<VaultEntry>,
) -> anyhow::Result<()> {
    let mut dir_entries: Vec<_> = std::fs::read_dir(current)
        .with_context(|| format!("failed reading vault directory {}", current.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    dir_entries.sort_by_key(|e| e.file_name());

    for entry in dir_entries {
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        let ft = meta.file_type();

        // Skip UNIX sockets (e.g. app.sock), FIFOs, device nodes, and symlinks
        if ft.is_socket() || ft.is_fifo() || ft.is_symlink() || ft.is_block_device() || ft.is_char_device() {
            continue;
        }

        let rel = path
            .strip_prefix(root)
            .context("strip_prefix in vault walk")?
            .to_string_lossy()
            .to_string();

        // Skip ephemeral advisory lockfiles and SQLite -shm shared-memory index files
        // (SQLite reconstructs -shm cleanly from the database + -wal on startup)
        if rel == "capsule.lock" || rel.ends_with(".lock") || rel.ends_with("-shm") {
            continue;
        }

        let mode = meta.permissions().mode() & 0o777;
        if ft.is_dir() {
            out.push(VaultEntry::Dir {
                rel_path: rel,
                mode,
            });
            collect_vault_entries(root, &path, out)?;
        } else if ft.is_file() {
            let data = std::fs::read(&path)?;
            let data_b64 = base64::engine::general_purpose::STANDARD.encode(&data);
            out.push(VaultEntry::File {
                rel_path: rel,
                mode,
                data_b64,
            });
        }
    }
    Ok(())
}

/// Binds a `0600` one-shot `AF_UNIX` handshake listener inside `ipc_dir` (`0700`) so the supervisor
/// can deliver the 32-byte vault key and receive back the child's private `CLONE_NEWNS` `tmpfs`
/// root directory FD via `SCM_RIGHTS` with zero `/proc/<pid>/cmdline` exposure.
pub fn prepare_vault_handshake_listener(socket_path: &Path) -> anyhow::Result<UnixListener> {
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed binding vault handshake socket {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Child-side (`jail-exec`): receives the 32-byte key from the supervisor, unseals any existing
/// `vault_file` into the already-mounted private `CLONE_NEWNS` `tmpfs` at `spec.mount_dir`,
/// zeroizes the key in child RAM before `execve`, and passes an `O_RDONLY` directory FD of the
/// private `tmpfs` back to the supervisor via `SCM_RIGHTS`.
pub fn child_unseal_and_pass_tmpfs_fd(spec: &EncryptedVaultMountSpec) -> anyhow::Result<()> {
    let mut stream = UnixStream::connect(&spec.handshake_unix_socket).with_context(|| {
        format!(
            "jail-exec failed connecting to vault handshake socket {}",
            spec.handshake_unix_socket.display()
        )
    })?;

    let mut vault_key = [0u8; 32];
    stream
        .read_exact(&mut vault_key)
        .context("jail-exec failed receiving 32-byte vault key from supervisor")?;

    let unseal_res = if spec.vault_file.exists() {
        unseal_vault_file_to_directory(
            &spec.vault_file,
            &spec.mount_dir,
            &vault_key,
            &spec.app_name,
        )
        .map(|_| ())
    } else {
        Ok(())
    };

    // Always zeroize the vault encryption key in child memory BEFORE execve so even a compromised
    // untrusted application never holds the storage encryption key in its own address space.
    vault_key.fill(0);
    unseal_res?;

    let dir_file = std::fs::File::open(&spec.mount_dir).with_context(|| {
        format!(
            "failed opening private tmpfs directory FD {}",
            spec.mount_dir.display()
        )
    })?;
    let fds = [dir_file.as_raw_fd()];
    let cmsgs = [ControlMessage::ScmRights(&fds)];
    let payload = *b"V";
    let iov = [IoSlice::new(&payload)];
    sendmsg::<()>(
        stream.as_raw_fd(),
        &iov,
        &cmsgs,
        MsgFlags::empty(),
        None,
    )
    .context("jail-exec SCM_RIGHTS sendmsg of private tmpfs dir_fd failed")?;

    Ok(())
}

/// Supervisor-side RAII handle holding the open directory FD (`tmpfs_raw_fd`) into the jailed
/// child's private `CLONE_NEWNS` `tmpfs` mount. Even after the child exits, the Linux VFS keeps
/// the `tmpfs` superblock alive for `/proc/self/fd/<tmpfs_raw_fd>` until this handle seals the
/// final encrypted snapshot and closes `tmpfs_raw_fd` on `Drop`.
pub struct EncryptedVaultSupervisorHandle {
    tmpfs_raw_fd: RawFd,
    mount_dir: PathBuf,
    vault_file: PathBuf,
    vault_key: [u8; 32],
    app_name: String,
}

impl EncryptedVaultSupervisorHandle {
    pub fn complete_handshake(
        listener: UnixListener,
        handshake_socket_path: &Path,
        mut vault_key: [u8; 32],
        mount_dir: PathBuf,
        vault_file: PathBuf,
        app_name: String,
    ) -> anyhow::Result<Self> {
        listener
            .set_nonblocking(true)
            .context("set_nonblocking on vault handshake listener")?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let stream_res = loop {
            match listener.accept() {
                Ok((s, _)) => break Ok(s),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        break Err(anyhow::anyhow!(
                            "timed out waiting for jail-exec connection on vault handshake socket"
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => break Err(anyhow::Error::from(e)),
            }
        };
        let _ = std::fs::remove_file(handshake_socket_path);
        let mut stream = match stream_res {
            Ok(s) => s,
            Err(e) => {
                vault_key.fill(0);
                return Err(e.context("failed accepting vault handshake from jail-exec"));
            }
        };
        stream
            .set_nonblocking(false)
            .context("set blocking mode on accepted vault handshake stream")?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;

        // Verify peer UID matches supervisor UID via SO_PEERCRED
        let peer_cred = nix::sys::socket::getsockopt(
            &stream,
            nix::sys::socket::sockopt::PeerCredentials,
        )
        .context("SO_PEERCRED check failed on vault handshake socket")?;
        if peer_cred.uid() != getuid().as_raw() {
            vault_key.fill(0);
            anyhow::bail!(
                "unauthorized UID {} attempted connection to vault handshake socket",
                peer_cred.uid()
            );
        }

        stream
            .write_all(&vault_key)
            .context("failed sending vault key to jail-exec")?;
        stream.flush()?;

        let mut buf = [0u8; 1];
        let mut iov = [IoSliceMut::new(&mut buf)];
        let mut cmsg_buf = cmsg_space!([RawFd; 1]);
        let received_fd = {
            let msg = recvmsg::<()>(
                stream.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg_buf),
                MsgFlags::empty(),
            )
            .context("supervisor failed receiving private tmpfs dir_fd from jail-exec (did unseal fail?)")?;

            let mut extracted: Option<RawFd> = None;
            for cmsg in msg.cmsgs().context("parse SCM_RIGHTS cmsgs")? {
                if let ControlMessageOwned::ScmRights(fds) = cmsg {
                    for fd in fds {
                        if extracted.is_none() {
                            extracted = Some(fd);
                        } else {
                            let _ = nix::unistd::close(fd);
                        }
                    }
                }
            }
            extracted
        };

        let Some(tmpfs_raw_fd) = received_fd else {
            vault_key.fill(0);
            anyhow::bail!("jail-exec exited without returning private tmpfs dir_fd (vault authentication may have failed)");
        };

        Ok(Self {
            tmpfs_raw_fd,
            mount_dir,
            vault_file,
            vault_key,
            app_name,
        })
    }

    /// Path usable ONLY by this `PR_SET_DUMPABLE=0` supervisor process to inspect the live private `tmpfs`.
    pub fn supervisor_tmpfs_root(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.tmpfs_raw_fd))
    }

    /// Remaps a host path inside `mount_dir` (such as `/var/lib/app/data/app.sock`) into
    /// `/proc/self/fd/<tmpfs_raw_fd>/app.sock` so the supervisor can connect to `AF_UNIX` sockets
    /// created inside the child's private `CLONE_NEWNS` `tmpfs` while they remain invisible on the host.
    pub fn remap_path_if_inside_vault(&self, candidate: &Path) -> PathBuf {
        if let Ok(rel) = candidate.strip_prefix(&self.mount_dir) {
            return self.supervisor_tmpfs_root().join(rel);
        }
        if let (Ok(canon_mount), Some(parent)) = (std::fs::canonicalize(&self.mount_dir), candidate.parent())
            && let Ok(canon_parent) = std::fs::canonicalize(parent)
            && let Some(fname) = candidate.file_name()
        {
            let full = canon_parent.join(fname);
            if let Ok(rel) = full.strip_prefix(&canon_mount) {
                return self.supervisor_tmpfs_root().join(rel);
            }
        }
        candidate.to_path_buf()
    }

    /// Atomically snapshots and `ChaCha20-Poly1305`-encrypts all regular files in the private `tmpfs`
    /// onto `self.vault_file` on disk.
    pub fn seal_checkpoint(&self) -> anyhow::Result<usize> {
        let root = self.supervisor_tmpfs_root();
        seal_directory_to_vault_file(&root, &self.vault_file, &self.vault_key, &self.app_name)
    }
}

impl Drop for EncryptedVaultSupervisorHandle {
    fn drop(&mut self) {
        self.vault_key.fill(0);
        let _ = nix::unistd::close(self.tmpfs_raw_fd);
    }
}
