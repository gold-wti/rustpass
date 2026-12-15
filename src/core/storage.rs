use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use crate::core::crypto::{
    derive_master_key, open_vault_bytes, seal_vault_bytes, CryptoError, KdfParams, MasterKey,
};
use crate::core::generator::random_hex_id;
use crate::core::model::{CommandEntry, Entry, VaultPayload};

/// 单个加密库文件最大允许尺寸（64 MiB），防止误指向超大文件导致 OOM
const MAX_VAULT_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub enum StorageError {
    Io(std::io::Error),
    Crypto(CryptoError),
    Serialize(String),
    EmptyMasterPassword,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "文件读写失败：{}", e),
            Self::Crypto(e) => write!(f, "{}", e),
            Self::Serialize(e) => write!(f, "数据编码失败：{}", e),
            Self::EmptyMasterPassword => write!(f, "主密码不能为空"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<std::io::Error> for StorageError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<CryptoError> for StorageError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

/// 解析默认加密库路径：
/// 1. 命令行 `--vault <path>`
/// 2. 环境变量 `RPASS_VAULT`
/// 3. 当前目录若已存在便携版 `./vault.rpv` 则优先使用
/// 4. macOS 标准目录 `~/Library/Application Support/rpass/vault.rpv`
pub fn resolve_vault_path() -> PathBuf {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--vault" {
            if let Some(p) = args.next() {
                return PathBuf::from(p);
            }
        }
    }

    if let Ok(env_path) = std::env::var("RPASS_VAULT") {
        if !env_path.trim().is_empty() {
            return PathBuf::from(env_path);
        }
    }

    let portable = PathBuf::from("vault.rpv");
    if portable.exists() {
        return portable;
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(user) = std::env::var("USER") {
            let user_app_support = PathBuf::from("/Users")
                .join(user)
                .join("Library/Application Support");
            if user_app_support.is_dir() {
                return user_app_support.join("rpass").join("vault.rpv");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library/Application Support/rpass/vault.rpv");
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return PathBuf::from(appdata).join("rpass").join("vault.rpv");
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile)
                    .join("AppData")
                    .join("Roaming")
                    .join("rpass")
                    .join("vault.rpv");
            }
        }
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".local/share/rpass/vault.rpv");
        }
    }

    portable
}

/// 解锁后的内存会话。销毁（锁定或退出）时自动擦除主密钥与全部条目明文。
pub struct VaultSession {
    path: PathBuf,
    master_key: MasterKey,
    kdf_params: KdfParams,
    payload: VaultPayload,
}

impl VaultSession {
    /// 初始化全新的加密保险库并立即原子落盘
    pub fn create_new(path: PathBuf, master_password: &str) -> Result<Self, StorageError> {
        Self::create_with_params(path, master_password, KdfParams::generate_default())
    }

    pub fn create_with_params(
        path: PathBuf,
        master_password: &str,
        kdf_params: KdfParams,
    ) -> Result<Self, StorageError> {
        if master_password.is_empty() {
            return Err(StorageError::EmptyMasterPassword);
        }

        let master_key = derive_master_key(master_password.as_bytes(), &kdf_params)?;
        let session = Self {
            path,
            master_key,
            kdf_params,
            payload: VaultPayload::new(),
        };
        session.save_atomic()?;
        Ok(session)
    }

    /// 读取并解密现有保险库
    pub fn unlock(path: PathBuf, master_password: &str) -> Result<Self, StorageError> {
        if master_password.is_empty() {
            return Err(StorageError::EmptyMasterPassword);
        }

        let meta = fs::metadata(&path)?;
        if meta.len() > MAX_VAULT_FILE_BYTES {
            return Err(StorageError::Crypto(CryptoError::InvalidFormat(
                "加密库文件体积超出安全上限 (64 MiB)",
            )));
        }

        let file_bytes = fs::read(&path)?;
        let (master_key, kdf_params, plaintext_bytes) =
            open_vault_bytes(master_password.as_bytes(), &file_bytes)?;

        let payload = VaultPayload::from_bytes(&plaintext_bytes)
            .map_err(StorageError::Serialize)?;

        Ok(Self {
            path,
            master_key,
            kdf_params,
            payload,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &[Entry] {
        &self.payload.entries
    }

    pub fn commands(&self) -> &[CommandEntry] {
        &self.payload.commands
    }

    /// 新增记录并立即重新随机 Nonce 原子加密保存
    pub fn add_entry(&mut self, entry: Entry) -> Result<String, StorageError> {
        let id = entry.id.clone();
        self.payload.entries.insert(0, entry);
        self.save_atomic()?;
        Ok(id)
    }

    /// 更新指定记录并立即原子加密保存
    pub fn update_entry(
        &mut self,
        id: &str,
        title: String,
        username: String,
        password: String,
        note: String,
    ) -> Result<bool, StorageError> {
        if let Some(entry) = self.payload.entries.iter_mut().find(|e| e.id == id) {
            entry.update(title, username, password, note);
            self.save_atomic()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// 删除指定记录（擦除被删条目内存）并立即原子加密保存
    pub fn delete_entry(&mut self, id: &str) -> Result<bool, StorageError> {
        if let Some(pos) = self.payload.entries.iter().position(|e| e.id == id) {
            let mut removed = self.payload.entries.remove(pos);
            removed.zeroize();
            self.save_atomic()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// 新增常用命令并立即重新随机 Nonce 原子加密保存
    pub fn add_command(&mut self, command: CommandEntry) -> Result<String, StorageError> {
        let id = command.id.clone();
        self.payload.commands.insert(0, command);
        self.save_atomic()?;
        Ok(id)
    }

    /// 更新指定常用命令并立即原子加密保存
    pub fn update_command(
        &mut self,
        id: &str,
        title: String,
        category: String,
        command: String,
        note: String,
    ) -> Result<bool, StorageError> {
        if let Some(item) = self.payload.commands.iter_mut().find(|c| c.id == id) {
            item.update(title, category, command, note);
            self.save_atomic()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// 删除指定常用命令（擦除内存）并立即原子加密保存
    pub fn delete_command(&mut self, id: &str) -> Result<bool, StorageError> {
        if let Some(pos) = self.payload.commands.iter().position(|c| c.id == id) {
            let mut removed = self.payload.commands.remove(pos);
            removed.zeroize();
            self.save_atomic()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// 原子加密写入：
    /// 1. 序列化明文（包裹于 Zeroizing 离开作用域即清零）
    /// 2. 生成全新 24 字节随机 Nonce + XChaCha20-Poly1305 认证加密
    /// 3. 写入 `.tmp` 临时文件（Unix 强制 0600 权限）并 `sync_all()` 刷盘
    /// 4. 备份旧文件为 `.bak`，随后 POSIX `rename` 原子覆盖目标文件
    pub fn save_atomic(&self) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }

        let raw_vec = postcard::to_allocvec(&self.payload)
            .map_err(|e| StorageError::Serialize(e.to_string()))?;
        let plaintext = Zeroizing::new(raw_vec);

        let encrypted = seal_vault_bytes(&self.master_key, &self.kdf_params, &plaintext)?;

        let tmp_suffix = format!("tmp.{}", random_hex_id());
        let tmp_path = with_added_ext(&self.path, &tmp_suffix);
        let bak_path = with_added_ext(&self.path, "bak");

        {
            let mut opts = OpenOptions::new();
            // 使用 create_new(true) + 随机文件名，防止符号链接跟随攻击或并发写入覆盖
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
            }
            let mut tmp_file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                tmp_file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            tmp_file.write_all(&encrypted)?;
            tmp_file.sync_all()?;
        }

        if self.path.exists() {
            // 使用 0600 权限直接创建并写入备份文件，消除 fs::copy + chmod 之间的权限窗口
            if let Ok(existing_bytes) = fs::read(&self.path) {
                let mut bak_opts = OpenOptions::new();
                bak_opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    bak_opts.mode(0o600);
                }
                if let Ok(mut bak_file) = bak_opts.open(&bak_path) {
                    #[cfg(unix)]
                    {
                        let _ = bak_file.set_permissions(fs::Permissions::from_mode(0o600));
                    }
                    let _ = bak_file.write_all(&existing_bytes);
                }
            }
        }

        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
            if let Some(parent) = self.path.parent() {
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }

        Ok(())
    }
}

fn with_added_ext(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".");
    os.push(suffix);
    PathBuf::from(os)
}
