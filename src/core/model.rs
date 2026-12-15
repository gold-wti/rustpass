use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::generator::random_hex_id;

/// 单条密码记录：在销毁（锁定/退出）时自动将内存中所有敏感字符串字节清零
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub note: String,
    pub updated_at: u64,
}

impl Entry {
    pub fn new(
        title: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        note: impl Into<String>,
    ) -> Self {
        Self {
            id: random_hex_id(),
            title: title.into().trim().to_string(),
            username: username.into().trim().to_string(),
            password: password.into(),
            note: note.into().trim().to_string(),
            updated_at: now_unix_secs(),
        }
    }

    pub fn update(
        &mut self,
        title: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        note: impl Into<String>,
    ) {
        self.title.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.note.zeroize();

        self.title = title.into().trim().to_string();
        self.username = username.into().trim().to_string();
        self.password = password.into();
        self.note = note.into().trim().to_string();
        self.updated_at = now_unix_secs();
    }

    /// 大小写不敏感检索（匹配名称、账号或备注，绝不通过明文密码检索）
    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return true;
        }
        let q_lower = q.to_lowercase();
        self.title.to_lowercase().contains(&q_lower)
            || self.username.to_lowercase().contains(&q_lower)
            || self.note.to_lowercase().contains(&q_lower)
    }
}

/// 防止日志或调试意外打印明文密码
impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("note", &self.note)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// 最新内部数据结构版本号
pub const VAULT_SCHEMA_VERSION_V1: u8 = 1;
pub const VAULT_SCHEMA_VERSION: u8 = 2;

/// 单条常用命令记录（支持单行与多行脚本片段）：锁定/退出时自动清零内存
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CommandEntry {
    pub id: String,
    pub title: String,
    pub category: String,
    pub command: String,
    pub note: String,
    pub updated_at: u64,
}

impl CommandEntry {
    pub fn new(
        title: impl Into<String>,
        category: impl Into<String>,
        command: impl Into<String>,
        note: impl Into<String>,
    ) -> Self {
        Self {
            id: random_hex_id(),
            title: title.into().trim().to_string(),
            category: category.into().trim().to_string(),
            command: normalize_command_text(command.into()),
            note: note.into().trim().to_string(),
            updated_at: now_unix_secs(),
        }
    }

    pub fn update(
        &mut self,
        title: impl Into<String>,
        category: impl Into<String>,
        command: impl Into<String>,
        note: impl Into<String>,
    ) {
        self.title.zeroize();
        self.category.zeroize();
        self.command.zeroize();
        self.note.zeroize();

        self.title = title.into().trim().to_string();
        self.category = category.into().trim().to_string();
        self.command = normalize_command_text(command.into());
        self.note = note.into().trim().to_string();
        self.updated_at = now_unix_secs();
    }

    /// 大小写不敏感检索（匹配名称、标签、命令内容与备注）
    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return true;
        }
        let q_lower = q.to_lowercase();
        self.title.to_lowercase().contains(&q_lower)
            || self.category.to_lowercase().contains(&q_lower)
            || self.command.to_lowercase().contains(&q_lower)
            || self.note.to_lowercase().contains(&q_lower)
    }

    /// 命令包含的有效行数
    pub fn line_count(&self) -> usize {
        if self.command.is_empty() {
            0
        } else {
            self.command.lines().count().max(1)
        }
    }
}

/// 防止日志或调试意外打印可能包含内网凭据/Token 的命令内容
impl fmt::Debug for CommandEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandEntry")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("category", &self.category)
            .field("command", &"[REDACTED]")
            .field("note", &self.note)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

fn normalize_command_text(raw: String) -> String {
    raw.replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim_end_matches('\n')
        .to_string()
}

/// v1 历史载荷结构（仅用于无缝向上兼容反序列化）
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultPayloadV1 {
    pub schema_version: u8,
    pub entries: Vec<Entry>,
}

impl Drop for VaultPayloadV1 {
    fn drop(&mut self) {
        for entry in &mut self.entries {
            entry.zeroize();
        }
    }
}

/// 加密载荷结构 (v2：同时包含密码条目与常用命令条目)
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct VaultPayload {
    pub schema_version: u8,
    pub entries: Vec<Entry>,
    pub commands: Vec<CommandEntry>,
}

impl VaultPayload {
    pub fn new() -> Self {
        Self {
            schema_version: VAULT_SCHEMA_VERSION,
            entries: Vec::new(),
            commands: Vec::new(),
        }
    }

    /// 按首字节 `schema_version` 分支反序列化，实现 v1 → v2 无损内存迁移
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let Some(&version) = bytes.first() else {
            return Err("加密库载荷为空".to_string());
        };
        match version {
            VAULT_SCHEMA_VERSION_V1 => {
                let mut v1: VaultPayloadV1 =
                    postcard::from_bytes(bytes).map_err(|e| e.to_string())?;
                Ok(Self {
                    schema_version: VAULT_SCHEMA_VERSION,
                    entries: std::mem::take(&mut v1.entries),
                    commands: Vec::new(),
                })
            }
            VAULT_SCHEMA_VERSION => postcard::from_bytes(bytes).map_err(|e| e.to_string()),
            other => Err(format!("不支持的加密库数据版本: v{}", other)),
        }
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        for entry in &mut self.entries {
            entry.zeroize();
        }
        for cmd in &mut self.commands {
            cmd.zeroize();
        }
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
