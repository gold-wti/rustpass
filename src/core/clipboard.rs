use arboard::Clipboard;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
use arboard::SetExtApple;
#[cfg(target_os = "windows")]
use arboard::SetExtWindows;

/// 计算文本的 SHA-256 摘要，用于在内存中追踪剪贴板内容而不额外滞留明文副本
pub fn sha256_digest(text: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher.finalize().into()
}

/// 写入剪贴板并返回其 SHA-256 摘要。
/// 若 `concealed` 为 true（例如复制密码时），在 macOS 上标记 `exclude_from_history`（ConcealedType），
/// 防止第三方剪贴板历史软件记录敏感密码。
pub fn copy_to_clipboard(text: &str, concealed: bool) -> Result<[u8; 32], String> {
    let mut clipboard = Clipboard::new().map_err(|e| format!("无法访问系统剪贴板：{}", e))?;

    #[cfg(target_os = "macos")]
    {
        if concealed {
            clipboard
                .set()
                .exclude_from_history()
                .text(text.to_owned())
                .map_err(|e| format!("剪贴板写入失败：{}", e))?;
        } else {
            clipboard
                .set_text(text.to_owned())
                .map_err(|e| format!("剪贴板写入失败：{}", e))?;
        }
    }

    #[cfg(target_os = "windows")]
    {
        if concealed {
            clipboard
                .set()
                .exclude_from_monitoring()
                .text(text.to_owned())
                .map_err(|e| format!("剪贴板写入失败：{}", e))?;
        } else {
            clipboard
                .set_text(text.to_owned())
                .map_err(|e| format!("剪贴板写入失败：{}", e))?;
        }
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = concealed;
        clipboard
            .set_text(text.to_owned())
            .map_err(|e| format!("剪贴板写入失败：{}", e))?;
    }

    Ok(sha256_digest(text))
}

/// 定时自动清理：仅当系统剪贴板当前内容的 SHA-256 与预期一致时才清空，绝不误删用户随后复制的新内容
pub fn clear_clipboard_if_matches(expected_hash: &[u8; 32]) -> bool {
    let Ok(mut clipboard) = Clipboard::new() else {
        return false;
    };

    let Ok(raw_current) = clipboard.get_text() else {
        return false;
    };
    let current = Zeroizing::new(raw_current);
    if current.is_empty() {
        return false;
    }

    if &sha256_digest(&current) == expected_hash {
        let _ = clipboard.clear();
        let _ = clipboard.set_text(String::new());
        true
    } else {
        false
    }
}
