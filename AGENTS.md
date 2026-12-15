# RPass Agent 维护指南

RPass 是单二进制纯原生 Rust 密码管理器（`src/core` 零 UI 依赖加密后端 + `src/ui` `iced 0.13` 原生前端）。用户直接双击工作区根目录的 `RPass.app` 运行软件。

## 1. 改动定位速查表（Intent → Target）

| 改动目标 / 故障现象 | 直达文件与核心入口 |
| :--- | :--- |
| **增删数据字段**（如新增 URL / TOTP 列） | `src/core/model.rs` (`Entry`) → `src/ui/app.rs` (`CopyField`, `DraftEntry`) → `src/ui/vault_view.rs` (`header_strip`, `render_entry_row`, `render_editor_row`) |
| **修改单行展示列宽、点击复制反馈、行内编辑** | `src/ui/vault_view.rs` (`view_vault`, `render_entry_row`, `render_copy_cell`, `render_editor_row`) |
| **修改锁屏解锁 / 首次建库交互** | `src/ui/lock_view.rs` (`view_lock`) + `src/ui/app.rs` (`Message::SubmitUnlock`, `Message::UnlockFinished`) |
| **调整配色、圆角、悬停胶囊样式或中文字体渲染** | `src/ui/theme.rs`（色板常量、`txt()` 文本构造器、组件 `Style` 函数） |
| **修改快捷键、自动上锁时长、剪贴板倒计时秒数** | `src/ui/app.rs` 顶部常量 (`CLIPBOARD_CLEAR_SECS`, `AUTO_LOCK_IDLE_SECS`) 与底部 `handle_global_hotkey` |
| **修改 Argon2id 参数、AEAD 加解密、4KiB 填充或文件头** | `src/core/crypto.rs` (`KdfParams`, `seal_vault_bytes`, `open_vault_bytes`, `pad_plaintext_4k`) |
| **修改 `vault.rpv` 路径解析规则或原子保存/备份逻辑** | `src/core/storage.rs` (`resolve_vault_path`, `VaultSession::save_atomic`) |
| **修改随机密码长度、字符集或易混淆字符策略** | `src/core/generator.rs` (`LOWER`/`UPPER`/`DIGITS`/`SYMBOLS`, `generate_password`) |
| **修改剪贴板隐私标记或自动清空比对逻辑** | `src/core/clipboard.rs` (`copy_to_clipboard`, `clear_clipboard_if_matches`) |
| **修改 `mlock`、`PT_DENY_ATTACH`、`RLIMIT_CORE`、`SecureEventInput`** | `src/core/hardening.rs` + `src/main.rs` (`init_process_hardening`) |

## 2. 全局硬性不变量（Invariants）

1. **中文与符号渲染**：所有 `iced` 文本统一使用 `crate::ui::theme::txt(...)`（内部开启 `text::Shaping::Advanced` 以启用 `cosmic-text` 系统字体回退，避免中文变方块）。
2. **单行对齐契约**：`src/ui/vault_view.rs` 中 `header_strip`、`render_entry_row`、`render_editor_row` 三处的 `Length::FillPortion` 与右侧操作区 `Length::Fixed` 宽度保持同步，所有单元格文本保留 `.wrapping(text::Wrapping::None)`。
3. **敏感内存生命周期**：
   - `MasterKey` 保持无 `Clone` 实现，驻留于 `LockedKeyBuffer`（先 `mlock`、再直接写入派生字节；释放时先 `zeroize`、再 `munlock`）。
   - 跨异步 `Message` 传递 `VaultSession` 使用 `SessionHandle` (`Arc<Mutex<Option<VaultSession>>>`) 单次移交，维持内存中仅有一份密钥与明文。
   - 新增携带密码或密钥的结构体/枚举分支时，同步补齐 `Zeroize` 与脱敏 `fmt::Debug`（输出 `[REDACTED]`）。
4. **空闲零唤醒**：`RPassApp::subscription` 仅在 `Screen::Unlocked` 或存在活跃 `clipboard_tracker` 时挂载 `time::every` 定时器，保持锁屏静置态 `0%` CPU 唤醒。

## 3. 按需深入文档（Context Pointers）

- **加密格式 / 密钥内存 / 原子落盘协议**：当改动涉及 `src/core/crypto.rs`、`src/core/storage.rs`、文件版本迁移或序列化 schema 升级时，先读 [`docs/agent/crypto-and-storage.md`](docs/agent/crypto-and-storage.md)。
- **界面列布局 / 点击复制状态机 / `iced 0.13` 惯用法**：当改动涉及 `src/ui/`、新增字段列、调整焦点流转或快捷键时，先读 [`docs/agent/ui-and-interaction.md`](docs/agent/ui-and-interaction.md)。
- **macOS 内核加固 / 安全键盘引用计数 / 应用包签名**：当改动涉及 `src/core/hardening.rs`、`src/core/clipboard.rs`、启动路径差异或打包构建异常时，先读 [`docs/agent/macos-hardening-and-build.md`](docs/agent/macos-hardening-and-build.md)。

## 4. 交付完成判定（Completion Criterion）

每次代码修改结束时，执行单一验收脚本同步更新测试、Release 二进制与 `RPass.app` 应用包（避免 `target/release/rpass` 与用户双击的 `RPass.app` 发生版本漂移）：

```bash
./scripts/verify_and_bundle.sh
```

**完成标准**：脚本退出码为 `0`（全部安全单元测试通过、`RUSTFLAGS="-D warnings"` 零警告编译通过、`RPass.app` 完成复制并通过 `codesign --verify --deep --strict` Hardened Runtime 校验）。
