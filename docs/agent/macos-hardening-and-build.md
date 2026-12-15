# macOS 内核安全加固、环境差异与打包签名

适用分支：修改 `src/core/hardening.rs`、`src/core/clipboard.rs`、排查路径/调试异常或打包 `RPass.app`。

## 1. `SecureEventInput` 引用计数平衡规则

`src/core/hardening.rs` 中的 `SecureInputGuard` 直接调用 macOS `Carbon.framework` 的 `EnableSecureEventInput()` / `DisableSecureEventInput()`。macOS 内核按进程维护引用计数，一旦计数泄漏会导致系统全局快捷键和其他应用的中文输入法失效。维护时保持：

1. **单一入口**：仅通过 `RPassApp::sync_secure_input()` 控制开关，判定公式固定为：
   `let should_enable = self.window_focused && matches!(self.screen, Screen::Locked { .. });`
2. **幂等与 RAII**：`SecureInputGuard::set_enabled` 内部检查 `if self.active == should_enable { return; }`，并在 `Drop` 中强制 `self.set_enabled(false)`。

## 2. `PT_DENY_ATTACH` 与本地调试

`init_process_hardening()` 中的 `libc::ptrace(libc::PT_DENY_ATTACH, ...)` 带有条件编译门控：
```rust
#[cfg(all(target_os = "macos", not(test), not(debug_assertions)))]
```
- **原因**：开启 `PT_DENY_ATTACH` 后，任何 `lldb` / `rust-lldb` 附加都会被 XNU 内核直接终止进程（`SIGSEGV` / `ENOTSUP`）。
- **调试方式**：日常开发断点调试请使用 `cargo run`（Debug 模式不触发 `PT_DENY_ATTACH`）；生产构建 `cargo build --release` 与 `RPass.app` 自动激活反调试保护。

## 3. 沙箱/终端 `$HOME` 与真实用户目录差异

在某些 AI IDE / 宿主沙箱终端中，环境变量 `$HOME` 可能指向独立容器目录（如 `/Volumes/.../Home`），而用户从 Finder 双击 `RPass.app` 时 `$HOME` 为 `/Users/<USER>`。

- **当前处理**：`src/core/storage.rs` 的 `resolve_vault_path()` 在 macOS 上优先通过 `$USER` 检查 `/Users/<USER>/Library/Application Support`，确保终端启动与 Finder 双击 `RPass.app` 始终读写同一个 `vault.rpv`。
- **Cargo 工具链路径**：运行脚本或终端命令时统一将 `$HOME/.cargo/bin` 与 `/Users/admin/.cargo/bin` 加入 `PATH`（见 `scripts/verify_and_bundle.sh`）。

## 4. 隐私剪贴板与 `RPass.app` Hardened Runtime 打包

- **隐私剪贴板**：`src/core/clipboard.rs` 在 `concealed == true`（如复制密码）时调用 `arboard::SetExtApple::exclude_from_history()`，写入 macOS Pasteboard 隐私标记供 Maccy / Raycast / Paste 自动跳过记录；20 秒后通过 SHA-256 摘要比对安全清空。
- **签名要求**：每次更新 Release 二进制后，通过 `./scripts/verify_and_bundle.sh` 同步覆盖 `RPass.app/Contents/MacOS/rpass` 并携带 `--options runtime` 重新签名，保持 macOS Hardened Runtime 生效（防 `DYLD_INSERT_LIBRARIES` 动态库注入）。
