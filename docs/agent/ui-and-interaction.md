# 前端状态机、单行布局与 `iced 0.13` 维护约定

适用分支：修改 `src/ui/`、增加展示列、调整焦点切换、快捷键或视觉主题。

## 1. 状态机与零拷贝会话移交 (`src/ui/app.rs`)

- **双屏状态机**：`Screen::Locked` 与 `Screen::Unlocked` 互斥。切回 `Locked`（调用 `lock_now()`）会直接覆盖 `self.screen`，原地触发 `VaultSession` 的 `Drop`（自动 `zeroize` 全部条目与主密钥并 `munlock`）。
- **异步解锁与 `SessionHandle`**：
  - `Argon2id` 派生（64 MiB 内存）在 `tokio::task::spawn_blocking` 中运行，保持主线程 120Hz 渲染流畅；派生完成后立即对传入闭包的主密码副本执行 `.zeroize()`。
  - `iced` 要求 `Message: Clone`。`UnlockFinished(Result<SessionHandle, String>)` 通过 `Arc<Mutex<Option<VaultSession>>>` 包装并在 `update` 中 `.take()` 单次移出，确保 `VaultSession` 和 `MasterKey` 无需实现 `Clone`。
- **焦点自动衔接**：
  - 启动 / 锁定 / 解锁失败 → `text_input::focus(LOCK_PWD_ID)`
  - 解锁成功（非空库）/ 保存草稿 / 取消草稿 → `text_input::focus(SEARCH_INPUT_ID)`
  - 解锁成功（空库）/ 点击 `+ 新增` / 点击 `编辑` → `text_input::focus(EDITOR_TITLE_ID)`

## 2. 单行对齐与新增列清单 (`src/ui/vault_view.rs`)

软件核心体验是**一行一条、点击单元格直接复制**。若需新增第 5 列（例如独立 `URL` 列），按以下 4 步同步修改以确保列宽对齐：

1. `src/core/model.rs`：扩展 `Entry` 字段（注意遵循 `crypto-and-storage.md` 的 schema 兼容规则）并在 `matches_query` 中决定是否纳入搜索（明文密码字段永不纳入搜索）。
2. `src/ui/app.rs`：在 `CopyField` 枚举增加对应变体（若是敏感字段，在 `CopyField::is_concealed` 返回 `true` 以自动启用 macOS 隐私剪贴板标记），并在 `DraftEntry` 与 `perform_copy_by_id` 中补齐映射。
3. `src/ui/vault_view.rs`：同步更新以下三处的 `row!` 列比例：
   - `header_strip`（列标题栏）
   - `render_entry_row`（数据展示行，使用 `render_copy_cell` 渲染点击即复制胶囊）
   - `render_editor_row`（单行原地新增/编辑栏）
4. 所有行内文本使用 `theme::txt(...)` + `.wrapping(text::Wrapping::None)` + `truncate_single_line(&val, max_chars)`（仅截断显示文本，`perform_copy_by_id` 始终从 `session.entries()` 读取完整原始字符串写入剪贴板）。

## 3. `iced 0.13` API 易错点备忘

- **全局快捷键函数签名**：`keyboard::on_key_press(handle_global_hotkey)` 接收非捕获函数指针 `fn(Key, Modifiers) -> Option<Message>`，仅在焦点控件未消费按键（`event::Status::Ignored`）时触发，因此不会干扰 `text_input` 正常打字。
- **窗口事件订阅**：`window::events()` 返回 `Subscription<(window::Id, window::Event)>`（非 `Iterator`，使用 `.map(...)` 转换为 `Message::WindowEvent`）。
- **闲置计时排除项**：`RPassApp::update` 顶部刷新 `last_activity` 时，排除 `Message::Tick` 与 `Message::WindowEvent(_)`，保证窗口切到后台后仍能在 `AUTO_LOCK_IDLE_SECS`（默认 300 秒）准时自动锁定。
