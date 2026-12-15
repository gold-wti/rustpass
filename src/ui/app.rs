use iced::event::{self, Event, Status};
use iced::keyboard::{self, key::Named, Key, Modifiers};
use iced::widget::{operation, text_editor, Id};
use iced::{time, window, Element, Subscription, Task};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::clipboard::{clear_clipboard_if_matches, copy_to_clipboard};
use crate::core::generator::generate_password;
use crate::core::hardening::SecureInputGuard;
use crate::core::model::{CommandEntry, Entry};
use crate::core::storage::{resolve_vault_path, VaultSession};
use crate::ui::lock_view::{view_lock, LockViewProps};
use crate::ui::vault_view::{view_vault, VaultViewProps};

pub const LOCK_PWD_ID: &str = "rpass_lock_pwd";
pub const LOCK_CONFIRM_ID: &str = "rpass_lock_confirm";
pub const SEARCH_INPUT_ID: &str = "rpass_search_input";
pub const EDITOR_TITLE_ID: &str = "rpass_editor_title";
pub const CMD_EDITOR_TITLE_ID: &str = "rpass_cmd_editor_title";

/// 剪贴板敏感信息自动擦除秒数
const CLIPBOARD_CLEAR_SECS: u64 = 20;
/// 无操作自动上锁秒数（5 分钟）
const AUTO_LOCK_IDLE_SECS: u64 = 300;
/// 单元格“✓ 已复制”高亮持续时长
const COPIED_BADGE_MS: u64 = 1_300;
/// 底部状态栏短暂通知时长（命令复制成功等）
const STATUS_NOTICE_MS: u64 = 2_800;
/// 二次确认删除自动复位秒数
const DELETE_ARM_TIMEOUT_SECS: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Passwords,
    Commands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyField {
    Title,
    Username,
    Password,
    Note,
}

impl CopyField {
    pub fn label(self) -> &'static str {
        match self {
            Self::Title => "名称",
            Self::Username => "账号",
            Self::Password => "密码",
            Self::Note => "备注",
        }
    }

    pub fn is_concealed(self) -> bool {
        matches!(self, Self::Password)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandCopyField {
    Command,
    Note,
}

impl CommandCopyField {
    pub fn label(self) -> &'static str {
        match self {
            Self::Command => "命令",
            Self::Note => "备注",
        }
    }
}

/// 编辑/新增密码草稿，取消或保存后自动擦除内存
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct DraftEntry {
    pub title: String,
    pub username: String,
    pub password: String,
    pub note: String,
}

#[derive(Clone)]
enum DraftMode {
    Adding(DraftEntry),
    Editing { id: String, draft: DraftEntry },
}

/// 编辑/新增命令草稿（支持多行脚本），离开作用域自动清零字符串字段
pub struct CommandDraft {
    pub title: String,
    pub category: String,
    pub command: text_editor::Content,
    pub note: String,
}

impl Default for CommandDraft {
    fn default() -> Self {
        Self {
            title: String::new(),
            category: String::new(),
            command: text_editor::Content::new(),
            note: String::new(),
        }
    }
}

impl Drop for CommandDraft {
    fn drop(&mut self) {
        self.title.zeroize();
        self.category.zeroize();
        self.note.zeroize();
        self.command = text_editor::Content::new();
    }
}

enum CommandDraftMode {
    Adding(CommandDraft),
    Editing { id: String, draft: CommandDraft },
}

struct ClipboardTracker {
    label: String,
    sha256: [u8; 32],
    expires_at: Instant,
}

enum Screen {
    Locked {
        password_input: String,
        confirm_input: String,
        busy: bool,
        error_msg: Option<String>,
    },
    Unlocked {
        session: VaultSession,
        active_tab: ActiveTab,
        search_query: String,
        selected_row: usize,
        revealed_ids: HashSet<String>,
        draft_mode: Option<DraftMode>,
        cmd_draft_mode: Option<CommandDraftMode>,
        copied_badge: Option<(String, CopyField, Instant)>,
        cmd_copied_badge: Option<(String, CommandCopyField, Instant)>,
        armed_delete: Option<(String, Instant)>,
        status_notice: Option<(String, Instant)>,
        status_error: Option<String>,
        last_activity: Instant,
    },
}

impl Drop for Screen {
    fn drop(&mut self) {
        if let Screen::Locked {
            password_input,
            confirm_input,
            ..
        } = self
        {
            password_input.zeroize();
            confirm_input.zeroize();
        }
    }
}

pub struct RPassApp {
    vault_path: PathBuf,
    screen: Screen,
    clipboard_tracker: Option<ClipboardTracker>,
    window_focused: bool,
    secure_input: SecureInputGuard,
}

impl Drop for RPassApp {
    fn drop(&mut self) {
        // 退出进程时立即清理尚未过期的敏感密码剪贴板，避免 20 秒倒计时随进程销毁导致密码滞留
        if let Some(tracker) = self.clipboard_tracker.take() {
            clear_clipboard_if_matches(&tracker.sha256);
        }
    }
}

fn focus_input(id: &'static str) -> Task<Message> {
    operation::focus(Id::new(id))
}

/// 单次移交解锁会话句柄，避免 `Message: Clone` 在内存中复制主密钥或明文载荷
#[derive(Clone)]
pub struct SessionHandle(Arc<Mutex<Option<VaultSession>>>);

impl SessionHandle {
    pub fn new(session: VaultSession) -> Self {
        Self(Arc::new(Mutex::new(Some(session))))
    }

    pub fn take(&self) -> Option<VaultSession> {
        self.0.lock().ok().and_then(|mut guard| guard.take())
    }
}

#[derive(Clone)]
pub enum Message {
    // 锁屏与初始化
    LockPasswordChanged(String),
    LockConfirmChanged(String),
    FocusConfirmPassword,
    SubmitUnlock,
    UnlockFinished(Result<SessionHandle, String>),
    LockVault,

    // 视图切换与列表检索
    SwitchTab(ActiveTab),
    SearchChanged(String),
    ClearSearch,
    FocusSearch,
    FilterByCategory(String),
    CopyEntryField {
        id: String,
        field: CopyField,
        visible_pos: usize,
    },
    CopyCommandField {
        id: String,
        field: CommandCopyField,
        visible_pos: usize,
    },
    SubmitPrimaryCopy,
    CopySelectedUsername,
    MoveSelection(i32),

    // 明文显隐与密码增删改
    ToggleReveal(String),
    StartAdd,
    StartEdit(String),
    DraftTitleChanged(String),
    DraftUsernameChanged(String),
    DraftPasswordChanged(String),
    DraftNoteChanged(String),
    GenerateDraftPassword,
    SaveDraft,
    CancelDraft,
    DeleteClicked(String),

    // 命令增删改（支持多行编辑器）
    StartEditCommand(String),
    CommandDraftTitleChanged(String),
    CommandDraftCategoryChanged(String),
    CommandDraftNoteChanged(String),
    CommandDraftAction(text_editor::Action),
    SaveCommandDraft,
    CancelCommandDraft,
    SaveActiveDraft,
    DeleteCommandClicked(String),

    // 剪贴板清理与后台守护时钟
    ClearClipboardNow,
    EscapePressed,
    WindowEvent(window::Event),
    Tick,
}

// 自定义 Debug 防止 Message(如密码输入事件) 在任何日志中泄露敏感字符串
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LockPasswordChanged(_) => f.write_str("LockPasswordChanged([REDACTED])"),
            Self::LockConfirmChanged(_) => f.write_str("LockConfirmChanged([REDACTED])"),
            Self::DraftPasswordChanged(_) => f.write_str("DraftPasswordChanged([REDACTED])"),
            Self::CommandDraftAction(_) => f.write_str("CommandDraftAction([REDACTED])"),
            Self::UnlockFinished(Ok(_)) => f.write_str("UnlockFinished(Ok)"),
            Self::UnlockFinished(Err(e)) => write!(f, "UnlockFinished(Err({}))", e),
            _ => f.write_str("Message(..)"),
        }
    }
}

impl RPassApp {
    pub fn boot() -> (Self, Task<Message>) {
        let vault_path = resolve_vault_path();
        let mut secure_input = SecureInputGuard::new();
        // 启动即处于锁屏态，默认激活 macOS 内核级安全键盘输入保护
        secure_input.set_enabled(true);
        let app = Self {
            vault_path,
            screen: Screen::Locked {
                password_input: String::new(),
                confirm_input: String::new(),
                busy: false,
                error_msg: None,
            },
            clipboard_tracker: None,
            window_focused: true,
            secure_input,
        };
        // 启动瞬间自动聚焦主密码输入框，打开即输密码
        let focus_task = focus_input(LOCK_PWD_ID);
        (app, focus_task)
    }

    pub fn title(&self) -> String {
        match &self.screen {
            Screen::Locked { .. } => "RPass — 已锁定".to_string(),
            Screen::Unlocked { session, .. } => {
                format!(
                    "RPass — {} 条密码 · {} 条命令",
                    session.entries().len(),
                    session.commands().len()
                )
            }
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let key_sub = event::listen_with(|ev, status, _window_id| {
            if status == Status::Ignored {
                if let Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) = ev {
                    return handle_global_hotkey(key, modifiers);
                }
            }
            None
        });
        let win_sub = window::events().map(|(_id, event)| Message::WindowEvent(event));

        let needs_timer = matches!(self.screen, Screen::Unlocked { .. })
            || self.clipboard_tracker.is_some();

        if needs_timer {
            Subscription::batch([
                key_sub,
                win_sub,
                time::every(Duration::from_millis(500)).map(|_| Message::Tick),
            ])
        } else {
            Subscription::batch([key_sub, win_sub])
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        // 任何真实用户交互动作刷新无操作自动锁定计时器（忽略后台时钟与窗口失焦事件）
        if !matches!(message, Message::Tick | Message::WindowEvent(_)) {
            if let Screen::Unlocked { last_activity, .. } = &mut self.screen {
                *last_activity = Instant::now();
            }
        }

        match message {
            Message::LockPasswordChanged(val) => {
                if let Screen::Locked {
                    password_input,
                    error_msg,
                    ..
                } = &mut self.screen
                {
                    password_input.zeroize();
                    *password_input = val;
                    *error_msg = None;
                }
                Task::none()
            }

            Message::LockConfirmChanged(val) => {
                if let Screen::Locked {
                    confirm_input,
                    error_msg,
                    ..
                } = &mut self.screen
                {
                    confirm_input.zeroize();
                    *confirm_input = val;
                    *error_msg = None;
                }
                Task::none()
            }

            Message::FocusConfirmPassword => {
                focus_input(LOCK_CONFIRM_ID)
            }

            Message::SubmitUnlock => {
                let vault_exists = self.vault_path.exists();
                if let Screen::Locked {
                    password_input,
                    confirm_input,
                    busy,
                    error_msg,
                } = &mut self.screen
                {
                    if *busy {
                        return Task::none();
                    }
                    if password_input.is_empty() {
                        *error_msg = Some("请输入主密码".to_string());
                        return focus_input(LOCK_PWD_ID);
                    }
                    if !vault_exists {
                        if password_input.chars().count() < 6 {
                            *error_msg = Some("主密码长度至少需要 6 位".to_string());
                            return Task::none();
                        }
                        if password_input != confirm_input {
                            *error_msg = Some("两次输入的主密码不一致，请重新确认".to_string());
                            return focus_input(LOCK_CONFIRM_ID);
                        }
                    }

                    *busy = true;
                    *error_msg = None;

                    let mut pwd_owned = std::mem::take(password_input);
                    confirm_input.zeroize();
                    confirm_input.clear();

                    let path = self.vault_path.clone();
                    return Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                let res = if vault_exists {
                                    VaultSession::unlock(path, &pwd_owned)
                                } else {
                                    VaultSession::create_new(path, &pwd_owned)
                                };
                                pwd_owned.zeroize();
                                res.map(SessionHandle::new).map_err(|e| e.to_string())
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("后台任务异常：{}", e)))
                        },
                        Message::UnlockFinished,
                    );
                }
                Task::none()
            }

            Message::UnlockFinished(result) => match result {
                Ok(handle) => {
                    let Some(session) = handle.take() else {
                        return Task::none();
                    };
                    let is_empty = session.entries().is_empty() && session.commands().is_empty();
                    let initial_draft = if is_empty {
                        Some(DraftMode::Adding(DraftEntry::default()))
                    } else {
                        None
                    };
                    self.screen = Screen::Unlocked {
                        session,
                        active_tab: ActiveTab::Passwords,
                        search_query: String::new(),
                        selected_row: 0,
                        revealed_ids: HashSet::new(),
                        draft_mode: initial_draft,
                        cmd_draft_mode: None,
                        copied_badge: None,
                        cmd_copied_badge: None,
                        armed_delete: None,
                        status_notice: None,
                        status_error: None,
                        last_activity: Instant::now(),
                    };
                    // 解锁后自动关闭 SecureEventInput，恢复中文输入法以方便搜索与编辑备注
                    self.sync_secure_input();
                    if is_empty {
                        focus_input(EDITOR_TITLE_ID)
                    } else {
                        focus_input(SEARCH_INPUT_ID)
                    }
                }
                Err(err) => {
                    self.screen = Screen::Locked {
                        password_input: String::new(),
                        confirm_input: String::new(),
                        busy: false,
                        error_msg: Some(err),
                    };
                    self.sync_secure_input();
                    focus_input(LOCK_PWD_ID)
                }
            },

            Message::LockVault => self.lock_now(),

            Message::SwitchTab(tab) => {
                if let Screen::Unlocked {
                    active_tab,
                    selected_row,
                    armed_delete,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    if *active_tab != tab {
                        *active_tab = tab;
                        *selected_row = 0;
                        *armed_delete = None;
                        *status_error = None;
                    }
                    return focus_input(SEARCH_INPUT_ID);
                }
                Task::none()
            }

            Message::SearchChanged(q) => {
                if let Screen::Unlocked {
                    search_query,
                    selected_row,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    *search_query = q;
                    *selected_row = 0;
                    *status_error = None;
                }
                Task::none()
            }

            Message::ClearSearch => {
                if let Screen::Unlocked {
                    search_query,
                    selected_row,
                    ..
                } = &mut self.screen
                {
                    search_query.clear();
                    *selected_row = 0;
                }
                focus_input(SEARCH_INPUT_ID)
            }

            Message::FocusSearch => {
                if matches!(self.screen, Screen::Unlocked { .. }) {
                    focus_input(SEARCH_INPUT_ID)
                } else {
                    Task::none()
                }
            }

            Message::FilterByCategory(category) => {
                if let Screen::Unlocked {
                    search_query,
                    selected_row,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    *search_query = category;
                    *selected_row = 0;
                    *status_error = None;
                }
                focus_input(SEARCH_INPUT_ID)
            }

            Message::CopyEntryField {
                id,
                field,
                visible_pos,
            } => {
                self.perform_copy_by_id(&id, field, Some(visible_pos));
                Task::none()
            }

            Message::CopyCommandField {
                id,
                field,
                visible_pos,
            } => {
                self.perform_copy_command_by_id(&id, field, Some(visible_pos));
                Task::none()
            }

            Message::SubmitPrimaryCopy => {
                let tab = match &self.screen {
                    Screen::Unlocked { active_tab, .. } => Some(*active_tab),
                    Screen::Locked { .. } => None,
                };
                match tab {
                    Some(ActiveTab::Passwords) => self.perform_copy_selected(CopyField::Password),
                    Some(ActiveTab::Commands) => {
                        self.perform_copy_selected_command(CommandCopyField::Command)
                    }
                    None => {}
                }
                Task::none()
            }

            Message::CopySelectedUsername => {
                if matches!(
                    self.screen,
                    Screen::Unlocked {
                        active_tab: ActiveTab::Passwords,
                        ..
                    }
                ) {
                    self.perform_copy_selected(CopyField::Username);
                }
                Task::none()
            }

            Message::MoveSelection(delta) => {
                if let Screen::Unlocked {
                    session,
                    active_tab,
                    search_query,
                    selected_row,
                    ..
                } = &mut self.screen
                {
                    let count = match active_tab {
                        ActiveTab::Passwords => session
                            .entries()
                            .iter()
                            .filter(|e| e.matches_query(search_query))
                            .count(),
                        ActiveTab::Commands => session
                            .commands()
                            .iter()
                            .filter(|c| c.matches_query(search_query))
                            .count(),
                    };
                    if count > 0 {
                        let cur = *selected_row as i32;
                        let next = (cur + delta).rem_euclid(count as i32) as usize;
                        *selected_row = next;
                    }
                }
                Task::none()
            }

            Message::ToggleReveal(id) => {
                if let Screen::Unlocked { revealed_ids, .. } = &mut self.screen {
                    if !revealed_ids.remove(&id) {
                        revealed_ids.insert(id);
                    }
                }
                Task::none()
            }

            Message::StartAdd => {
                if let Screen::Unlocked {
                    active_tab,
                    draft_mode,
                    cmd_draft_mode,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    *status_error = None;
                    match active_tab {
                        ActiveTab::Passwords => {
                            *draft_mode = Some(DraftMode::Adding(DraftEntry::default()));
                            return focus_input(EDITOR_TITLE_ID);
                        }
                        ActiveTab::Commands => {
                            *cmd_draft_mode = Some(CommandDraftMode::Adding(CommandDraft::default()));
                            return focus_input(CMD_EDITOR_TITLE_ID);
                        }
                    }
                }
                Task::none()
            }

            Message::StartEdit(id) => {
                if let Screen::Unlocked {
                    session,
                    draft_mode,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    if let Some(entry) = session.entries().iter().find(|e| e.id == id) {
                        *draft_mode = Some(DraftMode::Editing {
                            id: entry.id.clone(),
                            draft: DraftEntry {
                                title: entry.title.clone(),
                                username: entry.username.clone(),
                                password: entry.password.clone(),
                                note: entry.note.clone(),
                            },
                        });
                        *status_error = None;
                        return focus_input(EDITOR_TITLE_ID);
                    }
                }
                Task::none()
            }

            Message::DraftTitleChanged(v) => {
                if let Some(d) = self.active_draft_mut() {
                    d.title = v;
                }
                Task::none()
            }

            Message::DraftUsernameChanged(v) => {
                if let Some(d) = self.active_draft_mut() {
                    d.username = v;
                }
                Task::none()
            }

            Message::DraftPasswordChanged(v) => {
                if let Some(d) = self.active_draft_mut() {
                    d.password.zeroize();
                    d.password = v;
                }
                Task::none()
            }

            Message::DraftNoteChanged(v) => {
                if let Some(d) = self.active_draft_mut() {
                    d.note = v;
                }
                Task::none()
            }

            Message::GenerateDraftPassword => {
                if let Some(d) = self.active_draft_mut() {
                    let generated = generate_password(20, true);
                    d.password.zeroize();
                    d.password = generated.as_str().to_owned();
                }
                Task::none()
            }

            Message::SaveDraft => {
                if let Screen::Unlocked {
                    session,
                    draft_mode,
                    status_error,
                    selected_row,
                    ..
                } = &mut self.screen
                {
                    let Some(mode) = draft_mode.take() else {
                        return Task::none();
                    };

                    match mode {
                        DraftMode::Adding(draft) => {
                            if draft.title.trim().is_empty() && draft.username.trim().is_empty() {
                                *status_error = Some("请至少填写名称或账号".to_string());
                                *draft_mode = Some(DraftMode::Adding(draft));
                                return focus_input(EDITOR_TITLE_ID);
                            }
                            let entry = Entry::new(
                                &draft.title,
                                &draft.username,
                                &draft.password,
                                &draft.note,
                            );
                            if let Err(e) = session.add_entry(entry) {
                                *status_error = Some(e.to_string());
                                *draft_mode = Some(DraftMode::Adding(draft));
                                return Task::none();
                            }
                            *selected_row = 0;
                            *status_error = None;
                        }
                        DraftMode::Editing { id, draft } => {
                            if draft.title.trim().is_empty() && draft.username.trim().is_empty() {
                                *status_error = Some("请至少填写名称或账号".to_string());
                                *draft_mode = Some(DraftMode::Editing { id, draft });
                                return focus_input(EDITOR_TITLE_ID);
                            }
                            if let Err(e) = session.update_entry(
                                &id,
                                draft.title.clone(),
                                draft.username.clone(),
                                draft.password.clone(),
                                draft.note.clone(),
                            ) {
                                *status_error = Some(e.to_string());
                                *draft_mode = Some(DraftMode::Editing { id, draft });
                                return Task::none();
                            }
                            *status_error = None;
                        }
                    }

                    return focus_input(SEARCH_INPUT_ID);
                }
                Task::none()
            }

            Message::CancelDraft => {
                if let Screen::Unlocked {
                    draft_mode,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    *draft_mode = None;
                    *status_error = None;
                    return focus_input(SEARCH_INPUT_ID);
                }
                Task::none()
            }

            Message::DeleteClicked(id) => {
                if let Screen::Unlocked {
                    session,
                    armed_delete,
                    revealed_ids,
                    selected_row,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    let already_armed = armed_delete
                        .as_ref()
                        .map(|(armed_id, at)| {
                            armed_id == &id
                                && at.elapsed() < Duration::from_secs(DELETE_ARM_TIMEOUT_SECS)
                        })
                        .unwrap_or(false);

                    if already_armed {
                        *armed_delete = None;
                        revealed_ids.remove(&id);
                        if let Err(e) = session.delete_entry(&id) {
                            *status_error = Some(e.to_string());
                        } else if *selected_row > 0 && *selected_row >= session.entries().len() {
                            *selected_row = session.entries().len().saturating_sub(1);
                        }
                    } else {
                        *armed_delete = Some((id, Instant::now()));
                    }
                }
                Task::none()
            }

            Message::StartEditCommand(id) => {
                if let Screen::Unlocked {
                    session,
                    cmd_draft_mode,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    if let Some(cmd) = session.commands().iter().find(|c| c.id == id) {
                        *cmd_draft_mode = Some(CommandDraftMode::Editing {
                            id: cmd.id.clone(),
                            draft: CommandDraft {
                                title: cmd.title.clone(),
                                category: cmd.category.clone(),
                                command: text_editor::Content::with_text(&cmd.command),
                                note: cmd.note.clone(),
                            },
                        });
                        *status_error = None;
                        return focus_input(CMD_EDITOR_TITLE_ID);
                    }
                }
                Task::none()
            }

            Message::CommandDraftTitleChanged(v) => {
                if let Some(d) = self.active_command_draft_mut() {
                    d.title = v;
                }
                Task::none()
            }

            Message::CommandDraftCategoryChanged(v) => {
                if let Some(d) = self.active_command_draft_mut() {
                    d.category = v;
                }
                Task::none()
            }

            Message::CommandDraftNoteChanged(v) => {
                if let Some(d) = self.active_command_draft_mut() {
                    d.note = v;
                }
                Task::none()
            }

            Message::CommandDraftAction(action) => {
                if let Some(d) = self.active_command_draft_mut() {
                    d.command.perform(action);
                }
                Task::none()
            }

            Message::SaveCommandDraft => self.save_command_draft(),

            Message::CancelCommandDraft => {
                if let Screen::Unlocked {
                    cmd_draft_mode,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    *cmd_draft_mode = None;
                    *status_error = None;
                    return focus_input(SEARCH_INPUT_ID);
                }
                Task::none()
            }

            Message::SaveActiveDraft => {
                let target = match &self.screen {
                    Screen::Unlocked {
                        active_tab: ActiveTab::Commands,
                        cmd_draft_mode: Some(_),
                        ..
                    } => Some(ActiveTab::Commands),
                    Screen::Unlocked {
                        active_tab: ActiveTab::Passwords,
                        draft_mode: Some(_),
                        ..
                    } => Some(ActiveTab::Passwords),
                    _ => None,
                };
                match target {
                    Some(ActiveTab::Commands) => self.save_command_draft(),
                    Some(ActiveTab::Passwords) => self.update(Message::SaveDraft),
                    None => Task::none(),
                }
            }

            Message::DeleteCommandClicked(id) => {
                if let Screen::Unlocked {
                    session,
                    armed_delete,
                    selected_row,
                    status_error,
                    ..
                } = &mut self.screen
                {
                    let already_armed = armed_delete
                        .as_ref()
                        .map(|(armed_id, at)| {
                            armed_id == &id
                                && at.elapsed() < Duration::from_secs(DELETE_ARM_TIMEOUT_SECS)
                        })
                        .unwrap_or(false);

                    if already_armed {
                        *armed_delete = None;
                        if let Err(e) = session.delete_command(&id) {
                            *status_error = Some(e.to_string());
                        } else if *selected_row > 0 && *selected_row >= session.commands().len() {
                            *selected_row = session.commands().len().saturating_sub(1);
                        }
                    } else {
                        *armed_delete = Some((id, Instant::now()));
                    }
                }
                Task::none()
            }

            Message::ClearClipboardNow => {
                if let Some(tracker) = self.clipboard_tracker.take() {
                    clear_clipboard_if_matches(&tracker.sha256);
                }
                Task::none()
            }

            Message::EscapePressed => {
                if let Screen::Unlocked {
                    active_tab,
                    draft_mode,
                    cmd_draft_mode,
                    search_query,
                    armed_delete,
                    ..
                } = &mut self.screen
                {
                    match active_tab {
                        ActiveTab::Passwords if draft_mode.is_some() => {
                            *draft_mode = None;
                            return focus_input(SEARCH_INPUT_ID);
                        }
                        ActiveTab::Commands if cmd_draft_mode.is_some() => {
                            *cmd_draft_mode = None;
                            return focus_input(SEARCH_INPUT_ID);
                        }
                        _ => {}
                    }
                    if armed_delete.is_some() {
                        *armed_delete = None;
                        return Task::none();
                    }
                    if !search_query.is_empty() {
                        search_query.clear();
                        return focus_input(SEARCH_INPUT_ID);
                    }
                    return self.lock_now();
                }
                Task::none()
            }

            Message::WindowEvent(event) => {
                match event {
                    window::Event::Focused => {
                        self.window_focused = true;
                        self.sync_secure_input();
                    }
                    window::Event::Unfocused => {
                        self.window_focused = false;
                        self.sync_secure_input();
                    }
                    window::Event::CloseRequested => {
                        self.window_focused = false;
                        self.sync_secure_input();
                        if let Some(tracker) = self.clipboard_tracker.take() {
                            clear_clipboard_if_matches(&tracker.sha256);
                        }
                    }
                    _ => {}
                }
                Task::none()
            }

            Message::Tick => {
                let now = Instant::now();

                // 1. 剪贴板到期自动哈希比对擦除
                if let Some(tracker) = &self.clipboard_tracker {
                    if now >= tracker.expires_at {
                        let hash = tracker.sha256;
                        self.clipboard_tracker = None;
                        clear_clipboard_if_matches(&hash);
                    }
                }

                // 2. 清理过期的“✓ 已复制”高亮胶囊、短暂通知、二次删除状态，以及检查 5 分钟无操作自动锁定
                let mut should_auto_lock = false;
                if let Screen::Unlocked {
                    copied_badge,
                    cmd_copied_badge,
                    status_notice,
                    armed_delete,
                    last_activity,
                    ..
                } = &mut self.screen
                {
                    if let Some((_, _, at)) = copied_badge {
                        if at.elapsed() >= Duration::from_millis(COPIED_BADGE_MS) {
                            *copied_badge = None;
                        }
                    }
                    if let Some((_, _, at)) = cmd_copied_badge {
                        if at.elapsed() >= Duration::from_millis(COPIED_BADGE_MS) {
                            *cmd_copied_badge = None;
                        }
                    }
                    if let Some((_, at)) = status_notice {
                        if at.elapsed() >= Duration::from_millis(STATUS_NOTICE_MS) {
                            *status_notice = None;
                        }
                    }
                    if let Some((_, at)) = armed_delete {
                        if at.elapsed() >= Duration::from_secs(DELETE_ARM_TIMEOUT_SECS) {
                            *armed_delete = None;
                        }
                    }
                    if last_activity.elapsed() >= Duration::from_secs(AUTO_LOCK_IDLE_SECS) {
                        should_auto_lock = true;
                    }
                }

                if should_auto_lock {
                    return self.lock_now();
                }

                Task::none()
            }
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        match &self.screen {
            Screen::Locked {
                password_input,
                confirm_input,
                busy,
                error_msg,
            } => view_lock(LockViewProps {
                vault_exists: self.vault_path.exists(),
                vault_path: &self.vault_path,
                password_input,
                confirm_input,
                busy: *busy,
                secure_keyboard_active: self.secure_input.is_active(),
                error_msg: error_msg.as_deref(),
            }),

            Screen::Unlocked {
                session,
                active_tab,
                search_query,
                selected_row,
                revealed_ids,
                draft_mode,
                cmd_draft_mode,
                copied_badge,
                cmd_copied_badge,
                armed_delete,
                status_notice,
                status_error,
                ..
            } => {
                let filtered_indices: Vec<usize> = session
                    .entries()
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.matches_query(search_query))
                    .map(|(idx, _)| idx)
                    .collect();

                let filtered_cmd_indices: Vec<usize> = session
                    .commands()
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.matches_query(search_query))
                    .map(|(idx, _)| idx)
                    .collect();

                let active_len = match active_tab {
                    ActiveTab::Passwords => filtered_indices.len(),
                    ActiveTab::Commands => filtered_cmd_indices.len(),
                };
                let clamped_selected = if active_len == 0 {
                    0
                } else {
                    (*selected_row).min(active_len - 1)
                };

                let (adding_draft, editing_draft) = match draft_mode {
                    Some(DraftMode::Adding(d)) => (Some(d), None),
                    Some(DraftMode::Editing { id, draft }) => (None, Some((id.as_str(), draft))),
                    None => (None, None),
                };

                let (adding_cmd_draft, editing_cmd_draft) = match cmd_draft_mode {
                    Some(CommandDraftMode::Adding(d)) => (Some(d), None),
                    Some(CommandDraftMode::Editing { id, draft }) => {
                        (None, Some((id.as_str(), draft)))
                    }
                    None => (None, None),
                };

                let badge_ref = copied_badge
                    .as_ref()
                    .map(|(id, field, _)| (id.as_str(), *field));

                let cmd_badge_ref = cmd_copied_badge
                    .as_ref()
                    .map(|(id, field, _)| (id.as_str(), *field));

                let armed_ref = armed_delete.as_ref().map(|(id, _)| id.as_str());

                let countdown_ref = self.clipboard_tracker.as_ref().map(|t| {
                    let secs = t
                        .expires_at
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .max(1);
                    (t.label.as_str(), secs)
                });

                let notice_ref = status_notice.as_ref().map(|(msg, _)| msg.as_str());

                view_vault(VaultViewProps {
                    vault_path: session.path(),
                    active_tab: *active_tab,
                    entries: session.entries(),
                    commands: session.commands(),
                    filtered_indices,
                    filtered_cmd_indices,
                    selected_row: clamped_selected,
                    search_query,
                    revealed_ids,
                    copied_badge: badge_ref,
                    cmd_copied_badge: cmd_badge_ref,
                    clipboard_countdown: countdown_ref,
                    status_notice: notice_ref,
                    status_error: status_error.as_deref(),
                    adding_draft,
                    editing_draft,
                    adding_cmd_draft,
                    editing_cmd_draft,
                    armed_delete_id: armed_ref,
                })
            }
        }
    }

    /// 立即锁定：销毁 `VaultSession`（触发 `ZeroizeOnDrop` + `munlock` 清空物理内存主密钥与全部明文）
    fn lock_now(&mut self) -> Task<Message> {
        self.screen = Screen::Locked {
            password_input: String::new(),
            confirm_input: String::new(),
            busy: false,
            error_msg: None,
        };
        self.sync_secure_input();
        focus_input(LOCK_PWD_ID)
    }

    /// 仅当处于锁屏界面且窗口在前台聚焦时开启 macOS 内核安全键盘输入，切到后台或解锁后立即释放
    fn sync_secure_input(&mut self) {
        let should_enable = self.window_focused && matches!(self.screen, Screen::Locked { .. });
        self.secure_input.set_enabled(should_enable);
    }

    fn active_draft_mut(&mut self) -> Option<&mut DraftEntry> {
        if let Screen::Unlocked {
            draft_mode: Some(mode),
            ..
        } = &mut self.screen
        {
            match mode {
                DraftMode::Adding(d) => Some(d),
                DraftMode::Editing { draft, .. } => Some(draft),
            }
        } else {
            None
        }
    }

    fn active_command_draft_mut(&mut self) -> Option<&mut CommandDraft> {
        if let Screen::Unlocked {
            cmd_draft_mode: Some(mode),
            ..
        } = &mut self.screen
        {
            match mode {
                CommandDraftMode::Adding(d) => Some(d),
                CommandDraftMode::Editing { draft, .. } => Some(draft),
            }
        } else {
            None
        }
    }

    fn save_command_draft(&mut self) -> Task<Message> {
        if let Screen::Unlocked {
            session,
            cmd_draft_mode,
            status_error,
            selected_row,
            ..
        } = &mut self.screen
        {
            let Some(mode) = cmd_draft_mode.take() else {
                return Task::none();
            };

            match mode {
                CommandDraftMode::Adding(draft) => {
                    let cmd_text = draft.command.text();
                    if draft.title.trim().is_empty() && cmd_text.trim().is_empty() {
                        *status_error = Some("请至少填写命令名称或命令内容".to_string());
                        *cmd_draft_mode = Some(CommandDraftMode::Adding(draft));
                        return focus_input(CMD_EDITOR_TITLE_ID);
                    }
                    let item =
                        CommandEntry::new(&draft.title, &draft.category, cmd_text, &draft.note);
                    if let Err(e) = session.add_command(item) {
                        *status_error = Some(e.to_string());
                        *cmd_draft_mode = Some(CommandDraftMode::Adding(draft));
                        return Task::none();
                    }
                    *selected_row = 0;
                    *status_error = None;
                }
                CommandDraftMode::Editing { id, draft } => {
                    let cmd_text = draft.command.text();
                    if draft.title.trim().is_empty() && cmd_text.trim().is_empty() {
                        *status_error = Some("请至少填写命令名称或命令内容".to_string());
                        *cmd_draft_mode = Some(CommandDraftMode::Editing { id, draft });
                        return focus_input(CMD_EDITOR_TITLE_ID);
                    }
                    if let Err(e) = session.update_command(
                        &id,
                        draft.title.clone(),
                        draft.category.clone(),
                        cmd_text,
                        draft.note.clone(),
                    ) {
                        *status_error = Some(e.to_string());
                        *cmd_draft_mode = Some(CommandDraftMode::Editing { id, draft });
                        return Task::none();
                    }
                    *status_error = None;
                }
            }

            return focus_input(SEARCH_INPUT_ID);
        }
        Task::none()
    }

    fn perform_copy_selected_command(&mut self, field: CommandCopyField) {
        let target_id_and_pos = if let Screen::Unlocked {
            session,
            search_query,
            selected_row,
            ..
        } = &self.screen
        {
            let filtered: Vec<&CommandEntry> = session
                .commands()
                .iter()
                .filter(|c| c.matches_query(search_query))
                .collect();
            if filtered.is_empty() {
                None
            } else {
                let pos = (*selected_row).min(filtered.len() - 1);
                Some((filtered[pos].id.clone(), pos))
            }
        } else {
            None
        };

        if let Some((id, pos)) = target_id_and_pos {
            self.perform_copy_command_by_id(&id, field, Some(pos));
        }
    }

    /// 普通复制常用命令：不标记隐私剪贴板、不自动清空（并取消旧密码倒计时，避免误清刚复制的命令）
    fn perform_copy_command_by_id(
        &mut self,
        id: &str,
        field: CommandCopyField,
        new_selected_pos: Option<usize>,
    ) {
        if let Screen::Unlocked {
            session,
            selected_row,
            cmd_copied_badge,
            status_notice,
            status_error,
            ..
        } = &mut self.screen
        {
            let Some(item) = session.commands().iter().find(|c| c.id == id) else {
                return;
            };

            let value = match field {
                CommandCopyField::Command => &item.command,
                CommandCopyField::Note => &item.note,
            };

            if value.is_empty() {
                return;
            }

            if let Some(pos) = new_selected_pos {
                *selected_row = pos;
            }

            match copy_to_clipboard(value, false) {
                Ok(_) => {
                    self.clipboard_tracker = None;
                    let display_title = if item.title.is_empty() {
                        item.command.lines().next().unwrap_or("命令")
                    } else {
                        &item.title
                    };
                    *cmd_copied_badge = Some((item.id.clone(), field, Instant::now()));
                    *status_notice = Some((
                        format!("✓ 已复制{}「{}」（剪贴板保留不自动清空）", field.label(), display_title),
                        Instant::now(),
                    ));
                    *status_error = None;
                }
                Err(err) => {
                    *status_error = Some(err);
                }
            }
        }
    }

    fn perform_copy_selected(&mut self, field: CopyField) {
        let target_id_and_pos = if let Screen::Unlocked {
            session,
            search_query,
            selected_row,
            ..
        } = &self.screen
        {
            let filtered: Vec<&Entry> = session
                .entries()
                .iter()
                .filter(|e| e.matches_query(search_query))
                .collect();
            if filtered.is_empty() {
                None
            } else {
                let pos = (*selected_row).min(filtered.len() - 1);
                Some((filtered[pos].id.clone(), pos))
            }
        } else {
            None
        };

        if let Some((id, pos)) = target_id_and_pos {
            self.perform_copy_by_id(&id, field, Some(pos));
        }
    }

    fn perform_copy_by_id(&mut self, id: &str, field: CopyField, new_selected_pos: Option<usize>) {
        if let Screen::Unlocked {
            session,
            selected_row,
            copied_badge,
            status_error,
            ..
        } = &mut self.screen
        {
            let Some(entry) = session.entries().iter().find(|e| e.id == id) else {
                return;
            };

            let value = match field {
                CopyField::Title => &entry.title,
                CopyField::Username => &entry.username,
                CopyField::Password => &entry.password,
                CopyField::Note => &entry.note,
            };

            if value.is_empty() {
                return;
            }

            if let Some(pos) = new_selected_pos {
                *selected_row = pos;
            }

            match copy_to_clipboard(value, field.is_concealed()) {
                Ok(sha256) => {
                    let display_title = if entry.title.is_empty() {
                        &entry.username
                    } else {
                        &entry.title
                    };
                    let label = format!("{} · {}", display_title, field.label());
                    self.clipboard_tracker = Some(ClipboardTracker {
                        label,
                        sha256,
                        expires_at: Instant::now() + Duration::from_secs(CLIPBOARD_CLEAR_SECS),
                    });
                    *copied_badge = Some((entry.id.clone(), field, Instant::now()));
                    *status_error = None;
                }
                Err(err) => {
                    *status_error = Some(err);
                }
            }
        }
    }
}

/// 全局快捷键映射：支持全键盘极速操作
fn handle_global_hotkey(key: Key, modifiers: Modifiers) -> Option<Message> {
    let cmd = modifiers.command();

    match key.as_ref() {
        Key::Character("1") if cmd => Some(Message::SwitchTab(ActiveTab::Passwords)),
        Key::Character("2") if cmd => Some(Message::SwitchTab(ActiveTab::Commands)),
        Key::Character("l") | Key::Character("L") if cmd => Some(Message::LockVault),
        Key::Character("n") | Key::Character("N") if cmd => Some(Message::StartAdd),
        Key::Character("f") | Key::Character("F") if cmd => Some(Message::FocusSearch),
        Key::Character("u") | Key::Character("U") if cmd => Some(Message::CopySelectedUsername),
        Key::Named(Named::Enter) if cmd => Some(Message::SaveActiveDraft),
        Key::Named(Named::Escape) => Some(Message::EscapePressed),
        Key::Named(Named::ArrowUp) => Some(Message::MoveSelection(-1)),
        Key::Named(Named::ArrowDown) => Some(Message::MoveSelection(1)),
        _ => None,
    }
}
