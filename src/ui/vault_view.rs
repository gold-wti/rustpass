use iced::keyboard::{key::Named, Key};
use iced::widget::{button, column, container, row, scrollable, text, text_editor, text_input, Space};
use iced::{Alignment, Element, Fill, Font, Length};
use std::collections::HashSet;
use std::path::Path;

use crate::core::model::{CommandEntry, Entry};
use crate::ui::app::{
    ActiveTab, CommandCopyField, CommandDraft, CopyField, DraftEntry, Message, CMD_EDITOR_TITLE_ID,
    EDITOR_TITLE_ID, SEARCH_INPUT_ID,
};
use crate::ui::theme::{
    self, txt, ACCENT_DANGER, ACCENT_PRIMARY, ACCENT_SUCCESS, ACCENT_WARNING, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY,
};

pub struct VaultViewProps<'a> {
    pub vault_path: &'a Path,
    pub active_tab: ActiveTab,
    pub entries: &'a [Entry],
    pub commands: &'a [CommandEntry],
    pub filtered_indices: Vec<usize>,
    pub filtered_cmd_indices: Vec<usize>,
    pub selected_row: usize,
    pub search_query: &'a str,
    pub revealed_ids: &'a HashSet<String>,
    pub copied_badge: Option<(&'a str, CopyField)>,
    pub cmd_copied_badge: Option<(&'a str, CommandCopyField)>,
    pub clipboard_countdown: Option<(&'a str, u64)>,
    pub status_notice: Option<&'a str>,
    pub status_error: Option<&'a str>,
    pub adding_draft: Option<&'a DraftEntry>,
    pub editing_draft: Option<(&'a str, &'a DraftEntry)>,
    pub adding_cmd_draft: Option<&'a CommandDraft>,
    pub editing_cmd_draft: Option<(&'a str, &'a CommandDraft)>,
    pub armed_delete_id: Option<&'a str>,
}

pub fn view_vault<'a>(props: VaultViewProps<'a>) -> Element<'a, Message> {
    // 1. 顶部极简导航 Tab + 搜索与操作栏
    let tab_passwords = button(txt(format!("🔑 密码 ({})", props.entries.len())).size(13))
        .padding([6, 11])
        .style(theme::tab_button(props.active_tab == ActiveTab::Passwords))
        .on_press(Message::SwitchTab(ActiveTab::Passwords));

    let tab_commands = button(txt(format!("⌘ 命令 ({})", props.commands.len())).size(13))
        .padding([6, 11])
        .style(theme::tab_button(props.active_tab == ActiveTab::Commands))
        .on_press(Message::SwitchTab(ActiveTab::Commands));

    let tab_strip = container(row![tab_passwords, tab_commands].spacing(4))
        .padding(3)
        .style(theme::tab_strip_container);

    let search_placeholder = match props.active_tab {
        ActiveTab::Passwords => "🔍 搜索名称 / 账号 / 备注 (⌘F)...",
        ActiveTab::Commands => "🔍 搜索命令名称 / 标签 / 内容 / 备注 (⌘F)...",
    };

    let mut search_bar = row![
        text_input(search_placeholder, props.search_query)
            .id(text_input::Id::new(SEARCH_INPUT_ID))
            .on_input(Message::SearchChanged)
            .on_submit(Message::SubmitPrimaryCopy)
            .padding([8, 12])
            .size(14)
            .width(Fill)
            .style(theme::clean_input),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if !props.search_query.is_empty() {
        search_bar = search_bar.push(
            button(txt("清除").size(12))
                .padding([7, 10])
                .style(theme::subtle_button)
                .on_press(Message::ClearSearch),
        );
    }

    let add_btn = button(txt("+ 新增 (⌘N)").size(13))
        .padding([8, 14])
        .style(theme::primary_button)
        .on_press(Message::StartAdd);

    let lock_btn = button(txt("🔒 锁定 (⌘L)").size(13))
        .padding([8, 14])
        .style(theme::subtle_button)
        .on_press(Message::LockVault);

    let top_bar = container(
        row![tab_strip, search_bar, add_btn, lock_btn]
            .spacing(10)
            .align_y(Alignment::Center),
    )
    .padding([12, 16])
    .width(Fill)
    .style(theme::top_bar_container);

    // 2. 列标题对齐条（严格与每一行单元格比例一致）
    let header_strip = match props.active_tab {
        ActiveTab::Passwords => container(
            row![
                txt("名称 / 网站（点击复制）")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::FillPortion(3)),
                txt("账号 / 用户名（点击复制）")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::FillPortion(4)),
                txt("密码（直接点击复制）")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::FillPortion(3)),
                txt("备注 / 附加码（点击复制）")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::FillPortion(3)),
                txt("操作")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::Fixed(154.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([8, 24]),

        ActiveTab::Commands => container(
            row![
                txt("名称 / 用途（点击复制命令）")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::FillPortion(3)),
                txt("标签（点击筛选）")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::FillPortion(2)),
                txt("命令内容（点击复制完整原文）")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::FillPortion(6)),
                txt("备注（点击复制）")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::FillPortion(2)),
                txt("操作")
                    .size(11)
                    .color(TEXT_MUTED)
                    .width(Length::Fixed(108.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([8, 24]),
    };

    // 3. 主体单行列表区（含顶部原地新增栏 & 原地编辑）
    let mut list_col = column![].spacing(6).padding([4, 16]);

    match props.active_tab {
        ActiveTab::Passwords => {
            if let Some(draft) = props.adding_draft {
                list_col = list_col.push(render_editor_row(draft, true));
            }

            if props.filtered_indices.is_empty() && props.adding_draft.is_none() {
                let empty_hint = if props.entries.is_empty() {
                    "密码库暂无记录，点击右上角「+ 新增 (⌘N)」添加第一条账号密码"
                } else {
                    "没有匹配的记录，请尝试其他搜索关键词"
                };
                list_col = list_col.push(
                    container(
                        column![
                            txt(empty_hint).size(14).color(TEXT_SECONDARY),
                            txt("添加后只需左键单击任意一格即可瞬间复制")
                                .size(12)
                                .color(TEXT_MUTED),
                        ]
                        .spacing(6)
                        .align_x(Alignment::Center),
                    )
                    .width(Fill)
                    .padding([56, 20])
                    .center_x(Fill),
                );
            } else {
                for (visible_pos, &entry_idx) in props.filtered_indices.iter().enumerate() {
                    let entry = &props.entries[entry_idx];
                    if let Some((edit_id, draft)) = props.editing_draft {
                        if edit_id == entry.id {
                            list_col = list_col.push(render_editor_row(draft, false));
                            continue;
                        }
                    }

                    let is_selected = visible_pos == props.selected_row;
                    let is_revealed = props.revealed_ids.contains(&entry.id);
                    let is_delete_armed = props.armed_delete_id == Some(entry.id.as_str());

                    list_col = list_col.push(render_entry_row(
                        entry,
                        visible_pos,
                        is_selected,
                        is_revealed,
                        is_delete_armed,
                        props.copied_badge,
                    ));
                }
            }
        }

        ActiveTab::Commands => {
            if let Some(draft) = props.adding_cmd_draft {
                list_col = list_col.push(render_command_editor_card(draft, true));
            }

            if props.filtered_cmd_indices.is_empty() && props.adding_cmd_draft.is_none() {
                let empty_hint = if props.commands.is_empty() {
                    "命令库暂无记录，点击右上角「+ 新增 (⌘N)」收藏第一条常用命令"
                } else {
                    "没有匹配的命令，请尝试其他关键词或标签"
                };
                list_col = list_col.push(
                    container(
                        column![
                            txt(empty_hint).size(14).color(TEXT_SECONDARY),
                            txt("支持单行命令与多行脚本片段，左键单击即可复制完整原文")
                                .size(12)
                                .color(TEXT_MUTED),
                        ]
                        .spacing(6)
                        .align_x(Alignment::Center),
                    )
                    .width(Fill)
                    .padding([56, 20])
                    .center_x(Fill),
                );
            } else {
                for (visible_pos, &cmd_idx) in props.filtered_cmd_indices.iter().enumerate() {
                    let cmd = &props.commands[cmd_idx];
                    if let Some((edit_id, draft)) = props.editing_cmd_draft {
                        if edit_id == cmd.id {
                            list_col = list_col.push(render_command_editor_card(draft, false));
                            continue;
                        }
                    }

                    let is_selected = visible_pos == props.selected_row;
                    let is_delete_armed = props.armed_delete_id == Some(cmd.id.as_str());

                    list_col = list_col.push(render_command_row(
                        cmd,
                        visible_pos,
                        is_selected,
                        is_delete_armed,
                        props.cmd_copied_badge,
                    ));
                }
            }
        }
    }

    let list_scroll = scrollable(list_col).height(Fill).width(Fill);

    // 4. 底部极简状态栏（错误提示 / 剪贴板自动清理倒计时 / 命令复制提示 / 快捷键提示）
    let left_status: Element<'a, Message> = if let Some(err) = props.status_error {
        txt(err).size(12).color(ACCENT_DANGER).into()
    } else if let Some((label, secs_left)) = props.clipboard_countdown {
        row![
            txt(format!("✓ 已复制「{}」 · {}s 后自动清空剪贴板", label, secs_left))
                .size(12)
                .color(ACCENT_SUCCESS),
            button(txt("立即清空").size(11))
                .padding([2, 8])
                .style(theme::subtle_button)
                .on_press(Message::ClearClipboardNow),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    } else if let Some(notice) = props.status_notice {
        txt(notice)
            .size(12)
            .color(ACCENT_SUCCESS)
            .wrapping(text::Wrapping::None)
            .into()
    } else {
        let hint = match props.active_tab {
            ActiveTab::Passwords => format!(
                "本地加密库：{}  |  ↑↓ 选择 · Enter 复制密码 · ⌘U 复制账号 · ⌘1/⌘2 切换",
                props.vault_path.display()
            ),
            ActiveTab::Commands => format!(
                "本地加密库：{}  |  ↑↓ 选择 · Enter 复制完整命令 · ⌘1/⌘2 切换",
                props.vault_path.display()
            ),
        };
        txt(hint)
            .size(11)
            .color(TEXT_MUTED)
            .wrapping(text::Wrapping::None)
            .into()
    };

    let (matched_len, total_len) = match props.active_tab {
        ActiveTab::Passwords => (props.filtered_indices.len(), props.entries.len()),
        ActiveTab::Commands => (props.filtered_cmd_indices.len(), props.commands.len()),
    };

    let count_str = if props.search_query.trim().is_empty() {
        format!("共 {} 条", total_len)
    } else {
        format!("匹配 {} / {} 条", matched_len, total_len)
    };

    let bottom_bar = container(
        row![
            container(left_status).width(Fill),
            txt(count_str).size(12).color(TEXT_SECONDARY),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding([8, 16])
    .width(Fill)
    .style(theme::top_bar_container);

    container(column![top_bar, header_strip, list_scroll, bottom_bar])
        .width(Fill)
        .height(Fill)
        .style(theme::app_background)
        .into()
}

/// 严格单行展示：4 个独立可点击复制胶囊 + 右侧轻量操作按钮
fn render_entry_row<'a>(
    entry: &'a Entry,
    visible_pos: usize,
    is_selected: bool,
    is_revealed: bool,
    is_delete_armed: bool,
    copied_badge: Option<(&'a str, CopyField)>,
) -> Element<'a, Message> {
    let copied_title = copied_badge == Some((entry.id.as_str(), CopyField::Title));
    let copied_user = copied_badge == Some((entry.id.as_str(), CopyField::Username));
    let copied_pwd = copied_badge == Some((entry.id.as_str(), CopyField::Password));
    let copied_note = copied_badge == Some((entry.id.as_str(), CopyField::Note));

    // 第 1 列：名称 / 网站
    let title_cell = render_copy_cell(
        if copied_title {
            "✓ 已复制名称".to_string()
        } else if entry.title.is_empty() {
            "—".to_string()
        } else {
            truncate_single_line(&entry.title, 22)
        },
        copied_title,
        entry.title.is_empty(),
        false,
        Length::FillPortion(3),
        if entry.title.is_empty() {
            None
        } else {
            Some(Message::CopyEntryField {
                id: entry.id.clone(),
                field: CopyField::Title,
                visible_pos,
            })
        },
    );

    // 第 2 列：账号 / 用户名
    let user_cell = render_copy_cell(
        if copied_user {
            "✓ 已复制账号".to_string()
        } else if entry.username.is_empty() {
            "—".to_string()
        } else {
            format!("👤 {}", truncate_single_line(&entry.username, 28))
        },
        copied_user,
        entry.username.is_empty(),
        false,
        Length::FillPortion(4),
        if entry.username.is_empty() {
            None
        } else {
            Some(Message::CopyEntryField {
                id: entry.id.clone(),
                field: CopyField::Username,
                visible_pos,
            })
        },
    );

    // 第 3 列：密码（默认圆点掩码，无需展开即可直接左键复制真实密码）
    let pwd_text = if copied_pwd {
        "✓ 已复制密码".to_string()
    } else if entry.password.is_empty() {
        "—".to_string()
    } else if is_revealed {
        format!("🔑 {}", truncate_single_line(&entry.password, 22))
    } else {
        "🔑 ••••••••••••".to_string()
    };

    let pwd_cell = render_copy_cell(
        pwd_text,
        copied_pwd,
        entry.password.is_empty(),
        is_revealed && !copied_pwd,
        Length::FillPortion(3),
        if entry.password.is_empty() {
            None
        } else {
            Some(Message::CopyEntryField {
                id: entry.id.clone(),
                field: CopyField::Password,
                visible_pos,
            })
        },
    );

    // 第 4 列：备注 / 附加信息
    let note_cell = render_copy_cell(
        if copied_note {
            "✓ 已复制备注".to_string()
        } else if entry.note.is_empty() {
            "—".to_string()
        } else {
            format!("📝 {}", truncate_single_line(&entry.note, 22))
        },
        copied_note,
        entry.note.is_empty(),
        false,
        Length::FillPortion(3),
        if entry.note.is_empty() {
            None
        } else {
            Some(Message::CopyEntryField {
                id: entry.id.clone(),
                field: CopyField::Note,
                visible_pos,
            })
        },
    );

    // 右侧轻量单行操作组
    let reveal_btn = button(txt(if is_revealed { "隐" } else { "显" }).size(12))
        .padding([5, 9])
        .style(theme::subtle_button)
        .on_press(Message::ToggleReveal(entry.id.clone()));

    let edit_btn = button(txt("编辑").size(12))
        .padding([5, 9])
        .style(theme::subtle_button)
        .on_press(Message::StartEdit(entry.id.clone()));

    let del_btn = button(txt(if is_delete_armed { "确认?" } else { "删除" }).size(12))
        .padding([5, 9])
        .style(theme::danger_button(is_delete_armed))
        .on_press(Message::DeleteClicked(entry.id.clone()));

    let actions = row![reveal_btn, edit_btn, del_btn]
        .spacing(5)
        .width(Length::Fixed(154.0))
        .align_y(Alignment::Center);

    container(
        row![title_cell, user_cell, pwd_cell, note_cell, actions]
            .spacing(8)
            .align_y(Alignment::Center),
    )
    .padding([5, 8])
    .width(Fill)
    .style(theme::row_container(is_selected))
    .into()
}

fn render_copy_cell<'a>(
    display: String,
    copied: bool,
    is_empty: bool,
    use_monospace_accent: bool,
    width: Length,
    on_press: Option<Message>,
) -> Element<'a, Message> {
    let mut label = txt(display)
        .size(13)
        .wrapping(text::Wrapping::None);

    if use_monospace_accent {
        label = label.font(Font::MONOSPACE).color(ACCENT_WARNING);
    } else if copied {
        label = label.color(ACCENT_SUCCESS);
    } else if is_empty {
        label = label.color(TEXT_MUTED);
    } else {
        label = label.color(TEXT_PRIMARY);
    }

    let mut btn = button(
        container(label)
            .width(Fill)
            .padding([5, 8]),
    )
    .width(width)
    .padding(0)
    .style(theme::copy_cell_button(copied, is_empty));

    if let Some(msg) = on_press {
        btn = btn.on_press(msg);
    }

    btn.into()
}

/// 单行原地新增 / 编辑栏（无需弹窗，填完回车直接原子加密保存）
fn render_editor_row<'a>(draft: &'a DraftEntry, is_new: bool) -> Element<'a, Message> {
    let badge = if is_new { "新增" } else { "编辑" };

    let title_in = text_input("名称 / 网站 (必填)", &draft.title)
        .id(text_input::Id::new(EDITOR_TITLE_ID))
        .on_input(Message::DraftTitleChanged)
        .on_submit(Message::SaveDraft)
        .padding([7, 10])
        .size(13)
        .width(Length::FillPortion(3))
        .style(theme::clean_input);

    let user_in = text_input("账号 / 用户名", &draft.username)
        .on_input(Message::DraftUsernameChanged)
        .on_submit(Message::SaveDraft)
        .padding([7, 10])
        .size(13)
        .width(Length::FillPortion(3))
        .style(theme::clean_input);

    let pwd_in = text_input("密码", &draft.password)
        .on_input(Message::DraftPasswordChanged)
        .on_submit(Message::SaveDraft)
        .padding([7, 10])
        .size(13)
        .width(Fill)
        .style(theme::clean_input);

    let gen_btn = button(txt("🎲 随机").size(12))
        .padding([7, 10])
        .style(theme::subtle_button)
        .on_press(Message::GenerateDraftPassword);

    let pwd_group = row![pwd_in, gen_btn]
        .spacing(5)
        .width(Length::FillPortion(4))
        .align_y(Alignment::Center);

    let note_in = text_input("备注 / 附加码", &draft.note)
        .on_input(Message::DraftNoteChanged)
        .on_submit(Message::SaveDraft)
        .padding([7, 10])
        .size(13)
        .width(Length::FillPortion(3))
        .style(theme::clean_input);

    let save_btn = button(txt("保存").size(12))
        .padding([7, 12])
        .style(theme::primary_button)
        .on_press(Message::SaveDraft);

    let cancel_btn = button(txt("取消").size(12))
        .padding([7, 10])
        .style(theme::subtle_button)
        .on_press(Message::CancelDraft);

    let actions = row![save_btn, cancel_btn]
        .spacing(5)
        .width(Length::Fixed(116.0))
        .align_y(Alignment::Center);

    container(
        row![
            txt(badge).size(12).color(ACCENT_PRIMARY),
            Space::with_width(2),
            title_in,
            user_in,
            pwd_group,
            note_in,
            actions,
        ]
        .spacing(7)
        .align_y(Alignment::Center),
    )
    .padding([8, 10])
    .width(Fill)
    .style(theme::editor_row_container)
    .into()
}

/// 常用命令单行展示：严格对齐列宽，多行命令折叠为单行摘要并附带行数标记，左键单击复制完整原文
fn render_command_row<'a>(
    cmd: &'a CommandEntry,
    visible_pos: usize,
    is_selected: bool,
    is_delete_armed: bool,
    copied_badge: Option<(&'a str, CommandCopyField)>,
) -> Element<'a, Message> {
    let copied_cmd = copied_badge == Some((cmd.id.as_str(), CommandCopyField::Command));
    let copied_note = copied_badge == Some((cmd.id.as_str(), CommandCopyField::Note));

    // 第 1 列：名称 / 用途（点击同样直接复制完整命令）
    let title_cell = render_copy_cell(
        if copied_cmd {
            "✓ 已复制命令".to_string()
        } else if cmd.title.is_empty() {
            "—".to_string()
        } else {
            truncate_single_line(&cmd.title, 22)
        },
        copied_cmd,
        cmd.title.is_empty() && cmd.command.is_empty(),
        false,
        Length::FillPortion(3),
        if cmd.command.is_empty() {
            None
        } else {
            Some(Message::CopyCommandField {
                id: cmd.id.clone(),
                field: CommandCopyField::Command,
                visible_pos,
            })
        },
    );

    // 第 2 列：标签（点击快速按该标签筛选）
    let cat_cell = render_copy_cell(
        if cmd.category.is_empty() {
            "—".to_string()
        } else {
            format!("# {}", truncate_single_line(&cmd.category, 14))
        },
        false,
        cmd.category.is_empty(),
        false,
        Length::FillPortion(2),
        if cmd.category.is_empty() {
            None
        } else {
            Some(Message::FilterByCategory(cmd.category.clone()))
        },
    );

    // 第 3 列：命令内容（等宽字体，多行命令展示行数徽章，点击复制完整多行原文）
    let line_count = cmd.line_count();
    let cmd_display = if copied_cmd {
        "✓ 已复制完整命令".to_string()
    } else if cmd.command.is_empty() {
        "—".to_string()
    } else if line_count > 1 {
        format!("[{}行] {}", line_count, truncate_single_line(&cmd.command, 46))
    } else {
        truncate_single_line(&cmd.command, 52)
    };

    let cmd_cell = render_copy_cell(
        cmd_display,
        copied_cmd,
        cmd.command.is_empty(),
        !copied_cmd && !cmd.command.is_empty(),
        Length::FillPortion(6),
        if cmd.command.is_empty() {
            None
        } else {
            Some(Message::CopyCommandField {
                id: cmd.id.clone(),
                field: CommandCopyField::Command,
                visible_pos,
            })
        },
    );

    // 第 4 列：备注
    let note_cell = render_copy_cell(
        if copied_note {
            "✓ 已复制备注".to_string()
        } else if cmd.note.is_empty() {
            "—".to_string()
        } else {
            truncate_single_line(&cmd.note, 16)
        },
        copied_note,
        cmd.note.is_empty(),
        false,
        Length::FillPortion(2),
        if cmd.note.is_empty() {
            None
        } else {
            Some(Message::CopyCommandField {
                id: cmd.id.clone(),
                field: CommandCopyField::Note,
                visible_pos,
            })
        },
    );

    // 右侧轻量操作组
    let edit_btn = button(txt("编辑").size(12))
        .padding([5, 9])
        .style(theme::subtle_button)
        .on_press(Message::StartEditCommand(cmd.id.clone()));

    let del_btn = button(txt(if is_delete_armed { "确认?" } else { "删除" }).size(12))
        .padding([5, 9])
        .style(theme::danger_button(is_delete_armed))
        .on_press(Message::DeleteCommandClicked(cmd.id.clone()));

    let actions = row![edit_btn, del_btn]
        .spacing(5)
        .width(Length::Fixed(108.0))
        .align_y(Alignment::Center);

    container(
        row![title_cell, cat_cell, cmd_cell, note_cell, actions]
            .spacing(8)
            .align_y(Alignment::Center),
    )
    .padding([5, 8])
    .width(Fill)
    .style(theme::row_container(is_selected))
    .into()
}

/// 常用命令原地新增 / 编辑卡片（支持单行与多行脚本片段，⌘Enter 保存，Esc 取消）
fn render_command_editor_card<'a>(draft: &'a CommandDraft, is_new: bool) -> Element<'a, Message> {
    let badge = if is_new { "新增命令" } else { "编辑命令" };

    let title_in = text_input("名称 / 用途 (如：清理悬空镜像)", &draft.title)
        .id(text_input::Id::new(CMD_EDITOR_TITLE_ID))
        .on_input(Message::CommandDraftTitleChanged)
        .on_submit(Message::SaveCommandDraft)
        .padding([7, 10])
        .size(13)
        .width(Length::FillPortion(3))
        .style(theme::clean_input);

    let cat_in = text_input("标签 (如 docker / git / ssh)", &draft.category)
        .on_input(Message::CommandDraftCategoryChanged)
        .on_submit(Message::SaveCommandDraft)
        .padding([7, 10])
        .size(13)
        .width(Length::FillPortion(2))
        .style(theme::clean_input);

    let note_in = text_input("备注 / 参数说明 (可选)", &draft.note)
        .on_input(Message::CommandDraftNoteChanged)
        .on_submit(Message::SaveCommandDraft)
        .padding([7, 10])
        .size(13)
        .width(Length::FillPortion(3))
        .style(theme::clean_input);

    let save_btn = button(txt("保存 (⌘↵)").size(12))
        .padding([7, 12])
        .style(theme::primary_button)
        .on_press(Message::SaveCommandDraft);

    let cancel_btn = button(txt("取消").size(12))
        .padding([7, 10])
        .style(theme::subtle_button)
        .on_press(Message::CancelCommandDraft);

    let top_row = row![
        txt(badge).size(12).color(ACCENT_PRIMARY),
        Space::with_width(2),
        title_in,
        cat_in,
        note_in,
        save_btn,
        cancel_btn,
    ]
    .spacing(7)
    .align_y(Alignment::Center);

    let cmd_editor = text_editor(&draft.command)
        .placeholder("输入单行命令或多行脚本片段（回车换行，⌘Enter 立即加密保存，Esc 取消）...")
        .font(Font::MONOSPACE)
        .size(13)
        .padding([8, 10])
        .height(Length::Fixed(108.0))
        .on_action(Message::CommandDraftAction)
        .key_binding(|key_press| match key_press.key.as_ref() {
            Key::Named(Named::Enter) if key_press.modifiers.command() => {
                Some(text_editor::Binding::Custom(Message::SaveCommandDraft))
            }
            Key::Named(Named::Escape) => {
                Some(text_editor::Binding::Custom(Message::CancelCommandDraft))
            }
            _ => text_editor::Binding::from_key_press(key_press),
        })
        .style(theme::clean_editor);

    container(column![top_row, cmd_editor].spacing(8))
        .padding([10, 10])
        .width(Fill)
        .style(theme::editor_row_container)
        .into()
}

fn truncate_single_line(s: &str, max_chars: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let count = clean.chars().count();
    if count <= max_chars {
        clean
    } else {
        let mut out: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
