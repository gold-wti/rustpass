use iced::widget::{button, column, container, row, text_input, Space};
use iced::{Alignment, Element, Fill, Length};
use std::path::Path;

use crate::ui::app::{Message, LOCK_CONFIRM_ID, LOCK_PWD_ID};
use crate::ui::theme::{
    self, txt, ACCENT_DANGER, ACCENT_PRIMARY, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};

pub struct LockViewProps<'a> {
    pub vault_exists: bool,
    pub vault_path: &'a Path,
    pub password_input: &'a str,
    pub confirm_input: &'a str,
    pub busy: bool,
    pub secure_keyboard_active: bool,
    pub error_msg: Option<&'a str>,
}

pub fn view_lock<'a>(props: LockViewProps<'a>) -> Element<'a, Message> {
    let title_str = if props.vault_exists {
        "RPass 密码库已锁定"
    } else {
        "创建本地加密密码库"
    };

    let subtitle_str = if props.vault_exists {
        "输入主密码回车即可解锁，点击任意单元格直接复制"
    } else {
        "所有数据均采用 Argon2id + XChaCha20-Poly1305 本地加密，请牢记主密码"
    };

    let mut pwd_field = text_input(
        if props.vault_exists {
            "输入解锁主密码..."
        } else {
            "设置主密码（建议 8 位以上）..."
        },
        props.password_input,
    )
    .id(text_input::Id::new(LOCK_PWD_ID))
    .secure(true)
    .padding([10, 14])
    .size(15)
    .style(theme::clean_input);

    if !props.busy {
        pwd_field = pwd_field
            .on_input(Message::LockPasswordChanged)
            .on_submit(if props.vault_exists {
                Message::SubmitUnlock
            } else {
                Message::FocusConfirmPassword
            });
    }

    let mut form_col = column![
        row![
            txt("🔐").size(22),
            txt(title_str).size(20).color(TEXT_PRIMARY),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        txt(subtitle_str).size(13).color(TEXT_SECONDARY),
        Space::with_height(8),
        pwd_field,
    ]
    .spacing(10);

    if !props.vault_exists {
        let mut confirm_field = text_input("再次输入确认主密码...", props.confirm_input)
            .id(text_input::Id::new(LOCK_CONFIRM_ID))
            .secure(true)
            .padding([10, 14])
            .size(15)
            .style(theme::clean_input);

        if !props.busy {
            confirm_field = confirm_field
                .on_input(Message::LockConfirmChanged)
                .on_submit(Message::SubmitUnlock);
        }

        form_col = form_col.push(confirm_field);
    }

    if let Some(err) = props.error_msg {
        form_col = form_col.push(txt(err).size(13).color(ACCENT_DANGER));
    }

    let btn_label = if props.busy {
        "正在派生密钥 (Argon2id)..."
    } else if props.vault_exists {
        "解锁进入 (Enter)"
    } else {
        "创建并解锁 (Enter)"
    };

    let mut submit_btn = button(
        container(txt(btn_label).size(14))
            .width(Fill)
            .center_x(Fill)
            .padding([6, 0]),
    )
    .width(Fill)
    .style(theme::primary_button);

    if !props.busy {
        submit_btn = submit_btn.on_press(Message::SubmitUnlock);
    }

    let path_display = format!("数据文件：{}", props.vault_path.display());

    let security_hint = if props.secure_keyboard_active {
        "🛡 macOS 内核安全键盘已激活（阻断第三方监听与输入法） · mlock 内存锁死 · 4KiB 长度混淆"
    } else {
        "零联网 · mlock 内存锁死 · 4KiB 长度混淆 · 锁定自动擦除物理内存"
    };

    form_col = form_col
        .push(Space::with_height(4))
        .push(submit_btn)
        .push(Space::with_height(6))
        .push(
            txt(path_display)
                .size(11)
                .color(TEXT_MUTED),
        )
        .push(
            txt(security_hint)
                .size(11)
                .color(if props.secure_keyboard_active {
                    theme::ACCENT_SUCCESS
                } else {
                    ACCENT_PRIMARY.scale_alpha(0.8)
                }),
        );

    let card = container(form_col)
        .width(Length::Fixed(430.0))
        .padding(28)
        .style(theme::card_container);

    container(card)
        .width(Fill)
        .height(Fill)
        .center_x(Fill)
        .center_y(Fill)
        .style(theme::app_background)
        .into()
}
