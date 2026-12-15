use iced::border;
use iced::widget::{button, container, text, text_editor, text_input};
use iced::{Background, Border, Color, Theme};

// 极简深色高对比度配色方案
pub const BG_APP: Color = Color::from_rgb(0.059, 0.067, 0.090); // #0F1117
pub const BG_SURFACE: Color = Color::from_rgb(0.090, 0.102, 0.137); // #171A23
pub const BG_ROW: Color = Color::from_rgb(0.098, 0.114, 0.153); // #191D27
pub const BG_ROW_SELECTED: Color = Color::from_rgb(0.125, 0.153, 0.216); // #202737
pub const BG_CELL_HOVER: Color = Color::from_rgb(0.157, 0.192, 0.271); // #283145
pub const BG_COPIED: Color = Color::from_rgb(0.067, 0.212, 0.165); // #11362A
pub const BG_INPUT: Color = Color::from_rgb(0.071, 0.082, 0.110); // #12151C

pub const BORDER_SUBTLE: Color = Color::from_rgb(0.153, 0.180, 0.239); // #272E3D
pub const BORDER_FOCUS: Color = Color::from_rgb(0.310, 0.486, 1.000); // #4F7CFF
pub const BORDER_COPIED: Color = Color::from_rgb(0.063, 0.725, 0.506); // #10B981

pub const ACCENT_PRIMARY: Color = Color::from_rgb(0.310, 0.486, 1.000); // #4F7CFF
pub const ACCENT_PRIMARY_HOVER: Color = Color::from_rgb(0.388, 0.553, 1.000); // #638DFF
pub const ACCENT_SUCCESS: Color = Color::from_rgb(0.204, 0.827, 0.600); // #34D399
pub const ACCENT_DANGER: Color = Color::from_rgb(0.937, 0.267, 0.267); // #EF4444
pub const ACCENT_WARNING: Color = Color::from_rgb(0.961, 0.620, 0.043); // #F59E0B

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.953, 0.957, 0.965); // #F3F4F6
pub const TEXT_SECONDARY: Color = Color::from_rgb(0.635, 0.667, 0.722); // #A2AAB8
pub const TEXT_MUTED: Color = Color::from_rgb(0.420, 0.451, 0.502); // #6B7380

/// 统一开启 Advanced Shaping，确保 macOS 系统原生中文字体与符号自动回退渲染清晰锐利
pub fn txt<'a>(content: impl text::IntoFragment<'a>) -> text::Text<'a> {
    text(content).shaping(text::Shaping::Advanced)
}

pub fn app_background(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_APP)),
        text_color: Some(TEXT_PRIMARY),
        ..container::Style::default()
    }
}

pub fn card_container(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn top_bar_container(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn row_container(selected: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        background: Some(Background::Color(if selected { BG_ROW_SELECTED } else { BG_ROW })),
        border: Border {
            color: if selected {
                BORDER_FOCUS.scale_alpha(0.55)
            } else {
                BORDER_SUBTLE
            },
            width: 1.0,
            radius: 7.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn editor_row_container(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        border: Border {
            color: BORDER_FOCUS.scale_alpha(0.8),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..container::Style::default()
    }
}

/// 单行字段“点击即复制”胶囊按钮样式
pub fn copy_cell_button(copied: bool, is_empty: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        if copied {
            return button::Style {
                background: Some(Background::Color(BG_COPIED)),
                text_color: ACCENT_SUCCESS,
                border: Border {
                    color: BORDER_COPIED,
                    width: 1.0,
                    radius: 5.0.into(),
                },
                ..button::Style::default()
            };
        }

        if is_empty {
            return button::Style {
                background: Some(Background::Color(Color::TRANSPARENT)),
                text_color: TEXT_MUTED,
                border: border::rounded(5),
                ..button::Style::default()
            };
        }

        match status {
            button::Status::Hovered | button::Status::Pressed => button::Style {
                background: Some(Background::Color(BG_CELL_HOVER)),
                text_color: Color::WHITE,
                border: Border {
                    color: BORDER_FOCUS.scale_alpha(0.5),
                    width: 1.0,
                    radius: 5.0.into(),
                },
                ..button::Style::default()
            },
            _ => button::Style {
                background: Some(Background::Color(Color::TRANSPARENT)),
                text_color: TEXT_PRIMARY,
                border: border::rounded(5),
                ..button::Style::default()
            },
        }
    }
}

pub fn primary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => ACCENT_PRIMARY_HOVER,
        button::Status::Pressed => ACCENT_PRIMARY.scale_alpha(0.85),
        button::Status::Disabled => ACCENT_PRIMARY.scale_alpha(0.35),
        button::Status::Active => ACCENT_PRIMARY,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: Color::WHITE,
        border: border::rounded(6),
        ..button::Style::default()
    }
}

pub fn subtle_button(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border_color, fg) = match status {
        button::Status::Hovered | button::Status::Pressed => {
            (BG_CELL_HOVER, BORDER_FOCUS.scale_alpha(0.45), TEXT_PRIMARY)
        }
        button::Status::Disabled => (Color::TRANSPARENT, BORDER_SUBTLE, TEXT_MUTED),
        button::Status::Active => (BG_INPUT, BORDER_SUBTLE, TEXT_SECONDARY),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 6.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn danger_button(armed: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        if armed {
            let bg = match status {
                button::Status::Hovered => ACCENT_DANGER.scale_alpha(0.9),
                _ => ACCENT_DANGER,
            };
            return button::Style {
                background: Some(Background::Color(bg)),
                text_color: Color::WHITE,
                border: border::rounded(6),
                ..button::Style::default()
            };
        }

        match status {
            button::Status::Hovered | button::Status::Pressed => button::Style {
                background: Some(Background::Color(ACCENT_DANGER.scale_alpha(0.16))),
                text_color: ACCENT_DANGER,
                border: Border {
                    color: ACCENT_DANGER.scale_alpha(0.55),
                    width: 1.0,
                    radius: 6.0.into(),
                },
                ..button::Style::default()
            },
            _ => button::Style {
                background: Some(Background::Color(BG_INPUT)),
                text_color: TEXT_SECONDARY,
                border: Border {
                    color: BORDER_SUBTLE,
                    width: 1.0,
                    radius: 6.0.into(),
                },
                ..button::Style::default()
            },
        }
    }
}

pub fn clean_input(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused => BORDER_FOCUS,
        text_input::Status::Hovered => BORDER_FOCUS.scale_alpha(0.45),
        _ => BORDER_SUBTLE,
    };
    text_input::Style {
        background: Background::Color(BG_INPUT),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 6.0.into(),
        },
        icon: TEXT_MUTED,
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: ACCENT_PRIMARY.scale_alpha(0.35),
    }
}

pub fn clean_editor(_theme: &Theme, status: text_editor::Status) -> text_editor::Style {
    let border_color = match status {
        text_editor::Status::Focused => BORDER_FOCUS,
        text_editor::Status::Hovered => BORDER_FOCUS.scale_alpha(0.45),
        _ => BORDER_SUBTLE,
    };
    text_editor::Style {
        background: Background::Color(BG_INPUT),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 6.0.into(),
        },
        icon: TEXT_MUTED,
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: ACCENT_PRIMARY.scale_alpha(0.35),
    }
}

/// 顶部分段 Tab 切换胶囊样式
pub fn tab_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        if active {
            return button::Style {
                background: Some(Background::Color(ACCENT_PRIMARY.scale_alpha(0.2))),
                text_color: Color::WHITE,
                border: Border {
                    color: BORDER_FOCUS.scale_alpha(0.75),
                    width: 1.0,
                    radius: 6.0.into(),
                },
                ..button::Style::default()
            };
        }

        match status {
            button::Status::Hovered | button::Status::Pressed => button::Style {
                background: Some(Background::Color(BG_CELL_HOVER)),
                text_color: TEXT_PRIMARY,
                border: Border {
                    color: BORDER_SUBTLE,
                    width: 1.0,
                    radius: 6.0.into(),
                },
                ..button::Style::default()
            },
            _ => button::Style {
                background: Some(Background::Color(Color::TRANSPARENT)),
                text_color: TEXT_SECONDARY,
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 1.0,
                    radius: 6.0.into(),
                },
                ..button::Style::default()
            },
        }
    }
}

pub fn tab_strip_container(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_INPUT)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 7.0.into(),
        },
        ..container::Style::default()
    }
}
