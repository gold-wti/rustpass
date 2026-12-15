#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod core;
mod ui;

use iced::{Size, Theme};
use ui::app::RPassApp;

fn main() -> iced::Result {
    // 第一时间启用内核级安全防护：禁绝 Core Dump + Release 下开启 PT_DENY_ATTACH 阻止调试器附加偷内存
    core::hardening::init_process_hardening();

    iced::application(RPassApp::boot, RPassApp::update, RPassApp::view)
        .title(RPassApp::title)
        .subscription(RPassApp::subscription)
        .theme(Theme::Dark)
        .window_size(Size::new(980.0, 620.0))
        .centered()
        .antialiasing(true)
        .run()
}
