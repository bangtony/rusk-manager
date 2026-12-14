#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod av;
mod ui;
mod win32;

fn main() {
    win32::instance::trace("main");
    ui::run();
}
