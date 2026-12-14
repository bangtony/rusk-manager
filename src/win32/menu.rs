//! Native popup menus (TrackPopupMenu), like Task Manager's context menus: in dark mode they are
//! the 22 px Win32 menus with the 3e3e3e border.

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, POINT};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, SetForegroundWindow, SetMenuDefaultItem, TrackPopupMenuEx, HMENU, MF_CHECKED, MF_GRAYED,
    MF_POPUP, MF_SEPARATOR, MF_STRING, TPM_RETURNCMD, TPM_RIGHTBUTTON,
};

use super::fs::to_wide_null;

#[derive(Clone)]
pub enum Item {
    Cmd { id: u32, text: String, enabled: bool, checked: bool, default: bool, radio: bool },
    Sep,
    Sub { text: String, items: Vec<Item> },
}

impl Item {
    pub fn cmd(id: u32, text: &str, enabled: bool) -> Item {
        Item::Cmd { id, text: text.to_string(), enabled, checked: false, default: false, radio: false }
    }
    /// A radio item (a dot when checked), like the View submenu.
    pub fn radio(id: u32, text: &str, enabled: bool, on: bool) -> Item {
        Item::Cmd { id, text: text.to_string(), enabled, checked: on, default: false, radio: true }
    }
    pub fn checked(mut self, on: bool) -> Item {
        if let Item::Cmd { checked, .. } = &mut self {
            *checked = on;
        }
        self
    }
    pub fn default_item(mut self) -> Item {
        if let Item::Cmd { default, .. } = &mut self {
            *default = true;
        }
        self
    }
}

unsafe fn build(items: &[Item]) -> HMENU {
    let menu = CreatePopupMenu().unwrap_or_default();
    for it in items {
        match it {
            Item::Sep => {
                let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            }
            Item::Cmd { id, text, enabled, checked, default, radio } => {
                let mut flags = MF_STRING;
                if !enabled {
                    flags |= MF_GRAYED;
                }
                if *checked {
                    flags |= MF_CHECKED;
                }
                let w = to_wide_null(text);
                let _ = AppendMenuW(menu, flags, *id as usize, PCWSTR(w.as_ptr()));
                if *default {
                    let _ = SetMenuDefaultItem(menu, *id, 0);
                }
                if *radio {
                    use windows::Win32::UI::WindowsAndMessaging::{SetMenuItemInfoW, MENUITEMINFOW, MFT_RADIOCHECK, MIIM_FTYPE};
                    let info = MENUITEMINFOW { cbSize: std::mem::size_of::<MENUITEMINFOW>() as u32, fMask: MIIM_FTYPE, fType: MFT_RADIOCHECK, ..Default::default() };
                    let _ = SetMenuItemInfoW(menu, *id, false, &info);
                }
            }
            Item::Sub { text, items } => {
                let sub = build(items);
                let w = to_wide_null(text);
                let _ = AppendMenuW(menu, MF_POPUP, sub.0 as usize, PCWSTR(w.as_ptr()));
            }
        }
    }
    menu
}

/// Shows the menu at the cursor; returns the chosen command id.
pub fn track(hwnd: isize, items: &[Item]) -> Option<u32> {
    unsafe {
        let menu = build(items);
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let owner = HWND(hwnd as *mut _);
        let _ = SetForegroundWindow(owner);
        let cmd = TrackPopupMenuEx(menu, (TPM_RETURNCMD | TPM_RIGHTBUTTON).0, pt.x, pt.y, owner, None);
        let _ = DestroyMenu(menu);
        (cmd.0 != 0).then_some(cmd.0 as u32)
    }
}
