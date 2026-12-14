use std::borrow::Cow;
use std::sync::Arc;

use gpui::{AssetSource, Image, ImageFormat, Result, SharedString};

pub const WIN_MIN: &str = "win-min.svg";
pub const WIN_MAX: &str = "win-max.svg";
pub const WIN_RESTORE: &str = "win-restore.svg";
pub const WIN_CLOSE: &str = "win-close.svg";
pub const SB_UP: &str = "sb-up.svg";
pub const SEARCH_CLEAR: &str = "search-clear.svg";
pub const SB_DOWN: &str = "sb-down.svg";

const SVGS: &[(&str, &str)] = &[
    (SEARCH_CLEAR, r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" width="10" height="10"><path d="M1 1L9 9M9 1L1 9" fill="none" stroke="#fff" stroke-width="1.1" stroke-linecap="round"/></svg>"##),
    (SB_UP, r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 6" width="8" height="6"><path d="M3.3 0.45a0.85 0.85 0 0 1 1.4 0l3.15 4.4c0.32 0.45 0 1.15-0.55 1.15H0.7c-0.55 0-0.87-0.7-0.55-1.15z" fill="#fff"/></svg>"##),
    (SB_DOWN, r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 6" width="8" height="6"><path d="M3.3 5.55a0.85 0.85 0 0 0 1.4 0l3.15-4.4C8.17 0.7 7.85 0 7.3 0H0.7C0.15 0-0.17 0.7 0.15 1.15z" fill="#fff"/></svg>"##),
    (WIN_MIN, r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" width="10" height="10"><path d="M0 5.5H10" fill="none" stroke="#fff" stroke-width="1"/></svg>"##),
    (WIN_MAX, r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" width="10" height="10"><rect x="0.5" y="0.5" width="9" height="9" rx="1" fill="none" stroke="#fff" stroke-width="1"/></svg>"##),
    (WIN_RESTORE, r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" width="10" height="10"><rect x="0.5" y="2.5" width="7" height="7" rx="1" fill="none" stroke="#fff" stroke-width="1"/><path d="M2.5 0.5H8.5A1 1 0 0 1 9.5 1.5V7.5" fill="none" stroke="#fff" stroke-width="1"/></svg>"##),
    (WIN_CLOSE, r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" width="10" height="10"><path d="M0.5 0.5L9.5 9.5M9.5 0.5L0.5 9.5" fill="none" stroke="#fff" stroke-width="1"/></svg>"##),
];

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(SVGS.iter().find(|(p, _)| *p == path).map(|(_, s)| Cow::Borrowed(s.as_bytes())))
    }
    fn list(&self, _: &str) -> Result<Vec<SharedString>> {
        Ok(SVGS.iter().map(|(p, _)| SharedString::from(*p)).collect())
    }
}

pub fn app_icon() -> Arc<Image> {
    thread_local! {
        static ICON: Arc<Image> = Arc::new(Image::from_bytes(ImageFormat::Png, include_bytes!("../../icons/icon.png").to_vec()));
    }
    ICON.with(|i| i.clone())
}
