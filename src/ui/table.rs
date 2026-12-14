//! Pieces shared by the list pages: header cells with sort chevrons, cells, the thin scrollbar.

use gpui::{div, prelude::*, px, AnyElement, Div, ScrollHandle, SharedString};

use super::style::{self, c, g, glyph};

/// A Task Manager column header in the tall style (summary percentage above the title), as on
/// Processes and Users. `sort`: Some(descending) when this column is sorted (its header is lit).
pub fn tall_header(title: &'static str, width: f32, right: bool, total: Option<String>, sort: Option<bool>, pad: f32) -> Div {
    let chevron = sort.map(|desc| glyph(if desc { 0xE70D } else { 0xE70E }, 11., c(0xcfcfcf)));
    let mut top = div().flex().h(px(24.)).items_end().relative();
    top = if right {
        top.justify_end().pr(px(6.)).when_some(chevron, |el, ch| el.child(div().absolute().left(px(9.)).top(px(3.)).child(ch))).when_some(total, |el, t| el.child(div().mb(px(-1.)).text_size(px(15.)).line_height(px(18.)).child(t)))
    } else {
        top.justify_center().when_some(chevron, |el, ch| el.child(div().absolute().top(px(5.)).child(ch)))
    };
    let lit = sort.is_some() && right;
    div()
        .flex()
        .flex_col()
        .flex_none()
        .w(px(width))
        .h(px(48.))
        .pt(px(1.))
        .font_family(style::FONT_LIST)
        .border_r_1()
        .border_color(c(if lit { 0x3a3a3a } else { style::LINE }))
        .when(lit, |el| el.bg(c(0x272727)))
        .child(top)
        .child(
            div()
                .flex()
                .h(px(24.))
                .items_center()
                .text_size(px(12.))
                .text_color(c(0xd0d0d0))
                .when(right, |el| el.justify_end().pr(px(6.)))
                .when(!right, |el| el.pl(px(pad)))
                .child(title),
        )
}

/// Compact header (Details, Services, App history, Startup apps): one 28 px line.
pub fn header(title: &'static str, width: f32, right: bool, sort: Option<bool>, height: f32) -> Div {
    let chevron = sort.map(|desc| glyph(if desc { g::SORT_DOWN } else { g::SORT_UP }, 8., c(0xcfcfcf)));
    div()
        .relative()
        .flex()
        .flex_none()
        .items_end()
        .pb(px(5.))
        .w(px(width))
        .h(px(height))
        .font_family(style::FONT_LIST)
        .border_r_1()
        .border_color(c(style::LINE))
        .text_size(px(12.))
        .text_color(c(0xd0d0d0))
        .when(right, |el| el.justify_end().pr(px(6.)))
        .when(!right, |el| el.pl(px(8.)))
        .when_some(chevron, |el, ch| el.child(div().absolute().top(px(2.)).left_0().right_0().flex().justify_center().child(ch)))
        .child(div().truncate().child(title))
}

/// A body cell with text.
pub fn cell(text: impl Into<SharedString>, width: f32, right: bool) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .h_full()
        .w(px(width))
        .overflow_hidden()
        .when(right, |el| el.justify_end().pr(px(6.)))
        .when(!right, |el| el.pl(px(8.)))
        .child(div().truncate().child(text.into()))
}

/// The 2 px overlay scrollbar of WinUI lists.
pub fn scrollbar(handle: &ScrollHandle) -> Option<AnyElement> {
    let bounds = handle.bounds();
    let view = f32::from(bounds.size.height);
    let max = f32::from(handle.max_offset().y);
    if view <= 0.0 || max <= 0.5 {
        return None;
    }
    // WinUI keeps room for the (hidden) arrow buttons: the thumb runs 16 px inside each end.
    let offset = -f32::from(handle.offset().y);
    let track = view - 34.0;
    let thumb = (view / (view + max) * track).max(24.0);
    let top = 17.0 + (offset / max).clamp(0.0, 1.0) * (track - thumb);
    Some(
        div()
            .absolute()
            .top_0()
            .bottom_0()
            .right_0()
            .w(px(17.))
            .bg(c(0x171717))
            .child(div().absolute().right(px(7.)).top(px(top)).w(px(2.)).h(px(thumb)).rounded(px(1.)).bg(c(0x959595)))
            .into_any_element(),
    )
}

/// "0.4%" / "0%".
pub fn pct(v: f32) -> String {
    if v < 0.05 {
        "0%".into()
    } else {
        format!("{v:.1}%")
    }
}

pub fn mb_s(bytes_per_s: f64) -> String {
    let v = bytes_per_s / 1024.0 / 1024.0;
    if v < 0.05 {
        "0 MB/s".into()
    } else {
        format!("{v:.1} MB/s")
    }
}
