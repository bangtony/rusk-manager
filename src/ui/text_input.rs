use std::ops::Range;

use gpui::{
    actions, div, fill, point, prelude::*, px, relative, size, App, Bounds, ClipboardItem, Context, CursorStyle, ElementId,
    ElementInputHandler, Entity, EntityInputHandler, EventEmitter, FocusHandle, Focusable, GlobalElementId, Hsla,
    KeyBinding, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    ShapedLine, SharedString, Style, TextRun, UTF16Selection, UnderlineStyle, Window,
};
use unicode_segmentation::*;

actions!(
    text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        ShowCharacterPalette,
        Paste,
        Cut,
        Copy,
        Submit,
        Cancel,
    ]
);

pub struct TextInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
    pub placeholder_color: Hsla,
    pub selection_color: Hsla,
    caret_on: bool,
    caret_epoch: u64,
    blinking: bool,
    /// Wrap and center the text over several lines (File Explorer's rename box in icon views).
    pub wrap: bool,
    /// Horizontal scroll of a single-line input, so the caret always stays visible.
    scroll_x: Pixels,
    /// Byte offset where each painted line starts, its x offset (centering) and the line height.
    line_starts: Vec<usize>,
    line_offsets: Vec<Pixels>,
    line_h: Pixels,
}

pub enum InputEvent {
    Changed,
    Submit,
    Cancel,
}

impl EventEmitter<InputEvent> for TextInput {}

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, Some("TextInput")),
        KeyBinding::new("delete", Delete, Some("TextInput")),
        KeyBinding::new("left", Left, Some("TextInput")),
        KeyBinding::new("right", Right, Some("TextInput")),
        KeyBinding::new("shift-left", SelectLeft, Some("TextInput")),
        KeyBinding::new("shift-right", SelectRight, Some("TextInput")),
        KeyBinding::new("ctrl-a", SelectAll, Some("TextInput")),
        KeyBinding::new("ctrl-v", Paste, Some("TextInput")),
        KeyBinding::new("shift-insert", Paste, Some("TextInput")),
        KeyBinding::new("ctrl-c", Copy, Some("TextInput")),
        KeyBinding::new("ctrl-insert", Copy, Some("TextInput")),
        KeyBinding::new("ctrl-x", Cut, Some("TextInput")),
        KeyBinding::new("home", Home, Some("TextInput")),
        KeyBinding::new("end", End, Some("TextInput")),
        KeyBinding::new("enter", Submit, Some("TextInput")),
        KeyBinding::new("escape", Cancel, Some("TextInput")),
    ]);
}

impl TextInput {
    pub fn new(placeholder: impl Into<SharedString>, placeholder_color: Hsla, selection_color: Hsla, cx: &mut Context<Self>) -> TextInput {
        TextInput {
            focus_handle: cx.focus_handle(),
            content: SharedString::default(),
            placeholder: placeholder.into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
            placeholder_color,
            selection_color,
            caret_on: true,
            caret_epoch: 0,
            blinking: false,
            wrap: false,
            scroll_x: Pixels::ZERO,
            line_starts: vec![0],
            line_offsets: vec![Pixels::ZERO],
            line_h: px(16.),
        }
    }

    /// Any edit or caret move shows the caret and restarts its blink phase (like a Win32 EDIT).
    fn wake_caret(&mut self) {
        self.caret_on = true;
        self.caret_epoch += 1;
    }

    /// Blink at the system caret rate while focused; the loop ends as soon as focus leaves (0 idle CPU).
    fn ensure_blink(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.blinking || !self.focus_handle.is_focused(window) {
            return;
        }
        self.blinking = true;
        self.caret_on = true;
        let period = unsafe { windows::Win32::UI::WindowsAndMessaging::GetCaretBlinkTime() };
        let period = if period == 0 || period == u32::MAX { 530 } else { period.clamp(200, 1200) } as u64;
        cx.spawn_in(window, async move |this, cx| {
            let mut epoch = u64::MAX;
            loop {
                cx.background_executor().timer(std::time::Duration::from_millis(period)).await;
                let go = this
                    .update_in(cx, |this, window, cx| {
                        if !this.focus_handle.is_focused(window) {
                            this.blinking = false;
                            this.caret_on = true;
                            return false;
                        }
                        if this.caret_epoch != epoch {
                            epoch = this.caret_epoch;
                            this.caret_on = true;
                        } else {
                            this.caret_on = !this.caret_on;
                        }
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                if !go {
                    break;
                }
            }
        })
        .detach();
    }

    pub fn text(&self) -> SharedString {
        self.content.clone()
    }

    pub fn select_range(&mut self, range: std::ops::Range<usize>, cx: &mut Context<Self>) {
        let len = self.content.len();
        self.selected_range = range.start.min(len)..range.end.min(len);
        self.selection_reversed = false;
        cx.notify();
    }

    pub fn set_placeholder(&mut self, placeholder: impl Into<SharedString>, cx: &mut Context<Self>) {
        let placeholder = placeholder.into();
        if placeholder != self.placeholder {
            self.placeholder = placeholder;
            cx.notify();
        }
    }

    pub fn set_text(&mut self, text: impl Into<SharedString>, select_all: bool, cx: &mut Context<Self>) {
        self.content = text.into();
        let len = self.content.len();
        self.selected_range = if select_all { 0..len } else { len..len };
        self.selection_reversed = false;
        self.marked_range = None;
        cx.notify();
    }

    fn submit(&mut self, _: &Submit, _: &mut Window, cx: &mut Context<Self>) {
        cx.emit(InputEvent::Submit);
    }

    fn cancel(&mut self, _: &Cancel, _: &mut Window, cx: &mut Context<Self>) {
        cx.emit(InputEvent::Cancel);
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx)
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx)
        }
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
        self.select_to(self.content.len(), window, cx)
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), window, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            if self.cursor_offset() == prev {
                window.play_system_bell();
                return;
            }
            self.select_to(prev, window, cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            if self.cursor_offset() == next {
                window.play_system_bell();
                return;
            }
            self.select_to(next, window, cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.is_selecting = true;
        window.request_virtual_keyboard();

        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), window, cx)
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text.replace("\n", " "), window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }
    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx)
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        self.selection_reversed = false;
        self.wake_caret();
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify()
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }

        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        // One line: only x counts (also past the edges, where dragging scrolls the hidden text in).
        if !self.wrap {
            return line.closest_index_for_x((position.x - bounds.left() + self.scroll_x).max(Pixels::ZERO));
        }
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        let row = (((position.y - bounds.top()) / self.line_h).floor().max(0.) as usize).min(self.line_starts.len() - 1);
        let start = self.line_starts[row];
        let end = self.line_starts.get(row + 1).copied().unwrap_or(self.content.len());
        let x = position.x - bounds.left() - self.line_offsets[row] + line.x_for_index(start);
        let ix = line.closest_index_for_x(x).clamp(start, end);
        // The end of a wrapped line is the start of the next one: keep the caret on this row.
        if ix == end && row + 1 < self.line_starts.len() { self.previous_boundary(end).max(start) } else { ix }
    }

    /// Top-left of the caret position `index` inside the element (wrap-aware).
    fn caret_point(&self, line: &ShapedLine, index: usize) -> Point<Pixels> {
        if !self.wrap {
            return point(line.x_for_index(index) - self.scroll_x, Pixels::ZERO);
        }
        let row = self.line_starts.iter().rposition(|s| *s <= index).unwrap_or(0);
        let start = self.line_starts[row];
        point(self.line_offsets[row] + line.x_for_index(index) - line.x_for_index(start), self.line_h * row as f32)
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset
        } else {
            self.selected_range.end = offset
        };
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        self.wake_caret();
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify()
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;

        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }

        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;

        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }

        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());

        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        self.selected_range = range.start + new_text.len()..range.start + new_text.len();
        self.selection_reversed = false;
        self.marked_range.take();
        self.wake_caret();
        window.notify_text_input_changed(&self.focus_handle);
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());

        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        if !new_text.is_empty() {
            self.marked_range = Some(range.start..range.start + new_text.len());
        } else {
            self.marked_range = None;
        }
        let insertion_start_utf16 = self.offset_to_utf16(range.start);
        let inserted_length_utf16 = new_text.encode_utf16().count();
        self.selected_range = new_selected_range_utf16
            .map(|selected| {
                self.range_from_utf16(
                    &(insertion_start_utf16 + selected.start.min(inserted_length_utf16)
                        ..insertion_start_utf16 + selected.end.min(inserted_length_utf16)),
                )
            })
            .unwrap_or_else(|| range.start + new_text.len()..range.start + new_text.len());
        self.selection_reversed = false;

        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        let a = self.caret_point(last_layout, range.start);
        let b = self.caret_point(last_layout, range.end);
        let h = if self.wrap { self.line_h } else { bounds.size.height };
        Some(Bounds::from_corners(
            point(bounds.left() + a.x, bounds.top() + a.y),
            point(bounds.left() + b.x.max(a.x), bounds.top() + a.y + h),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, cx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        point: gpui::Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;

        if last_layout.text != self.content {
            return None;
        }
        let utf8_index = self.index_for_mouse_position(point);
        Some(self.offset_to_utf16(utf8_index))
    }
}

struct TextElement {
    input: Entity<TextInput>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selections: Vec<PaintQuad>,
}

/// Where each line starts when `line` is wrapped to `width`: breaks after spaces and hyphens
/// (like a Win32 multi-line EDIT), otherwise inside the word.
fn wrap_starts(line: &ShapedLine, text: &str, width: Pixels) -> Vec<usize> {
    let mut starts = vec![0];
    let mut start = 0usize;
    let mut last_break: Option<usize> = None;
    let mut prev = 0usize;
    for (ix, g) in text.grapheme_indices(true) {
        let end = ix + g.len();
        if end > start && line.x_for_index(end) - line.x_for_index(start) > width && prev > start {
            let at = last_break.filter(|b| *b > start).unwrap_or(prev);
            starts.push(at);
            start = at;
            last_break = None;
        }
        if g == " " || g == "-" {
            last_break = Some(end);
        }
        prev = end;
    }
    starts
}

fn shape(input: &TextInput, style: &gpui::TextStyle, window: &mut Window) -> (ShapedLine, Hsla) {
    let (display_text, text_color) = if input.content.is_empty() {
        (input.placeholder.clone(), input.placeholder_color)
    } else {
        (input.content.clone(), style.color)
    };
    let run = TextRun {
        len: display_text.len(),
        font: style.font(),
        color: text_color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let runs = if let Some(marked_range) = input.marked_range.as_ref().filter(|_| !input.content.is_empty()) {
        vec![
            TextRun { len: marked_range.start, ..run.clone() },
            TextRun {
                len: marked_range.end - marked_range.start,
                underline: Some(UnderlineStyle { color: Some(run.color), thickness: px(1.0), wavy: false }),
                ..run.clone()
            },
            TextRun { len: display_text.len() - marked_range.end, ..run },
        ]
        .into_iter()
        .filter(|run| run.len > 0)
        .collect()
    } else {
        vec![run]
    };
    let font_size = style.font_size.to_pixels(window.rem_size());
    (window.text_system().shape_line(display_text, font_size, &runs, None), style.color)
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        let line_height = window.line_height();
        if !self.input.read(cx).wrap {
            style.size.height = line_height.into();
            return (window.request_layout(style, [], cx), ());
        }
        let input = self.input.clone();
        let text_style = window.text_style();
        let id = window.request_measured_layout(style, move |known, available, window, cx| {
            let width = known.width.unwrap_or(match available.width {
                gpui::AvailableSpace::Definite(w) => w,
                _ => px(10000.),
            });
            let (line, _) = shape(input.read(cx), &text_style, window);
            let rows = wrap_starts(&line, &line.text, width).len();
            size(width, line_height * rows as f32)
        });
        (id, ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let line_h = window.line_height();
        let input = self.input.read(cx);
        let text_style = window.text_style();
        let (line, caret_color) = shape(input, &text_style, window);
        let wrap = input.wrap;
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let text_len = line.text.len();

        // Line layout: centered wrapped rows, or one row scrolled so the caret stays visible.
        let (starts, offsets, scroll) = if wrap {
            let starts = wrap_starts(&line, &line.text, bounds.size.width);
            let offsets = (0..starts.len())
                .map(|i| {
                    let end = starts.get(i + 1).copied().unwrap_or(text_len);
                    let w = line.x_for_index(end) - line.x_for_index(starts[i]);
                    ((bounds.size.width - w) / 2.).max(Pixels::ZERO).floor()
                })
                .collect::<Vec<_>>();
            (starts, offsets, Pixels::ZERO)
        } else {
            let avail = bounds.size.width - px(1.);
            let caret_x = line.x_for_index(cursor);
            let mut scroll = input.scroll_x;
            if caret_x - scroll > avail {
                scroll = caret_x - avail;
            }
            if caret_x < scroll {
                scroll = caret_x;
            }
            let scroll = scroll.min((line.width() - avail).max(Pixels::ZERO)).max(Pixels::ZERO);
            (vec![0], vec![Pixels::ZERO], scroll)
        };
        self.input.update(cx, |input, _| {
            input.line_starts = starts.clone();
            input.line_offsets = offsets.clone();
            input.line_h = line_h;
            input.scroll_x = scroll;
        });
        let input = self.input.read(cx);
        let row_h = if wrap { line_h } else { bounds.size.height };

        let (selections, cursor) = if selected_range.is_empty() {
            let p = input.caret_point(&line, cursor);
            (
                Vec::new(),
                Some(fill(Bounds::new(point(bounds.left() + p.x, bounds.top() + p.y), size(px(1.), row_h)), caret_color)),
            )
        } else {
            let mut quads = Vec::new();
            for (i, start) in starts.iter().enumerate() {
                let end = starts.get(i + 1).copied().unwrap_or(text_len);
                let (a, b) = (selected_range.start.max(*start), selected_range.end.min(end));
                if a >= b {
                    continue;
                }
                let base = offsets[i] - line.x_for_index(*start) - scroll;
                quads.push(fill(
                    Bounds::from_corners(
                        point(bounds.left() + base + line.x_for_index(a), bounds.top() + line_h * i as f32 * wrap as u8 as f32),
                        point(bounds.left() + base + line.x_for_index(b), bounds.top() + line_h * i as f32 * wrap as u8 as f32 + row_h),
                    ),
                    input.selection_color,
                ));
            }
            (quads, None)
        };
        PrepaintState { line: Some(line), cursor, selections }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        for selection in prepaint.selections.drain(..) {
            window.paint_quad(selection)
        }
        let line = prepaint.line.take().unwrap();
        let (wrap, starts, offsets, scroll) = {
            let input = self.input.read(cx);
            (input.wrap, input.line_starts.clone(), input.line_offsets.clone(), input.scroll_x)
        };
        let line_h = window.line_height();
        if wrap && starts.len() > 1 {
            let mut pieces = line.cursor();
            for (i, _) in starts.iter().enumerate() {
                let end = starts.get(i + 1).copied().unwrap_or(line.text.len());
                let piece = pieces.take_until(end);
                let origin = point(bounds.left() + offsets[i], bounds.top() + line_h * i as f32);
                piece.paint(origin, line_h, gpui::TextAlign::Left, None, window, cx).ok();
            }
        } else {
            let origin = point(bounds.left() + offsets[0] - scroll, bounds.top());
            line.paint(origin, window.line_height(), gpui::TextAlign::Left, None, window, cx).ok();
        }

        if focus_handle.is_focused(window) && self.input.read(cx).caret_on {
            if let Some(cursor) = prepaint.cursor.take() {
                window.paint_quad(cursor);
            }
        }

        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(line);
            input.last_bounds = Some(bounds);
        });
        // A drag selection keeps following the pointer outside the box (like a Win32 edit control);
        // the element's own move listener only fires while the pointer is over it.
        let input = self.input.clone();
        window.on_mouse_event(move |e: &MouseMoveEvent, phase, window, cx| {
            if phase != gpui::DispatchPhase::Bubble || !input.read(cx).is_selecting {
                return;
            }
            input.update(cx, |input, cx| {
                if e.dragging() {
                    input.select_to(input.index_for_mouse_position(e.position), window, cx);
                } else {
                    input.is_selecting = false;
                }
            });
        });
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.ensure_blink(window, cx);
        div()
            .flex()
            .flex_1()
            .min_w_0()
            .key_context("TextInput")
            .track_focus(&self.focus_handle(cx))
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::submit))
            .on_action(cx.listener(Self::cancel))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .child(div().w_full().overflow_hidden().child(TextElement { input: cx.entity() }))
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}
