use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use futures::channel::mpsc::unbounded;
use futures::StreamExt;
use gpui::{App, Global, Image, ImageFormat, RenderImage, SvgRenderer, Window};
use lru::LruCache;
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};

use crate::win32::icons::{get_icon_png, has_custom_folder_icon, IconSize};

const SMALL_CACHE_CAP: usize = 256;
const LARGE_CACHE_CAP: usize = 64;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Small,
    Large,
    Jumbo,
    Thumb(i32),
}

struct IconJob {
    key: String,
    target: String,
    is_dir: bool,
    kind: Kind,
}

pub struct IconStore {
    small: LruCache<String, Option<Arc<RenderImage>>>,
    large: LruCache<String, Option<Arc<RenderImage>>>,
    pending: HashSet<String>,
    evicted: Vec<Arc<RenderImage>>,
    worker_tx: mpsc::Sender<IconJob>,
}

impl Global for IconStore {}

impl IconStore {
    fn init(cx: &mut App) {
        if cx.has_global::<IconStore>() {
            return;
        }
        let (job_tx, job_rx) = mpsc::channel::<IconJob>();
        let (res_tx, mut res_rx) = unbounded::<(String, bool, Option<Arc<RenderImage>>)>();
        let svg_renderer: SvgRenderer = cx.svg_renderer();

        let _ = std::thread::Builder::new()
            .name("icon-loader".into())
            .spawn(move || {
                let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
                while let Ok(job) = job_rx.recv() {
                    let png = match job.kind {
                        Kind::Small => get_icon_png(&job.target, job.is_dir, IconSize::Small, 0),
                        Kind::Large => get_icon_png(&job.target, job.is_dir, IconSize::Large, 0),
                        Kind::Jumbo => get_icon_png(&job.target, job.is_dir, IconSize::Jumbo, 0),
                        Kind::Thumb(px) => get_icon_png(&job.target, job.is_dir, IconSize::Thumb, px),
                    };
                    let image = png.and_then(|bytes| {
                        Image::from_bytes(ImageFormat::Png, bytes)
                            .to_image_data(svg_renderer.clone())
                            .ok()
                    });
                    if res_tx.unbounded_send((job.key, matches!(job.kind, Kind::Small), image)).is_err() {
                        break;
                    }
                }
                if hr.is_ok() {
                    unsafe { CoUninitialize() };
                }
            });

        cx.set_global(IconStore {
            small: LruCache::new(NonZeroUsize::new(SMALL_CACHE_CAP).unwrap()),
            large: LruCache::new(NonZeroUsize::new(LARGE_CACHE_CAP).unwrap()),
            pending: HashSet::new(),
            evicted: Vec::new(),
            worker_tx: job_tx,
        });

        cx.spawn(async move |cx| {
            while let Some(first) = res_rx.next().await {
                let mut batch = vec![first];
                while let Ok(next) = res_rx.try_recv() {
                    batch.push(next);
                }
                let more_pending = cx.update(|cx| {
                    let more = {
                        let store = cx.global_mut::<IconStore>();
                        for (key, is_small, image) in batch {
                            store.pending.remove(&key);
                            let cache = if is_small { &mut store.small } else { &mut store.large };
                            if let Some((_, Some(evicted))) = cache.push(key, image) {
                                store.evicted.push(evicted);
                            }
                        }
                        !store.pending.is_empty()
                    };
                    cx.refresh_windows();
                    more
                });
                if more_pending {
                    cx.background_executor().timer(Duration::from_millis(16)).await;
                }
            }
        })
        .detach();
    }
}

/// Drops evicted `RenderImage` textures from GPUI's D3D11 sprite atlas so VRAM/RAM stays bounded.
pub fn flush_evicted_images(window: &mut Window, cx: &mut App) {
    if !cx.has_global::<IconStore>() {
        return;
    }
    let evicted = {
        let store = cx.global_mut::<IconStore>();
        if store.evicted.is_empty() {
            return;
        }
        std::mem::take(&mut store.evicted)
    };
    for img in evicted {
        let _ = window.drop_image(img);
    }
}

fn cache_key(path: &str, is_dir: bool, kind: Kind) -> (String, String) {
    let tag = match kind {
        Kind::Small => "S",
        Kind::Large => "L",
        Kind::Jumbo => "J",
        Kind::Thumb(px) => return (format!("T{px}|{}", path.to_ascii_lowercase()), path.to_string()),
    };
    if path.starts_with("__") {
        return (format!("{tag}|{path}"), path.to_string());
    }
    let lower = path.to_ascii_lowercase();
    let is_root = path.len() <= 3 && path.as_bytes().get(1) == Some(&b':');
    if is_root {
        return (format!("{tag}|dir:{lower}"), path.to_string());
    }
    if is_dir {
        if has_custom_folder_icon(path) {
            return (format!("{tag}|dir:{lower}"), path.to_string());
        }
        return (format!("{tag}|__folder"), "__folder".to_string());
    }
    let ext = std::path::Path::new(&lower)
        .extension()
        .map(|e| e.to_string_lossy().to_string())
        .unwrap_or_default();
    if matches!(ext.as_str(), "exe" | "lnk" | "ico" | "cur" | "ani" | "scr") {
        (format!("{tag}|{lower}"), path.to_string())
    } else {
        (format!("{tag}|ext:.{ext}"), path.to_string())
    }
}

pub fn shell_image(cx: &mut App, path: &str, is_dir: bool, kind: Kind) -> Option<Arc<RenderImage>> {
    IconStore::init(cx);
    let (key, target) = cache_key(path, is_dir, kind);
    let is_small = matches!(kind, Kind::Small);
    let store = cx.global_mut::<IconStore>();
    let cache = if is_small { &mut store.small } else { &mut store.large };
    if let Some(found) = cache.get(&key) {
        return found.clone();
    }
    if !store.pending.insert(key.clone()) {
        return None;
    }
    let _ = store.worker_tx.send(IconJob { key, target, is_dir, kind });
    None
}

pub fn small_icon(cx: &mut App, path: &str, is_dir: bool) -> Option<Arc<RenderImage>> {
    shell_image(cx, path, is_dir, Kind::Small)
}
