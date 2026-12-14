#![cfg(target_os = "windows")]

mod directx_atlas;
mod directx_devices;
mod directx_renderer;

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::{Context, Result};
use windows::Win32::Foundation::HWND;

use directx_devices::{DirectXDevices, try_to_recover_from_device_lost};
pub use directx_renderer::D3D11Renderer;

/// Text rendering preferences used by the D3D11 glyph shaders.
#[derive(Clone, Copy)]
pub struct FontRenderingParams {
    pub gamma_ratios: [f32; 4],
    pub grayscale_enhanced_contrast: f32,
    pub subpixel_enhanced_contrast: f32,
    pub is_bgr: bool,
}

/// Shared D3D11 devices for windows in one graphics session.
#[derive(Clone)]
pub struct D3D11Session {
    devices: DirectXDevices,
    disable_direct_composition: bool,
    invalidate_devices: Arc<AtomicBool>,
    /// File Rexplorer: while the session starts on WARP, the hardware devices arrive here from
    /// a worker thread; the device monitor then switches every window over.
    hardware: Arc<Mutex<Option<DirectXDevices>>>,
}

/// Set while the device monitor hands over from the start-up WARP device to the hardware one
/// (not a device loss: the platform redraws at once instead of waiting).
static UPGRADING: AtomicBool = AtomicBool::new(false);

/// Whether the recovery being reported is the start-up switch to the hardware device.
pub fn is_hardware_upgrade() -> bool {
    UPGRADING.load(Ordering::Acquire)
}

impl D3D11Session {
    /// Creates the device set shared by the windows of a platform instance.
    pub fn new(disable_direct_composition: bool) -> Result<Self> {
        let hardware = Arc::new(Mutex::new(None));
        // Start on WARP and create the hardware device in parallel, unless turned off
        // (`RUSK_NO_FAST_GPU`) or WARP is unavailable.
        let warp = if std::env::var_os("RUSK_NO_FAST_GPU").is_none() { DirectXDevices::new_warp().ok() } else { None };
        let devices = match warp {
            Some(warp) => {
                let slot = hardware.clone();
                std::thread::Builder::new()
                    .name("gpu-device".into())
                    .spawn(move || match DirectXDevices::new() {
                        Ok(devices) => *slot.lock().unwrap() = Some(devices),
                        Err(error) => log::error!("hardware device unavailable, staying on WARP: {error:#}"),
                    })
                    .context("Starting the GPU device thread")?;
                warp
            }
            None => DirectXDevices::new().context("Creating DirectX devices")?,
        };
        Ok(Self {
            devices,
            disable_direct_composition,
            invalidate_devices: Arc::new(AtomicBool::new(false)),
            hardware,
        })
    }

    /// Whether windows need a DirectComposition presentation target.
    pub fn uses_direct_composition(&self) -> bool {
        !self.disable_direct_composition
    }

    /// Creates the renderer for a window with the platform's font preferences.
    pub fn create_renderer(
        &self,
        hwnd: HWND,
        font_params: FontRenderingParams,
    ) -> Result<D3D11Renderer> {
        D3D11Renderer::new(
            hwnd,
            &self.devices,
            self.disable_direct_composition,
            font_params,
            self.invalidate_devices.clone(),
        )
        .context("Creating DirectX renderer")
    }

    /// Rebuilds one window's resources using the recovered session's devices.
    pub fn recover_renderer(&self, renderer: &mut D3D11Renderer) -> Result<()> {
        renderer.handle_device_lost(&self.devices)
    }

    /// True for snapshots of the same session, including after device replacement.
    pub fn same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.invalidate_devices, &other.invalidate_devices)
    }

    /// Returns a check for the frame thread. On device loss the callback receives
    /// the replacement session snapshot to install before drawing again.
    pub fn device_monitor(
        &self,
        on_recovered: impl Fn(&D3D11Session) + Send + 'static,
    ) -> impl FnMut() -> Result<()> + Send + 'static {
        let mut graphics = self.clone();
        move || {
            // The hardware device is ready: switch from the start-up WARP device, through the
            // same path as a device loss (renderers and atlases rebuilt), without the delay.
            let ready = graphics.hardware.lock().ok().and_then(|mut slot| slot.take());
            if let Some(hardware) = ready {
                graphics.devices = hardware;
                UPGRADING.store(true, Ordering::Release);
                on_recovered(&graphics);
                UPGRADING.store(false, Ordering::Release);
                directx_devices::rex_span("switched to the hardware device", std::time::Instant::now());
                return Ok(());
            }
            let device_lost = unsafe { graphics.devices.device.GetDeviceRemovedReason() };
            if let Err(error) = device_lost {
                log::error!("DirectX device lost detected: {error:?}");
            } else if !graphics.invalidate_devices.swap(false, Ordering::Acquire) {
                return Ok(());
            }

            // Recreating the device too soon after loss can leave windows blank.
            std::thread::sleep(Duration::from_millis(350));
            graphics.devices = try_to_recover_from_device_lost(|| {
                DirectXDevices::new()
                    .context("Failed to recreate new DirectX devices after device lost")
            })?;
            log::info!("DirectX devices successfully recreated.");

            on_recovered(&graphics);
            Ok(())
        }
    }
}
