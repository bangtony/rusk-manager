/// CSS `cubic-bezier(x1, y1, x2, y2)` easing.
pub fn css_bezier(x1: f32, y1: f32, x2: f32, y2: f32) -> impl Fn(f32) -> f32 + Clone {
    move |t: f32| {
        if t <= 0.0 {
            return 0.0;
        }
        if t >= 1.0 {
            return 1.0;
        }
        let bx = |s: f32| 3.0 * (1.0 - s) * (1.0 - s) * s * x1 + 3.0 * (1.0 - s) * s * s * x2 + s * s * s;
        let by = |s: f32| 3.0 * (1.0 - s) * (1.0 - s) * s * y1 + 3.0 * (1.0 - s) * s * s * y2 + s * s * s;
        let (mut lo, mut hi) = (0.0f32, 1.0f32);
        for _ in 0..24 {
            let mid = (lo + hi) / 2.0;
            if bx(mid) < t {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        by((lo + hi) / 2.0)
    }
}

/// WinUI "decelerate" curve used by the navigation pane.
pub fn decelerate() -> impl Fn(f32) -> f32 + Clone {
    css_bezier(0.1, 0.9, 0.2, 1.0)
}
