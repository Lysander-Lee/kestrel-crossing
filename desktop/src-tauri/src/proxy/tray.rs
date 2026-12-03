use crate::AppState;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::image::Image;
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, WebviewUrl, WebviewWindowBuilder};

pub const TRAY_ID: &str = "kestrel-tray";
pub const TRAY_POPOVER_LABEL: &str = "tray-popover";

const POPOVER_WIDTH: f64 = 300.0;
const POPOVER_HEIGHT: f64 = 256.0;
const HIDE_DEBOUNCE_MS: u64 = 180;

static LAST_POPOVER_HIDE_MS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrayVisualState {
    Disconnected,
    SystemProxy,
    Tun,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn mark_popover_hidden() {
    LAST_POPOVER_HIDE_MS.store(now_ms(), Ordering::Relaxed);
}

fn resolve_visual_state(
    running: bool,
    system_proxy_active: bool,
    tun_active: bool,
) -> TrayVisualState {
    if !running {
        TrayVisualState::Disconnected
    } else if tun_active {
        TrayVisualState::Tun
    } else if system_proxy_active {
        TrayVisualState::SystemProxy
    } else {
        TrayVisualState::Disconnected
    }
}

fn format_tray_tooltip(
    running: bool,
    active_node: Option<&str>,
    mode: &str,
    system_proxy_active: bool,
    tun_active: bool,
) -> String {
    if !running {
        return "Kestrel Crossing · 未连接".to_string();
    }
    let mode_label = match mode {
        "global" => "全局",
        "direct" => "直连",
        _ => "规则",
    };
    let takeover_tag = match (system_proxy_active, tun_active) {
        (true, true) => " · 系统代理 + TUN",
        (false, true) => " · TUN",
        (true, false) => " · 系统代理",
        (false, false) => "",
    };
    match active_node {
        Some(n) if !n.is_empty() => {
            format!("Kestrel Crossing · {n} · {mode_label}{takeover_tag}")
        }
        _ => format!("Kestrel Crossing · 已连接 · {mode_label}{takeover_tag}"),
    }
}

fn blend_pixel(rgba: &mut [u8], idx: usize, color: [u8; 4], alpha: f32) {
    let a = (alpha * (color[3] as f32 / 255.0)).clamp(0.0, 1.0);
    if a <= 0.0 {
        return;
    }
    let inv = 1.0 - a;
    rgba[idx] = (color[0] as f32 * a + rgba[idx] as f32 * inv).round() as u8;
    rgba[idx + 1] = (color[1] as f32 * a + rgba[idx + 1] as f32 * inv).round() as u8;
    rgba[idx + 2] = (color[2] as f32 * a + rgba[idx + 2] as f32 * inv).round() as u8;
    let dst_a = rgba[idx + 3] as f32 / 255.0;
    let out_a = (a + dst_a * inv).clamp(0.0, 1.0);
    rgba[idx + 3] = (out_a * 255.0).round() as u8;
}

fn composite_status_badge(rgba: &mut [u8], w: u32, h: u32, visual: TrayVisualState) {
    if visual == TrayVisualState::Disconnected || w == 0 || h == 0 {
        return;
    }

    let min_dim = w.min(h) as f32;
    let cx = w as f32 * 0.77;
    let cy = h as f32 * 0.77;
    let outer_r = (min_dim * 0.24).max(3.5);
    let inner_r = (outer_r - 1.5).max(2.0);
    let ring_color = [22u8, 22, 27, 245];
    let dot_color = match visual {
        TrayVisualState::Tun => [125u8, 122, 255, 255],
        TrayVisualState::SystemProxy => [48u8, 209, 88, 255],
        TrayVisualState::Disconnected => unreachable!(),
    };

    let x_start = ((cx - outer_r - 1.5).floor().max(0.0)) as u32;
    let x_end = ((cx + outer_r + 1.5).ceil().min(w as f32)) as u32;
    let y_start = ((cy - outer_r - 1.5).floor().max(0.0)) as u32;
    let y_end = ((cy + outer_r + 1.5).ceil().min(h as f32)) as u32;

    for y in y_start..y_end {
        for x in x_start..x_end {
            let dx = (x as f32 + 0.5) - cx;
            let dy = (y as f32 + 0.5) - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = ((y * w + x) * 4) as usize;
            if idx + 3 >= rgba.len() {
                continue;
            }
            let outer_cov = (outer_r - dist + 0.5).clamp(0.0, 1.0);
            if outer_cov > 0.0 {
                blend_pixel(rgba, idx, ring_color, outer_cov);
            }
            let inner_cov = (inner_r - dist + 0.5).clamp(0.0, 1.0);
            if inner_cov > 0.0 {
                blend_pixel(rgba, idx, dot_color, inner_cov);
            }
        }
    }
}

fn render_tray_icon(app: &AppHandle, visual: TrayVisualState) -> Option<Image<'static>> {
    let base = app.default_window_icon()?;
    let w = base.width();
    let h = base.height();
    let mut rgba = base.rgba().to_vec();
    composite_status_badge(&mut rgba, w, h, visual);
    Some(Image::new_owned(rgba, w, h))
}

#[allow(clippy::too_many_arguments)]
fn compute_popover_position(
    click_x: i32,
    click_y: i32,
    wa_left: i32,
    wa_top: i32,
    wa_width: i32,
    wa_height: i32,
    win_w: i32,
    win_h: i32,
) -> (i32, i32) {
    let wa_right = wa_left + wa_width;
    let wa_bottom = wa_top + wa_height;
    let max_x = (wa_right - win_w).max(wa_left);
    let x = (click_x - win_w / 2).clamp(wa_left, max_x);

    let mid_y = wa_top + wa_height / 2;
    let max_y = (wa_bottom - win_h).max(wa_top);
    let y = if click_y >= mid_y {
        (click_y - win_h).clamp(wa_top, max_y)
    } else {
        click_y.clamp(wa_top, max_y)
    };
    (x, y)
}

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let handle = app.handle();

    if app.get_webview_window(TRAY_POPOVER_LABEL).is_none() {
        WebviewWindowBuilder::new(
            app,
            TRAY_POPOVER_LABEL,
            WebviewUrl::App("index.html?view=tray".into()),
        )
        .title("Kestrel Crossing Tray")
        .inner_size(POPOVER_WIDTH, POPOVER_HEIGHT)
        .resizable(false)
        .decorations(false)
        .transparent(true)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible(false)
        .shadow(false)
        .build()?;
    }

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Kestrel Crossing · 未连接")
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button,
                button_state: MouseButtonState::Up,
                position,
                ..
            } = event
            {
                let app = tray.app_handle();
                match button {
                    MouseButton::Left => {
                        hide_tray_popover(app);
                        show_main_window(app, None);
                    }
                    MouseButton::Right => {
                        toggle_tray_popover(app, position);
                    }
                    _ => {}
                }
            }
        });

    if let Some(icon) = handle.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

pub fn hide_tray_popover(app: &AppHandle) {
    if let Some(win) = app.get_webview_window(TRAY_POPOVER_LABEL) {
        if win.is_visible().unwrap_or(false) {
            let _ = win.hide();
        }
        mark_popover_hidden();
    }
}

pub fn toggle_tray_popover(app: &AppHandle, click_pos: PhysicalPosition<f64>) {
    let Some(win) = app.get_webview_window(TRAY_POPOVER_LABEL) else {
        return;
    };

    if win.is_visible().unwrap_or(false) {
        let _ = win.hide();
        mark_popover_hidden();
        return;
    }

    if now_ms().saturating_sub(LAST_POPOVER_HIDE_MS.load(Ordering::Relaxed)) < HIDE_DEBOUNCE_MS {
        return;
    }

    let monitor = app
        .available_monitors()
        .ok()
        .and_then(|monitors| {
            monitors.into_iter().find(|m| {
                let pos = m.position();
                let size = m.size();
                let x0 = pos.x as f64;
                let y0 = pos.y as f64;
                let x1 = x0 + size.width as f64;
                let y1 = y0 + size.height as f64;
                click_pos.x >= x0 && click_pos.x <= x1 && click_pos.y >= y0 && click_pos.y <= y1
            })
        })
        .or_else(|| win.current_monitor().ok().flatten())
        .or_else(|| app.primary_monitor().ok().flatten());

    if let Some(mon) = monitor {
        let scale = mon.scale_factor();
        let wa = mon.work_area();

        let (win_w, win_h) = match win.outer_size() {
            Ok(s) if s.width > 0 && s.height > 0 => (s.width as i32, s.height as i32),
            _ => (
                (POPOVER_WIDTH * scale).round() as i32,
                (POPOVER_HEIGHT * scale).round() as i32,
            ),
        };

        let (x, y) = compute_popover_position(
            click_pos.x.round() as i32,
            click_pos.y.round() as i32,
            wa.position.x,
            wa.position.y,
            wa.size.width as i32,
            wa.size.height as i32,
            win_w,
            win_h,
        );

        let _ = win.set_position(PhysicalPosition::new(x, y));
    }

    let _ = win.emit("tray-popover-shown", ());
    let _ = win.show();
    let _ = win.set_focus();
}

pub fn sync_tray_from_status(app: &AppHandle, status: &serde_json::Value) {
    let running = status
        .get("running")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let system_proxy_active = status
        .get("system_proxy_active")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tun_active = status
        .get("tun_active")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mode = status
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("rule");
    let active_node = status.get("active_node").and_then(|v| v.as_str());

    let visual = resolve_visual_state(running, system_proxy_active, tun_active);

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Some(icon) = render_tray_icon(app, visual) {
            let _ = tray.set_icon(Some(icon));
        }
        let tip = format_tray_tooltip(running, active_node, mode, system_proxy_active, tun_active);
        let _ = tray.set_tooltip(Some(&tip));
    }

    let _ = app.emit("proxy-state-changed", status);
}

pub fn show_main_window(app: &AppHandle, view: Option<&str>) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        if let Some(target_view) = view {
            let _ = win.emit("tray-navigate", target_view);
        }
    }
}

pub fn quit_app(app: &AppHandle) {
    hide_tray_popover(app);
    let state = app.state::<AppState>();
    let _ = state.proxy.stop_sync();
    app.exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_visual_state_priority() {
        assert_eq!(resolve_visual_state(false, false, false), TrayVisualState::Disconnected);
        assert_eq!(resolve_visual_state(false, true, true), TrayVisualState::Disconnected);
        assert_eq!(resolve_visual_state(true, false, false), TrayVisualState::Disconnected);
        assert_eq!(resolve_visual_state(true, true, false), TrayVisualState::SystemProxy);
        assert_eq!(resolve_visual_state(true, false, true), TrayVisualState::Tun);
        assert_eq!(resolve_visual_state(true, true, true), TrayVisualState::Tun);
    }

    #[test]
    fn test_format_tray_tooltip_localized_modes() {
        assert_eq!(
            format_tray_tooltip(false, Some("Tokyo-01"), "rule", true, false),
            "Kestrel Crossing · 未连接"
        );
        assert_eq!(
            format_tray_tooltip(true, Some("Tokyo-01"), "rule", true, false),
            "Kestrel Crossing · Tokyo-01 · 规则 · 系统代理"
        );
        assert_eq!(
            format_tray_tooltip(true, Some("us-gcp-01"), "global", false, true),
            "Kestrel Crossing · us-gcp-01 · 全局 · TUN"
        );
        assert_eq!(
            format_tray_tooltip(true, Some("sg-01"), "direct", true, true),
            "Kestrel Crossing · sg-01 · 直连 · 系统代理 + TUN"
        );
        assert_eq!(
            format_tray_tooltip(true, None, "other", false, false),
            "Kestrel Crossing · 已连接 · 规则"
        );
        assert_eq!(
            format_tray_tooltip(true, Some(""), "rule", true, false),
            "Kestrel Crossing · 已连接 · 规则 · 系统代理"
        );
    }

    #[test]
    fn test_composite_status_badge_colors() {
        let w = 32u32;
        let h = 32u32;
        let base = vec![10u8; (w * h * 4) as usize];

        let mut disconnected = base.clone();
        composite_status_badge(&mut disconnected, w, h, TrayVisualState::Disconnected);
        assert_eq!(disconnected, base);

        let cx = (w as f32 * 0.77).floor() as usize;
        let cy = (h as f32 * 0.77).floor() as usize;
        let badge_idx = (cy * w as usize + cx) * 4;

        let mut sys = base.clone();
        composite_status_badge(&mut sys, w, h, TrayVisualState::SystemProxy);
        assert_eq!(&sys[0..4], &[10, 10, 10, 10]);
        assert_eq!(&sys[badge_idx..badge_idx + 4], &[48, 209, 88, 255]);

        let mut tun = base;
        composite_status_badge(&mut tun, w, h, TrayVisualState::Tun);
        assert_eq!(&tun[0..4], &[10, 10, 10, 10]);
        assert_eq!(&tun[badge_idx..badge_idx + 4], &[125, 122, 255, 255]);
    }

    #[test]
    fn test_compute_popover_position_clamping() {
        // Bottom-right taskbar click on 1920x1032 work area (taskbar at bottom)
        let (x, y) = compute_popover_position(1880, 1050, 0, 0, 1920, 1032, 300, 256);
        assert_eq!(x, 1920 - 300);
        assert_eq!(y, 1032 - 256);

        // Top-left taskbar click on secondary monitor starting at x=-1920, y=48
        let (x2, y2) = compute_popover_position(-1900, 20, -1920, 48, 1920, 1032, 300, 256);
        assert_eq!(x2, -1920);
        assert_eq!(y2, 48);
    }
}
