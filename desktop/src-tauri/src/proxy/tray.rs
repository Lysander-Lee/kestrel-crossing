use crate::proxy::ProxySettingsPatch;
use crate::secrets::LocalSecretStore;
use crate::AppState;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

pub const TRAY_ID: &str = "kestrel-tray";

const ID_SHOW: &str = "tray_show";
const ID_TOGGLE_PROXY: &str = "tray_toggle_proxy";
const ID_MODE_RULE: &str = "tray_mode_rule";
const ID_MODE_GLOBAL: &str = "tray_mode_global";
const ID_MODE_DIRECT: &str = "tray_mode_direct";
const ID_QUIT: &str = "tray_quit";

pub fn build_tray_menu(
    app: &AppHandle,
    running: bool,
    mode: &str,
    active_node: Option<&str>,
) -> tauri::Result<Menu<tauri::Wry>> {
    let status_label = if running {
        match active_node {
            Some(node) if !node.is_empty() => format!("状态：已连接 · {node}"),
            _ => "状态：已连接".to_string(),
        }
    } else {
        "状态：未连接".to_string()
    };

    let status_item = MenuItem::with_id(app, "tray_status", &status_label, false, None::<&str>)?;
    let show_item = MenuItem::with_id(app, ID_SHOW, "显示 Kestrel Crossing", true, None::<&str>)?;
    let toggle_label = if running {
        "关闭内置代理"
    } else {
        "开启内置代理"
    };
    let toggle_item = MenuItem::with_id(app, ID_TOGGLE_PROXY, toggle_label, true, None::<&str>)?;

    let m_rule = CheckMenuItem::with_id(app, ID_MODE_RULE, "规则模式 (Rule)", true, mode == "rule", None::<&str>)?;
    let m_global = CheckMenuItem::with_id(
        app,
        ID_MODE_GLOBAL,
        "全局模式 (Global)",
        true,
        mode == "global",
        None::<&str>,
    )?;
    let m_direct = CheckMenuItem::with_id(
        app,
        ID_MODE_DIRECT,
        "直连模式 (Direct)",
        true,
        mode == "direct",
        None::<&str>,
    )?;
    let mode_sub = Submenu::with_items(app, "代理模式", true, &[&m_rule, &m_global, &m_direct])?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, ID_QUIT, "退出并还原系统代理", true, None::<&str>)?;

    Menu::with_items(
        app,
        &[
            &status_item,
            &sep1,
            &show_item,
            &toggle_item,
            &mode_sub,
            &sep2,
            &quit_item,
        ],
    )
}

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let handle = app.handle();
    let state = handle.state::<AppState>();
    let settings = crate::proxy::ProxyRuntimeManager::load_settings(&state.workspace);
    let menu = build_tray_menu(handle, false, &settings.mode, None)?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("Kestrel Crossing · 未连接")
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .on_menu_event(|app, event| {
            let id = event.id().as_ref().to_string();
            match id.as_str() {
                ID_SHOW => show_main_window(app),
                ID_TOGGLE_PROXY => {
                    let app_clone = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let state = app_clone.state::<AppState>();
                        let running = state.proxy.is_running();
                        let res = if running {
                            state.proxy.stop(&state.workspace).await
                        } else {
                            match LocalSecretStore::open_default() {
                                Ok(store) => state.proxy.start(&state.workspace, &store).await,
                                Err(e) => Err(e),
                            }
                        };
                        match res {
                            Ok(status) => {
                                state.append_log(
                                    "INFO",
                                    "proxy",
                                    if running {
                                        "已通过系统托盘关闭内置代理并还原系统代理"
                                    } else {
                                        "已通过系统托盘启动内置代理"
                                    },
                                );
                                sync_tray_from_status(&app_clone, &status);
                                let _ = app_clone.emit("proxy-state-changed", &status);
                            }
                            Err(e) => {
                                state.append_log("ERROR", "proxy", format!("托盘切换代理失败：{e}"));
                                show_main_window(&app_clone);
                            }
                        }
                    });
                }
                ID_MODE_RULE | ID_MODE_GLOBAL | ID_MODE_DIRECT => {
                    let mode = match id.as_str() {
                        ID_MODE_GLOBAL => "global",
                        ID_MODE_DIRECT => "direct",
                        _ => "rule",
                    }
                    .to_string();
                    let app_clone = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let state = app_clone.state::<AppState>();
                        if let Ok(store) = LocalSecretStore::open_default() {
                            if let Ok(status) = state
                                .proxy
                                .update_settings(
                                    &state.workspace,
                                    &store,
                                    ProxySettingsPatch {
                                        mode: Some(mode.clone()),
                                        ..Default::default()
                                    },
                                )
                                .await
                            {
                                state.append_log("INFO", "proxy", format!("已通过系统托盘切换代理模式为 {mode}"));
                                sync_tray_from_status(&app_clone, &status);
                                let _ = app_clone.emit("proxy-state-changed", &status);
                            }
                        }
                    });
                }
                ID_QUIT => {
                    let state = app.state::<AppState>();
                    let _ = state.proxy.stop_sync();
                    app.exit(0);
                }
                _ => {}
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

pub fn sync_tray_from_status(app: &AppHandle, status: &serde_json::Value) {
    let running = status
        .get("running")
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

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app, running, mode, active_node) {
            let _ = tray.set_menu(Some(menu));
        }
        let tun_tag = if tun_active { " · TUN" } else { "" };
        let tip = if running {
            match active_node {
                Some(n) if !n.is_empty() => {
                    format!("Kestrel Crossing · 已连接（{n} · {mode}{tun_tag}）")
                }
                _ => format!("Kestrel Crossing · 已连接（{mode}{tun_tag}）"),
            }
        } else {
            "Kestrel Crossing · 未连接".to_string()
        };
        let _ = tray.set_tooltip(Some(&tip));
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}
