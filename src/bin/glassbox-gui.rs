#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anyhow::{Context, Result};
use glassbox::ui::start_ui_server_desktop;
use std::path::PathBuf;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon, ResizeDirection, Theme, WindowBuilder};
use wry::{DragDropEvent, WebContext, WebView, WebViewBuilder};

enum UserEvent {
    FileDropped(String),
    Ipc(String),
}

/// Resolve the Glassbox workspace root: checks `GLASSBOX_HOME`, repo/workspace cwd,
/// up to 5 parent directories of the executable, and otherwise falls back to the
/// platform per-user data directory (`%LOCALAPPDATA%\Glassbox`, etc.).
fn resolve_data_root() -> PathBuf {
    glassbox::resolve_workspace_root(None, true)
}

fn resolve_webview_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("Glassbox").join("WebView2");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".cache")
            .join("glassbox")
            .join("webview");
    }
    std::env::temp_dir().join("glassbox-webview")
}

/// Native Windows 11 polish + genuine `HTMAXBUTTON` Snap Layouts bridge:
/// - Rounded corners (DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND) & dark border (#27272a)
/// - Ensures `WS_MAXIMIZEBOX` is set so Windows 11 enables Snap Layouts on undecorated windows
/// - Excludes ONLY the DPI-scaled 46x38px Maximize button rectangle from Wry's `WRY_WEBVIEW`
///   child container via `SetWindowRgn`, exposing the top-level host HWND directly to Windows 11
///   DWM hit-testing. The parent subclass returns `HTMAXBUTTON` directly, lets `WM_NCMOUSEMOVE`
///   fall through to `DefSubclassProc` so Snap Layouts triggers natively, and paints the matching
///   obsidian/zinc Maximize/Restore glyph via GDI.
#[cfg(target_os = "windows")]
struct SnapLayoutHost {
    parent_hwnd: isize,
    wry_hwnd: isize,
}

#[cfg(target_os = "windows")]
const WM_GLASSBOX_SYNC_SNAP: u32 = 0x8001; // WM_APP + 1

#[cfg(target_os = "windows")]
impl SnapLayoutHost {
    fn sync(&self, maximized: bool, focused: bool) {
        #[repr(C)]
        struct Rect {
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetClientRect(hwnd: isize, lp_rect: *mut Rect) -> i32;
            fn GetDpiForWindow(hwnd: isize) -> u32;
            fn SetWindowRgn(hwnd: isize, hrgn: isize, redraw: i32) -> i32;
            fn InvalidateRect(hwnd: isize, lp_rect: *const Rect, erase: i32) -> i32;
            fn SendMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
        }
        #[link(name = "gdi32")]
        extern "system" {
            fn CreateRectRgn(x1: i32, y1: i32, x2: i32, y2: i32) -> isize;
            fn CombineRgn(dst: isize, src1: isize, src2: isize, mode: i32) -> i32;
            fn DeleteObject(obj: isize) -> i32;
        }
        const RGN_DIFF: i32 = 4;

        let flags = (maximized as usize) | ((focused as usize) << 1);
        unsafe {
            let _ = SendMessageW(self.parent_hwnd, WM_GLASSBOX_SYNC_SNAP, flags, 0);
            if self.wry_hwnd != 0 {
                let mut rc = Rect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                if GetClientRect(self.parent_hwnd, &mut rc) != 0 && rc.right > 0 && rc.bottom > 0 {
                    let scale = GetDpiForWindow(self.parent_hwnd).max(96) as f32 / 96.0;
                    let btn_w = (46.0 * scale).round() as i32;
                    let bar_h = (38.0 * scale).round() as i32;
                    let hole_left = (rc.right - btn_w * 2).max(0);
                    let hole_right = (rc.right - btn_w).max(hole_left);

                    let full = CreateRectRgn(0, 0, rc.right, rc.bottom);
                    let hole = CreateRectRgn(hole_left, 0, hole_right, bar_h);
                    if full != 0 && hole != 0 {
                        let _ = CombineRgn(full, full, hole, RGN_DIFF);
                        let _ = DeleteObject(hole);
                        if SetWindowRgn(self.wry_hwnd, full, 1) == 0 {
                            let _ = DeleteObject(full);
                        }
                    } else {
                        if full != 0 {
                            let _ = DeleteObject(full);
                        }
                        if hole != 0 {
                            let _ = DeleteObject(hole);
                        }
                    }
                    let btn_rc = Rect {
                        left: hole_left,
                        top: 0,
                        right: hole_right,
                        bottom: bar_h,
                    };
                    let _ = InvalidateRect(self.parent_hwnd, &btn_rc, 0);
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_frameless_polish(window: &tao::window::Window) {
    use tao::platform::windows::WindowExtWindows;

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const core::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, n_index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
    }

    const GWL_STYLE: i32 = -16;
    const WS_MAXIMIZEBOX: isize = 0x0001_0000;

    let hwnd = window.hwnd();
    let dark: i32 = 1;
    let round: i32 = 2;
    let border_color: u32 = 0x002a_2727;

    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        if (style & WS_MAXIMIZEBOX) == 0 {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, style | WS_MAXIMIZEBOX);
        }
        let _ = DwmSetWindowAttribute(
            hwnd,
            20,
            &dark as *const i32 as *const core::ffi::c_void,
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            33,
            &round as *const i32 as *const core::ffi::c_void,
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            34,
            &border_color as *const u32 as *const core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
        );
    }
}

#[cfg(target_os = "windows")]
fn install_snap_layout_bridge(
    window: &tao::window::Window,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
) -> SnapLayoutHost {
    use tao::platform::windows::WindowExtWindows;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct TrackMouseEventStruct {
        cb_size: u32,
        dw_flags: u32,
        hwnd_track: isize,
        dw_hover_time: u32,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct PaintStruct {
        hdc: isize,
        fErase: i32,
        rcPaint: Rect,
        fRestore: i32,
        fIncUpdate: i32,
        rgbReserved: [u8; 32],
    }

    struct SnapState {
        proxy: tao::event_loop::EventLoopProxy<UserEvent>,
        hovered: bool,
        pressed: bool,
        maximized: bool,
        focused: bool,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetClientRect(hwnd: isize, lp_rect: *mut Rect) -> i32;
        fn ScreenToClient(hwnd: isize, lp_point: *mut Point) -> i32;
        fn GetDpiForWindow(hwnd: isize) -> u32;
        fn TrackMouseEvent(lp_event_track: *mut TrackMouseEventStruct) -> i32;
        fn InvalidateRect(hwnd: isize, lp_rect: *const Rect, erase: i32) -> i32;
        fn BeginPaint(hwnd: isize, lp_paint: *mut PaintStruct) -> isize;
        fn EndPaint(hwnd: isize, lp_paint: *const PaintStruct) -> i32;
        fn FillRect(hdc: isize, lprc: *const Rect, hbr: isize) -> i32;
        fn FindWindowExW(
            hwnd_parent: isize,
            hwnd_child_after: isize,
            lpsz_class: *const u16,
            lpsz_window: *const u16,
        ) -> isize;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: u32) -> isize;
        fn CreatePen(style: i32, width: i32, color: u32) -> isize;
        fn SelectObject(hdc: isize, obj: isize) -> isize;
        fn DeleteObject(obj: isize) -> i32;
        fn GetStockObject(i: i32) -> isize;
        fn Rectangle(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
        fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut Point) -> i32;
        fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    }

    #[link(name = "comctl32")]
    extern "system" {
        fn SetWindowSubclass(
            hwnd: isize,
            pfn_subclass: unsafe extern "system" fn(
                isize,
                u32,
                usize,
                isize,
                usize,
                usize,
            ) -> isize,
            u_id_subclass: usize,
            dw_ref_data: usize,
        ) -> i32;
        fn RemoveWindowSubclass(
            hwnd: isize,
            pfn_subclass: unsafe extern "system" fn(
                isize,
                u32,
                usize,
                isize,
                usize,
                usize,
            ) -> isize,
            u_id_subclass: usize,
        ) -> i32;
        fn DefSubclassProc(hwnd: isize, u_msg: u32, w_param: usize, l_param: isize) -> isize;
    }

    unsafe fn max_button_rect(parent_hwnd: isize) -> Option<(Rect, f32)> {
        let mut rc = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if GetClientRect(parent_hwnd, &mut rc) == 0 || rc.right <= 0 {
            return None;
        }
        let scale = GetDpiForWindow(parent_hwnd).max(96) as f32 / 96.0;
        let btn_w = (46.0 * scale).round() as i32;
        let bar_h = (38.0 * scale).round() as i32;
        let left = (rc.right - btn_w * 2).max(0);
        let right = (rc.right - btn_w).max(left);
        Some((
            Rect {
                left,
                top: 0,
                right,
                bottom: bar_h,
            },
            scale,
        ))
    }

    unsafe fn paint_max_button(hwnd: isize, state: &SnapState) {
        let mut ps: PaintStruct = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        if let Some((rc, scale)) = max_button_rect(hwnd) {
            // Match #111114 titlebar surface, rgba(255,255,255,0.06) hover, 0.04 pressed.
            let bg_color: u32 = if state.pressed {
                0x001d_1a1a
            } else if state.hovered {
                0x0024_2020
            } else {
                0x0014_1111
            };
            let bg_brush = CreateSolidBrush(bg_color);
            if bg_brush != 0 {
                let _ = FillRect(hdc, &rc, bg_brush);
                let _ = DeleteObject(bg_brush);
            }

            // Seamless 1px bottom titlebar border (#242429).
            let border_h = scale.round().max(1.0) as i32;
            let border_rc = Rect {
                left: rc.left,
                top: (rc.bottom - border_h).max(rc.top),
                right: rc.right,
                bottom: rc.bottom,
            };
            let border_brush = CreateSolidBrush(0x0029_2424);
            if border_brush != 0 {
                let _ = FillRect(hdc, &border_rc, border_brush);
                let _ = DeleteObject(border_brush);
            }

            // Crisp DPI-scaled Maximize or Restore glyph matching CSS caption buttons.
            let fg_color: u32 = if state.hovered {
                0x00f5_f4f4 // #f4f4f5
            } else if !state.focused {
                0x007a_7171 // #71717a
            } else {
                0x00aa_a1a1 // #a1a1aa
            };
            const PS_SOLID: i32 = 0;
            const NULL_BRUSH: i32 = 5;
            let pen_w = scale.round().max(1.0) as i32;
            let pen = CreatePen(PS_SOLID, pen_w, fg_color);
            if pen != 0 {
                let old_pen = SelectObject(hdc, pen);
                let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                let cx = (rc.left + rc.right) / 2;
                let cy = (rc.top + rc.bottom) / 2;
                if state.maximized {
                    let s = (8.0 * scale).round() as i32;
                    let off = (2.0 * scale).round().max(2.0) as i32;
                    let x0 = cx - s / 2 - off / 2;
                    let y0 = cy - s / 2 + off / 2;
                    let _ = Rectangle(hdc, x0, y0, x0 + s, y0 + s);
                    // Back square top-right L-frame
                    let bx0 = x0 + off;
                    let by0 = y0 - off;
                    let bx1 = x0 + s + off - 1;
                    let by1 = y0 + s - off - 1;
                    let _ = MoveToEx(hdc, bx0, y0, std::ptr::null_mut());
                    let _ = LineTo(hdc, bx0, by0);
                    let _ = LineTo(hdc, bx1, by0);
                    let _ = LineTo(hdc, bx1, by1);
                    let _ = LineTo(hdc, x0 + s - 1, by1);
                } else {
                    let s = (9.0 * scale).round() as i32;
                    let x0 = cx - s / 2;
                    let y0 = cy - s / 2;
                    let _ = Rectangle(hdc, x0, y0, x0 + s, y0 + s);
                }
                let _ = SelectObject(hdc, old_brush);
                let _ = SelectObject(hdc, old_pen);
                let _ = DeleteObject(pen);
            }
        }
        let _ = EndPaint(hwnd, &ps);
    }

    unsafe extern "system" fn parent_snap_subclass(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
        id: usize,
        ref_data: usize,
    ) -> isize {
        const WM_PAINT: u32 = 0x000F;
        const WM_ERASEBKGND: u32 = 0x0014;
        const WM_NCDESTROY: u32 = 0x0082;
        const WM_NCHITTEST: u32 = 0x0084;
        const WM_NCMOUSEMOVE: u32 = 0x00A0;
        const WM_NCLBUTTONDOWN: u32 = 0x00A1;
        const WM_NCLBUTTONUP: u32 = 0x00A2;
        const WM_NCMOUSELEAVE: u32 = 0x02A2;
        const HTMAXBUTTON: isize = 9;
        const TME_LEAVE: u32 = 0x0000_0002;
        const TME_NONCLIENT: u32 = 0x0000_0010;

        let state_ptr = ref_data as *mut SnapState;

        match msg {
            WM_GLASSBOX_SYNC_SNAP => {
                if !state_ptr.is_null() {
                    let st = &mut *state_ptr;
                    st.maximized = (w_param & 1) != 0;
                    st.focused = (w_param & 2) != 0;
                    if let Some((rc, _)) = max_button_rect(hwnd) {
                        let _ = InvalidateRect(hwnd, &rc, 0);
                    }
                }
                return 0;
            }
            WM_NCHITTEST => {
                if let Some((rc, _)) = max_button_rect(hwnd) {
                    let mut pt = Point {
                        x: (l_param & 0xffff) as i16 as i32,
                        y: ((l_param >> 16) & 0xffff) as i16 as i32,
                    };
                    if ScreenToClient(hwnd, &mut pt) != 0
                        && pt.x >= rc.left
                        && pt.x < rc.right
                        && pt.y >= rc.top
                        && pt.y < rc.bottom
                    {
                        return HTMAXBUTTON;
                    }
                }
            }
            WM_NCMOUSEMOVE => {
                if w_param == HTMAXBUTTON as usize && !state_ptr.is_null() {
                    let st = &mut *state_ptr;
                    if !st.hovered {
                        st.hovered = true;
                        let mut tme = TrackMouseEventStruct {
                            cb_size: std::mem::size_of::<TrackMouseEventStruct>() as u32,
                            dw_flags: TME_NONCLIENT | TME_LEAVE,
                            hwnd_track: hwnd,
                            dw_hover_time: 0,
                        };
                        let _ = TrackMouseEvent(&mut tme);
                        if let Some((rc, _)) = max_button_rect(hwnd) {
                            let _ = InvalidateRect(hwnd, &rc, 0);
                        }
                    }
                }
                // Fall through to DefSubclassProc so Windows 11 Snap Layouts hover triggers natively.
            }
            WM_NCMOUSELEAVE => {
                if !state_ptr.is_null() {
                    let st = &mut *state_ptr;
                    if st.hovered || st.pressed {
                        st.hovered = false;
                        st.pressed = false;
                        if let Some((rc, _)) = max_button_rect(hwnd) {
                            let _ = InvalidateRect(hwnd, &rc, 0);
                        }
                    }
                }
            }
            WM_NCLBUTTONDOWN => {
                if w_param == HTMAXBUTTON as usize {
                    if !state_ptr.is_null() {
                        let st = &mut *state_ptr;
                        st.pressed = true;
                        if let Some((rc, _)) = max_button_rect(hwnd) {
                            let _ = InvalidateRect(hwnd, &rc, 0);
                        }
                    }
                    return 0;
                }
            }
            WM_NCLBUTTONUP => {
                if w_param == HTMAXBUTTON as usize && !state_ptr.is_null() {
                    let st = &mut *state_ptr;
                    let was_pressed = st.pressed;
                    st.pressed = false;
                    st.hovered = false;
                    if let Some((rc, _)) = max_button_rect(hwnd) {
                        let _ = InvalidateRect(hwnd, &rc, 0);
                    }
                    if was_pressed {
                        let _ = st
                            .proxy
                            .send_event(UserEvent::Ipc("toggle_maximize".to_string()));
                    }
                    return 0;
                }
            }
            WM_ERASEBKGND => return 1,
            WM_PAINT => {
                if !state_ptr.is_null() {
                    paint_max_button(hwnd, &*state_ptr);
                    return 0;
                }
            }
            WM_NCDESTROY => {
                let _ = RemoveWindowSubclass(hwnd, parent_snap_subclass, id);
                if !state_ptr.is_null() {
                    drop(Box::from_raw(state_ptr));
                }
            }
            _ => {}
        }
        DefSubclassProc(hwnd, msg, w_param, l_param)
    }

    let parent_hwnd = window.hwnd();
    let wry_cls: Vec<u16> = "WRY_WEBVIEW\0".encode_utf16().collect();
    let wry_hwnd = unsafe { FindWindowExW(parent_hwnd, 0, wry_cls.as_ptr(), std::ptr::null()) };

    unsafe {
        let state = Box::into_raw(Box::new(SnapState {
            proxy,
            hovered: false,
            pressed: false,
            maximized: window.is_maximized(),
            focused: true,
        }));
        if SetWindowSubclass(parent_hwnd, parent_snap_subclass, 1, state as usize) == 0 {
            drop(Box::from_raw(state));
        }
    }

    let host = SnapLayoutHost {
        parent_hwnd,
        wry_hwnd,
    };
    host.sync(window.is_maximized(), true);
    host
}

#[cfg(not(target_os = "windows"))]
struct SnapLayoutHost;

#[cfg(not(target_os = "windows"))]
impl SnapLayoutHost {
    fn sync(&self, _maximized: bool, _focused: bool) {}
}

#[cfg(not(target_os = "windows"))]
fn apply_windows_frameless_polish(_window: &tao::window::Window) {}

#[cfg(not(target_os = "windows"))]
fn install_snap_layout_bridge(
    _window: &tao::window::Window,
    _proxy: tao::event_loop::EventLoopProxy<UserEvent>,
) -> SnapLayoutHost {
    SnapLayoutHost
}

/// Displays the native Windows system menu (Restore/Move/Size/Minimize/Maximize/Close)
/// at the physical cursor position (titlebar right-click) or under the top-left titlebar (Alt+Space).
#[cfg(target_os = "windows")]
fn show_windows_system_menu(window: &tao::window::Window, at_cursor: bool) {
    use tao::platform::windows::WindowExtWindows;

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMenu(hwnd: isize, revert: i32) -> isize;
        fn EnableMenuItem(hmenu: isize, id: u32, enable: u32) -> i32;
        fn GetCursorPos(lp_point: *mut Point) -> i32;
        fn ClientToScreen(hwnd: isize, lp_point: *mut Point) -> i32;
        fn GetDpiForWindow(hwnd: isize) -> u32;
        fn TrackPopupMenu(
            hmenu: isize,
            flags: u32,
            x: i32,
            y: i32,
            reserved: i32,
            hwnd: isize,
            prc_rect: *const core::ffi::c_void,
        ) -> i32;
        fn PostMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    }

    const MF_BYCOMMAND: u32 = 0x0000;
    const MF_ENABLED: u32 = 0x0000;
    const MF_GRAYED: u32 = 0x0001;
    const SC_SIZE: u32 = 0xF000;
    const SC_MOVE: u32 = 0xF010;
    const SC_MAXIMIZE: u32 = 0xF030;
    const SC_RESTORE: u32 = 0xF120;
    const TPM_LEFTALIGN: u32 = 0x0000;
    const TPM_TOPALIGN: u32 = 0x0000;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_RETURNCMD: u32 = 0x0100;
    const WM_SYSCOMMAND: u32 = 0x0112;

    let hwnd = window.hwnd();
    let is_max = window.is_maximized();
    unsafe {
        let hmenu = GetSystemMenu(hwnd, 0);
        if hmenu == 0 {
            return;
        }
        let _ = EnableMenuItem(
            hmenu,
            SC_RESTORE,
            MF_BYCOMMAND | if is_max { MF_ENABLED } else { MF_GRAYED },
        );
        let _ = EnableMenuItem(
            hmenu,
            SC_MAXIMIZE,
            MF_BYCOMMAND | if is_max { MF_GRAYED } else { MF_ENABLED },
        );
        let _ = EnableMenuItem(
            hmenu,
            SC_MOVE,
            MF_BYCOMMAND | if is_max { MF_GRAYED } else { MF_ENABLED },
        );
        let _ = EnableMenuItem(
            hmenu,
            SC_SIZE,
            MF_BYCOMMAND | if is_max { MF_GRAYED } else { MF_ENABLED },
        );

        let mut pt = Point { x: 0, y: 0 };
        if at_cursor {
            if GetCursorPos(&mut pt) == 0 {
                return;
            }
        } else {
            let scale = GetDpiForWindow(hwnd).max(96) as f32 / 96.0;
            pt.y = (38.0 * scale).round() as i32;
            let _ = ClientToScreen(hwnd, &mut pt);
        }

        let cmd = TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        if cmd > 0 {
            let _ = PostMessageW(hwnd, WM_SYSCOMMAND, cmd as usize, 0);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn show_windows_system_menu(_window: &tao::window::Window, _at_cursor: bool) {}

/// Native Windows Open File dialog owned by the main Glassbox HWND (modal to window, runs on UI thread).
#[cfg(target_os = "windows")]
fn pick_executable_owned(window: &tao::window::Window) -> Option<String> {
    use tao::platform::windows::WindowExtWindows;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct OpenFileNameW {
        lStructSize: u32,
        hwndOwner: isize,
        hInstance: isize,
        lpstrFilter: *const u16,
        lpstrCustomFilter: *mut u16,
        nMaxCustFilter: u32,
        nFilterIndex: u32,
        lpstrFile: *mut u16,
        nMaxFile: u32,
        lpstrFileTitle: *mut u16,
        nMaxFileTitle: u32,
        lpstrInitialDir: *const u16,
        lpstrTitle: *const u16,
        Flags: u32,
        nFileOffset: u16,
        nFileExtension: u16,
        lpstrDefExt: *const u16,
        lCustData: isize,
        lpfnHook: isize,
        lpTemplateName: *const u16,
        pvReserved: isize,
        dwReserved: u32,
        FlagsEx: u32,
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    }

    let filter: Vec<u16> = "Apps & Scripts (*.exe;*.cmd;*.bat)\0*.exe;*.cmd;*.bat\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Select an app to check with Glassbox\0"
        .encode_utf16()
        .collect();
    let mut file_buf = vec![0u16; 1024];

    let mut ofn = OpenFileNameW {
        lStructSize: std::mem::size_of::<OpenFileNameW>() as u32,
        hwndOwner: window.hwnd(),
        hInstance: 0,
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: std::ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: file_buf.len() as u32,
        lpstrFileTitle: std::ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: std::ptr::null(),
        lpstrTitle: title.as_ptr(),
        Flags: 0x0000_1808,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: std::ptr::null(),
        lCustData: 0,
        lpfnHook: 0,
        lpTemplateName: std::ptr::null(),
        pvReserved: 0,
        dwReserved: 0,
        FlagsEx: 0,
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let path = String::from_utf16_lossy(&file_buf[..end]);
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

#[cfg(not(target_os = "windows"))]
fn pick_executable_owned(_window: &tao::window::Window) -> Option<String> {
    None
}

/// Rasterize the Sculptural Split Glassbox mark (matching `assets/icon.svg` in 0..64 space)
/// into a 64x64 RGBA icon with 3x3 supersampling for crisp Windows taskbar & Alt-Tab display.
fn make_window_icon() -> Option<Icon> {
    const S: usize = 64;
    const SS: usize = 3;

    fn in_tri(px: f32, py: f32, a: (f32, f32), b: (f32, f32), c: (f32, f32)) -> bool {
        let s1 = (px - b.0) * (a.1 - b.1) - (a.0 - b.0) * (py - b.1);
        let s2 = (px - c.0) * (b.1 - c.1) - (b.0 - c.0) * (py - c.1);
        let s3 = (px - a.0) * (c.1 - a.1) - (c.0 - a.0) * (py - a.1);
        let has_neg = s1 < 0.0 || s2 < 0.0 || s3 < 0.0;
        let has_pos = s1 > 0.0 || s2 > 0.0 || s3 > 0.0;
        !(has_neg && has_pos)
    }

    fn in_quad(px: f32, py: f32, a: (f32, f32), b: (f32, f32), c: (f32, f32), d: (f32, f32)) -> bool {
        in_tri(px, py, a, b, c) || in_tri(px, py, a, c, d)
    }

    fn seg_dist(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
        let vx = b.0 - a.0;
        let vy = b.1 - a.1;
        let len2 = vx * vx + vy * vy;
        let t = if len2 > 0.0 {
            (((px - a.0) * vx + (py - a.1) * vy) / len2).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let dx = px - (a.0 + t * vx);
        let dy = py - (a.1 + t * vy);
        (dx * dx + dy * dy).sqrt()
    }

    fn blend(dst: [f32; 3], src: [f32; 3], alpha: f32) -> [f32; 3] {
        let a = alpha.clamp(0.0, 1.0);
        [
            dst[0] * (1.0 - a) + src[0] * a,
            dst[1] * (1.0 - a) + src[1] * a,
            dst[2] * (1.0 - a) + src[2] * a,
        ]
    }

    fn lerp3(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
        let t = t.clamp(0.0, 1.0);
        [
            a[0] + (b[0] - a[0]) * t,
            a[1] + (b[1] - a[1]) * t,
            a[2] + (b[2] - a[2]) * t,
        ]
    }

    let mut rgba = vec![0u8; S * S * 4];
    for y in 0..S {
        for x in 0..S {
            let mut acc = [0.0f32; 4];
            for sy in 0..SS {
                for sx in 0..SS {
                    let px = x as f32 + (sx as f32 + 0.5) / SS as f32;
                    let py = y as f32 + (sy as f32 + 0.5) / SS as f32;

                    // Rounded square tile: x=1..63, y=1..63, rx=15
                    let dx = (px - 32.0).abs() - 16.0;
                    let dy = (py - 32.0).abs() - 16.0;
                    let sdf = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt()
                        + dx.max(dy).min(0.0)
                        - 15.0;
                    if sdf > 0.0 {
                        continue;
                    }

                    // Base obsidian gradient
                    let bg_t = ((px * 0.8 + py) / 115.0).clamp(0.0, 1.0);
                    let mut col = lerp3([28.0, 28.0, 34.0], [9.0, 9.0, 12.0], bg_t);

                    // Subtle tile border rim
                    if sdf > -1.5 {
                        let rim_a = 0.22 - (py / 64.0) * 0.18;
                        col = blend(col, [255.0, 255.0, 255.0], rim_a);
                    }

                    // Ambient sky refraction glow behind right glass half
                    let gx = px - 39.7;
                    let gy = py - 33.3;
                    let gd = (gx * gx + gy * gy).sqrt() / 23.0;
                    if gd < 1.0 {
                        col = blend(col, [56.0, 189.0, 248.0], (1.0 - gd).powi(2) * 0.42);
                    }

                    let in_right_hex = px >= 32.0
                        && in_quad(px, py, (32.0, 9.0), (53.0, 21.0), (53.0, 43.0), (32.0, 55.0));

                    if in_right_hex {
                        let gt = ((px - 32.0) / 21.0 * 0.5 + (py - 9.0) / 46.0 * 0.5).clamp(0.0, 1.0);
                        let gcol = lerp3([56.0, 189.0, 248.0], [2.0, 132.0, 199.0], gt);
                        col = blend(col, gcol, 0.28 - gt * 0.23);

                        // Inner revealed faceted prism core (right half)
                        if in_tri(px, py, (32.0, 20.0), (43.0, 26.3), (32.0, 32.5)) {
                            col = [224.0, 242.0, 254.0];
                        } else if in_quad(
                            px,
                            py,
                            (32.0, 32.5),
                            (43.0, 26.3),
                            (43.0, 38.7),
                            (32.0, 45.0),
                        ) {
                            col = [2.0, 132.0, 199.0];
                        }

                        // Diagonal specular reflection across upper glass half
                        if in_quad(px, py, (32.0, 16.0), (54.0, 4.0), (58.0, 12.0), (32.0, 28.0)) {
                            col = blend(col, [255.0, 255.0, 255.0], 0.16);
                        }

                        // Inner glass top-right rib
                        if seg_dist(px, py, (32.0, 32.0), (53.0, 21.0)) <= 0.85 {
                            col = blend(col, [186.0, 230.0, 253.0], 0.70);
                        }
                    }

                    // Outer glass edge on right half
                    if px >= 32.0 {
                        let edge_d = seg_dist(px, py, (32.0, 9.0), (53.0, 21.0))
                            .min(seg_dist(px, py, (53.0, 21.0), (53.0, 43.0)))
                            .min(seg_dist(px, py, (53.0, 43.0), (32.0, 55.0)));
                        if edge_d <= 1.25 {
                            let et = ((py - 9.0) / 46.0).clamp(0.0, 1.0);
                            let ecol = if et < 0.5 {
                                lerp3([224.0, 242.0, 254.0], [56.0, 189.0, 248.0], et * 2.0)
                            } else {
                                lerp3([56.0, 189.0, 248.0], [14.0, 165.0, 233.0], (et - 0.5) * 2.0)
                            };
                            col = blend(col, ecol, 1.0 - et * 0.40);
                        }
                    }

                    // Left solid machined monolith half
                    if in_tri(px, py, (32.0, 9.0), (32.0, 32.0), (11.0, 21.0)) {
                        let t = ((px - 11.0) / 21.0 * 0.5 + (py - 9.0) / 23.0 * 0.5).clamp(0.0, 1.0);
                        col = lerp3([244.0, 244.0, 245.0], [212.0, 212.0, 216.0], t);
                    } else if in_quad(
                        px,
                        py,
                        (11.0, 21.0),
                        (32.0, 32.0),
                        (32.0, 55.0),
                        (11.0, 43.0),
                    ) {
                        let t = ((py - 21.0) / 34.0).clamp(0.0, 1.0);
                        col = lerp3([161.0, 161.0, 170.0], [82.0, 82.0, 91.0], t);
                    }

                    // Machined bevel highlight on left-to-top crease + crisp center split spine
                    if seg_dist(px, py, (11.0, 21.0), (32.0, 32.0)) <= 0.65 {
                        col = blend(col, [255.0, 255.0, 255.0], 0.65);
                    }
                    if seg_dist(px, py, (32.0, 9.0), (32.0, 55.0)) <= 0.95 {
                        col = [255.0, 255.0, 255.0];
                    }

                    acc[0] += col[0];
                    acc[1] += col[1];
                    acc[2] += col[2];
                    acc[3] += 255.0;
                }
            }
            let n = (SS * SS) as f32;
            let a = (acc[3] / n).round().clamp(0.0, 255.0) as u8;
            let i = (y * S + x) * 4;
            if a > 0 {
                let scale = 255.0 / acc[3].max(1.0);
                rgba[i] = (acc[0] * scale).round().clamp(0.0, 255.0) as u8;
                rgba[i + 1] = (acc[1] * scale).round().clamp(0.0, 255.0) as u8;
                rgba[i + 2] = (acc[2] * scale).round().clamp(0.0, 255.0) as u8;
                rgba[i + 3] = a;
            }
        }
    }
    Icon::from_rgba(rgba, S as u32, S as u32).ok()
}

fn parse_resize_dir(s: &str) -> Option<ResizeDirection> {
    match s {
        "n" => Some(ResizeDirection::North),
        "s" => Some(ResizeDirection::South),
        "e" => Some(ResizeDirection::East),
        "w" => Some(ResizeDirection::West),
        "ne" => Some(ResizeDirection::NorthEast),
        "nw" => Some(ResizeDirection::NorthWest),
        "se" => Some(ResizeDirection::SouthEast),
        "sw" => Some(ResizeDirection::SouthWest),
        _ => None,
    }
}

fn main() -> Result<()> {
    let root = resolve_data_root();
    let webview_dir = resolve_webview_data_dir();
    let _ = std::fs::create_dir_all(&webview_dir);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("Failed to start Tokio runtime")?;

    let mut server = rt.block_on(start_ui_server_desktop(root, 0))?;
    let allowed_origin = server.url.clone();
    let url = format!("{allowed_origin}/?desktop=1");
    let init_script = format!(
        "Object.defineProperty(window,'__GLASSBOX_TOKEN',{{value:{},writable:false,configurable:false}});",
        serde_json::to_string(&server.token)?
    );

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let mut wb = WindowBuilder::new()
        .with_title("Glassbox")
        .with_decorations(false)
        .with_resizable(true)
        .with_focused(true)
        .with_theme(Some(Theme::Dark))
        .with_inner_size(LogicalSize::new(1240.0, 820.0))
        .with_min_inner_size(LogicalSize::new(820.0, 560.0));
    #[cfg(target_os = "windows")]
    {
        use tao::platform::windows::WindowBuilderExtWindows;
        wb = wb.with_undecorated_shadow(true);
    }
    if let Some(icon) = make_window_icon() {
        wb = wb.with_window_icon(Some(icon));
    }
    let window = wb.build(&event_loop).context("Failed to create native window")?;
    apply_windows_frameless_polish(&window);

    let mut web_ctx = WebContext::new(Some(webview_dir));
    let drop_proxy = proxy.clone();
    let ipc_proxy = proxy.clone();
    let nav_prefix = format!("{allowed_origin}/");

    let mut webview: Option<WebView> = Some(
        WebViewBuilder::new_with_web_context(&mut web_ctx)
            .with_initialization_script(&init_script)
            .with_devtools(cfg!(debug_assertions))
            .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
            .with_url(&url)
            .with_background_color((9, 9, 11, 255))
            .with_navigation_handler(move |target_url| {
                target_url == allowed_origin || target_url.starts_with(&nav_prefix)
            })
            .with_ipc_handler(move |req| {
                let _ = ipc_proxy.send_event(UserEvent::Ipc(req.into_body()));
            })
            .with_drag_drop_handler(move |ev| {
                if let DragDropEvent::Drop { paths, .. } = ev {
                    if let Some(first) = paths.first() {
                        let _ = drop_proxy.send_event(UserEvent::FileDropped(
                            first.to_string_lossy().to_string(),
                        ));
                    }
                }
                // Consume drop events so WebView2 never attempts to navigate to dropped files.
                true
            })
            .build(&window)
            .context("Failed to initialize native WebView")?,
    );

    let snap_host = install_snap_layout_bridge(&window, proxy.clone());
    let mut last_maximized = window.is_maximized();
    let mut is_focused = true;
    let mut server_stopped = false;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::FileDropped(path)) => {
                if let (Some(ref wv), Ok(json_path)) = (&webview, serde_json::to_string(&path)) {
                    let script = format!(
                        "window.__glassboxFileDropped && window.__glassboxFileDropped({json_path});"
                    );
                    let _ = wv.evaluate_script(&script);
                }
            }
            Event::UserEvent(UserEvent::Ipc(cmd)) => match cmd.as_str() {
                "drag" => {
                    let _ = window.drag_window();
                }
                "minimize" => {
                    window.set_minimized(true);
                }
                "toggle_maximize" => {
                    let next = !window.is_maximized();
                    window.set_maximized(next);
                    last_maximized = next;
                    snap_host.sync(next, is_focused);
                    if let Some(ref wv) = webview {
                        let _ = wv.evaluate_script(&format!(
                            "window.__glassboxSetMax && window.__glassboxSetMax({next});"
                        ));
                    }
                }
                "sync_state" => {
                    let is_max = window.is_maximized();
                    last_maximized = is_max;
                    snap_host.sync(is_max, is_focused);
                    if let Some(ref wv) = webview {
                        let _ = wv.evaluate_script(&format!(
                            "window.__glassboxSetMax && window.__glassboxSetMax({is_max});"
                        ));
                    }
                }
                "pick_file" => {
                    let picked = pick_executable_owned(&window);
                    if let (Some(ref wv), Ok(json_val)) = (&webview, serde_json::to_string(&picked))
                    {
                        let _ = wv.evaluate_script(&format!(
                            "window.__glassboxFilePicked && window.__glassboxFilePicked({json_val});"
                        ));
                    }
                }
                "system_menu_cursor" => {
                    show_windows_system_menu(&window, true);
                }
                "system_menu_key" => {
                    show_windows_system_menu(&window, false);
                }
                "close" => {
                    window.set_visible(false);
                    webview = None;
                    server.signal_stop();
                    *control_flow = ControlFlow::Exit;
                }
                other => {
                    if let Some(dir_str) = other.strip_prefix("resize:") {
                        if !window.is_maximized() {
                            if let Some(dir) = parse_resize_dir(dir_str) {
                                let _ = window.drag_resize_window(dir);
                            }
                        }
                    }
                }
            },
            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            } => {
                let is_max = window.is_maximized();
                snap_host.sync(is_max, is_focused);
                if is_max != last_maximized {
                    last_maximized = is_max;
                    if let Some(ref wv) = webview {
                        let _ = wv.evaluate_script(&format!(
                            "window.__glassboxSetMax && window.__glassboxSetMax({is_max});"
                        ));
                    }
                }
            }
            Event::WindowEvent {
                event: WindowEvent::ScaleFactorChanged { .. },
                ..
            } => {
                snap_host.sync(window.is_maximized(), is_focused);
            }
            Event::WindowEvent {
                event: WindowEvent::Focused(focused),
                ..
            } => {
                is_focused = focused;
                snap_host.sync(window.is_maximized(), focused);
                if let Some(ref wv) = webview {
                    let _ = wv.evaluate_script(&format!(
                        "window.__glassboxSetFocus && window.__glassboxSetFocus({focused});"
                    ));
                }
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                window.set_visible(false);
                webview = None;
                server.signal_stop();
                *control_flow = ControlFlow::Exit;
            }
            Event::LoopDestroyed => {
                webview = None;
                if !server_stopped {
                    server_stopped = true;
                    // Drain cancelled capture jobs & reap their Job Objects before process exit.
                    rt.block_on(server.stop());
                }
            }
            _ => {}
        }
    });
}
