//! What happens on the PC when a clip from the phone lands: clipboard write, optional
//! Ctrl+V into the focused app, and a toast with "Undo" / "Open link".
//!
//! Windows-only; the portable parts (toast XML, link check) live in `toast.rs`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use airclip_core::ContentType;
use anyhow::{bail, Result};

use crate::clipboard::{self, OwnWriteGuard, Snapshot};
use crate::toast;

/// Tray "Paste arriving clips automatically". Loaded from the registry at start.
pub static PASTE_ON_ARRIVAL: AtomicBool = AtomicBool::new(false);

/// What the clipboard held before the last arrival, for the toast's Undo. Tagged with a
/// generation so Undo on an older toast cannot clobber a newer arrival.
static UNDO: Mutex<Option<(u64, Snapshot)>> = Mutex::new(None);
static GENERATION: AtomicU64 = AtomicU64::new(0);

pub fn deliver(content_type: ContentType, body: &[u8], source_name: &str, guard: &OwnWriteGuard) {
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
    *UNDO.lock().unwrap() = clipboard::snapshot().map(|s| (generation, s));

    let text = (!content_type.is_image()).then(|| String::from_utf8_lossy(body).into_owned());
    let written = match &text {
        Some(t) => clipboard::set_text(t, guard),
        None => clipboard::set_image(content_type, body, guard),
    };
    if let Err(e) = written {
        tracing::warn!(error = %e, ?content_type, "failed to set clipboard");
        return;
    }
    tracing::info!(bytes = body.len(), ?content_type, "clipboard updated");

    let pasted = PASTE_ON_ARRIVAL.load(Ordering::Relaxed)
        && match paste_into_focus() {
            Ok(()) => true,
            Err(e) => {
                tracing::debug!(error = %e, "auto-paste skipped");
                false
            }
        };

    let (title, detail) = match &text {
        Some(t) => (format!("📋 from {source_name}"), toast::toast_preview(t)),
        None => (
            format!("🖼 Image from {source_name}"),
            format!(
                "{}, {} KB",
                if content_type == ContentType::Png {
                    "PNG"
                } else {
                    "JPEG"
                },
                body.len().div_ceil(1024)
            ),
        ),
    };
    let title = if pasted {
        format!("{title} (pasted)")
    } else {
        title
    };
    let link = text
        .as_deref()
        .and_then(toast::openable_link)
        .map(str::to_owned);
    let mut actions = Vec::with_capacity(2);
    if link.is_some() {
        actions.push(("Open link", "open"));
    }
    actions.push(("Undo", "undo"));

    let guard = guard.clone();
    let shown = toast::show_with_actions(&title, &detail, &actions, move |arg| match arg {
        "open" => {
            if let Some(url) = &link {
                toast::open_link(url);
            }
        }
        "undo" => undo(generation, &guard),
        _ => {}
    });
    if let Err(e) = shown {
        tracing::debug!(error = %e, "toast failed (AUMID not registered?)");
    }
}

fn undo(generation: u64, guard: &OwnWriteGuard) {
    let mut slot = UNDO.lock().unwrap();
    match slot.take() {
        Some((g, snap)) if g == generation => match clipboard::restore(&snap, guard) {
            Ok(_) => tracing::info!("clipboard restored"),
            Err(e) => tracing::warn!(error = %e, "undo failed"),
        },
        other => {
            *slot = other;
            tracing::debug!("undo from an older toast ignored");
        }
    }
}

/// Press Ctrl+V in whatever window has focus.
///
/// Skipped while the user holds a modifier: injected Ctrl+V on top of a held Shift or
/// Alt becomes a different shortcut. Windows' UIPI already stops it reaching elevated
/// windows, so an admin console never receives phone text this way.
fn paste_into_focus() -> Result<()> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_KEYUP, VIRTUAL_KEY, VK_CONTROL, VK_LWIN, VK_MENU, VK_RWIN, VK_SHIFT,
    };
    use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    // SAFETY: GetAsyncKeyState and GetForegroundWindow have no preconditions.
    unsafe {
        for vk in [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN] {
            if GetAsyncKeyState(i32::from(vk.0)) as u16 & 0x8000 != 0 {
                bail!("a modifier key is held");
            }
        }
        if GetForegroundWindow().is_invalid() {
            bail!("no focused window");
        }
    }

    let key = |vk: VIRTUAL_KEY, up: bool| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: if up {
                    KEYEVENTF_KEYUP
                } else {
                    KEYBD_EVENT_FLAGS(0)
                },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let v = VIRTUAL_KEY(u16::from(b'V'));
    let inputs = [
        key(VK_CONTROL, false),
        key(v, false),
        key(v, true),
        key(VK_CONTROL, true),
    ];
    // SAFETY: a valid INPUT slice and its element size.
    let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent as usize != inputs.len() {
        bail!("SendInput injected {sent} of {} events", inputs.len());
    }
    Ok(())
}
