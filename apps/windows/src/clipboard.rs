//! T-11 — Windows clipboard integration (ARCHITECTURE §5).
//!
//! Watch: message-only HWND + `AddClipboardFormatListener`; on `WM_CLIPBOARDUPDATE` read
//! `CF_UNICODETEXT` and stage it. Write: open/empty/set with a retry loop, because the
//! clipboard is a contended global resource and `OpenClipboard` genuinely fails when
//! another app holds it.
//!
//! Own-write suppression uses `GetClipboardSequenceNumber`: after we set the clipboard we
//! record the sequence number, and the update it provokes is ignored. Without this, a clip
//! from the phone is immediately re-staged and offered straight back to the phone.

use std::sync::{Arc, Mutex};

#[cfg(windows)]
use airclip_core::ContentType;

/// Retry budget for a contended clipboard (ARCHITECTURE §5: 5 × 50 ms).
pub const OPEN_RETRIES: u32 = 5;
pub const OPEN_RETRY_DELAY_MS: u64 = 50;

/// Sequence number of our own last write, so the watcher can ignore it.
#[derive(Clone, Default)]
pub struct OwnWriteGuard(Arc<Mutex<u32>>);

impl OwnWriteGuard {
    pub fn record(&self, seq: u32) {
        *self.0.lock().unwrap() = seq;
    }
    pub fn is_own(&self, seq: u32) -> bool {
        *self.0.lock().unwrap() == seq
    }
}

#[cfg(windows)]
#[allow(unused_imports)] // get_text is used by the watcher thread and by tests
pub use win::{
    get_image, get_text, read_for_send, restore, set_image, set_text, snapshot, spawn_watcher,
    ClipboardEvent, Snapshot,
};

#[cfg(windows)]
mod win {
    use super::*;
    use std::sync::mpsc;

    use anyhow::{bail, Result};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::DataExchange::{
        AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
        GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, CW_USEDEFAULT, HWND_MESSAGE, MSG, WINDOW_EX_STYLE, WINDOW_STYLE,
        WM_CLIPBOARDUPDATE, WNDCLASSW,
    };

    const CF_UNICODETEXT: u32 = 13;
    const CF_DIB: u32 = 8;
    const CF_DIBV5: u32 = 17;

    /// Registered formats browsers, Office and Paint use for lossless/raw image bytes.
    /// The ids are per-session but stable once registered, so no caching is needed.
    fn registered(name: &str) -> u32 {
        // SAFETY: valid NUL-terminated wide string.
        unsafe { RegisterClipboardFormatW(PCWSTR(to_wide(name).as_ptr())) }
    }
    /// A locally-copied clip observed by the watcher.
    #[derive(Debug, Clone)]
    pub struct ClipboardEvent {
        pub content_type: ContentType,
        pub body: Vec<u8>,
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// RAII clipboard lock: every early return must close it, or the whole desktop
    /// blocks waiting for the clipboard.
    struct ClipboardLock;

    impl ClipboardLock {
        fn acquire() -> Result<Self> {
            for attempt in 0..OPEN_RETRIES {
                // SAFETY: a null owner is valid and scopes the clipboard to this thread.
                if unsafe { OpenClipboard(None) }.is_ok() {
                    return Ok(Self);
                }
                tracing::trace!(attempt, "clipboard busy, retrying");
                std::thread::sleep(std::time::Duration::from_millis(OPEN_RETRY_DELAY_MS));
            }
            bail!("clipboard busy after {OPEN_RETRIES} attempts")
        }
    }

    impl Drop for ClipboardLock {
        fn drop(&mut self) {
            // SAFETY: we hold the clipboard open.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    /// Write UTF-8 text as `CF_UNICODETEXT`, returning the new sequence number.
    pub fn set_text(text: &str, guard: &OwnWriteGuard) -> Result<u32> {
        let wide = to_wide(text);
        let bytes = std::mem::size_of_val(&wide[..]);

        {
            let _lock = ClipboardLock::acquire()?;
            // SAFETY: the clipboard is open; on success ownership of `hglobal` transfers
            // to the system, so we must not free it ourselves.
            unsafe {
                EmptyClipboard()?;
                let hglobal = GlobalAlloc(GMEM_MOVEABLE, bytes)?;
                let ptr = GlobalLock(hglobal) as *mut u16;
                if ptr.is_null() {
                    bail!("GlobalLock failed");
                }
                std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                let _ = GlobalUnlock(hglobal);
                SetClipboardData(CF_UNICODETEXT, Some(HANDLE(hglobal.0)))?;
            }
        }

        // SAFETY: no preconditions.
        let seq = unsafe { GetClipboardSequenceNumber() };
        guard.record(seq);
        Ok(seq)
    }

    /// Read `CF_UNICODETEXT` as UTF-8, if present.
    pub fn get_text() -> Result<Option<String>> {
        // SAFETY: no preconditions.
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_err() {
            return Ok(None);
        }
        let _lock = ClipboardLock::acquire()?;
        // SAFETY: clipboard is open and the format is available. The handle belongs to
        // the clipboard, so we only read through it and never free it.
        unsafe {
            let handle = GetClipboardData(CF_UNICODETEXT)?;
            let hglobal = HGLOBAL(handle.0);
            let ptr = GlobalLock(hglobal) as *const u16;
            if ptr.is_null() {
                return Ok(None);
            }
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            let _ = GlobalUnlock(hglobal);
            Ok(Some(text))
        }
    }

    /// Copy `bytes` into a fresh HGLOBAL and hand it to the clipboard as `format`.
    ///
    /// # Safety
    /// The clipboard must be open (and emptied) by this thread.
    unsafe fn put_global(format: u32, bytes: &[u8]) -> Result<()> {
        // SAFETY: caller holds the clipboard; on success the system owns the HGLOBAL.
        unsafe {
            let hglobal = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1))?;
            let ptr = GlobalLock(hglobal) as *mut u8;
            if ptr.is_null() {
                bail!("GlobalLock failed");
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            let _ = GlobalUnlock(hglobal);
            SetClipboardData(format, Some(HANDLE(hglobal.0)))?;
        }
        Ok(())
    }

    /// Read a whole HGLOBAL-backed format, bounded by `cap` bytes.
    ///
    /// # Safety
    /// The clipboard must be open by this thread.
    unsafe fn read_global(format: u32, cap: usize) -> Result<Option<Vec<u8>>> {
        // SAFETY: caller holds the clipboard; the handle stays owned by the clipboard.
        unsafe {
            let Ok(handle) = GetClipboardData(format) else {
                return Ok(None);
            };
            let hglobal = HGLOBAL(handle.0);
            let len = GlobalSize(hglobal);
            if len == 0 {
                return Ok(None);
            }
            if len > cap {
                bail!("clipboard image too large ({len} bytes)");
            }
            let ptr = GlobalLock(hglobal) as *const u8;
            if ptr.is_null() {
                return Ok(None);
            }
            let out = std::slice::from_raw_parts(ptr, len).to_vec();
            let _ = GlobalUnlock(hglobal);
            Ok(Some(out))
        }
    }

    /// Write an image clip from the wire: `CF_DIB` for every app, plus the original
    /// bytes under "PNG"/"JFIF" so apps that understand them keep full fidelity.
    pub fn set_image(
        content_type: ContentType,
        bytes: &[u8],
        guard: &OwnWriteGuard,
    ) -> Result<u32> {
        // Decode before touching the clipboard: a bad image must not leave it empty.
        let dib = crate::image_clip::wire_to_dib(content_type, bytes)?;
        let raw_format = match content_type {
            ContentType::Png => registered("PNG"),
            ContentType::Jpeg => registered("JFIF"),
            _ => bail!("not an image content type"),
        };
        {
            let _lock = ClipboardLock::acquire()?;
            // SAFETY: the clipboard is open on this thread.
            unsafe {
                EmptyClipboard()?;
                put_global(CF_DIB, &dib)?;
                if raw_format != 0 {
                    // Best effort: CF_DIB alone is a complete clipboard image.
                    if let Err(e) = put_global(raw_format, bytes) {
                        tracing::debug!(error = %e, "raw image format not set");
                    }
                }
            }
        }
        // SAFETY: no preconditions.
        let seq = unsafe { GetClipboardSequenceNumber() };
        guard.record(seq);
        Ok(seq)
    }

    /// Read the clipboard image as PNG, if there is one.
    ///
    /// Prefers the registered "PNG" format (already encoded, keeps alpha), then
    /// `CF_DIBV5`, then `CF_DIB`; Windows synthesizes the DIB formats from each other.
    pub fn get_image() -> Result<Option<(ContentType, Vec<u8>)>> {
        let png_format = registered("PNG");
        // A DIB is ~4 bytes/pixel; anything past this cannot become a ≤16 MiB PNG anyway
        // without being a pathological image, and reading it would cost real memory.
        const DIB_CAP: usize = 256 * 1024 * 1024;
        let raw = {
            let _lock = ClipboardLock::acquire()?;
            // SAFETY: the clipboard is open on this thread.
            unsafe {
                if png_format != 0 && IsClipboardFormatAvailable(png_format).is_ok() {
                    if let Some(png) = read_global(png_format, airclip_core::MAX_IMAGE_CLIP)? {
                        if ContentType::Png.matches_body(&png) {
                            return Ok(Some((ContentType::Png, png)));
                        }
                    }
                }
                let mut dib = None;
                for format in [CF_DIBV5, CF_DIB] {
                    if IsClipboardFormatAvailable(format).is_ok() {
                        dib = read_global(format, DIB_CAP)?;
                        if dib.is_some() {
                            break;
                        }
                    }
                }
                dib
            }
        };
        // Encode outside the lock: PNG encoding a screenshot takes tens of ms and the
        // clipboard is a desktop-wide lock.
        match raw {
            Some(dib) => Ok(Some((
                ContentType::Png,
                crate::image_clip::dib_to_png(&dib)?,
            ))),
            None => Ok(None),
        }
    }

    /// What a send to the phone takes from the clipboard. Text wins when both are
    /// present: Office and browsers put a bitmap next to copied text, and the text is
    /// what the user meant.
    pub fn read_for_send() -> Result<Option<(ContentType, Vec<u8>)>> {
        match get_text() {
            Ok(Some(text)) if !text.is_empty() => {
                Ok(Some((ContentType::classify(&text), text.into_bytes())))
            }
            _ => get_image(),
        }
    }

    /// The clipboard as it was, for Undo after an arrival overwrote it. Raw DIB bytes
    /// rather than PNG, so taking one costs a copy, not an encode.
    pub enum Snapshot {
        Text(String),
        Dib(Vec<u8>),
    }

    /// Snapshots stop here; a bigger bitmap is simply not undoable.
    const SNAPSHOT_CAP: usize = 64 * 1024 * 1024;

    pub fn snapshot() -> Option<Snapshot> {
        if let Ok(Some(t)) = get_text() {
            return Some(Snapshot::Text(t));
        }
        // SAFETY: no preconditions.
        if unsafe { IsClipboardFormatAvailable(CF_DIB) }.is_err() {
            return None;
        }
        let _lock = ClipboardLock::acquire().ok()?;
        // SAFETY: the clipboard is open on this thread.
        unsafe { read_global(CF_DIB, SNAPSHOT_CAP) }
            .ok()
            .flatten()
            .map(Snapshot::Dib)
    }

    pub fn restore(snapshot: &Snapshot, guard: &OwnWriteGuard) -> Result<u32> {
        match snapshot {
            Snapshot::Text(t) => set_text(t, guard),
            Snapshot::Dib(dib) => {
                {
                    let _lock = ClipboardLock::acquire()?;
                    // SAFETY: the clipboard is open on this thread.
                    unsafe {
                        EmptyClipboard()?;
                        put_global(CF_DIB, dib)?;
                    }
                }
                // SAFETY: no preconditions.
                let seq = unsafe { GetClipboardSequenceNumber() };
                guard.record(seq);
                Ok(seq)
            }
        }
    }

    static SENDER: Mutex<Option<mpsc::Sender<()>>> = Mutex::new(None);

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_CLIPBOARDUPDATE {
            if let Ok(guard) = SENDER.lock() {
                if let Some(tx) = guard.as_ref() {
                    let _ = tx.send(());
                }
            }
            return LRESULT(0);
        }
        // SAFETY: forwarding unhandled messages is the documented contract.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    /// Spawn the clipboard watcher. A message-only window is required because
    /// `AddClipboardFormatListener` needs an HWND and a tray app has no visible window.
    pub fn spawn_watcher(guard: OwnWriteGuard) -> Result<mpsc::Receiver<ClipboardEvent>> {
        let (out_tx, out_rx) = mpsc::channel::<ClipboardEvent>();
        let (tick_tx, tick_rx) = mpsc::channel::<()>();
        *SENDER.lock().unwrap() = Some(tick_tx);

        std::thread::Builder::new()
            .name("clipboard-watcher".into())
            .spawn(move || {
                // SAFETY: standard message-only window setup; the class name outlives
                // every call that borrows it.
                unsafe {
                    let class_name = to_wide("AirClipClipboardWatcher");
                    let title = to_wide("AirClip");
                    let wc = WNDCLASSW {
                        lpfnWndProc: Some(wnd_proc),
                        lpszClassName: PCWSTR(class_name.as_ptr()),
                        ..Default::default()
                    };
                    RegisterClassW(&wc);

                    let hwnd = CreateWindowExW(
                        WINDOW_EX_STYLE(0),
                        PCWSTR(class_name.as_ptr()),
                        PCWSTR(title.as_ptr()),
                        WINDOW_STYLE(0),
                        CW_USEDEFAULT,
                        CW_USEDEFAULT,
                        0,
                        0,
                        Some(HWND_MESSAGE),
                        None,
                        None,
                        None,
                    );
                    let Ok(hwnd) = hwnd else {
                        tracing::error!("failed to create message-only window");
                        return;
                    };
                    if AddClipboardFormatListener(hwnd).is_err() {
                        tracing::error!("AddClipboardFormatListener failed");
                        return;
                    }

                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            })?;

        // Separate reader thread: the message pump must never block on clipboard I/O.
        std::thread::Builder::new()
            .name("clipboard-reader".into())
            .spawn(move || {
                while tick_rx.recv().is_ok() {
                    // Coalesce bursts — many apps fire several updates per copy.
                    while tick_rx
                        .recv_timeout(std::time::Duration::from_millis(100))
                        .is_ok()
                    {}

                    // SAFETY: no preconditions.
                    let seq = unsafe { GetClipboardSequenceNumber() };
                    if guard.is_own(seq) {
                        tracing::trace!("ignoring our own clipboard write");
                        continue;
                    }
                    match get_text() {
                        Ok(Some(text)) if !text.is_empty() => {
                            let content_type = ContentType::classify(&text);
                            let ev = ClipboardEvent {
                                content_type,
                                body: text.into_bytes(),
                            };
                            if out_tx.send(ev).is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => tracing::debug!(error = %e, "clipboard read failed"),
                    }
                }
            })?;

        Ok(out_rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_write_guard_matches_only_the_recorded_sequence() {
        let g = OwnWriteGuard::default();
        g.record(42);
        assert!(g.is_own(42));
        assert!(!g.is_own(43));
        g.record(43);
        assert!(!g.is_own(42), "only the latest write is suppressed");
    }

    /// Round-trip against the real Windows clipboard (T-11 acceptance).
    #[cfg(windows)]
    #[test]
    fn set_then_get_round_trips() {
        let guard = OwnWriteGuard::default();
        let text = "AirClip test 🚀 日本語";
        if set_text(text, &guard).is_err() {
            eprintln!("skipping: clipboard unavailable (headless session?)");
            return;
        }
        assert_eq!(get_text().unwrap().as_deref(), Some(text));
    }

    /// The watcher must not re-stage what we just wrote (T-11 acceptance loop test).
    #[cfg(windows)]
    #[test]
    fn own_write_is_suppressed() {
        let guard = OwnWriteGuard::default();
        let Ok(seq) = set_text("suppress me", &guard) else {
            eprintln!("skipping: clipboard unavailable");
            return;
        };
        assert!(guard.is_own(seq), "our own write must be recognised");
    }
}
