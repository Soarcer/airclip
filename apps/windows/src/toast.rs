//! T-12 — arrival toasts via WinRT `ToastNotificationManager` (ARCHITECTURE §5).
//!
//! Toasts must not steal focus (SPEC R8) — the default ToastNotification behaviour is
//! already non-activating, so nothing extra is needed beyond not calling any focus API.
//!
//! Never put clip content in a log line; the toast body itself is a UI surface, not a
//! log, so a 40-char preview there is intentional (SPEC R5 wording).

/// Preview length shown in the toast (SPEC R5 / T-12).
pub const TOAST_PREVIEW_CHARS: usize = 40;

/// Truncate on a char boundary and flatten newlines for a single-line toast.
pub fn toast_preview(text: &str) -> String {
    let mut out = String::with_capacity(TOAST_PREVIEW_CHARS + 1);
    for (count, ch) in text.chars().enumerate() {
        if count == TOAST_PREVIEW_CHARS {
            out.push('…');
            break;
        }
        out.push(if ch == '\n' || ch == '\r' { ' ' } else { ch });
    }
    out
}

/// XML-escape text before it goes into the toast template.
///
/// A clip containing `<` or `&` would otherwise produce malformed XML and the toast
/// would silently never appear — a realistic case, since people copy HTML.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// A toast button: what it says, and the argument its click hands back.
pub type ToastAction = (&'static str, &'static str);

/// ToastGeneric XML, with up to five buttons (the Windows limit).
pub fn toast_xml_with_actions(title: &str, body: &str, actions: &[ToastAction]) -> String {
    let buttons: String = actions
        .iter()
        .take(5)
        .map(|(label, arg)| {
            format!(
                r#"<action content="{}" arguments="{}"/>"#,
                xml_escape(label),
                xml_escape(arg)
            )
        })
        .collect();
    let actions = if buttons.is_empty() {
        String::new()
    } else {
        format!("<actions>{buttons}</actions>")
    };
    format!(
        r#"<toast activationType="foreground"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual>{actions}</toast>"#,
        xml_escape(title),
        xml_escape(body)
    )
}

/// The clip as a link the toast may offer to open, or `None`.
///
/// Opening is only ever a click (threat model: URLs never auto-open), and only for
/// plain http(s): `file:`, `ms-settings:` or a custom protocol handler from a clip is
/// one click away from running something.
pub fn openable_link(text: &str) -> Option<&str> {
    let t = text.trim();
    let lower = t.get(..8).unwrap_or(t).to_ascii_lowercase();
    let scheme_ok = lower.starts_with("https://") || lower.starts_with("http://");
    let clean = !t.chars().any(|c| c.is_whitespace() || c.is_control());
    (scheme_ok && clean && t.len() <= 2048 && t.len() > "https://".len()).then_some(t)
}

#[cfg(windows)]
pub use win::{open_link, show, show_with_actions};

#[cfg(windows)]
mod win {
    use super::*;
    use anyhow::Result;
    use std::sync::Mutex;
    use windows::core::{IInspectable, Interface, HSTRING};
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::Foundation::TypedEventHandler;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::UI::Notifications::{
        ToastActivatedEventArgs, ToastNotification, ToastNotificationManager,
    };

    /// Recent toasts with buttons, kept alive so their click handlers still fire from
    /// Action Center after the banner is gone. Without a COM activator (unpackaged
    /// app) this in-process handler is the only way a click reaches us.
    static LIVE: Mutex<Vec<ToastNotification>> = Mutex::new(Vec::new());
    const LIVE_MAX: usize = 8;

    /// AUMID registered by the installer (T-13). Toasts silently do nothing without a
    /// registered AUMID, which is the usual reason "toasts don't work" in dev runs.
    pub const AUMID: &str = "com.narrion.AirClip";

    /// Plain two-line toast for status the user needs but did not watch happen.
    pub fn show(title: &str, body: &str) -> Result<()> {
        show_with_actions(title, body, &[], |_| {})
    }

    /// Toast with buttons. `on_action` gets the clicked button's argument, on a
    /// WinRT thread pool thread.
    pub fn show_with_actions(
        title: &str,
        body: &str,
        actions: &[ToastAction],
        on_action: impl Fn(&str) + Send + 'static,
    ) -> Result<()> {
        let doc = XmlDocument::new()?;
        doc.LoadXml(&HSTRING::from(toast_xml_with_actions(title, body, actions)))?;
        let toast = ToastNotification::CreateToastNotification(&doc)?;
        if !actions.is_empty() {
            toast.Activated(&TypedEventHandler::<ToastNotification, IInspectable>::new(
                move |_, args| {
                    let arg = args
                        .ok()?
                        .cast::<ToastActivatedEventArgs>()?
                        .Arguments()?
                        .to_string_lossy();
                    // A click on the toast body (not a button) has an empty argument.
                    if !arg.is_empty() {
                        on_action(&arg);
                    }
                    Ok(())
                },
            ))?;
            let mut live = LIVE.lock().unwrap();
            if live.len() == LIVE_MAX {
                live.remove(0);
            }
            live.push(toast.clone());
        }
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?.Show(&toast)?;
        Ok(())
    }

    /// Open an http(s) link in the default browser. Callers pass `openable_link` output.
    pub fn open_link(url: &str) {
        // SAFETY: plain shell call with NUL-terminated wide strings.
        let rc = unsafe {
            ShellExecuteW(
                None,
                &HSTRING::from("open"),
                &HSTRING::from(url),
                None,
                None,
                SW_SHOWNORMAL,
            )
        };
        // ShellExecute signals failure with a value of 32 or less.
        if rc.0 as usize <= 32 {
            tracing::warn!("could not open the link");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_truncates_with_ellipsis() {
        let long = "a".repeat(100);
        let p = toast_preview(&long);
        assert_eq!(p.chars().count(), TOAST_PREVIEW_CHARS + 1);
        assert!(p.ends_with('…'));
    }

    #[test]
    fn preview_leaves_short_text_alone() {
        assert_eq!(toast_preview("hello"), "hello");
        assert!(!toast_preview("hello").ends_with('…'));
    }

    #[test]
    fn preview_never_splits_a_codepoint() {
        let p = toast_preview(&"🚀".repeat(100));
        assert_eq!(
            p.chars().filter(|c| *c == '🚀').count(),
            TOAST_PREVIEW_CHARS
        );
        assert!(std::str::from_utf8(p.as_bytes()).is_ok());
    }

    #[test]
    fn preview_flattens_newlines() {
        assert_eq!(toast_preview("one\ntwo"), "one two");
    }

    #[test]
    fn xml_escaping_prevents_malformed_toasts() {
        // Copying HTML is common; unescaped it would break the XML and show nothing.
        let xml = toast_xml_with_actions("t", r#"<a href="x">A & B</a>"#, &[]);
        assert!(!xml.contains("<a href"));
        assert!(xml.contains("&lt;a href=&quot;x&quot;&gt;A &amp; B"));
    }

    #[test]
    fn actions_become_escaped_buttons() {
        let xml = toast_xml_with_actions("t", "b", &[("Open <link>", "open"), ("Undo", "undo")]);
        assert!(xml.contains(r#"<actions><action content="Open &lt;link&gt;" arguments="open"/><action content="Undo" arguments="undo"/></actions>"#));
        assert!(!toast_xml_with_actions("t", "b", &[]).contains("<actions>"));
    }

    #[test]
    fn only_plain_web_links_are_openable() {
        assert_eq!(
            openable_link("  https://example.com/a?b=c  "),
            Some("https://example.com/a?b=c")
        );
        assert!(openable_link("HTTP://EXAMPLE.COM").is_some());
        for bad in [
            "file:///C:/Windows/System32/calc.exe",
            "ms-settings:privacy",
            "javascript:alert(1)",
            "https://",
            "https://example.com/two words",
            "https://example.com/\u{0}",
            "see https://example.com",
        ] {
            assert_eq!(openable_link(bad), None, "{bad}");
        }
        assert_eq!(
            openable_link(&format!("https://e.com/{}", "a".repeat(3000))),
            None
        );
    }

    #[test]
    fn xml_has_both_text_nodes() {
        let xml = toast_xml_with_actions("title", "body", &[]);
        assert!(xml.contains("<text>title</text>"));
        assert!(xml.contains("<text>body</text>"));
        assert!(xml.starts_with("<toast"));
    }
}
