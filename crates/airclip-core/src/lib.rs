//! airclip-core — shared protocol, crypto, and session logic.
//!
//! Platform-free by rule (see CLAUDE.md #5). Normative spec: docs/PROTOCOL.md.

pub mod cbor;
pub mod client;
pub mod crypto;
pub mod discovery;
pub mod error;
pub mod frame;
pub mod pairing;
pub mod session;
pub mod stage;

#[cfg(feature = "ffi")]
pub mod ffi;

// UniFFI's proc-macro mode needs this once per crate to emit the scaffolding that the
// generated Swift links against.
#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!();

/// PROTOCOL.md §2 — change requires a protocol doc amendment.
pub const PROTOCOL_VERSION: u8 = 2;
pub const DEFAULT_PORT: u16 = 49_517;
pub const MDNS_SERVICE: &str = "_airclip._tcp.local.";
pub const MAX_FRAME_LEN: u32 = 1_048_576;
pub const MAX_TEXT_CLIP: usize = 262_144;
/// PROTOCOL §2. Images travel as CLIP_BEGIN + CLIP_CHUNK (§8.3), never in one frame.
pub const MAX_IMAGE_CLIP: usize = 16 * 1024 * 1024;
/// PROTOCOL §2. Largest CLIP_CHUNK body; keeps every frame far below MAX_FRAME_LEN.
pub const CLIP_CHUNK_LEN: usize = 256 * 1024;
pub const STAGE_DEPTH: usize = 5;

/// Which end of the protocol this instance plays. PROTOCOL.md / ADR-3:
/// the phone always dials; the PC always listens and stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Phone,
    Pc,
}

/// 16-byte truncated BLAKE3 of the identity public key (PROTOCOL.md §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceId(pub [u8; 16]);

impl DeviceId {
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Clipboard content type on the wire (PROTOCOL.md §8.1). 5..=9 reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    Text = 1,
    Url = 2,
    Png = 3,
    Jpeg = 4,
}

impl ContentType {
    pub fn is_image(self) -> bool {
        matches!(self, Self::Png | Self::Jpeg)
    }

    /// Largest body this type may carry (PROTOCOL §2).
    pub fn max_len(self) -> usize {
        if self.is_image() {
            MAX_IMAGE_CLIP
        } else {
            MAX_TEXT_CLIP
        }
    }

    /// Whether `body` starts the way this type must. Receivers hand image bytes to
    /// platform decoders, so a body that lies about its type is refused up front.
    pub fn matches_body(self, body: &[u8]) -> bool {
        match self {
            Self::Text | Self::Url => std::str::from_utf8(body).is_ok(),
            Self::Png => body.starts_with(b"\x89PNG\r\n\x1a\n"),
            Self::Jpeg => body.starts_with(&[0xFF, 0xD8, 0xFF]),
        }
    }

    /// Tag text as a URL only when it is nothing but one (PROTOCOL §8.1). Lives here so
    /// the phone and the PC cannot disagree about what pastes as a link.
    pub fn classify(text: &str) -> Self {
        let t = text.trim();
        if !t.contains(char::is_whitespace)
            && (t.starts_with("http://") || t.starts_with("https://"))
        {
            Self::Url
        } else {
            Self::Text
        }
    }
}

impl TryFrom<u8> for ContentType {
    type Error = error::Error;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Text),
            2 => Ok(Self::Url),
            3 => Ok(Self::Png),
            4 => Ok(Self::Jpeg),
            _ => Err(error::Error::UnknownContentType(v)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ContentType;

    #[test]
    fn classifies_urls_and_text() {
        let c = ContentType::classify;
        assert_eq!(c("https://example.com"), ContentType::Url);
        assert_eq!(c("http://a.b/c?d=e"), ContentType::Url);
        assert_eq!(c("  https://example.com  "), ContentType::Url);
        assert_eq!(c("hello world"), ContentType::Text);
        // A URL inside a sentence is prose, not a link.
        assert_eq!(c("see https://example.com now"), ContentType::Text);
        assert_eq!(c("ftp://example.com"), ContentType::Text);
        assert_eq!(c(""), ContentType::Text);
    }

    #[test]
    fn content_types_round_trip_and_check_their_bodies() {
        for ct in [
            ContentType::Text,
            ContentType::Url,
            ContentType::Png,
            ContentType::Jpeg,
        ] {
            assert_eq!(ContentType::try_from(ct as u8).unwrap(), ct);
        }
        assert!(ContentType::try_from(5).is_err(), "5..=9 stay reserved");
        assert!(ContentType::Png.matches_body(b"\x89PNG\r\n\x1a\nrest"));
        assert!(!ContentType::Png.matches_body(&[0xFF, 0xD8, 0xFF]));
        assert!(ContentType::Jpeg.matches_body(&[0xFF, 0xD8, 0xFF, 0xE1]));
        assert!(
            !ContentType::Text.matches_body(&[0xFF, 0xFE]),
            "text must be UTF-8"
        );
        assert_eq!(ContentType::Jpeg.max_len(), crate::MAX_IMAGE_CLIP);
        assert_eq!(ContentType::Url.max_len(), crate::MAX_TEXT_CLIP);
    }
}
