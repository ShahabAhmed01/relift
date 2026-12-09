//! Localization (i18n) for Relift.
//!
//! Simple JSON-based translation system. Message IDs are looked up in the
//! active locale's catalog; missing translations fall back to English.
//!
//! Locale files live in `crates/relift-core/src/locales/<lang>.json` and are
//! embedded at compile time via `include_str!`.
//!
//! Relift ships with English by default. Additional locales can be added by
//! contributors — see CONTRIBUTING.md for the translation workflow.

use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Message catalog: message ID -> translated string.
type Catalog = BTreeMap<String, String>;

/// Loaded locale data.
struct Locale {
    code: &'static str,
    #[allow(dead_code)]
    name: &'static str,
    rtl: bool,
    catalog: Catalog,
}

/// The currently active locale (set at startup from environment or config).
static ACTIVE_LOCALE: OnceLock<Locale> = OnceLock::new();

/// English (base) catalog — all message IDs must be present here.
static EN_CATALOG_STR: &str = include_str!("locales/en.json");

/// Spanish catalog.
static ES_CATALOG_STR: &str = include_str!("locales/es.json");

/// French catalog.
static FR_CATALOG_STR: &str = include_str!("locales/fr.json");

/// Simplified Chinese catalog.
static ZH_CN_CATALOG_STR: &str = include_str!("locales/zh_CN.json");

/// Arabic catalog (RTL).
static AR_CATALOG_STR: &str = include_str!("locales/ar.json");

/// Parse a JSON catalog string into a `Catalog`.
fn parse_catalog(text: &str) -> Catalog {
    let mut map = BTreeMap::new();
    if let Ok(serde_json::Value::Object(obj)) =
        serde_json::from_str::<serde_json::Value>(text)
    {
        for (k, v) in obj {
            if let serde_json::Value::String(s) = v {
                map.insert(k, s);
            }
        }
    }
    map
}

/// Built-in locale metadata (code, display name, RTL flag).
const LOCALES: &[(&str, &str, bool)] = &[
    ("en", "English", false),
    ("es", "Español", false),
    ("fr", "Français", false),
    ("zh_CN", "中文（简体）", false),
    ("ar", "العربية", true),
];

/// Translate a message ID to the active locale.
///
/// Falls back to the English catalog, then to the message ID itself if no
/// translation exists.
pub fn t(msgid: &str) -> String {
    let locale = ACTIVE_LOCALE.get_or_init(init_locales);
    locale
        .catalog
        .get(msgid)
        .cloned()
        .unwrap_or_else(|| {
            // Fall back to English catalog.
            let en = parse_catalog(EN_CATALOG_STR);
            en.get(msgid).cloned().unwrap_or_else(|| msgid.to_string())
        })
}

/// Whether the active locale uses right-to-left text direction.
pub fn is_rtl() -> bool {
    ACTIVE_LOCALE.get_or_init(init_locales).rtl
}

/// The active locale code (e.g. "en", "es", "ar").
pub fn locale_code() -> &'static str {
    ACTIVE_LOCALE.get_or_init(init_locales).code
}

/// Initialize the locale system and return the active `Locale`.
fn init_locales() -> Locale {
    let requested = std::env::var("RELIFT_LANG")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let (code, name, rtl, catalog_str) = if !requested.is_empty() {
        let base = requested.split('-').next().unwrap_or("");
        match base {
            "es" => ("es", "Español", false, ES_CATALOG_STR),
            "fr" => ("fr", "Français", false, FR_CATALOG_STR),
            "zh_CN" => ("zh_CN", "中文（简体）", false, ZH_CN_CATALOG_STR),
            "ar" => ("ar", "العربية", true, AR_CATALOG_STR),
            _ => ("en", "English", false, EN_CATALOG_STR),
        }
    } else {
        ("en", "English", false, EN_CATALOG_STR)
    };

    Locale {
        code,
        name,
        rtl,
        catalog: parse_catalog(catalog_str),
    }
}

/// List all available locales.
pub fn available_locales() -> Vec<(&'static str, &'static str, bool)> {
    LOCALES.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_translation_exists() {
        let msg = t("cli.scan.starting");
        assert!(!msg.is_empty());
        assert_ne!(msg, "cli.scan.starting");
    }

    #[test]
    fn fallback_to_message_id() {
        let msg = t("nonexistent.message.id");
        assert_eq!(msg, "nonexistent.message.id");
    }

    #[test]
    fn available_locales_includes_english() {
        let locales = available_locales();
        assert!(locales.iter().any(|(code, _, _)| *code == "en"));
    }

    #[test]
    fn arabic_is_rtl() {
        let locales = available_locales();
        let ar = locales.iter().find(|(code, _, _)| *code == "ar");
        assert!(ar.is_some_and(|(_, _, rtl)| *rtl));
    }

    #[test]
    fn spanish_locale_available() {
        let locales = available_locales();
        assert!(locales.iter().any(|(code, _, _)| *code == "es"));
    }
}
