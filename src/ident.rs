//! Normalisation of user-supplied recipients (phone numbers / JIDs).

use anyhow::{Result, bail};

pub const PN_SERVER: &str = "s.whatsapp.net";
pub const LID_SERVER: &str = "lid";
pub const GROUP_SERVER: &str = "g.us";

/// Normalise a phone number or JID into a bare chat JID string
/// (`<digits>@s.whatsapp.net`, `<id>@g.us` or `<id>@lid`).
pub fn normalize_recipient(input: &str) -> Result<String> {
    let s = input.trim();
    if s.is_empty() {
        bail!("recipient is empty");
    }
    if let Some((user, server)) = s.split_once('@') {
        let server = server.to_ascii_lowercase();
        // Drop device / agent suffixes ("123:4@s.whatsapp.net", "123.0:4@...").
        let user = user.split(':').next().unwrap_or(user);
        let user = user.split('.').next().unwrap_or(user);
        return match server.as_str() {
            "s.whatsapp.net" | "c.us" => Ok(format!("{}@{PN_SERVER}", phone_digits(user)?)),
            "g.us" => {
                if user.is_empty()
                    || !user.chars().all(|c| c.is_ascii_digit() || c == '-')
                {
                    bail!("invalid group JID: {s}");
                }
                Ok(format!("{user}@{GROUP_SERVER}"))
            }
            "lid" => {
                if user.is_empty() || !user.chars().all(|c| c.is_ascii_digit()) {
                    bail!("invalid LID JID: {s}");
                }
                Ok(format!("{user}@{LID_SERVER}"))
            }
            _ => bail!("unsupported JID server '{server}' (only personal chats and groups are supported)"),
        };
    }
    Ok(format!("{}@{PN_SERVER}", phone_digits(s)?))
}

/// Digits of an international phone number. Accepts `+`, spaces, dashes,
/// dots and parentheses as separators; a leading `00` is treated as `+`.
pub fn phone_digits(input: &str) -> Result<String> {
    let s = input.trim();
    if s.chars()
        .any(|c| !(c.is_ascii_digit() || matches!(c, '+' | ' ' | '-' | '.' | '(' | ')')))
    {
        bail!("'{input}' is not a phone number or JID");
    }
    if s.matches('+').count() > 1 || (s.contains('+') && !s.starts_with('+')) {
        bail!("'{input}' is not a valid phone number");
    }
    let mut digits: String = s.chars().filter(char::is_ascii_digit).collect();
    if !s.starts_with('+') && digits.starts_with("00") {
        digits.drain(..2);
    }
    if !(7..=15).contains(&digits.len()) {
        bail!("phone number must have 7-15 digits in international format (country code first), got '{input}'");
    }
    if digits.starts_with('0') {
        bail!("phone number must start with the country code, not 0: '{input}'");
    }
    Ok(digits)
}

pub fn is_group(jid: &str) -> bool {
    jid.ends_with("@g.us")
}

/// `+<digits>` for phone JIDs, for human-readable output.
pub fn display_phone(jid: &str) -> Option<String> {
    jid.strip_suffix("@s.whatsapp.net").map(|d| format!("+{d}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phones() {
        assert_eq!(normalize_recipient("+972 50-123-4567").unwrap(), "972501234567@s.whatsapp.net");
        assert_eq!(normalize_recipient("0044 (20) 7946.0958").unwrap(), "442079460958@s.whatsapp.net");
        assert_eq!(normalize_recipient("15551234567").unwrap(), "15551234567@s.whatsapp.net");
        assert!(normalize_recipient("050-1234567").is_err(), "local format rejected");
        assert!(normalize_recipient("12345").is_err());
        assert!(normalize_recipient("1555abc4567").is_err());
        assert!(normalize_recipient("1+5551234567").is_err());
        assert!(normalize_recipient("").is_err());
    }

    #[test]
    fn jids() {
        assert_eq!(normalize_recipient("15551234567@c.us").unwrap(), "15551234567@s.whatsapp.net");
        assert_eq!(normalize_recipient("15551234567:12@s.whatsapp.net").unwrap(), "15551234567@s.whatsapp.net");
        assert_eq!(normalize_recipient("120363012345678901@g.us").unwrap(), "120363012345678901@g.us");
        assert_eq!(normalize_recipient("1234567890-1600000000@g.us").unwrap(), "1234567890-1600000000@g.us");
        assert_eq!(normalize_recipient("123456789012345@lid").unwrap(), "123456789012345@lid");
        assert!(normalize_recipient("x@newsletter").is_err());
        assert!(normalize_recipient("abc@g.us").is_err());
        assert!(normalize_recipient("status@broadcast").is_err());
    }

    #[test]
    fn display() {
        assert_eq!(display_phone("1555@s.whatsapp.net").as_deref(), Some("+1555"));
        assert_eq!(display_phone("1@g.us"), None);
        assert!(is_group("1@g.us"));
    }
}
