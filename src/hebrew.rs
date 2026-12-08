//! Hebrew-aware search terms.
//!
//! Hebrew attaches the prefix letters ו ה ב כ ל מ ש directly to the next word
//! ("לצירים" = "to the hinges"), so a plain token index never matches "צירים"
//! against "לצירים". Every stored text therefore also gets an indexed list of
//! its words with up to three leading prefix letters removed (`stems`, the
//! `search_stems` column of `messages_fts`, filled by the SQL function
//! `wa_stems`). A query for "צירים" then matches either the word itself or the
//! stem of "לצירים", while "פלא" still does not match "פלאפל".

use std::collections::BTreeSet;

/// Letters that can be attached to the front of a Hebrew word.
const PREFIXES: &[char] = &['ו', 'ה', 'ב', 'כ', 'ל', 'מ', 'ש'];
/// At most this many prefix letters are removed ("וכשה..." is rare beyond 3).
const MAX_PREFIX: usize = 3;
/// What must remain of a word after removing prefixes.
const MIN_REST: usize = 2;

/// Hebrew points and cantillation marks (niqqud), ignored inside words.
fn is_hebrew_mark(c: char) -> bool {
    ('\u{0591}'..='\u{05C7}').contains(&c) && !matches!(c, '\u{05BE}' | '\u{05C0}' | '\u{05C3}' | '\u{05C6}')
}

/// Words of `text` as the index sees them: runs of letters and digits, with
/// Hebrew points removed.
fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !(c.is_alphanumeric() || is_hebrew_mark(c)))
        .map(|w| w.chars().filter(|c| !is_hebrew_mark(*c)).collect::<String>())
        .filter(|w| !w.is_empty())
}

/// The forms of one word without its leading prefix letters, shortest prefix
/// first ("ולצירים" -> "לצירים", "צירים"). Empty for words that do not start
/// with a Hebrew prefix letter.
pub fn without_prefixes(word: &str) -> Vec<String> {
    let chars: Vec<char> = word.chars().collect();
    let mut out = Vec::new();
    for k in 1..=MAX_PREFIX {
        if chars.len() < k + MIN_REST || !PREFIXES.contains(&chars[k - 1]) {
            break;
        }
        // Letters or digits may follow the prefix: "ב2024" / "בWhatsApp" also
        // index "2024" / "WhatsApp" ("ב-2024" is split by the tokenizer anyway).
        out.push(chars[k..].iter().collect());
    }
    out
}

/// Space-separated stems of every word in the given texts (each once).
pub fn stems<'a>(texts: impl IntoIterator<Item = Option<&'a str>>) -> String {
    let mut set = BTreeSet::new();
    for text in texts.into_iter().flatten() {
        for w in words(text) {
            for s in without_prefixes(&w) {
                set.insert(s);
            }
        }
    }
    set.into_iter().collect::<Vec<_>>().join(" ")
}

/// Register `wa_stems(text, transcript)` on a connection (used by the FTS
/// triggers, so it must exist on every connection that writes messages).
pub fn register(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;
    conn.create_scalar_function(
        "wa_stems",
        2,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| {
            let a: Option<String> = ctx.get(0)?;
            let b: Option<String> = ctx.get(1)?;
            Ok(stems([a.as_deref(), b.as_deref()]))
        },
    )
}

/// Search terms of an FTS query built by `db::fts_query` (`"term"` / `"term"*`).
fn query_terms(fts_query: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut rest = fts_query;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        // Quotes inside a term are doubled.
        let mut end = None;
        let bytes = after.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    i += 2;
                    continue;
                }
                end = Some(i);
                break;
            }
            i += 1;
        }
        let Some(end) = end else { break };
        let term = after[..end].replace("\"\"", "\"");
        let prefix = after[end + 1..].starts_with('*');
        out.push((term.to_lowercase(), prefix));
        rest = &after[end + 1..];
    }
    out
}

/// An excerpt of `text` around the first word that matches the query
/// directly or through its stem, with that word marked «like this». For hits
/// that FTS found only through the stem column (its own snippet has no mark).
pub fn mark_match(text: &str, fts_query: &str, context_words: usize) -> Option<String> {
    let terms = query_terms(fts_query);
    if terms.is_empty() {
        return None;
    }
    let matches = |w: &str| {
        let lw = w.to_lowercase();
        let forms: Vec<String> = std::iter::once(lw.clone()).chain(without_prefixes(&lw)).collect();
        terms.iter().any(|(t, prefix)| forms.iter().any(|f| if *prefix { f.starts_with(t.as_str()) } else { f == t }))
    };
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let hit = tokens.iter().position(|tok| words(tok).any(|w| matches(&w)))?;
    let from = hit.saturating_sub(context_words / 2);
    let to = (from + context_words).min(tokens.len());
    let mut out = String::new();
    if from > 0 {
        out.push('…');
    }
    for (i, tok) in tokens[from..to].iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if from + i == hit {
            out.push('«');
            out.push_str(tok);
            out.push('»');
        } else {
            out.push_str(tok);
        }
    }
    if to < tokens.len() {
        out.push('…');
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_removed() {
        assert_eq!(without_prefixes("לצירים"), ["צירים"]);
        assert_eq!(without_prefixes("ולצירים"), ["לצירים", "צירים"]);
        assert_eq!(without_prefixes("בפלא"), ["פלא"]);
        assert_eq!(without_prefixes("וכשהגענו"), ["כשהגענו", "שהגענו", "הגענו"]);
        // Too short to carry a prefix, or no prefix letter.
        assert!(without_prefixes("לא").is_empty());
        assert!(without_prefixes("פלאפל").is_empty());
        assert!(without_prefixes("hello").is_empty());
        assert_eq!(without_prefixes("ב2024"), ["2024"]);
        // Points are ignored.
        assert_eq!(stems([Some("לְצִירִים")]), "צירים");
    }

    #[test]
    fn stems_of_texts() {
        assert_eq!(stems([Some("קניתי לצירים חדשים"), None, Some("בפלא!")]), "פלא צירים");
    }

    #[test]
    fn marking() {
        let q = crate::db::fts_query("צירים", false).unwrap();
        assert_eq!(
            mark_match("one two three four five six seven קניתי לצירים חדשים eight nine", &q, 6).as_deref(),
            Some("…six seven קניתי «לצירים» חדשים eight…")
        );
        let q = crate::db::fts_query("פל*", false).unwrap();
        assert_eq!(mark_match("זה היה בפלאפל", &q, 10).as_deref(), Some("זה היה «בפלאפל»"));
        assert!(mark_match("nothing here", &q, 10).is_none());
    }
}
