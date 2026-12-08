//! Redaction of sensitive numbers inside message content before it reaches
//! Claude: Israeli ID numbers (Teudat Zehut, 9 digits with a valid check
//! digit) and personal phone numbers (Israeli mobile / landline formats and
//! `+`-prefixed international numbers).
//!
//! Applied by the `untrusted` output helpers to everything third parties
//! wrote (bodies, captions, previews, names, file names, transcripts, quoted
//! excerpts, summaries). Structured metadata (`jid=`, `phone=` of chats and
//! contacts) is not passed through here, so Claude can still address chats.
//!
//! The scanner is deliberately conservative: numbers glued to letters,
//! currency signs, `#`, decimal points, dates (`12.05.2024`, `2024-05-12`),
//! times and long digit runs (order numbers, IBANs) are left alone.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

pub const ID_LABEL: &str = "[ID redacted]";
pub const PHONE_LABEL: &str = "[phone redacted]";

static IDS: AtomicBool = AtomicBool::new(true);
static PHONES: AtomicBool = AtomicBool::new(true);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub ids: bool,
    pub phones: bool,
}

// Tests run in parallel in one process: there the setting is per thread
// (each `#[tokio::test]` runs its handlers on its own thread).
#[cfg(test)]
thread_local! {
    static LOCAL: std::cell::Cell<Option<Options>> = const { std::cell::Cell::new(None) };
}

/// Process-wide settings (config defaults, overridden in the dashboard).
pub fn configure(o: Options) {
    #[cfg(test)]
    {
        LOCAL.set(Some(o));
        return;
    }
    #[allow(unreachable_code)]
    {
        IDS.store(o.ids, Ordering::Relaxed);
        PHONES.store(o.phones, Ordering::Relaxed);
    }
}

pub fn current() -> Options {
    #[cfg(test)]
    if let Some(o) = LOCAL.get() {
        return o;
    }
    Options {
        ids: IDS.load(Ordering::Relaxed),
        phones: PHONES.load(Ordering::Relaxed),
    }
}

/// Redact with the configured settings.
pub fn redact(s: &str) -> Cow<'_, str> {
    redact_with(s, current())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Id,
    Phone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sep {
    /// First digit group of a run.
    Start,
    /// Separated from the previous group by spaces / brackets / direction marks.
    Loose,
    /// Separated by a dash: the groups belong together.
    Tight,
}

struct Group {
    /// Byte offset of the group (including a leading `+`).
    start: usize,
    /// Byte offset just after its last digit.
    end: usize,
    /// Char index of the first char (the `+`, if any) and just after the last digit.
    first_char: usize,
    after_char: usize,
    digits: String,
    plus: bool,
    sep_before: Sep,
    run: usize,
}

fn is_sep(c: char) -> bool {
    matches!(
        c,
        ' ' | '-' | '(' | ')' | '\u{00A0}' | '\u{2007}' | '\u{202F}' | '\u{2010}'..='\u{2013}'
            | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_dash(c: char) -> bool {
    matches!(c, '-' | '\u{2010}'..='\u{2013}')
}

/// Israeli ID check digit (Luhn variant with weights 1,2,1,2,...).
fn valid_teudat_zehut(digits: &str) -> bool {
    let b = digits.as_bytes();
    if b.len() != 9 || !b.iter().all(u8::is_ascii_digit) || b.iter().all(|&d| d == b[0]) {
        return false;
    }
    let sum: u32 = b
        .iter()
        .enumerate()
        .map(|(i, &d)| {
            let v = u32::from(d - b'0') * if i % 2 == 0 { 1 } else { 2 };
            if v > 9 { v - 9 } else { v }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn classify(digits: &str, plus: bool, o: Options) -> Option<Kind> {
    let len = digits.len();
    let b = digits.as_bytes();
    if plus {
        return (o.phones && (8..=15).contains(&len)).then_some(Kind::Phone);
    }
    if o.phones {
        let phone = (len == 10 && (digits.starts_with("05") || digits.starts_with("07")))
            || (len == 9 && b[0] == b'0' && matches!(b[1], b'2' | b'3' | b'4' | b'8' | b'9'))
            || (digits.starts_with("972") && (len == 11 || len == 12) && b[3] != b'0')
            || (digits.starts_with("00") && (10..=17).contains(&len) && b[2] != b'0');
        if phone {
            return Some(Kind::Phone);
        }
    }
    (o.ids && valid_teudat_zehut(digits)).then_some(Kind::Id)
}

/// Replace ID numbers and phone numbers in `s`.
pub fn redact_with(s: &str, o: Options) -> Cow<'_, str> {
    if !(o.ids || o.phones) || !s.bytes().any(|b| b.is_ascii_digit()) {
        return Cow::Borrowed(s);
    }
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let n = chars.len();
    let byte_at = |i: usize| if i < n { chars[i].0 } else { s.len() };

    // 1. Digit groups, chained into runs by separators.
    let mut groups: Vec<Group> = Vec::new();
    let mut run = 0usize;
    let mut i = 0;
    while i < n {
        let c = chars[i].1;
        let plus = c == '+' && i + 1 < n && chars[i + 1].1.is_ascii_digit();
        if !(c.is_ascii_digit() || plus) {
            i += 1;
            continue;
        }
        run += 1;
        let mut sep = Sep::Start;
        let mut plus = plus;
        let mut first = i;
        loop {
            let mut j = first + usize::from(plus);
            let mut digits = String::new();
            while j < n && chars[j].1.is_ascii_digit() {
                digits.push(chars[j].1);
                j += 1;
            }
            groups.push(Group {
                start: byte_at(first),
                end: byte_at(j),
                first_char: first,
                after_char: j,
                digits,
                plus,
                sep_before: sep,
                run,
            });
            // Continue the run across up to three separator characters.
            let (mut k, mut dash) = (j, false);
            while k < n && k - j < 3 && is_sep(chars[k].1) {
                dash |= is_dash(chars[k].1);
                k += 1;
            }
            if k > j && k < n && chars[k].1.is_ascii_digit() {
                sep = if dash { Sep::Tight } else { Sep::Loose };
                first = k;
                plus = false;
                continue;
            }
            i = j;
            break;
        }
    }

    // 2. Boundaries: a match must not be glued to words, codes, amounts or decimals.
    let before_ok = |ci: usize| -> bool {
        if ci == 0 {
            return true;
        }
        let p = chars[ci - 1].1;
        if p.is_ascii_alphanumeric() || matches!(p, '_' | '#' | '₪' | '$' | '€' | '£' | '@' | '/' | '\\' | '=' | '+') {
            return false;
        }
        if matches!(p, '.' | ',' | ':') && ci >= 2 && chars[ci - 2].1.is_ascii_digit() {
            return false;
        }
        // Codes such as INV-123456782.
        if is_dash(p) && ci >= 2 && chars[ci - 2].1.is_ascii_alphanumeric() {
            return false;
        }
        true
    };
    let after_ok = |ci: usize| -> bool {
        if ci >= n {
            return true;
        }
        let c = chars[ci].1;
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '%' | '₪' | '$' | '€' | '/' | '\\' | '@') {
            return false;
        }
        if matches!(c, '.' | ',' | ':') && ci + 1 < n && chars[ci + 1].1.is_ascii_digit() {
            return false;
        }
        true
    };

    // 3. Longest classifiable run of groups, left to right.
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    let mut gi = 0;
    while gi < groups.len() {
        let g = &groups[gi];
        let can_start = match g.sep_before {
            Sep::Start => before_ok(g.first_char),
            Sep::Loose => !g.plus,
            Sep::Tight => false,
        };
        let mut best: Option<(usize, Kind)> = None;
        if can_start {
            let mut digits = String::new();
            let mut gj = gi;
            while gj < groups.len() && groups[gj].run == g.run && gj - gi < 6 {
                digits.push_str(&groups[gj].digits);
                if digits.len() > 17 {
                    break;
                }
                let end_ok = match groups.get(gj + 1) {
                    Some(next) if next.run == g.run => next.sep_before == Sep::Loose,
                    _ => after_ok(groups[gj].after_char),
                };
                if end_ok && let Some(kind) = classify(&digits, g.plus, o) {
                    best = Some((gj, kind));
                }
                gj += 1;
            }
        }
        match best {
            Some((gj, kind)) => {
                out.push_str(&s[last..g.start]);
                out.push_str(match kind {
                    Kind::Id => ID_LABEL,
                    Kind::Phone => PHONE_LABEL,
                });
                last = groups[gj].end;
                gi = gj + 1;
            }
            None => gi += 1,
        }
    }
    if last == 0 {
        return Cow::Borrowed(s);
    }
    out.push_str(&s[last..]);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Options = Options { ids: true, phones: true };

    fn r(s: &str) -> String {
        redact_with(s, ALL).into_owned()
    }

    #[test]
    fn check_digit() {
        assert!(valid_teudat_zehut("123456782"));
        assert!(valid_teudat_zehut("000000018"));
        assert!(!valid_teudat_zehut("123456789"));
        assert!(!valid_teudat_zehut("000000000"));
        assert!(!valid_teudat_zehut("12345678"));
    }

    #[test]
    fn redacts_israeli_ids() {
        assert_eq!(r("my id is 123456782"), "my id is [ID redacted]");
        assert_eq!(r("ת.ז. 123456782, thanks"), "ת.ז. [ID redacted], thanks");
        assert_eq!(r("ID: 123-456-782."), "ID: [ID redacted].");
        assert_eq!(r("id 123 456 782"), "id [ID redacted]");
        assert_eq!(r("(000000018)"), "([ID redacted])");
        assert_eq!(r("ת״ז:123456782"), "ת״ז:[ID redacted]");
    }

    #[test]
    fn redacts_phone_numbers() {
        for (input, expected) in [
            ("call 050-1234567", "call [phone redacted]"),
            ("call 0501234567 now", "call [phone redacted] now"),
            ("052 123 4567", "[phone redacted]"),
            ("054-123-4567!", "[phone redacted]!"),
            ("+972 50-123-4567", "[phone redacted]"),
            ("+972501234567", "[phone redacted]"),
            ("+972-3-1234567", "[phone redacted]"),
            ("972501234567", "[phone redacted]"),
            ("00972501234567", "[phone redacted]"),
            ("office 03-1234567", "office [phone redacted]"),
            ("Jerusalem: 02 6543210.", "Jerusalem: [phone redacted]."),
            ("(03) 123-4567", "([phone redacted]"),
            ("voip 077-1234567", "voip [phone redacted]"),
            ("US +1 (555) 123-4567", "US [phone redacted]"),
            ("UK +44 20 7946 0958", "UK [phone redacted]"),
            ("טלפון:0501234567", "טלפון:[phone redacted]"),
            ("\u{200E}+972 50 123 4567\u{200E}", "\u{200E}[phone redacted]\u{200E}"),
        ] {
            assert_eq!(r(input), expected, "{input}");
        }
    }

    #[test]
    fn several_numbers_in_a_row() {
        assert_eq!(r("050-1234567 052-7654321"), "[phone redacted] [phone redacted]");
        assert_eq!(r("050 1234567 2024"), "[phone redacted] 2024");
        assert_eq!(r("id 123456782 phone 0501234567"), "id [ID redacted] phone [phone redacted]");
        assert_eq!(r("123456782\n0501234567"), "[ID redacted]\n[phone redacted]");
    }

    #[test]
    fn leaves_dates_amounts_and_codes_alone() {
        for s in [
            "meeting on 12.05.2024 at 10:30",
            "2024-05-12",
            "12/05/2024",
            "05/12/24",
            "1990-2024",
            "total ₪1,250.00",
            "₪123456782",
            "$123456782",
            "paid 123456782.50",
            "amount 1 250 000",
            "1,234,567,890",
            "order #123456782",
            "order 123456789",
            "ORD123456782",
            "INV-123456782",
            "tracking 12345678901234",
            "RR123456785IL",
            "IL620108000000099999999",
            "4580 1234 5678 9012",
            "50%",
            "v2.0.5012345678",
            "room 101, floor 3",
            "1234567",
            "15551234567",
            "call me at extension 2045",
        ] {
            assert_eq!(r(s), s, "false positive in {s:?}");
        }
    }

    #[test]
    fn respects_options() {
        let s = "id 123456782 phone 0501234567";
        assert_eq!(redact_with(s, Options { ids: false, phones: true }), "id 123456782 phone [phone redacted]");
        assert_eq!(redact_with(s, Options { ids: true, phones: false }), "id [ID redacted] phone 0501234567");
        assert_eq!(redact_with(s, Options { ids: false, phones: false }), s);
        assert!(matches!(redact_with("no digits", ALL), Cow::Borrowed(_)));
    }
}
