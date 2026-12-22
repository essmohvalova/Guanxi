//! Canonical lowercase HTTPS DNS origin validation with RFC 6761/6762/8375 special-use TLD
//! rejection and pure-`std` RFC 3492 + RFC 5891 IDNA subset validation (Unicode 16.0.0).
//!
//! # Supported IDNA subset (Gate 1, pure-`std`)
//! - Exact RFC 3492 bootstring decoding of `xn--<body>` A-labels (`<= 63` decoded scalars,
//!   non-empty basic prefix before `-`, at least one non-ASCII scalar, overflow-safe arithmetic).
//! - RFC 5891 §4.2.3.1 hyphen rules: rejects leading/trailing `-` and `--` at positions 3..=4
//!   on both raw non-`xn--` ASCII labels and decoded Unicode U-labels.
//! - RFC 5891 §4.2.3.2 leading combining marks: rejects any decoded U-label whose first scalar
//!   is in Unicode 16.0.0 General Category `M` (`Mn`, `Mc`, `Me`, e.g. `xn--a-wbb.example`).
//! - RFC 5891 §4.2.3.1 Unicode Normalization Form C (UAX #15): rejects non-NFC U-labels
//!   (decomposed combining sequences like `xn--e-xbb.example`, canonical singletons/exclusions
//!   like `U+212B`, non-canonically-ordered marks, decomposed Hangul Jamo, and re-orderable
//!   precomposed+mark pairs such as `é + U+0323`).
//! - Rejects decoded DNS label separators (`.`, `U+3002`, `U+FF0E`, `U+FF61`), uppercase /
//!   titlecase / case-folding non-canonical code points (`ch.is_uppercase() || ch.to_lowercase() != ch`),
//!   control/whitespace characters, Unicode non-characters, Private Use Area, `170/170 Cf` format
//!   characters, variation selectors, tag characters, and invisible fillers.
//!
//! # Explicit non-goals / deferred checks (tracked for S1 full IDNA evaluation)
//! - Full RFC 5892 `DISALLOWED`/`UNASSIGNED` character class tables (beyond the blocked
//!   control/invisible/PUA/uppercase/non-NFC/label-separator sets), full Unicode `CaseFolding`
//!   edge cases not caught by `is_uppercase() || to_lowercase() != ch` (e.g., lowercase Cherokee
//!   `U+13F8..=U+13FD` / `U+AB70..=U+ABBF`, `U+017F`, `U+00B5`; note uppercase Cherokee
//!   `U+13A0..=U+13F5` is already rejected by `is_uppercase()`), RFC 5893 Bidi mixing rules
//!   within a single label, and RFC 5892 Appendix A `CONTEXTO` rules (`CONTEXTJ` ZWJ/ZWNJ are
//!   already unconditionally rejected as `Cf`, stricter than RFC 5892).
//! - Public Suffix List (PSL) registrable-domain boundaries (belongs to Tier-0 `guanxid`).

/// Special-use DNS suffixes forbidden as canonical Vault/TOFU destinations.
///
/// Preserves `.example` and `.example.com` (used by golden fixtures and tests).
const FORBIDDEN_SPECIAL_TLDS: [&str; 6] = [
    "localhost",
    "local",
    "internal",
    "localdomain",
    "onion",
    "arpa", // covers .home.arpa, .in-addr.arpa, .ip6.arpa (checked explicitly below too)
];

/// Validates that `origin` is a canonical lowercase HTTPS DNS origin (`https://<host>[:<port>]`).
///
/// Pure `std` checks:
/// - exact lowercase `"https://"` scheme, no path/query/fragment/userinfo/whitespace/control chars;
/// - optional `:port` of ASCII digits `1..=65535`, no leading `'0'` or `'+'`, and `port != 443`;
/// - ASCII lowercase DNS hostname (`<= 253` bytes, `>= 2` labels, each `1..=63` bytes without
///   leading/trailing `-`), blocking Unicode homoglyphs (IDN must use valid Punycode `xn--...`);
/// - rejects RFC 6761/6762/8375 special-use suffixes (`.localhost`, `.local`, `.internal`,
///   `.home.arpa`, `.in-addr.arpa`, `.ip6.arpa`, `.localdomain`, `.onion`) while keeping
///   `.example` and `.example.com` valid;
/// - strict RFC 3696 / ICANN TLD rule (all-alpha `>= 2` or valid Punycode `xn--...`), blocking
///   decimal/octal/hex IPv4 smuggling (`127.0.0.1`, `0177.0.0.1`, `0x7f.0x0.0x0.0x1`) and IPv6
///   literals (`[::1]`);
/// - pure-`std` Unicode 16.0.0 IDNA subset on `xn--` labels: RFC 3492 decoding, RFC 5891
///   edge-hyphen/R-LDH rules, RFC 5891 §4.2.3.2 leading combining mark (`Mn`/`Mc`/`Me`) rejection,
///   exact UAX #15 NFC normalization check, lowercase/label-separator enforcement, and blocking of
///   controls, whitespace, non-characters, PUA, `Cf`, variation selectors, and invisible fillers
///   (full RFC 5892/5893/PSL deferred to S1).
///
/// ```
/// use guanxi_contract::vault_ipc::is_canonical_https_origin;
///
/// assert!(is_canonical_https_origin("https://api.example.com"));
/// assert!(is_canonical_https_origin("https://api.example.com:8443"));
/// assert!(is_canonical_https_origin("https://xn--80aswg.xn--p1ai"));
/// assert!(!is_canonical_https_origin("https://example.com:443"));
/// assert!(!is_canonical_https_origin("https://0x7f.0x0.0x0.0x1"));
/// assert!(!is_canonical_https_origin("https://localhost"));
/// assert!(!is_canonical_https_origin("https://router.local"));
/// assert!(!is_canonical_https_origin("https://xn--a1.com"));
/// ```
pub fn is_canonical_https_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty()
        || authority.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b'[' | b']')
        })
    {
        return false;
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return false;
            }
            (h, Some(p))
        }
        None => (authority, None),
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || port_str.starts_with('0')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        if port == 0 || port == 443 {
            return false;
        }
    }

    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || !host
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        return false;
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if label.as_bytes().get(2..4) == Some(b"--") && !label.starts_with("xn--") {
            return false;
        }
        if let Some(puny_body) = label.strip_prefix("xn--") {
            if !is_valid_punycode_body(puny_body) {
                return false;
            }
        }
    }

    let tld = labels[labels.len() - 1];
    if FORBIDDEN_SPECIAL_TLDS.contains(&tld) {
        return false;
    }
    // Explicitly guard multi-label special-use suffixes even if FORBIDDEN_SPECIAL_TLDS narrows.
    if host.ends_with(".home.arpa")
        || host.ends_with(".in-addr.arpa")
        || host.ends_with(".ip6.arpa")
    {
        return false;
    }

    let is_alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase());
    let is_punycode_tld = tld.starts_with("xn--") && tld.len() >= 6;
    is_alpha_tld || is_punycode_tld
}

/// Validates the body of an ASCII-lowercased `xn--<body>` label per RFC 3492 bootstring decoding.
fn is_valid_punycode_body(puny_body: &str) -> bool {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    if puny_body.is_empty() || puny_body.len() > 59 {
        return false;
    }

    let (basic, encoded) = match puny_body.rsplit_once('-') {
        Some((b, e)) => {
            // RFC 3492 §3.1: delimiter '-' must not appear when the basic part is empty.
            if b.is_empty() {
                return false;
            }
            (b, e)
        }
        None => ("", puny_body),
    };
    // An IDNA A-label must carry at least one encoded non-ASCII code point after the last '-'.
    if encoded.is_empty() {
        return false;
    }

    let mut decoded = ['\0'; 63];
    let mut output_len = 0usize;
    for b in basic.bytes() {
        decoded[output_len] = char::from(b);
        output_len += 1;
    }
    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut pos = 0usize;
    let enc_bytes = encoded.as_bytes();
    let mut saw_non_ascii = false;

    while pos < enc_bytes.len() {
        let oldi = i;
        let mut w: u32 = 1;
        let mut k: u32 = BASE;
        loop {
            if pos >= enc_bytes.len() {
                return false;
            }
            let b = enc_bytes[pos];
            pos += 1;
            let digit = if b.is_ascii_lowercase() {
                u32::from(b - b'a')
            } else if b.is_ascii_digit() {
                26 + u32::from(b - b'0')
            } else {
                return false;
            };
            i = match digit.checked_mul(w).and_then(|v| i.checked_add(v)) {
                Some(next) => next,
                None => return false,
            };
            let t = if k <= bias {
                TMIN
            } else if k >= bias.saturating_add(TMAX) {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = match w.checked_mul(BASE - t) {
                Some(next) => next,
                None => return false,
            };
            k = match k.checked_add(BASE) {
                Some(next) => next,
                None => return false,
            };
        }

        let len_plus_one = match output_len.checked_add(1) {
            Some(v) if v <= 63 => v,
            _ => return false,
        };
        let len_plus_one_u32 = len_plus_one as u32;
        let is_first = output_len == basic.len();
        let mut delta = i - oldi;
        delta = if is_first { delta / DAMP } else { delta / 2 };
        delta = delta.saturating_add(delta / len_plus_one_u32);
        let mut ak: u32 = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            ak = ak.saturating_add(BASE);
        }
        bias = ak + ((BASE - TMIN + 1) * delta) / (delta + SKEW);

        n = match n.checked_add(i / len_plus_one_u32) {
            Some(next) => next,
            None => return false,
        };
        i %= len_plus_one_u32;
        if n < INITIAL_N {
            return false;
        }
        let Some(ch) = char::from_u32(n) else {
            return false;
        };
        if ch.is_control()
            || ch.is_whitespace()
            || (0xFDD0..=0xFDEF).contains(&n)
            || (n & 0xFFFE) == 0xFFFE
            || super::is_invisible_or_format_char(ch)
            || ch.is_uppercase()
            || ch.to_lowercase().ne(std::iter::once(ch))
            || matches!(
                ch,
                '.' | '\u{2065}'
                    | '\u{3002}'
                    | '\u{FF0E}'
                    | '\u{FF61}'
                    | '\u{E000}'..='\u{F8FF}'
                    | '\u{FFFC}'..='\u{FFFD}'
                    | '\u{F0000}'..='\u{FFFFD}'
                    | '\u{100000}'..='\u{10FFFD}'
            )
        {
            return false;
        }
        let insert_idx = i as usize;
        decoded.copy_within(insert_idx..output_len, insert_idx + 1);
        decoded[insert_idx] = ch;
        i = match i.checked_add(1) {
            Some(next) => next,
            None => return false,
        };
        saw_non_ascii = true;
        output_len = len_plus_one;
    }

    // RFC 5891 §4.2.3.1 (edge hyphens, R-LDH "--" at 3..=4, NFC) & §4.2.3.2 (leading combining mark).
    let label_chars = &decoded[..output_len];
    saw_non_ascii
        && output_len > 0
        && label_chars[0] != '-'
        && label_chars[output_len - 1] != '-'
        && !(output_len >= 4 && label_chars[2] == '-' && label_chars[3] == '-')
        && !super::idna_tables::is_combining_mark(label_chars[0])
        && super::idna_tables::is_nfc_label(label_chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_https_origin_blocks_smuggling_special_tlds_and_bad_punycode() {
        for good in [
            "https://example.com",
            "https://api.example",
            "https://api.example.com:8443",
            "https://sub-1.example.co.uk",
            "https://xn--80aswg.xn--p1ai",
            "https://xn--e1afmkfd.xn--p1ai:9443",
            "https://xn--bcher-kva.example", // bücher.example
            "https://xn--fsq.example",       // 例.example
            "https://xn---a-wka.example",    // ü-a (leading basic '-')
            "https://xn---1-kmcq.example",   // рф-1 (leading basic '-')
            "https://xn---1-pt3c.example",   // 例-1 (leading basic '-')
            "https://xn---1-0p7k.example",   // 한-1 (leading basic '-')
            "https://xn--9ca.example",       // é.example (canonical NFC U+00E9)
            "https://xn--qlg.example",       // ệ.example (canonical NFC U+1EC7)
            "https://xn--o39a.example",      // 가.example (canonical NFC Hangul syllable)
            "https://xn--3e0b707e.example",  // 한국.example (canonical NFC Hangul)
            "https://xn--strae-oqa.example", // straße.example (IDNA2008 lowercase ß)
        ] {
            assert!(
                is_canonical_https_origin(good),
                "expected canonical origin {good:?} to pass"
            );
        }

        let long_puny_bad = format!("https://xn--{}.com", "z".repeat(59));
        for bad in [
            "http://example.com",
            "HTTPS://example.com",
            "https://Example.com",
            "https://example.com:443",
            "https://example.com:+8443",
            "https://example.com:0443",
            "https://example.com:0",
            "https://example.com:65536",
            "https://example.com/",
            "https://example.com/path",
            "https://example.com?q=1",
            "https://example.com#frag",
            "https://user@example.com",
            "https://localhost",
            "https://foo.localhost",
            "https://printer.local",
            "https://api.internal",
            "https://nas.home.arpa",
            "https://1.0.0.127.in-addr.arpa",
            "https://1.0.0.0.ip6.arpa",
            "https://box.localdomain",
            "https://hidden.onion",
            "https://127.0.0.1",
            "https://0177.0.0.1",
            "https://0x7f.0x0.0x0.0x1",
            "https://0x7f.1",
            "https://0x7f000001",
            "https://[::1]",
            "https://[::1]:8443",
            "https://example.com.",
            "https://.example.com",
            "https://a..b.com",
            "https://-bad.com",
            "https://bad-.com",
            "https://ab--cd.example",
            "https://zz--123.com",
            "https://xn--.com",
            "https://xn---tda.com", // non-canonical empty basic part (RFC 3492 §3.1)
            "https://xn---80aswg.com", // non-canonical empty basic part (RFC 3492 §3.1)
            "https://xn----eha.example", // decoded starts with '-' ("-ü")
            "https://xn--a--tda.example", // decoded ends with '-' ("a©-")
            "https://xn--ab--c-ova.example", // decoded has "--" at positions 3-4 ("ab--cü")
            "https://xn--a1.com",
            "https://xn--foo-.com",
            "https://xn--999999999999.com",
            "https://xn--zzzzzz.com",
            "https://xn--1h1l3hq.com",
            "https://xn--927n4kh.com",
            "https://xn--65wo3ex.com",
            "https://xn--cbs0qw.com",
            "https://xn--wkx0bs9js.com",
            long_puny_bad.as_str(),
            "https://xn--a.com",              // U+0080 control char
            "https://xn--aa.com",             // control char
            "https://xn--1ug.com",            // U+200D ZWJ
            "https://xn--a-dmc.com",          // U+061C Arabic Letter Mark
            "https://xn--a-vca.com",          // U+00AD Soft Hyphen
            "https://xn--a-4ba.com",          // U+00A0 NBSP
            "https://xn--a-egb.com",          // U+034F Combining Grapheme Joiner
            "https://xn--a-3bh.com",          // U+115F Hangul Choseong Filler
            "https://xn--a-5bh.com",          // U+1160 Hangul Jungseong Filler
            "https://xn--a-qyj.com",          // U+17B4 Khmer Vowel Inherent Aq
            "https://xn--a-syj.com",          // U+17B5 Khmer Vowel Inherent Aa
            "https://xn--a-v3j.com",          // U+180E Mongolian Vowel Separator
            "https://xn--a-ein.com",          // U+2028 Line Separator
            "https://xn--a-53t.com",          // U+3000 Ideographic Space
            "https://xn--a-ipu.com",          // U+3164 Hangul Filler
            "https://xn--a-fw0i.com",         // U+FFA0 Halfwidth Hangul Filler
            "https://xn--a-w49h.com",         // U+FDD0 non-character
            "https://xn--a-s10i.com",         // U+FFFE non-character
            "https://xn--a-p17s.com",         // U+1FFFE non-character
            "https://xn--a-4rq.com",          // U+2800 Braille Pattern Blank
            "https://xn--a-i89h.com",         // U+FE0F Variation Selector-16
            "https://xn--a-u011m.com",        // U+E0001 Language Tag
            "https://xn--a-m211m.com",        // U+E0020 Tag Space
            "https://xn--a-fg21m.com",        // U+E0100 Variation Selector-17
            "https://xn--a-i10i.com",         // U+FFF9 Interlinear Annotation Anchor
            "https://xn--a-q10i.com",         // U+FFFD Replacement Character
            "https://xn--a-rkc.com",          // U+0600 Arabic Number Sign
            "https://xn--a-dk8q.com",         // U+1D159 Musical Symbol Null Notehead
            "https://xn--a-so7g.com",         // U+E000 Private Use Area
            "https://xn--a-g47h.com",         // U+F8FF Private Use Area
            "https://xn--a-p081n.com",        // U+F0000 Supplementary Private Use Area-A
            "https://xn--a-d023p.com",        // U+10FFFD Supplementary Private Use Area-B
            "https://\u{0430}pple.com",       // Cyrillic 'а' homoglyph
            "https://xn--a-wbb.example", // leading Mn combining mark U+0301 + 'a' (RFC 5891 §4.2.3.2)
            "https://xn--a-5wd.example", // leading Mc spacing combining mark U+093E + 'a'
            "https://xn--a-psn.example", // leading Me enclosing combining mark U+20DD + 'a'
            "https://xn--e-xbb.example", // non-NFC decomposed 'e' + U+0301 (RFC 5891 §4.2.3.1)
            "https://xn--9ca45i.example", // non-NFC precomposed 'é' + U+0323 (reorders to ẹ + U+0301)
            "https://xn--72g.example",    // non-NFC singleton U+212B ANGSTROM SIGN
            "https://xn--ypd8q.example",  // non-NFC decomposed Hangul Jamo U+1100 + U+1161
            "https://xn--dca.example",    // uppercase U+00C9 ('É') in Punycode U-label
            "https://xn--pple-fr20c.example", // Unicode Lu mathematical bold '𝐀' + "pple"
            "https://xn--a-tun.example",  // Unicode Lu double-struck capital 'ℂ' + 'a'
            "https://xn--a-unb.example",  // Unicode Lu Greek upsilon with hook 'ϒ' + 'a'
            "https://xn--ab-r13a.example", // ideographic full stop U+3002 inside label
        ] {
            assert!(
                !is_canonical_https_origin(bad),
                "expected non-canonical origin {bad:?} to be rejected"
            );
        }
    }
}
