//! The series ID of a customer network: how the network's name is written in
//! it and read back.

use std::fmt::Write;

/// What the part of a time series ID after the policy ID starts with when the
/// series is that of a customer network.
const NETWORK_SERIES_PREFIX: &str = "net:";

/// Returns `net:<encoded name>`, the part after the `/` in the ID of the time
/// series of the customer network `name`.
///
/// The whole ID is `<policy id>/net:<encoded name>`. The name is
/// percent-encoded over its UTF-8 bytes: only `A`–`Z`, `a`–`z`, `0`–`9`, `-`,
/// `.`, `_` and `~` stay as they are, and every other byte becomes `%` and two
/// uppercase hexadecimal digits. The result therefore never contains a `/`.
///
/// `name` is the name as stored, as in
/// [`PolicyNetwork::name`](super::PolicyNetwork::name), which is never empty.
/// [`decode_network_series`] reads it back, and refuses what this returns for
/// an empty name.
///
/// # Examples
///
/// The ID of the network `본사 1층/A(동)` in policy 7 is
/// `7/net:%EB%B3%B8%EC%82%AC%201%EC%B8%B5%2FA%28%EB%8F%99%29`:
///
/// ```
/// use review_protocol::types::{decode_network_series, encode_network_series};
///
/// let series = encode_network_series("본사 1층/A(동)");
/// assert_eq!(series, "net:%EB%B3%B8%EC%82%AC%201%EC%B8%B5%2FA%28%EB%8F%99%29");
/// assert_eq!(
///     format!("{}/{series}", 7),
///     "7/net:%EB%B3%B8%EC%82%AC%201%EC%B8%B5%2FA%28%EB%8F%99%29"
/// );
/// assert_eq!(decode_network_series(&series).as_deref(), Some("본사 1층/A(동)"));
/// ```
#[must_use]
pub fn encode_network_series(name: &str) -> String {
    let mut series = String::with_capacity(NETWORK_SERIES_PREFIX.len() + name.len());
    series.push_str(NETWORK_SERIES_PREFIX);
    for byte in name.bytes() {
        if is_unreserved(byte) {
            series.push(char::from(byte));
        } else {
            write!(series, "%{byte:02X}").expect("writing to a `String` never fails");
        }
    }
    series
}

/// Returns the name of the customer network that `series`, the part of a time
/// series ID after the first `/`, names, or `None` when it names none.
///
/// It accepts only what [`encode_network_series`] returns for a nonempty name,
/// so each name has exactly one ID. It refuses
///
/// - text that does not start with `net:`,
/// - lowercase hexadecimal digits,
/// - an encoded byte that needs no encoding, and an unencoded one that needs
///   it,
/// - an incomplete `%` sequence,
/// - bytes that are not UTF-8, and
/// - an empty name.
#[must_use]
pub fn decode_network_series(series: &str) -> Option<String> {
    let encoded = series.strip_prefix(NETWORK_SERIES_PREFIX)?;
    if encoded.is_empty() {
        return None;
    }
    let mut name = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let decoded = hex_value(bytes.next()?)? << 4 | hex_value(bytes.next()?)?;
            if is_unreserved(decoded) {
                return None;
            }
            name.push(decoded);
        } else if is_unreserved(byte) {
            name.push(byte);
        } else {
            return None;
        }
    }
    String::from_utf8(name).ok()
}

/// Returns whether `byte` stays as it is in an encoded name.
fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Returns the value of an uppercase hexadecimal digit.
fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documented_example_encodes_and_reads_back() {
        let name = "본사 1층/A(동)";
        let series = "net:%EB%B3%B8%EC%82%AC%201%EC%B8%B5%2FA%28%EB%8F%99%29";
        assert_eq!(encode_network_series(name), series);
        assert_eq!(decode_network_series(series).as_deref(), Some(name));
    }

    #[test]
    fn names_round_trip() {
        for (name, series) in [
            ("office 🏢", "net:office%20%F0%9F%8F%A2"),
            ("100%", "net:100%25"),
            ("%2F", "net:%252F"),
            ("/", "net:%2F"),
            ("///", "net:%2F%2F%2F"),
            ("net:a", "net:net%3Aa"),
            ("192.0.2.9", "net:192.0.2.9"),
            ("a+b\0\u{7f}", "net:a%2Bb%00%7F"),
        ] {
            assert_eq!(encode_network_series(name), series);
            assert_eq!(decode_network_series(series).as_deref(), Some(name));
        }
    }

    #[test]
    fn a_name_of_unreserved_characters_stays_as_it_is() {
        let name = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
        let series = format!("net:{name}");
        assert_eq!(encode_network_series(name), series);
        assert_eq!(decode_network_series(&series).as_deref(), Some(name));
    }

    /// Every ASCII character is either kept or encoded, and only the form that
    /// encoding gives reads back.
    #[test]
    fn each_ascii_character_has_one_form() {
        for byte in 0..=0x7f_u8 {
            let name = char::from(byte).to_string();
            let plain = format!("net:{name}");
            let encoded = format!("net:%{byte:02X}");
            let (canonical, other) =
                if byte.is_ascii_alphanumeric() || "-._~".contains(char::from(byte)) {
                    (plain, encoded)
                } else {
                    (encoded, plain)
                };
            assert_eq!(encode_network_series(&name), canonical);
            assert_eq!(decode_network_series(&canonical), Some(name));
            assert_eq!(decode_network_series(&other), None, "{other}");
        }
    }

    #[test]
    fn non_canonical_forms_are_refused() {
        for series in [
            // No `net:`.
            "",
            "office",
            "net",
            "NET:office",
            "Net:office",
            " net:office",
            "7/net:office",
            "192.0.2.9",
            // Lowercase hexadecimal digits.
            "net:%2f",
            "net:%eB%B3%B8",
            // An encoded byte that needs no encoding.
            "net:%41",
            "net:%7E",
            "net:offic%65",
            // An unencoded byte that needs it.
            "net:a b",
            "net:a/b",
            "net:a+b",
            "net:본사",
            // An incomplete or malformed `%` sequence.
            "net:%",
            "net:%2",
            "net:a%",
            "net:%2G",
            "net:%%25",
            "net:%+2",
            "net:%2본",
            // Not UTF-8: a lone continuation byte, a cut sequence, an overlong
            // `/` and a surrogate.
            "net:%80",
            "net:%EB%B3",
            "net:%FF",
            "net:%C0%AF",
            "net:%ED%A0%80",
            // An empty name.
            "net:",
        ] {
            assert_eq!(decode_network_series(series), None, "{series}");
        }
        assert_eq!(encode_network_series(""), "net:");
    }
}
