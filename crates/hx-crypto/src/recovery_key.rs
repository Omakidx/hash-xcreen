//! The human form of the recovery key (docs/ipc.md section 34, decision 41).
//!
//! 30 characters of **Crockford base32** (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, upper case, no check
//! symbol): 150 bits. privd draws [`ENTROPY_LEN`] bytes from `getrandom` and uses the first 150
//! bits ([`from_entropy`]); the **canonical value** is the 30 characters without separators, and
//! that string is the rustic password and the plaintext of the sealed box. It is shown in groups
//! of five separated by `-` ([`display`]); a client normalizes what the user typed ([`normalize`])
//! and refuses anything that is not 30 alphabet characters.
//!
//! Every buffer that holds a key is `Zeroizing`; nothing here prints or logs one.

use zeroize::Zeroizing;

use crate::encoding::{CROCKFORD, crockford_value};

/// Characters of the canonical key.
pub const RECOVERY_KEY_LEN: usize = 30;
/// Bytes of entropy privd draws (152 bits; the first 150 are used).
pub const ENTROPY_LEN: usize = 19;
/// Characters in a group of the display form.
pub const GROUP_LEN: usize = 5;

/// The canonical key (30 ASCII bytes) from the first 150 bits of `entropy`.
#[must_use]
pub fn from_entropy(entropy: &[u8; ENTROPY_LEN]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(RECOVERY_KEY_LEN));
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for byte in entropy {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 && out.len() < RECOVERY_KEY_LEN {
            bits -= 5;
            out.push(CROCKFORD[((acc >> bits) & 31) as usize]);
        }
        acc &= (1 << bits) - 1;
    }
    out
}

/// Whether `key` is a canonical key: exactly 30 characters of the upper-case alphabet.
#[must_use]
pub fn is_canonical(key: &[u8]) -> bool {
    key.len() == RECOVERY_KEY_LEN && key.iter().all(|c| CROCKFORD.contains(c))
}

/// The display form of a canonical key: six groups of five, separated by `-`. `None` if `key` is
/// not canonical.
#[must_use]
pub fn display(key: &[u8]) -> Option<Zeroizing<String>> {
    if !is_canonical(key) {
        return None;
    }
    let mut s = Zeroizing::new(String::with_capacity(RECOVERY_KEY_LEN + 5));
    for (i, c) in key.iter().enumerate() {
        if i > 0 && i % GROUP_LEN == 0 {
            s.push('-');
        }
        s.push(char::from(*c));
    }
    Some(s)
}

/// The canonical key from what a user typed: `-` and spaces are dropped, letters are upper-cased
/// and `O`, `I` and `L` read as Crockford allows. `None` if the result is not 30 alphabet
/// characters.
#[must_use]
pub fn normalize(typed: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(RECOVERY_KEY_LEN));
    for c in typed.chars().filter(|c| *c != '-' && !c.is_whitespace()) {
        if out.len() == RECOVERY_KEY_LEN {
            return None;
        }
        out.push(CROCKFORD[usize::from(crockford_value(c)?)]);
    }
    (out.len() == RECOVERY_KEY_LEN).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_150_bits_become_30_symbols() {
        // All zero bits: 30 zeros. All one bits: 30 'Z' (the 2 spare bits are not used).
        assert_eq!(&from_entropy(&[0; ENTROPY_LEN])[..], &[b'0'; 30][..]);
        assert_eq!(&from_entropy(&[0xFF; ENTROPY_LEN])[..], &[b'Z'; 30][..]);
        // 0b00001_00010_00011_... : the symbols are the successive 5-bit values.
        let mut e = [0u8; ENTROPY_LEN];
        // bits 00001 00010 00011 00100 -> bytes 0000 1000 | 1000 0110 | 0100 ....
        e[0] = 0b0000_1000;
        e[1] = 0b1000_0110;
        e[2] = 0b0100_0000;
        let k = from_entropy(&e);
        assert_eq!(&k[..4], b"1234");
    }

    #[test]
    fn a_key_is_canonical_and_displays_in_six_groups() {
        let k = from_entropy(&[0xA5; ENTROPY_LEN]);
        assert!(is_canonical(&k));
        let shown = display(&k).unwrap();
        assert_eq!(shown.len(), 35);
        assert_eq!(shown.split('-').count(), 6);
        assert!(shown.split('-').all(|g| g.len() == 5));
        assert_eq!(shown.replace('-', "").as_bytes(), &k[..]);
        assert!(display(b"short").is_none());
        assert!(!is_canonical(&[b'U'; 30]), "U is not in the alphabet");
        assert!(!is_canonical(&[b'a'; 30]), "upper case only");
    }

    #[test]
    fn typed_keys_are_normalized_the_crockford_way() {
        let k = from_entropy(&[0x3C; ENTROPY_LEN]);
        let shown = display(&k).unwrap();
        let lower = shown.to_lowercase();
        assert_eq!(&normalize(&lower).unwrap()[..], &k[..]);
        assert_eq!(
            &normalize(&format!(" {} ", shown.as_str())).unwrap()[..],
            &k[..]
        );
        assert_eq!(&normalize(&shown.replace('-', " ")).unwrap()[..], &k[..]);
        // O reads as 0, I and L as 1.
        assert_eq!(
            &normalize(&"OIL".repeat(10)).unwrap()[..],
            &b"011".repeat(10)[..]
        );
        assert!(normalize("ABCDE").is_none(), "too short");
        assert!(normalize(&"A".repeat(31)).is_none(), "too long");
        assert!(
            normalize(&format!("U{}", "A".repeat(29))).is_none(),
            "U is refused"
        );
        assert!(normalize(&format!("é{}", "A".repeat(29))).is_none());
    }

    #[test]
    fn different_entropy_gives_different_keys() {
        let mut seen = std::collections::HashSet::new();
        for n in 0..200u8 {
            let mut e = [n; ENTROPY_LEN];
            e[7] = n.wrapping_mul(13);
            assert!(seen.insert(from_entropy(&e).to_vec()));
        }
    }
}
