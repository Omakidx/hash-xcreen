//! The fixed OAuth client file of the Drive helper, `drive-client.json` (docs/ipc.md section 29 a).
//!
//! One parser, shared by the Drive helper (`hx-backup-worker`, which reads the file at start) and
//! the installer (`hx-agent`, which checks it before it enables `hx-drive.socket`). It lives here
//! because `hx-agent` must never depend on the worker (rustic, OpenDAL and an HTTP client), and
//! this crate has no dependency beyond `zeroize` and `thiserror`.
//!
//! The format is deliberately narrower than JSON so that the parser can be a few lines with no
//! escape handling: an object with **exactly** the two string members `client_id` and
//! `client_secret` (each once, in either order), each value 1 to 256 bytes of printable ASCII
//! (`0x21..=0x7e`) **without a double quote or a backslash**, whitespace only between tokens, and
//! the whole file at most 4 KiB. Anything else, including an escape sequence, a nested value, a
//! third key or trailing bytes, is refused. The secret of an installed-app client is not
//! confidential (Google says so), but it is still never put in an error text or in `Debug`.

use std::fmt;

use zeroize::Zeroizing;

/// Where the release ships the client file (docs/ipc.md section 29 a): read by the Drive helper
/// and checked by the installer.
pub const CLIENT_FILE: &str = "/usr/lib/hx/current/drive-client.json";
/// Largest file, in bytes.
pub const MAX_FILE_BYTES: usize = 4096;
/// Longest value, in bytes.
pub const MAX_VALUE_BYTES: usize = 256;

/// Why a client file is refused. The text names the rule, never the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClientFileError {
    /// Longer than [`MAX_FILE_BYTES`].
    #[error("file too large")]
    TooLarge,
    /// Not the documented format.
    #[error("{0}")]
    Invalid(&'static str),
}

/// The parsed client.
#[derive(Clone, PartialEq, Eq)]
pub struct DriveClient {
    client_id: String,
    client_secret: Zeroizing<String>,
}

impl fmt::Debug for DriveClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriveClient").finish_non_exhaustive()
    }
}

impl DriveClient {
    /// The OAuth client id.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The OAuth client secret.
    pub fn client_secret(&self) -> &str {
        &self.client_secret
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8, what: &'static str) -> Result<(), ClientFileError> {
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(ClientFileError::Invalid(what))
        }
    }

    /// A string: `"`, bytes of printable ASCII other than `"` and `\`, `"`.
    fn string(&mut self) -> Result<&'a [u8], ClientFileError> {
        self.eat(b'"', "not the documented JSON object")?;
        let start = self.i;
        loop {
            match self.b.get(self.i) {
                Some(b'"') => break,
                Some(b'\\') => {
                    return Err(ClientFileError::Invalid("a backslash is not allowed"));
                }
                Some(0x21..=0x7e) => self.i += 1,
                _ => {
                    return Err(ClientFileError::Invalid(
                        "values are printable ASCII without a quote or a backslash",
                    ));
                }
            }
        }
        let s = &self.b[start..self.i];
        self.i += 1;
        Ok(s)
    }
}

fn value(s: &[u8], what: &'static str) -> Result<String, ClientFileError> {
    if s.is_empty() || s.len() > MAX_VALUE_BYTES {
        return Err(ClientFileError::Invalid(what));
    }
    // Printable ASCII was checked while scanning, so this cannot fail.
    String::from_utf8(s.to_vec()).map_err(|_| ClientFileError::Invalid(what))
}

/// Parses the content of `drive-client.json`.
///
/// # Errors
/// [`ClientFileError::TooLarge`] above 4 KiB; [`ClientFileError::Invalid`] unless the content is
/// exactly the object described in the module documentation.
pub fn parse(bytes: &[u8]) -> Result<DriveClient, ClientFileError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ClientFileError::TooLarge);
    }
    const SHAPE: &str = "not the documented JSON object";
    let mut c = Cursor { b: bytes, i: 0 };
    let mut id: Option<Vec<u8>> = None;
    let mut secret: Option<Zeroizing<Vec<u8>>> = None;
    c.ws();
    c.eat(b'{', SHAPE)?;
    for n in 0..2 {
        c.ws();
        let key = c.string()?;
        c.ws();
        c.eat(b':', SHAPE)?;
        c.ws();
        let v = c.string()?;
        match key {
            b"client_id" if id.is_none() => id = Some(v.to_vec()),
            b"client_secret" if secret.is_none() => secret = Some(Zeroizing::new(v.to_vec())),
            _ => return Err(ClientFileError::Invalid(SHAPE)),
        }
        c.ws();
        if n == 0 {
            c.eat(b',', SHAPE)?;
        }
    }
    c.eat(b'}', SHAPE)?;
    c.ws();
    if c.i != bytes.len() {
        return Err(ClientFileError::Invalid("bytes after the object"));
    }
    let (Some(id), Some(secret)) = (id, secret) else {
        return Err(ClientFileError::Invalid(SHAPE));
    };
    let client_id = value(&id, "client_id: 1 to 256 printable ASCII bytes")?;
    let client_secret = Zeroizing::new(value(
        &secret,
        "client_secret: 1 to 256 printable ASCII bytes",
    )?);
    Ok(DriveClient {
        client_id,
        client_secret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &[u8] =
        br#"{"client_id":"1234-abc.apps.example","client_secret":"fake-secret-value"}"#;

    #[test]
    fn the_documented_object_parses_in_either_order_and_with_whitespace() {
        let c = parse(OK).unwrap();
        assert_eq!(c.client_id(), "1234-abc.apps.example");
        assert_eq!(c.client_secret(), "fake-secret-value");
        let c = parse(b" {\n \"client_secret\" : \"s\" ,\n\t\"client_id\":\"i\"\n}\n").unwrap();
        assert_eq!((c.client_id(), c.client_secret()), ("i", "s"));
        let both_256 = format!(
            r#"{{"client_id":"{}","client_secret":"{}"}}"#,
            "a".repeat(256),
            "b".repeat(256)
        );
        assert!(parse(both_256.as_bytes()).is_ok());
    }

    #[test]
    fn everything_else_is_refused() {
        let long = format!(
            r#"{{"client_id":"{}","client_secret":"b"}}"#,
            "a".repeat(257)
        );
        let long_secret = format!(
            r#"{{"client_id":"a","client_secret":"{}"}}"#,
            "b".repeat(257)
        );
        let cases: Vec<&[u8]> = vec![
            br#"{"client_id":"a"}"#,
            br#"{"client_secret":"a"}"#,
            br#"{"client_id":"a","client_secret":"b","x":"1"}"#,
            br#"{"client_id":"a","client_id":"b"}"#,
            br#"{"client_secret":"a","client_secret":"b"}"#,
            br#"{"client_id":"a","other":"b"}"#,
            br#"{"client_id":"","client_secret":"b"}"#,
            br#"{"client_id":"a","client_secret":""}"#,
            br#"{"client_id":"a b","client_secret":"b"}"#,
            br#"{"client_id":"a","client_secret":"b\n"}"#,
            br#"{"client_id":"a","client_secret":"b\"c"}"#,
            b"{\"client_id\":\"a\",\"client_secret\":\"\\u0041\"}",
            br#"{"client_id":"a","client_secret":1}"#,
            br#"{"client_id":"a","client_secret":null}"#,
            br#"{"client_id":"a","client_secret":["b"]}"#,
            br#"{"client_id":"a","client_secret":"b"}x"#,
            br#"{"client_id":"a","client_secret":"b"} {}"#,
            br#"{"client_id":"a","client_secret":"b",}"#,
            br#"{"client_id":"a" "client_secret":"b"}"#,
            br#"{"client_id":"a","client_secret":"b""#,
            b"{\"client_id\":\"a\",\"client_secret\":\"b\xc3\xa9\"}",
            b"{\"client_id\":\"a\",\"client_secret\":\"b\x7f\"}",
            b"{\"client_id\":\"a\",\"client_secret\":\"b\0\"}",
            br#"[]"#,
            br#"{}"#,
            b"",
            long.as_bytes(),
            long_secret.as_bytes(),
        ];
        for bad in cases {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn the_size_cap_is_exact() {
        let mut ok = OK.to_vec();
        ok.resize(MAX_FILE_BYTES, b' ');
        assert!(parse(&ok).is_ok());
        ok.push(b' ');
        assert_eq!(parse(&ok).unwrap_err(), ClientFileError::TooLarge);
    }

    #[test]
    fn debug_and_errors_never_carry_the_values() {
        let c =
            parse(br#"{"client_id":"visible-id-1","client_secret":"hidden-secret-1"}"#).unwrap();
        let t = format!("{c:?}");
        assert!(!t.contains("hidden") && !t.contains("visible"), "{t}");
        let e = parse(br#"{"client_id":"hidden-id","client_secret":"a b"}"#)
            .unwrap_err()
            .to_string();
        assert!(!e.contains("hidden"), "{e}");
    }
}
