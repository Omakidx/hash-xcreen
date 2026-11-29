//! privd's client of the sealing unit `hx-credseal` (docs/ipc.md 2.2, decision 30).
//!
//! The unit is socket-activated (`/run/hx/credseal.sock`, root, 0600, `Accept=yes`) and runs one
//! fixed command, `systemd-creds encrypt --name=drive-token - -`: whatever a connection writes is
//! the plaintext, whatever it reads back is the sealed credential. privd cannot see the instance's
//! exit status, so a zero exit is no part of the check; instead [`validate_answer`] judges what
//! came back **before** anything is replaced.
//!
//! * **Timeouts.** connect 5 s, the whole answer 20 s ([`Limits::PRODUCTION`]).
//! * **Plaintext.** Written once from the caller's `Zeroizing` buffer, then `shutdown(SHUT_WR)`;
//!   the answer is read into a `Zeroizing` buffer too (a unit that echoed its input would put the
//!   plaintext there). At most 2 048 bytes go in and at most 8 KiB come out.
//! * **The answer** must be 64 to 8 192 bytes; the binary credential or its base64 text; and must
//!   not contain the plaintext or the token value, in either form. The binary check is a
//!   plausibility check (decision 49): the format has a 16-byte id and little-endian sizes, so a
//!   real answer has a byte that is not text within its first 32 bytes; the exact header layout is
//!   pinned at Gate 2.
//! * **Errors.** No socket file is [`SealError::NotInstalled`] (a host that never ran the units
//!   stage of W5c, `BACKUP_NOT_CONFIGURED`); every other failure is [`SealError::Unavailable`]
//!   (`UNAVAILABLE`, retryable) with a fixed reason that carries no content.
//!
//! The `systemd-creds` child is not `mlockall`ed (`mlockall` is not inherited) and holds the
//! plaintext in its own memory for milliseconds: an accepted risk (docs/ipc.md 2.2, section 36).

use std::io::{Read, Write};
use std::ops::Range;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use zeroize::Zeroizing;

/// Shortest acceptable answer.
pub const MIN_ANSWER: usize = 64;
/// Longest acceptable answer (8 KiB).
pub const MAX_ANSWER: usize = 8 * 1024;
/// Longest plaintext (the token JSON of docs/ipc.md 29 b).
pub const MAX_PLAINTEXT: usize = 2_048;

/// The timeouts of one exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How long to try to connect.
    pub connect: Duration,
    /// How long the unit has, from the first write to EOF.
    pub answer: Duration,
}

impl Limits {
    /// The contract's values: 5 s and 20 s.
    pub const PRODUCTION: Self = Self {
        connect: Duration::from_secs(5),
        answer: Duration::from_secs(20),
    };
}

/// Why sealing failed. The texts carry no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// There is no sealing socket (the units stage of W5c never ran).
    #[error("the sealing unit is not installed")]
    NotInstalled,
    /// The unit did not seal, or its answer was not acceptable.
    #[error("the sealing unit failed: {0}")]
    Unavailable(&'static str),
}

fn unavailable<T>(why: &'static str) -> Result<T, SealError> {
    Err(SealError::Unavailable(why))
}

/// Connects to `path` within `within`. A missing socket file is `NotInstalled`.
fn connect_within(path: &Path, within: Duration) -> Result<UnixStream, SealError> {
    let deadline = Instant::now() + within;
    let addr = match SocketAddrUnix::new(path) {
        Ok(a) => a,
        Err(_) => return unavailable("the socket path is not usable"),
    };
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| SealError::Unavailable("cannot make a socket"))?;
    loop {
        match connect(&fd, &addr) {
            Ok(()) => break,
            // The listen queue is full: try again until the deadline.
            Err(Errno::AGAIN | Errno::INTR) => {
                if Instant::now() >= deadline {
                    return unavailable("it did not accept a connection in time");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            // No socket file, or one left over with nobody listening (the socket unit is always
            // enabled, so a refusal means it is not running): the units are not set up.
            Err(Errno::NOENT | Errno::NOTDIR | Errno::CONNREFUSED) => {
                return Err(SealError::NotInstalled);
            }
            Err(_) => return unavailable("cannot connect"),
        }
    }
    let stream = UnixStream::from(fd);
    stream
        .set_nonblocking(false)
        .map_err(|_| SealError::Unavailable("cannot configure the connection"))?;
    Ok(stream)
}

/// Sends `plaintext` to the sealing unit at `socket` and returns the validated answer.
///
/// `value` is the range of the token inside `plaintext`; neither it nor the whole plaintext may
/// appear in the answer. Blocking: [`seal`] runs it on the blocking pool.
pub fn seal_blocking(
    socket: &Path,
    plaintext: &[u8],
    value: Range<usize>,
    limits: Limits,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT || value.end > plaintext.len() {
        return unavailable("the plaintext is out of bounds");
    }
    let mut stream = connect_within(socket, limits.connect)?;
    let deadline = Instant::now() + limits.answer;
    stream
        .set_write_timeout(Some(limits.answer))
        .map_err(|_| SealError::Unavailable("cannot configure the connection"))?;
    if stream.write_all(plaintext).is_err() || stream.flush().is_err() {
        return unavailable("it did not take the request");
    }
    if stream.shutdown(std::net::Shutdown::Write).is_err() {
        return unavailable("it did not take the request");
    }
    // Read to EOF, at most MAX_ANSWER bytes: one more byte than the cap proves it is too long.
    // Allocated once at the maximum (the reads below never let it grow past `MAX_ANSWER`), so a
    // reallocation never leaves a copy of an echoed plaintext behind unwiped.
    let mut answer = Zeroizing::new(Vec::with_capacity(MAX_ANSWER + 1024));
    let mut chunk = Zeroizing::new([0u8; 1024]);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return unavailable("no complete answer in time");
        }
        if stream.set_read_timeout(Some(left)).is_err() {
            return unavailable("cannot configure the connection");
        }
        match stream.read(&mut *chunk) {
            Ok(0) => break,
            Ok(n) => {
                if answer.len() + n > MAX_ANSWER {
                    return unavailable("the answer is too long");
                }
                answer.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return unavailable("no complete answer in time");
            }
            Err(_) => return unavailable("the connection broke"),
        }
    }
    validate_answer(&answer, &[plaintext, &plaintext[value]]).map_err(SealError::Unavailable)?;
    Ok(answer)
}

/// [`seal_blocking`] on the blocking pool, so that a slow unit never holds a runtime thread. The
/// plaintext moves into the task and is wiped when it ends.
pub async fn seal(
    socket: PathBuf,
    plaintext: Zeroizing<Vec<u8>>,
    value: Range<usize>,
    limits: Limits,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    tokio::task::spawn_blocking(move || seal_blocking(&socket, &plaintext, value, limits))
        .await
        .unwrap_or_else(|_| unavailable("the sealing task failed"))
}

/// Judges an answer: size, structure and the absence of `forbidden` in it, in either form.
/// The reason is a fixed text.
pub fn validate_answer(answer: &[u8], forbidden: &[&[u8]]) -> Result<(), &'static str> {
    if !(MIN_ANSWER..=MAX_ANSWER).contains(&answer.len()) {
        return Err("the answer has the wrong size");
    }
    if contains_any(answer, forbidden) {
        return Err("the answer contains the plaintext");
    }
    // Base64 text may be wrapped and newline-terminated: CR and LF are ignored wherever they are,
    // and spaces or tabs around it. Spaces inside are not (a message of plain words would pass).
    // Allocated once at the answer's length, so nothing is reallocated and wiped on drop.
    let mut candidate = Zeroizing::new(Vec::with_capacity(answer.len()));
    candidate.extend(
        answer
            .iter()
            .copied()
            .filter(|b| !matches!(b, b'\r' | b'\n')),
    );
    // A token echoed across lines is found here, not in the raw answer or its decoding.
    if contains_any(&candidate, forbidden) {
        return Err("the answer contains the plaintext");
    }
    let text = candidate.trim_ascii();
    if mixes_base64_alphabets(text) {
        return Err("the answer mixes base64 alphabets");
    }
    if let Some(decoded) = base64_decode(text) {
        let decoded = Zeroizing::new(decoded);
        // The decoding is judged like a binary answer, and may not hold the plaintext either.
        if contains_any(&decoded, forbidden) {
            return Err("the answer contains the plaintext");
        }
        return plausible_binary(&decoded);
    }
    plausible_binary(answer)
}

/// Whether `text` is made only of base64 characters of **both** alphabets, that is, has `+` or `/`
/// (standard) and `-` or `_` (URL-safe) together. Real base64 uses one alphabet; a token such as a
/// Google refresh token (`1//0g...-...`) mixes them, so an echo of one is not taken for base64.
fn mixes_base64_alphabets(text: &[u8]) -> bool {
    let all_base64 = !text.is_empty()
        && text
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='));
    all_base64
        && text.iter().any(|b| matches!(b, b'+' | b'/'))
        && text.iter().any(|b| matches!(b, b'-' | b'_'))
}

/// Whether `haystack` contains any (non-empty) needle.
fn contains_any(haystack: &[u8], needles: &[&[u8]]) -> bool {
    needles
        .iter()
        .any(|n| !n.is_empty() && haystack.windows(n.len()).any(|w| w == *n))
}

/// A credential is binary: it begins with a 16-byte id and little-endian sizes, so some byte in its
/// first 32 is neither printable ASCII nor tab, line feed or carriage return. Error text and an
/// echo of a token are text.
fn plausible_binary(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() < MIN_ANSWER {
        return Err("the answer has the wrong size");
    }
    let text_byte = |b: u8| matches!(b, 0x09 | 0x0a | 0x0d | 0x20..=0x7e);
    if bytes.iter().take(32).all(|b| text_byte(*b)) {
        return Err("the answer is text, not a credential");
    }
    Ok(())
}

/// Decodes base64 text, standard or URL-safe alphabet, padding optional, no whitespace. `None`
/// when `text` is not base64.
pub fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    let body = {
        let pad = text.iter().rev().take_while(|b| **b == b'=').count();
        if pad > 2 {
            return None;
        }
        &text[..text.len() - pad]
    };
    if body.is_empty() || body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in body {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn binary(len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        for (i, b) in v.iter_mut().enumerate() {
            *b = (i * 7 + 3) as u8;
        }
        if len > 16 {
            v[16] = 0; // a little-endian size has NUL bytes
        }
        v
    }

    fn b64(bytes: &[u8]) -> Vec<u8> {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        for c in bytes.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    out.push(T[((n >> (18 - 6 * i)) & 63) as usize]);
                } else {
                    out.push(b'=');
                }
            }
        }
        out
    }

    #[test]
    fn base64_decodes_both_alphabets_with_or_without_padding() {
        for len in 0..40usize {
            let raw: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            let text = b64(&raw);
            if raw.is_empty() {
                assert_eq!(base64_decode(&text), None);
                continue;
            }
            assert_eq!(base64_decode(&text).as_deref(), Some(&raw[..]), "{len}");
            let trimmed: Vec<u8> = text.iter().copied().filter(|b| *b != b'=').collect();
            assert_eq!(base64_decode(&trimmed).as_deref(), Some(&raw[..]));
            let url: Vec<u8> = trimmed
                .iter()
                .map(|b| match b {
                    b'+' => b'-',
                    b'/' => b'_',
                    x => *x,
                })
                .collect();
            assert_eq!(base64_decode(&url).as_deref(), Some(&raw[..]));
        }
        for bad in [
            &b""[..],
            b"a",
            b"ab c=",
            b"====",
            b"abcd=a",
            b"ab!d",
            b"abcde",
        ] {
            assert_eq!(base64_decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_binary_or_base64_credential_is_accepted_and_anything_else_is_not() {
        let bin = binary(200);
        assert_eq!(validate_answer(&bin, &[b"secret-token-value-1"]), Ok(()));
        let mut text = b64(&bin);
        assert_eq!(validate_answer(&text, &[b"x1"]), Ok(()));
        text.push(b'\n');
        assert_eq!(
            validate_answer(&text, &[b"x1"]),
            Ok(()),
            "one trailing newline"
        );
        // Size.
        for n in [0, 1, 63] {
            assert!(validate_answer(&binary(n.max(1))[..n], &[]).is_err(), "{n}");
        }
        assert!(validate_answer(&binary(MAX_ANSWER + 1), &[]).is_err());
        assert_eq!(validate_answer(&binary(MAX_ANSWER), &[]), Ok(()));
        // Text is not a credential: an error message, even with a newline inside.
        let msg = b"Failed to encrypt: no TPM2 device and no host key could be used here.\n";
        assert!(validate_answer(msg, &[]).is_err());
        assert!(validate_answer(&b64(msg), &[]).is_err(), "base64 of text");
        assert!(validate_answer(&[b' '; 100], &[]).is_err());
    }

    #[test]
    fn wrapped_and_newline_terminated_base64_is_accepted_but_spaced_words_are_not() {
        let bin = binary(300);
        let flat = b64(&bin);
        // Wrapped at 64 columns with LF, then with CRLF, with a trailing newline, and with
        // spaces or tabs around it.
        for eol in [&b"\n"[..], b"\r\n"] {
            let mut wrapped = Vec::new();
            for line in flat.chunks(64) {
                wrapped.extend_from_slice(line);
                wrapped.extend_from_slice(eol);
            }
            assert_eq!(validate_answer(&wrapped, &[b"x1"]), Ok(()), "{eol:?}");
        }
        let mut padded = b"  \t".to_vec();
        padded.extend_from_slice(&flat);
        padded.extend_from_slice(b" \n");
        assert_eq!(validate_answer(&padded, &[b"x1"]), Ok(()));
        // Plain words with spaces would be base64 if the spaces were ignored: they are not.
        let words = b"no usable key could be found on this machine and nothing else could be done about it either way".as_slice();
        assert!(validate_answer(words, &[]).is_err());
        assert!(validate_answer(&[words, b"\n"].concat(), &[]).is_err());
        // The plaintext inside wrapped base64 is still found.
        let secret = b"1//0gSECRET-refresh-token-value";
        let mut b = binary(200);
        b[40..40 + secret.len()].copy_from_slice(secret);
        let flat = b64(&b);
        let wrapped: Vec<u8> = flat.chunks(60).flat_map(|c| [c, b"\n"].concat()).collect();
        assert!(validate_answer(&wrapped, &[secret]).is_err());
    }

    #[test]
    fn a_token_echoed_across_lines_and_a_mixed_alphabet_answer_are_refused() {
        // A base64-only token, split by a line break: the raw bytes and the decoding do not hold
        // it, the cleaned text does.
        let token = b"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123";
        let split = [&token[..20], b"\n", &token[20..], b"\n"].concat();
        assert_eq!(
            validate_answer(&split, &[token]),
            Err("the answer contains the plaintext")
        );
        let crlf = [&token[..33], b"\r\n", &token[33..]].concat();
        assert_eq!(
            validate_answer(&crlf, &[token]),
            Err("the answer contains the plaintext")
        );
        // A Google-style token (both `/` and `-`/`_`) split over lines is found the same way.
        let google = b"1//0gFAKE-refresh_token-with-both-alphabets-0123456789-ABCDEFGHIJKLMNOP";
        let split = [&google[..30], b"\n", &google[30..]].concat();
        assert!(validate_answer(&split, &[google]).is_err());
        // An answer that mixes the two alphabets is not base64, whatever else it holds.
        let mixed = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_ABCDEFGH";
        assert_eq!(
            validate_answer(mixed, &[]),
            Err("the answer mixes base64 alphabets")
        );
        // One alphabet at a time is fine (URL-safe here).
        let url: Vec<u8> = b64(&binary(300))
            .iter()
            .filter(|b| **b != b'=')
            .map(|b| match b {
                b'+' => b'-',
                b'/' => b'_',
                x => *x,
            })
            .collect();
        assert_eq!(validate_answer(&url, &[b"x1"]), Ok(()));
    }

    #[test]
    fn an_answer_that_holds_the_plaintext_is_refused_in_every_form() {
        let secret = b"1//0gSECRET-refresh-token-value";
        let mut bin = binary(150);
        bin[60..60 + secret.len()].copy_from_slice(secret);
        assert_eq!(
            validate_answer(&bin, &[secret]),
            Err("the answer contains the plaintext")
        );
        // The base64 text of an answer that holds it.
        assert_eq!(
            validate_answer(&b64(&bin), &[secret]),
            Err("the answer contains the plaintext")
        );
        // Raw text echo of the token.
        let mut echo = vec![0u8, 1, 2];
        echo.extend_from_slice(&[b'a'; 40]);
        echo.extend_from_slice(secret);
        assert!(validate_answer(&echo, &[secret]).is_err());
        // An empty needle never matches everything.
        assert_eq!(validate_answer(&binary(150), &[b""]), Ok(()));
    }

    /// Serves `handler` once on a socket in a temporary directory.
    fn serve(handler: impl FnOnce(UnixStream) + Send + 'static) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("credseal.sock");
        let l = UnixListener::bind(&p).unwrap();
        std::thread::spawn(move || {
            if let Ok((s, _)) = l.accept() {
                handler(s);
            }
        });
        (d, p)
    }

    fn read_all(s: &mut UnixStream) -> Vec<u8> {
        let mut v = Vec::new();
        s.read_to_end(&mut v).unwrap();
        v
    }

    fn quick() -> Limits {
        Limits {
            connect: Duration::from_millis(300),
            answer: Duration::from_millis(600),
        }
    }

    /// Generous limits for the paths that must succeed (the host is often loaded).
    fn patient() -> Limits {
        Limits {
            connect: Duration::from_secs(5),
            answer: Duration::from_secs(5),
        }
    }

    const PLAIN: &[u8] = br#"{"refresh_token": "1//0gSECRET-refresh-token"}"#;
    const VALUE: Range<usize> = 19..44;

    #[test]
    fn a_good_unit_answers_and_gets_exactly_the_plaintext() {
        let (_d, p) = serve(|mut s| {
            let got = read_all(&mut s);
            assert_eq!(got, PLAIN);
            s.write_all(&binary(180)).unwrap();
        });
        let out = seal_blocking(&p, PLAIN, VALUE, patient()).unwrap();
        assert_eq!(&out[..], &binary(180)[..]);
    }

    #[test]
    fn a_bad_answer_is_unavailable_whatever_its_flavour() {
        type Handler = Box<dyn FnOnce(UnixStream) + Send>;
        let cases: Vec<(&str, Handler)> = vec![
            (
                "malformed text",
                Box::new(|mut s| {
                    let _ = read_all(&mut s);
                    s.write_all(b"systemd-creds: something went wrong, see the journal, bye now\n")
                        .unwrap();
                }),
            ),
            (
                "early close",
                Box::new(|s| {
                    drop(s);
                }),
            ),
            (
                "empty answer",
                Box::new(|mut s| {
                    let _ = read_all(&mut s);
                }),
            ),
            (
                "an echo",
                Box::new(|mut s| {
                    let got = read_all(&mut s);
                    let mut a = vec![0u8; 20];
                    a.extend_from_slice(&got);
                    s.write_all(&a).unwrap();
                }),
            ),
            (
                "oversized",
                Box::new(|mut s| {
                    let _ = read_all(&mut s);
                    let _ = s.write_all(&binary(MAX_ANSWER + 1));
                }),
            ),
            (
                "slow",
                Box::new(|mut s| {
                    let _ = read_all(&mut s);
                    std::thread::sleep(Duration::from_millis(1500));
                    let _ = s.write_all(&binary(180));
                }),
            ),
        ];
        for (name, h) in cases {
            let (_d, p) = serve(h);
            let r = seal_blocking(&p, PLAIN, VALUE, quick());
            assert!(matches!(r, Err(SealError::Unavailable(_))), "{name}: {r:?}");
            // The reason names no content.
            let text = format!("{r:?}");
            assert!(!text.contains("SECRET"), "{name}: {text}");
        }
    }

    #[test]
    fn a_missing_socket_is_not_installed_and_a_dead_one_is_unavailable() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            seal_blocking(&d.path().join("none.sock"), PLAIN, VALUE, quick()),
            Err(SealError::NotInstalled)
        );
        // A socket file nobody listens on: the socket unit is not running, the same answer.
        let p = d.path().join("dead.sock");
        drop(UnixListener::bind(&p).unwrap());
        assert_eq!(
            seal_blocking(&p, PLAIN, VALUE, quick()),
            Err(SealError::NotInstalled)
        );
        // Out-of-bounds input never reaches a socket.
        assert!(seal_blocking(&p, &[], 0..0, quick()).is_err());
        assert!(seal_blocking(&p, &vec![b'a'; MAX_PLAINTEXT + 1], 0..1, quick()).is_err());
        assert!(seal_blocking(&p, PLAIN, 0..PLAIN.len() + 1, quick()).is_err());
    }

    #[tokio::test]
    async fn the_async_wrapper_moves_the_plaintext_into_the_task() {
        let (_d, p) = serve(|mut s| {
            let _ = read_all(&mut s);
            s.write_all(&binary(100)).unwrap();
        });
        let plain = Zeroizing::new(PLAIN.to_vec());
        let out = seal(p, plain, VALUE, patient()).await.unwrap();
        assert_eq!(out.len(), 100);
    }
}
