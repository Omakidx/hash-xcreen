#!/bin/sh
# drive-client.json: the fixed OAuth client of the Drive helper (docs/ipc.md section 29 a, decision 44).
#
#   release/drive-client.sh write OUT           writes OUT from the environment variables
#                                               HX_DRIVE_CLIENT_ID and HX_DRIVE_CLIENT_SECRET,
#                                               for a REAL release (the values must look real)
#   release/drive-client.sh check [--real] FILE checks an existing file; --real adds the rules of
#                                               a real release
#
# The file is exactly one line, `{"client_id":"<id>","client_secret":"<secret>"}`, each value 1 to
# 256 bytes of printable ASCII WITHOUT a double quote or a backslash, at most 4 KiB, no NUL byte: the
# format of `hx_ipc::drive_client` (the Drive helper and the installer read it with that parser,
# which also accepts whitespace and either key order; this script is stricter on purpose).
#
# A REAL release (`write`, `check --real`, gate check 9) also refuses the fake values of test
# releases (a client_id ending in `.apps.invalid`, a secret containing "fake" in any case) and
# requires client_id to look like a Google OAuth client id,
# `<digits>-<lowercase letters and digits>.apps.googleusercontent.com`. Test releases
# (release/make-test-release.sh) carry a fake file and use plain `check`.
#
# The values are passed through the environment only (never argv, never `set -x`) and are never
# printed: every message names the rule, not the content. No real value is ever committed.
set -eu
export LC_ALL=C

die() { echo "drive-client.sh: $*" >&2; exit 2; }

# Checks one line of text (stdin) without echoing it. Exit 0 when it is a valid file.
valid_stdin() {
    _t=$(cat)
    [ "${#_t}" -le 4096 ] || return 1
    # one line only (grep -q alone would accept a file with a valid line among others)
    [ "$(printf '%s\n' "$_t" | wc -l | tr -d ' ')" = 1 ] || return 1
    printf '%s\n' "$_t" | grep -Eq '^\{"client_id":"[[:graph:]]{1,256}","client_secret":"[[:graph:]]{1,256}"\}$' || return 1
    # [[:graph:]] includes the double quote: exactly the 8 quotes of the shape may be there.
    [ "$(printf '%s' "$_t" | tr -cd '"' | wc -c | tr -d ' ')" = 8 ] || return 1
    case $_t in *\\*) return 1 ;; esac
    return 0
}

# A value that may be used inside the JSON string: printable ASCII, no quote, no backslash.
valid_value() {
    [ -n "$1" ] && [ "${#1}" -le 256 ] || return 1
    case $1 in *\"* | *\\*) return 1 ;; esac
    printf '%s\n' "$1" | grep -Eq '^[[:graph:]]+$'
}

# The extra rules of a real release for one id and secret. Prints the rule that fails (no value).
real_rules() { # <id> <secret>
    case $1 in *.apps.invalid) echo "client_id is a fake test value (.apps.invalid)"; return 1 ;; esac
    if printf '%s\n' "$2" | grep -qi fake; then echo "client_secret is a fake test value"; return 1; fi
    if ! printf '%s\n' "$1" | grep -Eq '^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com$'; then
        echo "client_id is not <digits>-<letters and digits>.apps.googleusercontent.com"
        return 1
    fi
    return 0
}

cmd=${1:-}
case $cmd in
write)
    out=${2:?usage: drive-client.sh write OUT}
    id=${HX_DRIVE_CLIENT_ID:-}
    secret=${HX_DRIVE_CLIENT_SECRET:-}
    [ -n "$id" ] || die "HX_DRIVE_CLIENT_ID is not set (the repository variable of the release workflow)"
    [ -n "$secret" ] || die "HX_DRIVE_CLIENT_SECRET is not set (the repository variable of the release workflow)"
    valid_value "$id" || die "HX_DRIVE_CLIENT_ID is not 1 to 256 printable ASCII bytes without a quote or a backslash"
    valid_value "$secret" || die "HX_DRIVE_CLIENT_SECRET is not 1 to 256 printable ASCII bytes without a quote or a backslash"
    why=$(real_rules "$id" "$secret") || die "a real release refuses these values: $why"
    umask 022
    tmp="$out.tmp.$$"
    trap 'rm -f "$tmp"' EXIT
    printf '{"client_id":"%s","client_secret":"%s"}\n' "$id" "$secret" >"$tmp"
    valid_stdin <"$tmp" || die "the file made from the variables does not pass its own check"
    chmod 0644 "$tmp"
    mv "$tmp" "$out"
    trap - EXIT
    echo "drive-client.sh: wrote $out" >&2
    ;;
check)
    real=0
    if [ "${2:-}" = --real ]; then real=1; shift; fi
    f=${2:?usage: drive-client.sh check [--real] FILE}
    [ -f "$f" ] && [ ! -L "$f" ] || die "$f is not a regular file"
    size=$(wc -c <"$f" | tr -d ' ')
    [ "$size" -le 4096 ] || die "$f is larger than 4 KiB"
    [ "$(tr -d '\000' <"$f" | wc -c | tr -d ' ')" = "$size" ] || die "$f contains a NUL byte"
    valid_stdin <"$f" || die "$f is not {\"client_id\":\"...\",\"client_secret\":\"...\"} with two values of 1 to 256 printable ASCII bytes without a quote or a backslash"
    if [ "$real" = 1 ]; then
        line=$(cat "$f")
        id=$(printf '%s' "$line" | sed -n 's/^{"client_id":"\([^"]*\)","client_secret":"\([^"]*\)"}$/\1/p')
        secret=$(printf '%s' "$line" | sed -n 's/^{"client_id":"\([^"]*\)","client_secret":"\([^"]*\)"}$/\2/p')
        why=$(real_rules "$id" "$secret") || die "$f is not fit for a real release: $why"
    fi
    ;;
*)
    die "usage: drive-client.sh write OUT | check [--real] FILE"
    ;;
esac
