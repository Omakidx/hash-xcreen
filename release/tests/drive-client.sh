#!/bin/sh
# Test of the shipping of drive-client.json (docs/ipc.md section 29 a, decision 44):
#
#   sh release/tests/drive-client.sh
#
# * release/drive-client.sh: `write` from the environment and `check` of a file, valid and hostile;
# * release/assemble.sh: the file goes into the tarball (0644, a member `drive-client.json`); without
#   --drive-client or --no-drive-client it refuses; a bad file refuses; --no-drive-client leaves it out;
# * release/make-test-release.sh: a FAKE file by default, --no-drive-client to leave it out;
# * release/gate.sh check 9: a real release without (or with an invalid) OAuth client is BLOCKED, a
#   dry run skips it; check 9b: release.yml with `set -x` or an interpolated variable is BLOCKED;
# * no run prints the values.
#
# All values here are obviously fake.
set -eu
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

# Values that pass the rules of a REAL release but are not real (made up for these tests).
ID=1234567890-testclientidabc.apps.googleusercontent.com
SECRET=GOCSPX-test-secret-value
# What a test release carries: obviously fake, refused by a real release.
FAKE_ID=fake-test-client-id.apps.invalid
FAKE_SECRET=FAKE-TEST-SECRET-not-real

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }
# expect <name> <want exit status> <stderr/stdout must contain or ''> <command...>
expect() {
    name=$1 want=$2 needle=$3
    shift 3
    rc=0
    "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
    if [ "$rc" != "$want" ]; then
        fail "$name: exit $rc, wanted $want"
        cat "$tmp/err"
    elif [ -n "$needle" ] && ! cat "$tmp/out" "$tmp/err" | grep -q -- "$needle"; then
        fail "$name: output lacks '$needle'"
        cat "$tmp/err"
    else
        pass "$name"
    fi
}
with_env() { # <id> <secret> <command...>
    HX_DRIVE_CLIENT_ID=$1 HX_DRIVE_CLIENT_SECRET=$2
    shift 2
    export HX_DRIVE_CLIENT_ID HX_DRIVE_CLIENT_SECRET
    "$@"
}

dc="$root/release/drive-client.sh"

# ---- drive-client.sh write ----
expect "write makes the one-line file" 0 '' with_env "$ID" "$SECRET" sh "$dc" write "$tmp/ok.json"
[ "$(cat "$tmp/ok.json")" = "{\"client_id\":\"$ID\",\"client_secret\":\"$SECRET\"}" ] && pass "the file is the documented object" || fail "the file content"
[ "$(stat -c %a "$tmp/ok.json")" = 644 ] && pass "the file is 0644" || fail "the file mode"
expect "the written file passes check" 0 '' sh "$dc" check "$tmp/ok.json"
expect "an unset id is refused" 2 'HX_DRIVE_CLIENT_ID is not set' with_env '' "$SECRET" sh "$dc" write "$tmp/x.json"
expect "an unset secret is refused" 2 'HX_DRIVE_CLIENT_SECRET is not set' with_env "$ID" '' sh "$dc" write "$tmp/x.json"
expect "a quote is refused" 2 'without a quote or a backslash' with_env 'a"b' "$SECRET" sh "$dc" write "$tmp/x.json"
expect "a backslash is refused" 2 'without a quote or a backslash' with_env "$ID" 'a\nb' sh "$dc" write "$tmp/x.json"
expect "a space is refused" 2 'printable ASCII' with_env "a b" "$SECRET" sh "$dc" write "$tmp/x.json"
expect "a non-ASCII byte is refused" 2 'printable ASCII' with_env "$ID" "$(printf 'caf\303\251')" sh "$dc" write "$tmp/x.json"
suffix=.apps.googleusercontent.com
long=1-$(printf 'a%.0s' $(seq 1 228))$suffix
expect "257 bytes are refused" 2 '256' with_env "$long" "$SECRET" sh "$dc" write "$tmp/x.json"
long=1-$(printf 'a%.0s' $(seq 1 227))$suffix
expect "256 bytes pass" 0 '' with_env "$long" "$SECRET" sh "$dc" write "$tmp/long.json"
# the rules of a real release
expect "write refuses a .apps.invalid id" 2 'fake test value' with_env "$FAKE_ID" "$SECRET" sh "$dc" write "$tmp/x.json"
expect "write refuses the fake secret of a test release" 2 'fake test value' with_env "$ID" "$FAKE_SECRET" sh "$dc" write "$tmp/x.json"
expect "write refuses a secret that starts with the fake marker" 2 'fake test value' with_env "$ID" "FAKE-TEST-SECRET-anything" sh "$dc" write "$tmp/x.json"
expect "write accepts a real secret that merely contains fake" 0 '' with_env "$ID" "GOCSPX-fakery-Fake-fAKE" sh "$dc" write "$tmp/fakery.json"
expect "write refuses an id that is not a Google client id" 2 'googleusercontent' with_env "client-id" "$SECRET" sh "$dc" write "$tmp/x.json"
expect "write refuses an uppercase id" 2 'googleusercontent' with_env "1234-ABC.apps.googleusercontent.com" "$SECRET" sh "$dc" write "$tmp/x.json"
expect "write refuses a bare domain" 2 'googleusercontent' with_env "abc.apps.googleusercontent.com" "$SECRET" sh "$dc" write "$tmp/x.json"
[ ! -e "$tmp/x.json" ] && pass "a refused write leaves no file" || fail "a refused write left a file"
# the values never appear in any message
if with_env 'a"b-HIDDENID' "$SECRET-HIDDENSECRET" sh "$dc" write "$tmp/x.json" 2>&1 | grep -q HIDDEN; then
    fail "an error message carries a value"
else
    pass "no error message carries a value"
fi

# ---- drive-client.sh check ----
printf '{"client_id":"a","client_secret":"b"}\n' >"$tmp/min.json"
expect "check accepts the minimum" 0 '' sh "$dc" check "$tmp/min.json"
expect "check --real refuses the minimum" 2 'not fit for a real release' sh "$dc" check --real "$tmp/min.json"
printf '{"client_id":"%s","client_secret":"%s"}\n' "$FAKE_ID" "$FAKE_SECRET" >"$tmp/fake.json"
expect "check accepts the fake file of a test release" 0 '' sh "$dc" check "$tmp/fake.json"
expect "check --real refuses the fake file" 2 'fake test value' sh "$dc" check --real "$tmp/fake.json"
expect "check --real accepts the real-shaped file" 0 '' sh "$dc" check --real "$tmp/ok.json"
printf '{"client_id":"a","client_secret":"b\000c"}\n' >"$tmp/nul.json"
expect "check refuses a NUL byte" 2 'NUL' sh "$dc" check "$tmp/nul.json"
printf '{"client_id":"a","client_secret":"b"}\n\000' >"$tmp/nul2.json"
expect "check refuses a trailing NUL byte" 2 'NUL' sh "$dc" check "$tmp/nul2.json"
n=0
while IFS= read -r bad; do
    n=$((n + 1))
    printf '%s\n' "$bad" >"$tmp/bad.json"
    expect "check refuses case $n" 2 'is not' sh "$dc" check "$tmp/bad.json"
done <<'EOF'
{"client_id":"a"}
{"client_id":"a","client_secret":"b","x":"1"}
{"client_secret":"b","client_id":"a"}
{"client_id":"","client_secret":"b"}
{"client_id":"a b","client_secret":"b"}
{"client_id":"a","client_secret":"b\n"}
{"client_id":"a","client_secret":"b\"c"}
{"client_id":"a","client_secret":1}
{ "client_id":"a","client_secret":"b"}
{"client_id":"a","client_secret":"b"}x
not json
EOF
printf '{"client_id":"a","client_secret":"b"}\n{"client_id":"a","client_secret":"b"}\n' >"$tmp/two.json"
expect "check refuses a second line" 2 'is not' sh "$dc" check "$tmp/two.json"
: >"$tmp/empty.json"
expect "check refuses an empty file" 2 'is not' sh "$dc" check "$tmp/empty.json"
expect "check refuses a missing file" 2 'regular file' sh "$dc" check "$tmp/none.json"
ln -s "$tmp/ok.json" "$tmp/link.json"
expect "check refuses a link" 2 'regular file' sh "$dc" check "$tmp/link.json"
head -c 5000 /dev/zero | tr '\0' ' ' >"$tmp/big.json"
expect "check refuses more than 4 KiB" 2 '4 KiB' sh "$dc" check "$tmp/big.json"

# ---- assemble.sh ----
bin="$tmp/bin"
mkdir -p "$bin"
for b in hx-privd hx-gatewayd hx-agent hx-update-fetcher hx-backup-worker; do printf '#!/bin/sh\nexit 0\n' >"$bin/$b"; done
sess="$tmp/sess"
for d in ubuntu-24.04 ubuntu-26.04 debian-12 debian-13; do
    mkdir -p "$sess/$d"
    printf '!<arch>\nplaceholder\n' >"$sess/$d/hx-session.deb"
done
asm() { sh "$root/release/assemble.sh" --version 9.9.9 --bin-dir "$bin" --session-dir "$sess" --source-date-epoch 1700000000 "$@"; }
expect "assemble without a client option refuses" 2 '--drive-client FILE is required' asm --out "$tmp/o1"
expect "assemble with a bad file refuses" 2 'not a valid drive-client.json' asm --out "$tmp/o2" --drive-client "$tmp/bad.json"
expect "assemble with a missing file refuses" 2 'not a valid drive-client.json' asm --out "$tmp/o2" --drive-client "$tmp/none.json"
expect "assemble with both options refuses" 2 'exclude each other' asm --out "$tmp/o2" --drive-client "$tmp/ok.json" --no-drive-client
expect "assemble with the file" 0 '' asm --out "$tmp/o3" --drive-client "$tmp/ok.json"
tar -tzf "$tmp/o3/hx-9.9.9-x86_64.tar.gz" | grep -qx drive-client.json && pass "the tarball has the member drive-client.json" || fail "no drive-client.json member"
mkdir "$tmp/x3"
tar -xzf "$tmp/o3/hx-9.9.9-x86_64.tar.gz" -C "$tmp/x3" drive-client.json
cmp -s "$tmp/x3/drive-client.json" "$tmp/ok.json" && pass "the member is the file given" || fail "the member differs"
[ "$(tar -tvzf "$tmp/o3/hx-9.9.9-x86_64.tar.gz" | grep ' drive-client.json$' | cut -c1-10)" = "-rw-r--r--" ] && pass "the member is 0644" || fail "the member mode"
expect "assemble without the file, explicitly" 0 'no drive-client.json in this release' asm --out "$tmp/o4" --no-drive-client
tar -tzf "$tmp/o4/hx-9.9.9-x86_64.tar.gz" | grep -qx drive-client.json && fail "a release without a file has the member" || pass "no member without a file"
sh "$root/release/assemble.sh" --version 9.9.9 --bin-dir "$bin" --session-dir "$sess" --source-date-epoch 1700000000 --out "$tmp/o5" --drive-client "$tmp/ok.json" >/dev/null 2>&1
cmp -s "$tmp/o3/hx-9.9.9-x86_64.tar.gz" "$tmp/o5/hx-9.9.9-x86_64.tar.gz" && pass "assemble stays deterministic" || fail "assemble is not deterministic"

# ---- make-test-release.sh ----
expect "a test release carries a fake file" 0 '' sh "$root/release/make-test-release.sh" --out "$tmp/t1"
mkdir "$tmp/xt1"
tar -xzf "$tmp/t1"/hx-*-x86_64.tar.gz -C "$tmp/xt1" drive-client.json
sh "$dc" check "$tmp/xt1/drive-client.json" && pass "the test release's file is valid" || fail "the test release's file is invalid"
grep -q 'fake' "$tmp/xt1/drive-client.json" && grep -qi 'FAKE-TEST-SECRET' "$tmp/xt1/drive-client.json" && pass "its values are obviously fake" || fail "the values are not obviously fake"
expect "a test release without the file" 0 '' sh "$root/release/make-test-release.sh" --out "$tmp/t2" --no-drive-client
tar -tzf "$tmp/t2"/hx-*-x86_64.tar.gz | grep -qx drive-client.json && fail "--no-drive-client still ships the file" || pass "--no-drive-client leaves it out"
expect "a test release with a given file" 0 '' sh "$root/release/make-test-release.sh" --out "$tmp/t3" --drive-client "$tmp/min.json"
expect "a test release with a bad file refuses" 2 'not a valid drive-client.json' sh "$root/release/make-test-release.sh" --out "$tmp/t4" --drive-client "$tmp/bad.json"

# ---- gate.sh, on a synthetic tree with provisioned keys (as gate-image-keys.sh) ----
keygen() { sh "$root/release/openssl-minisign.sh" keygen "$tmp/k-$1"; }
for k in rel-current rel-next img-current img-next; do keygen "$k"; done
line() { tr -d '[:space:]' <"$tmp/k-$1/key.line"; }
tree="$tmp/tree"
mkdir -p "$tree/release" "$tree/installer" "$tree/apps/hx-agent/release-keys" \
    "$tree/apps/hx-agent/image-keys" "$tree/apps/hx-agent/src/privd/update" "$tree/.github/workflows"
cp "$root/release/gate.sh" "$root/release/drive-client.sh" "$tree/release/"
cp "$root/Cargo.toml" "$tree/"
cp "$root/apps/hx-agent/Cargo.toml" "$tree/apps/hx-agent/"
cp "$root/apps/hx-agent/src/privd/update/keys.rs" "$tree/apps/hx-agent/src/privd/update/"
cp "$root/.github/workflows/release.yml" "$tree/.github/workflows/"
cp "$tmp/k-rel-current/key.pub" "$tree/apps/hx-agent/release-keys/current.pub"
cp "$tmp/k-rel-next/key.pub" "$tree/apps/hx-agent/release-keys/next.pub"
cp "$tmp/k-img-current/key.pub" "$tree/apps/hx-agent/image-keys/current.pub"
cp "$tmp/k-img-next/key.pub" "$tree/apps/hx-agent/image-keys/next.pub"
sed -e "s|^KEY_CURRENT=.*|KEY_CURRENT='$(line rel-current)'|" \
    -e "s|^KEY_NEXT=.*|KEY_NEXT='$(line rel-next)'|" \
    "$root/installer/install.sh" >"$tree/installer/install.sh"
gate() { sh "$tree/release/gate.sh" "$@"; }
unset HX_DRIVE_CLIENT_ID HX_DRIVE_CLIENT_SECRET
expect "gate: no OAuth client blocks a real release" 1 'Drive OAuth client is not provisioned' gate
expect "gate: a dry run skips it" 0 '' gate --dry-run
expect "gate: a valid file given passes" 0 'drive-client.json given is valid' gate --drive-client "$tmp/ok.json"
expect "gate: an invalid file given blocks" 1 'given is not valid' gate --drive-client "$tmp/bad.json"
expect "gate: a missing file given blocks" 1 'given is not valid' gate --drive-client "$tmp/none.json"
expect "gate: the variables provision it" 0 'provisioned and valid' with_env "$ID" "$SECRET" gate
expect "gate: a quote in a variable blocks" 1 'not provisioned' with_env 'a"b' "$SECRET" gate
expect "gate: only the secret unset blocks" 1 'HX_DRIVE_CLIENT_SECRET is not set' with_env "$ID" '' gate
expect "gate: fake variables block a real release" 1 'fake test value' with_env "$FAKE_ID" "$FAKE_SECRET" gate
expect "gate: the fake secret blocks" 1 'fake test value' with_env "$ID" "$FAKE_SECRET" gate
expect "gate: an id of the wrong shape blocks" 1 'googleusercontent' with_env "client-id" "$SECRET" gate
expect "gate: a fake file given blocks" 1 'fake test value' gate --drive-client "$tmp/fake.json"
# no run prints the values
if with_env 'a"b-HIDDENID' 'HIDDENSECRET' gate 2>&1 | grep -q HIDDEN; then fail "the gate printed a value"; else pass "the gate prints no value"; fi

# release.yml checks (9b)
wfok="$tree/.github/workflows/release.yml"
cp "$wfok" "$tmp/release.yml.orig"
printf '\n# trailing\n' >>"$wfok"
expect "gate 9b: the real workflow passes" 0 'passes vars.HX_DRIVE_CLIENT_\* through step env only' gate --dry-run
cp "$tmp/release.yml.orig" "$wfok"
sed -e 's|^          set -eu$|          set -eux|' "$tmp/release.yml.orig" >"$wfok"
expect "gate 9b: set -x in the workflow blocks" 1 'shell tracing' gate --dry-run
cp "$tmp/release.yml.orig" "$wfok"
sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: echo ${{ vars.HX_DRIVE_CLIENT_ID }} >x|' "$tmp/release.yml.orig" >"$wfok"
expect "gate 9b: an interpolated variable blocks" 1 'outside the env: block' gate --dry-run
cp "$tmp/release.yml.orig" "$wfok"
# every bypass the review found
bypass() { # <name> <needle in the gate's output> <awk/sed program text producing the workflow on stdout>
    name=$1 needle=$2
    shift 2
    "$@" >"$wfok"
    expect "gate 9b: $name" 1 "$needle" gate --dry-run
    cp "$tmp/release.yml.orig" "$wfok"
}
orig="$tmp/release.yml.orig"
bypass "uppercase VARS in shell text" 'outside the env: block' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: echo ${{ VARS.HX_DRIVE_CLIENT_ID }} >x|' "$orig"
bypass "vars[...] indexing" 'repository variables as a whole' sed -e "s|^        run: sh release/drive-client.sh write drive-client.json$|        run: echo \${{ vars['HX_DRIVE_CLIENT_ID'] }} >x|" "$orig"
bypass "toJSON(vars)" 'repository variables as a whole' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: echo ${{ toJSON(vars) }} >x|' "$orig"
bypass "a TOJSON(VARS) in any case" 'repository variables as a whole' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: echo ${{ TOJSON( VARS ) }} >x|' "$orig"
bypass "the entry at job level" 'outside the env: block' awk '
    /^    runs-on: ubuntu-24.04$/ && !done { print; print "    env:"; print "      HX_DRIVE_CLIENT_ID: ${{ vars.HX_DRIVE_CLIENT_ID }}"; done = 1; next }
    { print }' "$orig"
bypass "the entry at workflow level" 'outside the env: block' awk '
    /^env:$/ && !done { print; print "  HX_DRIVE_CLIENT_ID: ${{ vars.HX_DRIVE_CLIENT_ID }}"; done = 1; next }
    { print }' "$orig"
bypass "the entry under another key than env" 'outside the env: block' sed -e 's|^        env:$|        with:|' "$orig"
bypass "shell: with -x" 'shell tracing' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        shell: bash -x {0}\n        run: sh release/drive-client.sh write drive-client.json|' "$orig"
bypass "sh -x" 'shell tracing' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: sh -x release/drive-client.sh write drive-client.json|' "$orig"
bypass "bash -eux" 'shell tracing' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: bash -eux release/drive-client.sh write drive-client.json|' "$orig"
bypass "set -o xtrace" 'shell tracing' sed -e 's|^          set -eu$|          set -o xtrace|' "$orig"
for line in '/bin/bash -x a.sh' "bash -c 'set -x; echo hi'" "trap 'set -x' EXIT" "env -S 'bash -x'" 'export SHELLOPTS=xtrace' 'SHELLOPTS: xtrace' 'set -eo xtrace' "set	-x" 'usr/bin/env bash -eux a.sh'; do
    bypass "tracing: $line" 'shell tracing' sed -e "s|^          set -eu\$|          $line|" "$orig"
done
for expr in "env['HX_DRIVE_CLIENT_ID']" 'ENV [ "HX_DRIVE_CLIENT_SECRET" ]' 'toJSON(env)' 'TOJSON( ENV )'; do
    bypass "expression: $expr" 'as a whole' sed -e "s|^        run: sh release/drive-client.sh write drive-client.json\$|        run: echo \${{ $expr }} >x|" "$orig"
done
for line in 'set -xe' 'set -euxo pipefail' 'set -eu -x' 'bash -xe a.sh' 'set -o pipefail -o xtrace' 'sh -ex a.sh' 'set +e -x'; do
    bypass "tracing: $line" 'shell tracing' sed -e "s|^          set -eu\$|          $line|" "$orig"
done
bypass "set -x before shellcheck on one line" 'shell tracing' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: set -x; shellcheck a.sh|' "$orig"
bypass "toJSON(vars) with a shellcheck comment" 'repository variables as a whole' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: echo ${{ toJSON(vars) }} # shellcheck|' "$orig"
bypass "env.HX_DRIVE_CLIENT_ID expression" 'repository variables as a whole' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: echo ${{ env.HX_DRIVE_CLIENT_ID }} >x|' "$orig"
bypass "env.HX_DRIVE_CLIENT_SECRET in any case" 'repository variables as a whole' sed -e 's|^        run: sh release/drive-client.sh write drive-client.json$|        run: echo ${{ ENV.hx_drive_client_secret }} >x|' "$orig"
# a workflow with four-space indentation: a job-level env is refused, a step-level one is accepted,
# and shellcheck -s sh -x is not tracing
other="$tree/.github/workflows/other.yml"
printf 'jobs:\n    a:\n        runs-on: x\n        env:\n            HX_DRIVE_CLIENT_ID: ${{ vars.HX_DRIVE_CLIENT_ID }}\n        steps:\n            - run: echo hi\n' >"$other"
expect "gate 9b: a job-level env in a 4-space workflow" 1 'other.yml uses vars.HX_DRIVE_CLIENT' gate --dry-run
printf 'jobs:\n    a:\n        runs-on: x\n        steps:\n            - name: n\n              env:\n                HX_DRIVE_CLIENT_ID: ${{ vars.HX_DRIVE_CLIENT_ID }}\n              run: sh release/drive-client.sh check x\n            - run: shellcheck -s sh -x --severity=warning a.sh\n' >"$other"
expect "gate 9b: a step-level env in a 4-space workflow, shellcheck -s sh -x" 0 '' gate --dry-run
printf 'jobs:\n  a:\n    runs-on: x\n    steps:\n    - name: n\n      env:\n        HX_DRIVE_CLIENT_ID: ${{ vars.HX_DRIVE_CLIENT_ID }}\n      run: echo\n    - env:\n        HX_DRIVE_CLIENT_SECRET: ${{ vars.HX_DRIVE_CLIENT_SECRET }}\n      run: echo\n' >"$other"
expect "gate 9b: steps listed at the indentation of the key, and - env:" 0 '' gate --dry-run
printf 'jobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n    env:\n      HX_DRIVE_CLIENT_ID: ${{ vars.HX_DRIVE_CLIENT_ID }}\n' >"$other"
expect "gate 9b: a job env placed after the steps" 1 'other.yml uses vars.HX_DRIVE_CLIENT' gate --dry-run
printf 'jobs:\n  a:\n    runs-on: x\n    steps:\n      - run: shellcheck -s sh -x a.sh; set -x\n' >"$other"
expect "gate 9b: set -x after shellcheck on a line" 1 'other.yml turns on shell tracing' gate --dry-run
rm -f "$other"
# another workflow file is scanned too
mkdir -p "$tree/.github/workflows"
printf 'jobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n          set -x\n          echo hi\n' >"$tree/.github/workflows/other.yml"
expect "gate 9b: set -x in another workflow file" 1 'other.yml turns on shell tracing' gate --dry-run
printf 'jobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ${{ VARS.HX_DRIVE_CLIENT_SECRET }}\n' >"$tree/.github/workflows/other.yml"
expect "gate 9b: the variable in another workflow file" 1 'other.yml uses vars.HX_DRIVE_CLIENT' gate --dry-run
rm -f "$tree/.github/workflows/other.yml"
expect "gate 9b: the tree is clean again" 0 '' gate --dry-run

if [ "$fails" = 0 ]; then
    echo "drive-client release tests: PASSED"
else
    echo "drive-client release tests: $fails FAILED" >&2
    exit 1
fi
