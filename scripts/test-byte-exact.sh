#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Offline positive and negative controls for scripts/check-byte-exact.sh (PDR-0013).
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CHECK="$REPO_ROOT/scripts/check-byte-exact.sh"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

init_fixture() {
    dir="$1"
    mkdir -p "$dir/fixtures/sub"
    git -C "$dir" init -q -b main
    git -C "$dir" config user.name "Test Maintainer"
    git -C "$dir" config user.email "test@example.com"
    git -C "$dir" config core.autocrlf false
    printf '/fixtures/** -text -filter -ident -working-tree-encoding\n' >"$dir/.gitattributes"
    printf 'line1\nline2\n' >"$dir/fixtures/lf.txt"
    printf 'line1\r\nline2\r\n' >"$dir/fixtures/crlf.txt"
    printf 'nested\n' >"$dir/fixtures/sub/nested.txt"
    git -C "$dir" add .
    git -C "$dir" commit -q -m "initial"
}

expect_rc() {
    label="$1"
    want_rc="$2"
    want_msg="$3"
    shift 3
    out="$TMP/out.txt"
    rc=0
    "$@" >"$out" 2>&1 || rc=$?
    if [ "$rc" -ne "$want_rc" ]; then
        printf 'FAIL [%s]: expected rc=%s, got rc=%s\n' "$label" "$want_rc" "$rc" >&2
        cat "$out" >&2
        exit 1
    fi
    if [ -n "$want_msg" ] && ! grep -Fq "$want_msg" "$out"; then
        printf 'FAIL [%s]: expected message %s not found\n' "$label" "$want_msg" >&2
        cat "$out" >&2
        exit 1
    fi
}

# 1. Positive control: LF + CRLF fixtures pass, including fresh clone with core.autocrlf=true.
R1="$TMP/r1"
init_fixture "$R1"
expect_rc "positive-clean" 0 "[ok] byte-exact: 3 files" sh -c "cd '$R1' && '$CHECK' ':(glob)fixtures/**'"

C1="$TMP/c1"
git clone -q -c core.autocrlf=true "$R1" "$C1"
expect_rc "positive-autocrlf-clone" 0 "[ok] byte-exact: 3 files" sh -c "cd '$C1' && '$CHECK' ':(glob)fixtures/**'"

# 2. Prove CRLF add-time normalization under text=auto eol=lf is detected vs independently authored CRLF bytes.
R_NORM="$TMP/r_norm"
mkdir -p "$R_NORM/fixtures"
git -C "$R_NORM" init -q -b main
git -C "$R_NORM" config user.name "Test"
git -C "$R_NORM" config user.email "t@example.com"
printf '/fixtures/** text=auto eol=lf\n' >"$R_NORM/.gitattributes"
printf 'a\r\nb\r\n' >"$R_NORM/fixtures/crlf.txt"
git -C "$R_NORM" add .
git -C "$R_NORM" commit -q -m "normalized"
want_blob=$(printf 'a\r\nb\r\n' | git -C "$R_NORM" hash-object --stdin)
got_blob=$(git -C "$R_NORM" rev-parse HEAD:fixtures/crlf.txt)
[ "$want_blob" != "$got_blob" ] || {
    echo "FAIL [add-time-norm]: expected text=auto eol=lf to alter CRLF blob" >&2
    exit 1
}
expect_rc "text-auto-eol-lf-rejected" 1 "conversion not unset" sh -c "cd '$R_NORM' && '$CHECK' ':(glob)fixtures/**'"

# 3. Removing root R1 rule, partial unset (-text alone), ambiguous =unset, nested override.
R_NORULE="$TMP/r_norule"
init_fixture "$R_NORULE"
: >"$R_NORULE/.gitattributes"
git -C "$R_NORULE" commit -q -am "drop rule"
expect_rc "missing-root-rule" 1 "conversion not unset" sh -c "cd '$R_NORULE' && '$CHECK' ':(glob)fixtures/**'"

R_PARTIAL="$TMP/r_partial"
init_fixture "$R_PARTIAL"
printf '/fixtures/** -text\n' >"$R_PARTIAL/.gitattributes"
git -C "$R_PARTIAL" commit -q -am "partial unset"
expect_rc "partial-unset" 1 "conversion not unset" sh -c "cd '$R_PARTIAL' && '$CHECK' ':(glob)fixtures/**'"

R_AMBIG="$TMP/r_ambig"
init_fixture "$R_AMBIG"
printf '/fixtures/** text=unset eol=lf -filter -ident -working-tree-encoding\n' >"$R_AMBIG/.gitattributes"
git -C "$R_AMBIG" commit -q -am "ambiguous unset"
expect_rc "ambiguous-unset" 2 "ambiguous attribute assignment" sh -c "cd '$R_AMBIG' && '$CHECK' ':(glob)fixtures/**'"

R_QFILT="$TMP/r_qfilt"
init_fixture "$R_QFILT"
git -C "$R_QFILT" config filter.unset.clean cat
git -C "$R_QFILT" config filter.unset.smudge cat
printf '"*"filter=unset -text -ident -working-tree-encoding\n' >"$R_QFILT/.gitattributes"
git -C "$R_QFILT" commit -q -am "quoted filter=unset"
expect_rc "quoted-filter-unset" 2 "quoted pattern or [attr] macro" sh -c "cd '$R_QFILT' && '$CHECK' ':(glob)fixtures/**'"

R_BOM="$TMP/r_bom"
init_fixture "$R_BOM"
printf '\357\273\277/fixtures/** -text -filter -ident -working-tree-encoding\n' >"$R_BOM/.gitattributes"
git -C "$R_BOM" commit -q -am "utf8 bom"
expect_rc "bom-gitattributes" 2 "non-ASCII or control byte" sh -c "cd '$R_BOM' && '$CHECK' ':(glob)fixtures/**'"

R_MACRO="$TMP/r_macro"
init_fixture "$R_MACRO"
printf '[attr]raw -text -filter -ident -working-tree-encoding\n/fixtures/** raw\n' >"$R_MACRO/.gitattributes"
git -C "$R_MACRO" commit -q -am "attr macro"
expect_rc "macro-gitattributes" 2 "quoted pattern or [attr] macro" sh -c "cd '$R_MACRO' && '$CHECK' ':(glob)fixtures/**'"

R_NEST="$TMP/r_nest"
init_fixture "$R_NEST"
printf '* text=auto\n' >"$R_NEST/fixtures/sub/.gitattributes"
git -C "$R_NEST" add fixtures/sub/.gitattributes
git -C "$R_NEST" commit -q -m "nested override"
expect_rc "nested-override" 1 "conversion not unset" sh -c "cd '$R_NEST' && '$CHECK' ':(glob)fixtures/**'"

# 4. Altered working-tree bytes, missing file, empty pathspec, outside Git work tree.
R_MOD="$TMP/r_mod"
init_fixture "$R_MOD"
printf 'line1\r\nline2\r\n' >"$R_MOD/fixtures/lf.txt"
expect_rc "altered-bytes" 1 "changed on checkout: fixtures/lf.txt" sh -c "cd '$R_MOD' && '$CHECK' ':(glob)fixtures/**'"

R_MISS="$TMP/r_miss"
init_fixture "$R_MISS"
rm "$R_MISS/fixtures/lf.txt"
expect_rc "missing-file" 2 "missing or non-regular working-tree file" sh -c "cd '$R_MISS' && '$CHECK' ':(glob)fixtures/**'"

expect_rc "empty-pathspec" 2 "pathspec selects no tracked file" sh -c "cd '$R1' && '$CHECK' ':(glob)nonexistent/**'"
OUTSIDE="$TMP/outside"
mkdir -p "$OUTSIDE"
expect_rc "outside-git" 2 "not inside a Git work tree" sh -c "cd '$OUTSIDE' && '$CHECK' ':(glob)fixtures/**'"

# 5. Index-vs-HEAD and .gitattributes divergence.
R_STAGED="$TMP/r_staged"
init_fixture "$R_STAGED"
printf 'changed\n' >"$R_STAGED/fixtures/lf.txt"
git -C "$R_STAGED" add fixtures/lf.txt
expect_rc "staged-edit" 2 "index differs from HEAD" sh -c "cd '$R_STAGED' && '$CHECK' ':(glob)fixtures/**'"

R_STAGED_NEW="$TMP/r_staged_new"
init_fixture "$R_STAGED_NEW"
printf 'new\n' >"$R_STAGED_NEW/fixtures/new.txt"
git -C "$R_STAGED_NEW" add fixtures/new.txt
expect_rc "staged-only-file" 2 "index differs from HEAD" sh -c "cd '$R_STAGED_NEW' && '$CHECK' ':(glob)fixtures/**'"

R_ITA="$TMP/r_ita"
init_fixture "$R_ITA"
printf 'ita\n' >"$R_ITA/fixtures/ita.txt"
git -C "$R_ITA" add -N fixtures/ita.txt
expect_rc "intent-to-add" 2 "index differs from HEAD" sh -c "cd '$R_ITA' && '$CHECK' ':(glob)fixtures/**'"

R_RM="$TMP/r_rm"
init_fixture "$R_RM"
git -C "$R_RM" rm -q fixtures/lf.txt
expect_rc "staged-removal" 2 "index differs from HEAD" sh -c "cd '$R_RM' && '$CHECK' ':(glob)fixtures/**'"

R_UNSTAGED_ATTR="$TMP/r_unstaged_attr"
init_fixture "$R_UNSTAGED_ATTR"
printf '\n# edited\n' >>"$R_UNSTAGED_ATTR/.gitattributes"
expect_rc "unstaged-gitattributes" 2 "working-tree .gitattributes differs from HEAD" sh -c "cd '$R_UNSTAGED_ATTR' && '$CHECK' ':(glob)fixtures/**'"

R_UNTRACKED_ATTR="$TMP/r_untracked_attr"
init_fixture "$R_UNTRACKED_ATTR"
printf '* text=auto\n' >"$R_UNTRACKED_ATTR/fixtures/sub/.gitattributes"
expect_rc "untracked-gitattributes" 2 "untracked .gitattributes present" sh -c "cd '$R_UNTRACKED_ATTR' && '$CHECK' ':(glob)fixtures/**'"

# 6. Refused inputs: newline in filename, leading double quote, tracked symlink, leaf symlink substitution, symlink parent dir.
# Stage newline, leading-quote, and mode-120000 entries directly in the Git index
# so controls run identically on Windows (where NTFS/MSYS2 otherwise remap '\n' and '"'
# or copy files on 'ln -s').
R_NL="$TMP/r_nl"
init_fixture "$R_NL"
git -C "$R_NL" config core.protectNTFS false
NL_BLOB=$(printf 'nl\n' | git -C "$R_NL" hash-object -w --stdin)
printf '100644 blob %s\tfixtures/bad\nname.txt\0' "$NL_BLOB" | git -C "$R_NL" update-index -z --index-info
git -C "$R_NL" commit -q -m "newline path"
expect_rc "newline-path" 2 "a selected path contains a newline" sh -c "cd '$R_NL' && '$CHECK' ':(glob)fixtures/**'"

R_QUOTE="$TMP/r_quote"
init_fixture "$R_QUOTE"
git -C "$R_QUOTE" config core.protectNTFS false
printf '/\"quoted.txt -text -filter -ident -working-tree-encoding\n' >>"$R_QUOTE/.gitattributes"
git -C "$R_QUOTE" add .gitattributes
Q_BLOB=$(printf 'q\n' | git -C "$R_QUOTE" hash-object -w --stdin)
printf '100644 blob %s\t"quoted.txt\0' "$Q_BLOB" | git -C "$R_QUOTE" update-index -z --index-info
git -C "$R_QUOTE" commit -q -m "quoted"
expect_rc "leading-quote-path" 2 "path starts with a double quote" sh -c "cd '$R_QUOTE' && '$CHECK' '\"quoted.txt'"

R_TSYM="$TMP/r_tsym"
init_fixture "$R_TSYM"
SYM_BLOB=$(printf 'lf.txt' | git -C "$R_TSYM" hash-object -w --stdin)
git -C "$R_TSYM" update-index --add --cacheinfo "120000,$SYM_BLOB,fixtures/sym.txt"
git -C "$R_TSYM" commit -q -m "tracked symlink"
expect_rc "tracked-symlink" 2 "not a regular file (mode 120000)" sh -c "cd '$R_TSYM' && '$CHECK' ':(glob)fixtures/**'"

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) IS_WIN=1 ;;
    *) IS_WIN=0 ;;
esac

R_LSYM="$TMP/r_lsym"
init_fixture "$R_LSYM"
cp "$R_LSYM/fixtures/lf.txt" "$R_LSYM/copy.txt"
rm "$R_LSYM/fixtures/lf.txt"
if [ "$IS_WIN" -eq 1 ]; then
    MSYS=winsymlinks:nativestrict ln -s ../copy.txt "$R_LSYM/fixtures/lf.txt" 2>/dev/null || true
else
    ln -s ../copy.txt "$R_LSYM/fixtures/lf.txt"
fi
if [ "$IS_WIN" -eq 0 ] || [ -L "$R_LSYM/fixtures/lf.txt" ]; then
    expect_rc "working-tree-leaf-symlink" 2 "working-tree symlink not allowed" sh -c "cd '$R_LSYM' && '$CHECK' ':(glob)fixtures/**'"
fi

R_DSYM="$TMP/r_dsym"
init_fixture "$R_DSYM"
mv "$R_DSYM/fixtures/sub" "$R_DSYM/real_sub"
if [ "$IS_WIN" -eq 1 ]; then
    MSYS=winsymlinks:nativestrict ln -s ../real_sub "$R_DSYM/fixtures/sub" 2>/dev/null || true
else
    ln -s ../real_sub "$R_DSYM/fixtures/sub"
fi
if [ "$IS_WIN" -eq 0 ] || [ -L "$R_DSYM/fixtures/sub" ]; then
    expect_rc "working-tree-parent-symlink" 2 "working-tree symlink not allowed" sh -c "cd '$R_DSYM' && '$CHECK' ':(glob)fixtures/**'"
fi

# 7. Git tool failures via shim.
REAL_GIT=$(command -v git)
SHIM_DIR="$TMP/shim"
mkdir -p "$SHIM_DIR"
cat >"$SHIM_DIR/git" <<EOF
#!/bin/sh
case "\${SHIM_FAIL:-}" in
  others)
    for a in "\$@"; do [ "\$a" = "--others" ] && exit 1; done ;;
  check-attr-rc)
    [ "\$1" = "check-attr" ] && exit 1 ;;
  check-attr-short)
    if [ "\$1" = "check-attr" ]; then printf 'only\0one\0unset\0'; exit 0; fi ;;
  hash-short)
    if [ "\$1" = "hash-object" ]; then echo "0000000000000000000000000000000000000000"; exit 0; fi ;;
esac
exec "$REAL_GIT" "\$@"
EOF
chmod +x "$SHIM_DIR/git"

expect_rc "git-others-fail" 2 "git ls-files --others failed" env PATH="$SHIM_DIR:$PATH" SHIM_FAIL=others sh -c "cd '$R1' && '$CHECK' ':(glob)fixtures/**'"
expect_rc "git-check-attr-fail" 2 "git check-attr failed" env PATH="$SHIM_DIR:$PATH" SHIM_FAIL=check-attr-rc sh -c "cd '$R1' && '$CHECK' ':(glob)fixtures/**'"
expect_rc "git-check-attr-short" 2 "wrong number of fields" env PATH="$SHIM_DIR:$PATH" SHIM_FAIL=check-attr-short sh -c "cd '$R1' && '$CHECK' ':(glob)fixtures/**'"
expect_rc "git-hash-short" 2 "wrong number of hashes" env PATH="$SHIM_DIR:$PATH" SHIM_FAIL=hash-short sh -c "cd '$R1' && '$CHECK' ':(glob)fixtures/**'"

echo "[ok] byte-exact controls: PDR-0013 positive and negative controls passed"
