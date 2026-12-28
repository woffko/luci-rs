#!/bin/sh
# Rules for the Rust sources that no compiler here enforces for every target:
# code behind a `cfg` for another architecture is never built in the CI.
# usage: check-sources.sh [ROOT]
set -eu
cd "${1:-.}"
PEERCRED=crates/luci-rs-broker/src/peercred.rs
failed=0

# Names the Rust files with a match. -z hands a file over as one line, so that
# a line break or a comment between two words hides nothing.
files_with() { # pattern
	rc=0
	found="$(grep -rPzl --include='*.rs' "$1" crates)" || rc=$?
	# 1: no match. Anything above is no answer, and must not pass for "none".
	[ "$rc" -le 1 ] || { echo "grep failed" >&2; exit 2; }
}

# The whole path has to be that of the one exception.
except_peercred() { printf '%s\n' "$found" | grep -vxF -e "$PEERCRED" -e '' || true; }

report() { # what files
	[ -n "$2" ] || return 0
	printf '%s\n%s\n' "$1" "$2" >&2
	failed=1
}

# What stands between the keyword and what it applies to.
GAP='(?:\s|//[^\n]*\n|/\*(?s:.*?)\*/)*'
files_with "\\bunsafe\\b$GAP(?:[{(]|(?:auto|extern|fn|impl|mod|static|trait)\\b)"
[ -n "$found" ] || { echo "no unsafe code in $PEERCRED: is this the right directory?" >&2; exit 2; }
report "unsafe code outside $PEERCRED:" "$(except_peercred)"

# The compiler refuses the rest (`unsafe_code = "deny"` in Cargo.toml), unless
# a file switches the lint off.
files_with '(?<!forbid\()\bunsafe_code\b'
report "a lint level for unsafe_code other than #![forbid(unsafe_code)]:" "$(except_peercred)"

files_with 'Atomic[UI]64'
report "64-bit atomics, which 32-bit MIPS does not have:" "$found"

exit "$failed"
