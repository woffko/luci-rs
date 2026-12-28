#!/bin/sh
# Plants violations in a copy of the sources: check-sources.sh has to find each.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
repo="$here/../.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0

expect() { # exit code, description
	rc=0
	sh "$here/check-sources.sh" "$tmp" >"$tmp/out" 2>&1 || rc=$?
	[ "$rc" -eq "$1" ] || { echo "FAIL $2: exit code $rc, want $1"; cat "$tmp/out"; fail=1; }
}

fresh() {
	rm -rf "$tmp/crates"
	cp -r "$repo/crates" "$tmp/crates"
}

plant() { # file, text, description
	fresh
	mkdir -p "$(dirname "$tmp/$1")"
	printf '%b\n' "$2" >>"$tmp/$1"
	expect 1 "$3"
}

fresh
expect 0 "the sources as they are"

lib=crates/luci-rs-policy/src/lib.rs
broker=crates/luci-rs-broker/src
plant $lib 'fn f() { unsafe { g() } }' "a block"
plant $lib 'fn f() { unsafe\n{ g() } }' "a block after a line break"
plant $lib 'fn f() { unsafe /* a\nb */ { g() } }' "a block after a comment"
plant $lib 'fn f() { unsafe // a\n{ g() } }' "a block after a line comment"
plant $lib 'unsafe impl Send for X {}' "an impl"
plant $lib 'unsafe extern "C" { fn g(); }' "an extern block"
plant $lib '#[unsafe(no_mangle)]\npub fn g() {}' "an attribute"
plant $lib 'fn f() { unsafe { g() } } // as in crates/luci-rs-broker/src/peercred.rs:20' "a comment that names the exception"
plant $broker/other/peercred.rs 'fn f() { unsafe { g() } }' "another file of that name"
plant $broker/peercred.rs.rs 'fn f() { unsafe { g() } }' "a name that begins like the exception"
plant crates/luci-rs-broker/tests/plugin_ws.rs 'fn f() { unsafe { g() } }' "a test"
plant crates/luci-rs-broker/build.rs 'fn main() { unsafe { g() } }' "a build script"
plant $broker/session.rs '#[allow(unsafe_code)]\nmod x {}' "a lint switched off"
plant $broker/session.rs '#![allow(dead_code,\n    unsafe_code)]' "a lint switched off in a list"
plant $broker/session.rs '#![allow(unsafe_code)] // forbid(unsafe_code)' "a lint switched off beside the right words"
plant $lib 'use std::sync::atomic::AtomicU64;' "a 64-bit atomic"
plant crates/luci-rs-gateway/tests/plugin_ws.rs 'use std::sync::atomic::AtomicI64;' "a 64-bit atomic in a test"
plant crates/luci-rs-gateway/build.rs 'use std::sync::atomic::AtomicU64;' "a 64-bit atomic in a build script"

# A check that finds no sources must not pass.
rm -rf "$tmp/crates"
expect 2 "no sources"
mkdir "$tmp/crates"
expect 2 "an empty directory"

[ "$fail" -eq 0 ] && echo "check-sources: all cases pass"
exit "$fail"
