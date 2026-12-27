#!/bin/sh
# Checks the path, address and host-name tests of the init script and of the
# ACME hook without running either: the functions are cut out and called.
# usage: sh path-checks.sh [INIT [HOOK]]
here="$(cd "$(dirname "$0")" && pwd)"
init="${1:-$here/../files/luci-rs.init}"
hook="${2:-$here/../files/luci-rs.acme-hotplug}"
eval "$(sed -n '/^is_valid_ip_literal() {/,/^}/p;/^is_safe_tls_path() {/,/^}/p;/^is_managed_tls_path() {/,/^}/p;/^is_valid_cert_name() {/,/^}/p' "$init")"
fail=0
t() { # fn expect value
	if "$1" "$3"; then r=0; else r=1; fi
	[ "$r" = "$2" ] || { echo "FAIL $1 '$3' -> $r, want $2"; fail=1; }
}
for p in /etc/luci-rs/cert.pem /etc/luci-rs/key.pem /etc/ssl/acme/a.b-c_d.crt /x.pem /etc/luci-rs/sub/k.pem; do t is_safe_tls_path 0 "$p"; done
for p in "" relative/x.pem /etc/luci-rs/../shadow /etc/luci-rs/../../bin/busybox /etc/luci-rs/./k.pem /etc//x /etc/x/ /etc/.. /etc/. "/etc:/www/x.pem" "/etc/a b.pem" '/etc/*.pem' '/etc/$(id).pem' "/etc/x
y" '/etc/x;y' "/etc/x'y" /..; do t is_safe_tls_path 1 "$p"; done
for p in /etc/luci-rs/cert.pem /etc/luci-rs/key.pem /etc/luci-rs/my.cert.pem; do t is_managed_tls_path 0 "$p"; done
for p in /etc/luci-rs/../shadow /etc/luci-rs/sub/k.pem /etc/luci-rs/ /etc/luci-rs /etc/luci-rsx/k.pem /etc/ssl/k.pem /etc/luci-rs/.. /etc/luci-rs/. "/etc/luci-rs/a:b" ""; do t is_managed_tls_path 1 "$p"; done
for a in 0.0.0.0 192.168.1.1 :: ::1 fe80::1 2001:db8::1 ::ffff:1.2.3.4; do t is_valid_ip_literal 0 "$a"; done
for a in "" 1.2.3.4.5 a.b.c.d : 1.2.3 lan 1.2.3.4/24 "1.2.3.4 " 12:34; do t is_valid_ip_literal 1 "$a"; done
# the hook's own copy
eval "$(sed -n '/^is_managed_tls_path() {/,/^}/p' "$hook")"
for p in /etc/luci-rs/cert.pem /etc/luci-rs/key.pem; do t is_managed_tls_path 0 "$p"; done
for p in /etc/luci-rs/../shadow /etc/luci-rs/../../www/luci-static/k.pem /etc/luci-rs/sub/k.pem /etc/luci-rs/ /etc/luci-rs/.. /etc/luci-rs/. /etc/ssl/k.pem "/etc/luci-rs/a b" ""; do t is_managed_tls_path 1 "$p"; done
[ "$fail" = 0 ] && echo "path checks: all pass"
exit $fail
