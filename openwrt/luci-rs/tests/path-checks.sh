#!/bin/sh
# Checks the init scripts and the ACME hook without root, uci or procd: which
# values they accept, which files they mount, create and replace. The functions
# of the init scripts are cut out and called, the hook runs as a whole; all
# work below a temporary directory, with stand-ins for what needs a router.
# usage: sh path-checks.sh [INIT [HOOK [BROKER_INIT]]]
# PATH_CHECKS_SH names the shell that runs the hook (default: sh). The shell of
# OpenWrt: PATH_CHECKS_SH="busybox ash" busybox ash path-checks.sh
here="$(cd "$(dirname "$0")" && pwd)"
init="${1:-$here/../files/luci-rs.init}"
hook="${2:-$here/../files/luci-rs.acme-hotplug}"
broker="${3:-$here/../files/luci-rs-broker.init}"
run_sh="${PATH_CHECKS_SH:-sh}"

# Every function of a script, and the constants they use. Nothing else of its
# top level runs.
functions_of() { sed -n '/^PROG_FILE=/p;/^TLS_DIR=/p;/^FALLBACK_DIR=/p;/^SOCK_DIR=/p;/^STAGING_DIR=/p;/^[a-z_0-9]*() {$/,/^}$/p' "$1"; }

fail=0
bad() { echo "FAIL $*"; fail=1; }
t() { # fn expect value
	if "$1" "$3"; then r=0; else r=1; fi
	[ "$r" = "$2" ] || bad "$1 '$3' -> $r, want $2"
}
eq() { # what got want
	[ "$2" = "$3" ] || bad "$1: got '$2', want '$3'"
}
mode_of() { ls -ld "$1" | cut -c1-10; }
umask 022

# --- values ---
eval "$(functions_of "$init")"
for p in /etc/luci-rs/cert.pem /etc/luci-rs/key.pem /etc/ssl/acme/a.b-c_d.crt /x.pem /etc/luci-rs/sub/k.pem; do t is_safe_tls_path 0 "$p"; done
for p in "" relative/x.pem /etc/luci-rs/../shadow /etc/luci-rs/../../bin/busybox /etc/luci-rs/./k.pem /etc//x /etc/x/ /etc/.. /etc/. "/etc:/www/x.pem" "/etc/a b.pem" '/etc/*.pem' '/etc/$(id).pem' "/etc/x
y" '/etc/x;y' "/etc/x'y" /..; do t is_safe_tls_path 1 "$p"; done
for p in /etc/luci-rs/cert.pem /etc/luci-rs/key.pem /etc/luci-rs/my.cert.pem; do t is_managed_tls_path 0 "$p"; done
for p in /etc/luci-rs/../shadow /etc/luci-rs/sub/k.pem /etc/luci-rs/ /etc/luci-rs /etc/luci-rsx/k.pem /etc/ssl/k.pem /etc/luci-rs/.. /etc/luci-rs/. "/etc/luci-rs/a:b" ""; do t is_managed_tls_path 1 "$p"; done
for a in 0.0.0.0 192.168.1.1 :: ::1 fe80::1 2001:db8::1 ::ffff:1.2.3.4; do t is_valid_ip_literal 0 "$a"; done
for a in "" 1.2.3.4.5 a.b.c.d : 1.2.3 lan 1.2.3.4/24 "1.2.3.4 " 12:34; do t is_valid_ip_literal 1 "$a"; done
# the hook's own copy
eval "$(functions_of "$hook")"
for p in /etc/luci-rs/cert.pem /etc/luci-rs/key.pem; do t is_managed_tls_path 0 "$p"; done
for p in /etc/luci-rs/../shadow /etc/luci-rs/../../www/luci-static/k.pem /etc/luci-rs/sub/k.pem /etc/luci-rs/ /etc/luci-rs/.. /etc/luci-rs/. /etc/ssl/k.pem "/etc/luci-rs/a b" ""; do t is_managed_tls_path 1 "$p"; done
for d in r.example a-b.r.example 1.example xn--r-1.example R.Example localhost; do t is_valid_acme_domain 0 "$d"; done
for d in "" . .r.example r.example. r..example -r.example r.example- r-.example r.-example '*.r.example' r/example "r example" 'r$x.example'; do t is_valid_acme_domain 1 "$d"; done

root="$(mktemp -d "${TMPDIR:-/tmp}/luci-rs-path-checks.XXXXXX")" || exit 1
trap 'rm -rf "$root"' EXIT
log="$root/log"
# A script with its paths moved below the directory $1.
moved() { sed "s|/etc/|$1/etc/|g;s|/var/run/luci-rs-plugins|$1/run/luci-rs-plugins|g;s|/var/run/luci-rs-tls|$1/run/luci-rs-tls|g;s|/usr/sbin/px5g|$1/px5g|;s|/usr/bin/openssl|$1/openssl|"; }

# --- init script: stand-ins for rc.common, procd.sh and uci ---
# T_CERT and T_KEY are the UCI values. Jail mounts go to one file, whatever
# else is worth a look to another.
eval "$(functions_of "$init" | moved "$root")"
logger() { echo "logger $*" >>"$log"; }
chown() { echo "chown $*" >>"$log"; }
uci() { return 1; }
config_load() { :; }
config_get() {
	case "$3" in
		tls_cert) eval "$1=\$T_CERT" ;;
		tls_key) eval "$1=\$T_KEY" ;;
		*) eval "$1=\$4" ;;
	esac
}
config_get_bool() { eval "$1=\$4"; }
T_HOSTS="" T_ADDRESSES=""
config_list_foreach() { for h in $T_HOSTS; do "$3" "$h"; done; }
ip() { for a in $T_ADDRESSES; do echo "2: br-lan    inet $a/24 scope global br-lan"; done; }
procd_append_param() { echo "append $*" >>"$log"; }
for f in procd_open_instance procd_close_instance procd_set_param procd_add_jail; do
	eval "$f() { :; }"
done
procd_add_jail_mount() { for m in "$@"; do echo "$m" >>"$root/mounts"; done; }
procd_add_jail_mount_rw() { for m in "$@"; do echo "$m" >>"$root/mounts-rw"; done; }
running=0
procd_running() { return "$running"; }
# The real one exits 0 as well when procd does not know the service.
procd_send_signal() { echo "signal $*" >>"$log"; }

PROG="$root/prog"
# Logs the mode that a directory has right after mkdir.
watch_mkdir() {
	mkdir() {
		command mkdir "$@" || return 1
		for d in "$@"; do
			[ ! -d "$d" ] || echo "mkdir $(mode_of "$d") $d" >>"$log"
		done
	}
}
# Stand-in for px5g and, under that name, for openssl. It writes down what it is
# asked for. An address that is none ends it at once, a file "breaks" halfway.
# An option after a name is an endless loop in the px5g of OpenWrt 25.12.6.
cat >"$root/px5g" <<'EOP'
#!/bin/sh
dir="${0%/*}"
echo "${0##*/} $*" >>"$dir/asked"
case "$*" in
	*"IP:300.1.1.1"*) exit 1 ;;
	*subjectAltName=*" -"*)
		case "${*##*subjectAltName=}" in *" -"*) exit 1 ;; esac ;;
esac
while [ $# -gt 0 ]; do
	case "$1" in
		-out) cert="$2" ;;
		-keyout) key="$2" ;;
	esac
	shift
done
[ ! -e "$key" ] && [ ! -e "$cert" ] || exit 1
echo "new key" >"$key"
[ ! -e "$dir/breaks" ] || { echo cut >"$cert"; exit 1; }
echo "new cert" >"$cert"
EOP
chmod +x "$root/px5g"

tls="$root/etc/luci-rs"
ssl="$root/etc/ssl"
mkdir -p "$tls/sub" "$ssl" "$root/etc/config"
echo cert >"$tls/cert.pem"
echo key >"$tls/key.pem"
echo cert >"$tls/sub/s.crt"
echo cert >"$ssl/r.crt"
echo key >"$ssl/r.key"
echo secret >"$root/etc/config/x"
ln -s r.crt "$ssl/link.crt"
ln -s ../config "$ssl/linkdir"
ln -s nowhere "$ssl/dangling"
mkfifo "$ssl/fifo"
: >"$ssl/empty"

# --- init script: what start_service accepts and mounts (R3-P1) ---
fallback="$root/run/luci-rs-tls"
start() { # want cert key; nothing but files and two directories may get into the jail
	T_CERT="$2" T_KEY="$3"
	: >"$log"
	: >"$root/mounts"
	: >"$root/mounts-rw"
	if start_service; then r=0; else r=1; fi
	[ "$r" = "$1" ] || bad "start_service cert=$2 key=$3 -> $r, want $1"
	while read -r m; do
		case "$m" in
			"$tls"|"$fallback") ;;
			"$root"/*) [ -f "$m" ] || bad "cert=$2 key=$3 mounts $m into the jail" ;;
		esac
	done <"$root/mounts"
}
mounted() { grep -qxF -e "$1" "$root/mounts" || bad "$1 is not mounted into the jail"; }
warned() { grep -qF -e "logger -t luci-rs -p daemon.warn $1 " "$log"; }

start 0 "$tls/cert.pem" "$tls/key.pem"
mounted "$tls"
# The program is a link. Its target has to be in the jail with every version of
# ujail, and under the name that the package gives it.
mounted "/usr/libexec/luci-rs-bin"
grep -qxF "PROG=/usr/bin/luci-rs" "$init" || bad "the gateway is not started under its own name"
eq "mode of the managed key" "$(mode_of "$tls/key.pem")" "-rw-r-----"
warned "$tls/cert.pem" && bad "a warning about a plain certificate"
start 0 "$ssl/r.crt" "$ssl/r.key"
mounted "$ssl/r.crt"
mounted "$ssl/r.key"
grep "^chown" "$log" | grep -v " $root/run/" | grep -q . && bad "a pair outside TLS_DIR was re-owned"
start 0 "$ssl/link.crt" "$tls/key.pem"
mounted "$ssl/link.crt"
start 0 "$tls/sub/s.crt" "$tls/key.pem"
# One file with the certificate and the key.
start 0 "$tls/cert.pem" "$tls/cert.pem"
start 0 "$ssl/r.crt" "$ssl/r.crt"

start 1 "$root/etc" "$root/etc"
start 1 "$root/etc/config" "$ssl/r.key"
start 1 "$ssl/r.crt" "$root/etc/config"
start 1 "$ssl/linkdir" "$ssl/r.key"
start 1 "$ssl/fifo" "$ssl/r.key"
start 1 "$ssl/empty" "$ssl/r.key"
start 1 "$ssl/missing" "$ssl/r.key"
start 1 "$ssl/dangling" "$ssl/r.key"
before="$(mode_of "$tls/sub")"
start 1 "$tls/cert.pem" "$tls/sub"
eq "mode of a directory named as key" "$(mode_of "$tls/sub")" "$before"
grep -q "^chown .*/sub" "$log" && bad "a directory named as key was re-owned"
chmod 0755 "$tls/sub"
start 1 "$tls/sub" "$tls/key.pem"
# The last test before the mount works by itself, too.
: >"$root/mounts"
add_tls_jail_mount "$root/etc"
eq "a directory at the mount" "$(cat "$root/mounts")" ""

# Only TLS_DIR is in the jail: a link from it to a file elsewhere does not
# work there, a link to a file beside it does.
ln -s ../ssl/r.crt "$tls/out.pem"
ln -s cert.pem "$tls/in.pem"
start 0 "$tls/out.pem" "$tls/key.pem"
warned "$tls/out.pem" || bad "no warning about a link that leads out of TLS_DIR"
start 0 "$tls/in.pem" "$tls/key.pem"
warned "$tls/in.pem" && bad "a warning about a link that stays in TLS_DIR"
rm -f "$tls/out.pem" "$tls/in.pem"

# The directory with the sockets of plugins is there before any plugin is, and
# the gateway never gets the keys. Nothing else can be written in the jail.
plugins="$root/run/luci-rs-plugins"
for again in first second; do
	[ "$again" = first ] && rm -rf "$root/run"
	watch_mkdir
	start 0 "$tls/cert.pem" "$tls/key.pem"
	unset -f mkdir
	grep -q "^mkdir drwxr-xr-x" "$log" && bad "$again start: the plugin directory is open at first"
	eq "$again start: mounts that can be written" "$(tr '\n' ' ' <"$root/mounts-rw")" "/var/run/luci-rs-broker $plugins "
	eq "$again start: mode of the plugin directory" "$(mode_of "$plugins")" "drwxr-x---"
	grep -qxF "chown root:luci-rs $plugins" "$log" || bad "$again start: the plugin directory is not the gateway's to enter"
	mkdir -p "$plugins/console"
done
[ -d "$plugins/console" ] || bad "a restart removed the directory of a plugin"
grep -q broker-keys "$root/mounts" "$root/mounts-rw" && bad "the gateway can read the keys of plugins"
grep '^[^#]*broker-keys' "$init" && bad "the init script touches the keys of plugins"
# Without it the gateway starts all the same.
rm -rf "$root/run" && : >"$root/run"
start 0 "$tls/cert.pem" "$tls/key.pem" 2>/dev/null
eq "no plugin directory: mounts that can be written" "$(cat "$root/mounts-rw")" "/var/run/luci-rs-broker"
grep -q "daemon.warn cannot prepare $plugins" "$log" || bad "nothing is said about a missing plugin directory"
rm "$root/run"
# Nor behind a link, whose target would be re-owned and mounted (Round 4, P4).
mkdir "$root/run" "$root/elsewhere"
ln -s "$root/elsewhere" "$plugins"
start 0 "$tls/cert.pem" "$tls/key.pem"
eq "linked plugin directory: mounts that can be written" "$(cat "$root/mounts-rw")" "/var/run/luci-rs-broker"
eq "linked plugin directory: mode of the target" "$(mode_of "$root/elsewhere")" "drwxr-xr-x"
grep -q "^chown .*$plugins" "$log" && bad "a link in place of the plugin directory was re-owned"
grep -q "daemon.warn cannot prepare $plugins" "$log" || bad "nothing is said about a linked plugin directory"
rm "$plugins"

# --- init script: creating and replacing the pair (R3-B8) ---
regen() { # want cert key
	T_CERT="$2" T_KEY="$3"
	: >"$log"
	if regen_cert 2>/dev/null; then r=0; else r=1; fi
	[ "$r" = "$1" ] || bad "regen_cert cert=$2 key=$3 -> $r, want $1"
	clean "$2" "$3"
}
clean() { # cert key; no temporary file is left beside them
	for f in "$tls"/.new.* "$tls"/*.regen "$tls"/*.new; do
		[ -e "$f" ] && [ "$f" != "$1" ] && [ "$f" != "$2" ] || continue
		bad "left behind: $f"
		rm -rf "$f"
	done
}
new_pair="new cert
new key"
old_pair() { echo "old cert" >"$tls/cert.pem"; echo "old key" >"$tls/key.pem"; }
kept() { # what
	eq "$1" "$(cat "$tls/cert.pem" "$tls/key.pem")" "old cert
old key"
}

old_pair
regen 0 "$tls/cert.pem" "$tls/key.pem"
eq "regenerated pair" "$(cat "$tls/cert.pem" "$tls/key.pem")" "$new_pair"
eq "mode of the new key" "$(mode_of "$tls/key.pem")" "-rw-r-----"
eq "mode of the new certificate" "$(mode_of "$tls/cert.pem")" "-rw-r--r--"
grep -q "^signal luci-rs gateway HUP" "$log" || bad "regen_cert does not signal the gateway"
# A stopped gateway: sighup says so, and the pair is replaced all the same.
running=1
t sighup 1 ""
old_pair
regen 0 "$tls/cert.pem" "$tls/key.pem"
eq "pair regenerated for a stopped gateway" "$(cat "$tls/cert.pem" "$tls/key.pem")" "$new_pair"
running=0
t sighup 0 ""
# A name that is the other one with a suffix.
for s in regen new regen.new; do
	echo old >"$tls/x"
	echo old >"$tls/x.$s"
	regen 0 "$tls/x" "$tls/x.$s"
	eq "pair x, x.$s" "$(cat "$tls/x" "$tls/x.$s" 2>/dev/null)" "$new_pair"
	rm -f "$tls/x" "$tls/x.$s"
done
# A pair that cannot be replaced stays as it is.
old_pair
regen 1 "$tls/cert.pem" "$tls/cert.pem"
kept "one file for both"
regen 1 "$tls/cert.pem" "$tls/sub"
kept "a directory as key"
eq "content of a directory named as key" "$(ls -A "$tls/sub")" "s.crt"
old_pair
ln -s "$ssl/r.key" "$tls/link.pem"
regen 1 "$tls/cert.pem" "$tls/link.pem"
eq "target of a link named as key" "$(cat "$ssl/r.key")" "key"
rm -f "$tls/link.pem"
: >"$root/breaks"
regen 1 "$tls/cert.pem" "$tls/key.pem"
kept "a generator that fails halfway"
rm "$root/breaks"
mv "$root/px5g" "$root/px5g.off"
regen 1 "$tls/cert.pem" "$tls/key.pem"
kept "no generator"
grep -q "daemon.err no way to create" "$log" || bad "nothing is said about a missing generator"

# --- init script: the names in the certificate ---
asked() { # what want; the names in the order in which they were asked for
	eq "$1" "$(sed -n '$p' "$root/asked" | grep -o 'subjectAltName=[^ ]*' | cut -d= -f2 | tr '\n' ' ')" "$2"
	grep -qF -e "-days 824 " "$root/asked" || bad "$1: not valid for 824 days"
}
T_HOSTS="r.example [2001:db8::7] 192.0.2.1 a:b bad_*" T_ADDRESSES="192.0.2.1 fd00::1"
names="DNS:OpenWrt DNS:r.example IP:2001:db8::7 IP:192.0.2.1 IP:fd00::1 DNS:localhost IP:127.0.0.1 IP:::1 "
# openssl takes one list. A second subjectAltName is an error for it.
cp "$root/px5g.off" "$root/openssl"
regen 0 "$tls/cert.pem" "$tls/key.pem"
asked "names for openssl" "$(echo $names | tr ' ' ',') "
grep -q "^openssl req -x509 " "$root/asked" || bad "openssl was not asked for a certificate"
# px5g comes first and takes one name at a time.
mv "$root/px5g.off" "$root/px5g"
regen 0 "$tls/cert.pem" "$tls/key.pem"
asked "names for px5g" "$names"
sed -n '$p' "$root/asked" | grep -q "^px5g selfsigned " || bad "px5g was not asked for a certificate"
# What only looks like an address costs the other names, not the certificate.
T_HOSTS="r.example 300.1.1.1" T_ADDRESSES="192.0.2.1"
: >"$log"
old_pair
regen 0 "$tls/cert.pem" "$tls/key.pem"
eq "pair with a bad address" "$(cat "$tls/cert.pem" "$tls/key.pem")" "$new_pair"
asked "names after a bad address" "DNS:OpenWrt IP:192.0.2.1 DNS:localhost IP:127.0.0.1 IP:::1 "
grep -q "daemon.warn an address in allowed_host may be wrong" "$log" || bad "nothing is said about a bad address"
T_HOSTS="$(for i in $(seq 100); do echo "h$i.example"; done)"
regen 0 "$tls/cert.pem" "$tls/key.pem"
eq "number of names" "$(sed -n '$p' "$root/asked" | grep -o subjectAltName= | grep -c .)" 32
T_HOSTS="" T_ADDRESSES=""

# --- init script: the pair for when the configured one cannot be used ---
rm -rf "$root/run"
watch_mkdir
start 0 "$tls/cert.pem" "$tls/key.pem"
unset -f mkdir
mounted "$fallback"
grep -qxF "mkdir drwx------ $fallback" "$log" || bad "the fallback directory is open at first"
eq "fallback: mode of the directory" "$(mode_of "$fallback")" "drwxr-x---"
eq "fallback: mode of the key" "$(mode_of "$fallback/key.pem")" "-rw-r-----"
eq "fallback: pair" "$(cat "$fallback/cert.pem" "$fallback/key.pem")" "$new_pair"
grep -qF -- "--fallback-cert $fallback/cert.pem --fallback-key $fallback/key.pem" "$log" || bad "the gateway does not learn of the fallback pair"
# The next start keeps it: the fingerprint stays, and so does the command line.
echo "same cert" >"$fallback/cert.pem"
start 0 "$tls/cert.pem" "$tls/key.pem"
eq "fallback: second start" "$(cat "$fallback/cert.pem")" "same cert"
: >"$fallback/key.pem"
start 0 "$tls/cert.pem" "$tls/key.pem"
eq "fallback: half a pair is replaced" "$(cat "$fallback/cert.pem" "$fallback/key.pem")" "$new_pair"
no_fallback() { # what
	start 0 "$tls/cert.pem" "$tls/key.pem"
	grep -qxF "$fallback" "$root/mounts" && bad "$1: the fallback directory is in the jail"
	grep -q -e "--fallback" "$log" && bad "$1: the gateway is told of a fallback pair"
}
rm -rf "$fallback"
: >"$root/breaks"
no_fallback "a generator that fails"
rm -rf "$root/breaks" "$fallback"
ln -s "$root/elsewhere" "$fallback"
no_fallback "a link"
eq "fallback: target of a link" "$(ls -A "$root/elsewhere")" ""
rm "$fallback"
# What a power cut left goes, a directory that may still be in use stays.
mkdir "$tls/.new.stale" "$tls/.new.busy"
touch -t 202001010000 "$tls/.new.stale"
T_CERT="$tls/cert.pem" T_KEY="$tls/key.pem"
regen_cert
eq "temporary directories" "$(cd "$tls" && ls -d .new.*)" ".new.busy"
# The first start.
rm -rf "$tls"
start 0 "$tls/cert.pem" "$tls/key.pem"
clean "" ""
eq "first pair" "$(cat "$tls/cert.pem" "$tls/key.pem")" "$new_pair"
rm -f "$tls"/*.pem
start 1 "$tls/cert.pem" "$tls/cert.pem"
eq "one name for a first pair" "$(ls -A "$tls")" ""
# The gateway has to be able to enter the directory (Round 4, P4).
rmdir "$tls"
( umask 077; start 0 "$tls/cert.pem" "$tls/key.pem"; exit "$fail" ) || fail=1
eq "umask 077: mode of a new TLS_DIR" "$(mode_of "$tls")" "drwxr-xr-x"
eq "umask 077: mode of the certificate" "$(mode_of "$tls/cert.pem")" "-rw-r--r--"

# --- init script of the broker (Round 4, P4) ---
(
eval "$(functions_of "$broker" | sed "s|/var/run/|$root/run/|g")"
config_get_bool() { eval "$1=\$T_ENABLED"; }
procd_open_instance() { echo "instance $1" >>"$log"; }
# As in rc.common: procd ends the instances that are not registered again, and
# after `stop` it also has no reload trigger any more.
start() { echo "start" >>"$log"; start_service; }
stop() { echo "stop" >>"$log"; }
broker_start() { # want what
	: >"$log"
	if start_service 2>/dev/null; then r=0; else r=1; fi
	[ "$r" = "$1" ] || bad "broker: $2 -> $r, want $1"
	if grep -qx "instance broker" "$log"; then r=0; else r=1; fi
	[ "$r" = "$1" ] || bad "broker: $2: instance -> $r, want $1"
	[ "$1" = 0 ] || grep -q "daemon.err" "$log" || bad "broker: $2: no error in the log"
}
staging="$SOCK_DIR/staging"
T_ENABLED=1
watch_mkdir
broker_start 0 "first start"
unset -f mkdir
for d in "$SOCK_DIR" "$staging"; do
	grep -qxF "mkdir drwx------ $d" "$log" || bad "broker: $d is open at first"
done
broker_start 0 "second start"
eq "broker: mode of the socket directory" "$(mode_of "$SOCK_DIR")" "drwxr-x---"
eq "broker: mode of the staging directory" "$(mode_of "$staging")" "drwx------"
grep -qxF "chown root:luci-rs $SOCK_DIR" "$log" || bad "broker: the socket directory is not the gateway's to enter"
grep -qxF "chown root:root $staging" "$log" || bad "broker: the staging directory is not root's"
for d in "$staging" "$SOCK_DIR"; do
	rm -r "$d"
	ln -s "$root/elsewhere" "$d"
	broker_start 1 "a link at $d"
	grep -q "^chown .* $d$" "$log" && bad "broker: a link at $d was re-owned"
	eq "broker: target of a link at $d" "$(mode_of "$root/elsewhere")$(ls -A "$root/elsewhere")" "drwxr-xr-x"
	rm "$d"
done
: >"$SOCK_DIR"
broker_start 1 "a file at $SOCK_DIR"
rm "$SOCK_DIR"

reloads() { # enabled running(0|1) want
	T_ENABLED="$1" running="$2"
	: >"$log"
	reload_service
	eq "broker: reload with enabled=$1, procd_running=$2" "$(grep -v -e "^chown" "$log" | tr '\n' ' ')" "$3"
}
reloads 1 0 "signal luci-rs-broker broker HUP "
reloads 1 1 "start instance broker "
reloads 0 0 "start "
reloads 0 1 "start "
exit "$fail"
) || fail=1

# --- the hook (R3-P2) ---
h="$root/h"
state="$h/etc/acme"
issued="$state/r.example_ecc"
cert_pem="-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----"
key_pem="-----BEGIN EC PRIVATE KEY-----
MIIB
-----END EC PRIVATE KEY-----"
cat >"$root/hook.sh" <<EOS
uci() {
	case "\$3" in
		luci-rs.main.acme_domain) v="\$T_DOMAIN" ;;
		luci-rs.main.tls_cert) v="\$T_CERT" ;;
		luci-rs.main.tls_key) v="\$T_KEY" ;;
		acme.@acme*) v="\$T_STATE" ;;
		*) v="" ;;
	esac
	[ -n "\$v" ] && echo "\$v"
}
chown() { echo "chown \$*" >>"$log"; }
logger() { echo "logger \$*" >>"$log"; }
sync() { :; }
EOS
moved "$h" <"$hook" >>"$root/hook.sh"

fresh() { # a certificate as acme-acmesh leaves it after issuing, and an old pair
	rm -rf "$h"
	mkdir -p "$h/etc/luci-rs" "$h/etc/ssl/acme" "$issued" "$h/etc/init.d" "$h/outside"
	chmod 0755 "$state" "$h/outside"
	echo "$cert_pem" >"$issued/fullchain.cer"
	echo "$key_pem" >"$issued/r.example.key"
	ln -s "$issued/fullchain.cer" "$h/etc/ssl/acme/r.example.fullchain.crt"
	ln -s "$issued/r.example.key" "$h/etc/ssl/acme/r.example.key"
	hook_old_pair
	printf '#!/bin/sh\necho "init $1" >>"%s"\n' "$log" >"$h/etc/init.d/luci-rs"
	chmod +x "$h/etc/init.d/luci-rs"
	T_DOMAIN=r.example T_STATE="" T_CERT="" T_KEY="" action=renewed
}
hook_old_pair() { echo old >"$h/etc/luci-rs/cert.pem"; echo old >"$h/etc/luci-rs/key.pem"; }
no_links() { rm "$h/etc/ssl/acme/"*; }
moved_out() { # the certificate is in $h/outside only
	fresh
	no_links
	mv "$issued" "$h/outside/"
}
run_hook() { # the variables after T_KEY are there to be ignored
	: >"$log"
	ACTION="$action" T_DOMAIN="$T_DOMAIN" T_STATE="$T_STATE" T_CERT="$T_CERT" T_KEY="$T_KEY" \
		state_dir="$h/outside" domains=x TLS_DIR="$h/outside" ACME_SSL_DIR="$h/outside" \
		$run_sh "$root/hook.sh" 2>/dev/null </dev/null
}
hook_case() { # installed|kept what
	run_hook
	case "$(cat "$h/etc/luci-rs/cert.pem" "$h/etc/luci-rs/key.pem" 2>/dev/null)" in
		"old
old") got=kept ;;
		"$cert_pem
$key_pem") got=installed ;;
		*) got=changed ;;
	esac
	eq "hook: $2" "$got" "$1"
	for f in "$h"/etc/luci-rs/.new.* "$h"/etc/luci-rs/*.new; do
		[ -e "$f" ] && bad "hook: $2: left behind: $f"
	done
	if grep -q "^init sighup" "$log"; then r=installed; else r=kept; fi
	eq "hook: $2: reload" "$r" "$1"
}
refused() { grep -q "^logger .*daemon.err" "$log" || bad "hook: $1: no error in the log"; }

# Layouts that have to go on working.
fresh
hook_case installed "links in /etc/ssl/acme"
eq "hook: key mode" "$(mode_of "$h/etc/luci-rs/key.pem")" "-rw-r-----"
eq "hook: certificate mode" "$(mode_of "$h/etc/luci-rs/cert.pem")" "-rw-r--r--"
grep -q "^chown root:luci-rs" "$log" || bad "hook: the pair is not re-owned"
fresh
action=issued
hook_case installed "first issue"
fresh
no_links
hook_case installed "ECC state directory"
fresh
no_links
mv "$issued" "$state/r.example"
hook_case installed "RSA state directory"
fresh
no_links
cat "$issued/fullchain.cer" >"$h/etc/ssl/acme/r.example.fullchain.crt"
cat "$issued/r.example.key" >"$h/etc/ssl/acme/r.example.key"
rm -rf "$issued"
hook_case installed "plain files in /etc/ssl/acme"
# uacme has other names below state_dir: only the links lead there.
fresh
no_links
mkdir -p "$state/private/r.example" "$state/r.example"
mv "$issued/fullchain.cer" "$state/r.example/cert.pem"
mv "$issued/r.example.key" "$state/private/r.example/key.pem"
ln -s "$state/r.example/cert.pem" "$h/etc/ssl/acme/r.example.fullchain.crt"
ln -s "$state/private/r.example/key.pem" "$h/etc/ssl/acme/r.example.key"
hook_case installed "uacme"
fresh
T_STATE="$state/"
hook_case installed "the default state_dir, written out"
moved_out
T_STATE="$h/outside"
hook_case installed "own state_dir"
ln -s "$h/outside" "$h/statelink"
hook_old_pair
T_STATE="$h/statelink"
hook_case installed "linked state_dir"
fresh
T_CERT="$h/etc/luci-rs/my.crt" T_KEY="$h/etc/luci-rs/my.key"
run_hook
eq "hook: own file names" "$(cat "$T_CERT" "$T_KEY" 2>/dev/null)" "$cert_pem
$key_pem"

# What must not lead to a new pair.
for a in prepare renew-failed issue-failed; do
	fresh
	action="$a"
	hook_case kept "ACTION=$a"
done
for m in 0777 0775 1777 0757; do
	moved_out
	chmod "$m" "$h/outside"
	T_STATE="$h/outside"
	hook_case kept "state_dir with mode $m"
	refused "state_dir with mode $m"
done
# The refused directory has the new certificate; an old one in the default
# place is no substitute.
fresh
mkdir "$h/shared"
chmod 0777 "$h/shared"
T_STATE="$h/shared"
hook_case kept "an older pair in /etc/acme beside a refused state_dir"
moved_out
T_STATE="$state/../../outside"
hook_case kept "state_dir with .."
moved_out
T_STATE=/
hook_case kept "state_dir /"
moved_out
hook_case kept "state_dir from the environment"
# Links that lead out of the ACME directories.
fresh
echo "$key_pem" >"$h/outside/k"
ln -sf "$h/outside/k" "$issued/r.example.key"
hook_case kept "key that links out of state_dir"
fresh
echo "$cert_pem" >"$h/outside/c"
ln -sf "$h/outside/c" "$issued/fullchain.cer"
hook_case kept "certificate that links out of state_dir"
# Such links are passed over, not the end: the new pair is in state_dir.
fresh
echo "$cert_pem former" >"$h/outside/c"
echo "$key_pem former" >"$h/outside/k"
ln -sf "$h/outside/c" "$h/etc/ssl/acme/r.example.fullchain.crt"
ln -sf "$h/outside/k" "$h/etc/ssl/acme/r.example.key"
hook_case installed "links to a former state_dir"
# Contents.
fresh
echo "$key_pem" >>"$issued/fullchain.cer"
hook_case kept "certificate with a private key"
fresh
echo "-----BEGIN ENCRYPTED PRIVATE KEY-----" >"$issued/r.example.key"
hook_case kept "encrypted PKCS#8 key"
fresh
printf '%s\n' "-----BEGIN RSA PRIVATE KEY-----" "Proc-Type: 4,ENCRYPTED" >"$issued/r.example.key"
hook_case kept "encrypted RSA key"
fresh
echo "$cert_pem" >"$issued/r.example.key"
hook_case kept "certificate in place of the key"
fresh
: >"$issued/fullchain.cer"
hook_case kept "empty certificate"
fresh
head -c 262145 /dev/zero | tr '\0' x >>"$issued/fullchain.cer"
hook_case kept "certificate that is too large"
fresh
rm "$issued/r.example.key"
mkdir "$issued/r.example.key"
hook_case kept "directory in place of the key"
fresh
mv "$h/etc/ssl/acme/r.example.fullchain.crt" "$h/etc/ssl/acme/.r.example.fullchain.crt"
mv "$h/etc/ssl/acme/r.example.key" "$h/etc/ssl/acme/.r.example.key"
T_DOMAIN=.r.example
hook_case kept "domain with a leading dot"
refused "domain with a leading dot"

# The two files that are replaced.
fresh
T_CERT="$h/etc/luci-rs/cert.pem" T_KEY="$h/etc/luci-rs/cert.pem"
hook_case kept "one file for both"
refused "one file for both"
fresh
T_CERT="$h/etc/luci-rs/cert.pem" T_KEY="$h/etc/luci-rs/cert.pem.new"
echo old >"$T_KEY"
run_hook
eq "hook: pair x, x.new" "$(cat "$T_CERT" "$T_KEY" 2>/dev/null)" "$cert_pem
$key_pem"
fresh
rm "$h/etc/luci-rs/key.pem"
mkdir "$h/etc/luci-rs/key.pem"
run_hook
eq "hook: directory in place of tls_key" "$(ls -A "$h/etc/luci-rs/key.pem")$(cat "$h/etc/luci-rs/cert.pem")" "old"
fresh
ln -sf "$h/outside/k" "$h/etc/luci-rs/key.pem"
run_hook
[ -e "$h/outside/k" ] && bad "hook: wrote through a link"
eq "hook: link in place of tls_key" "$(cat "$h/etc/luci-rs/cert.pem")" "old"
# The gateway has to be able to enter the directory.
fresh
rm -r "$h/etc/luci-rs"
( umask 077; hook_case installed "umask 077"; exit "$fail" ) || fail=1
eq "hook: mode of a new TLS_DIR" "$(mode_of "$h/etc/luci-rs")" "drwxr-xr-x"
# A second run for the same renewal reloads, but writes nothing.
fresh
run_hook
hook_case installed "same pair again"
grep -q "^chown" "$log" && bad "hook: the same pair was written again"
# What a power cut left goes, a directory that may still be in use stays.
fresh
mkdir "$h/etc/luci-rs/.new.stale" "$h/etc/luci-rs/.new.busy"
touch -t 202001010000 "$h/etc/luci-rs/.new.stale"
run_hook
eq "hook: temporary directories" "$(cd "$h/etc/luci-rs" && ls -d .new.*)" ".new.busy"
# The log does not claim a reload that did not happen.
fresh
printf '#!/bin/sh\nexit 1\n' >"$h/etc/init.d/luci-rs"
run_hook
grep -q "and reloaded" "$log" && bad "hook: reports a reload of a stopped gateway"

[ "$fail" = 0 ] && echo "path checks: all pass"
exit $fail
