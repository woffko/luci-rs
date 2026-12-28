#!/bin/sh
set -eu

# Waits up to ten seconds for a socket. OpenWrt's `sleep` takes whole seconds.
wait_for_socket() {
    tries=10
    while [ ! -S "$1" ]; do
        if [ "$tries" -eq 0 ]; then
            echo "$1 did not appear" >&2
            exit 1
        fi
        tries=$((tries - 1))
        sleep 1
    done
}

# On a device the package manager creates this account and picks a free id. Here
# the number is fixed. Nothing depends on it: the broker looks up the name.
if ! grep -q '^luci-rs:' /etc/group 2>/dev/null; then
    echo "luci-rs:x:942:" >> /etc/group
fi
if ! grep -q '^luci-rs:' /etc/passwd 2>/dev/null; then
    echo "luci-rs:x:942:942:luci-rs webui:/nonexistent:/bin/false" >> /etc/passwd
fi

# The same owners and modes as in the init scripts of the package.
mkdir -p /var/run/ubus /var/run/luci-rs-broker/staging /var/run/luci-rs-plugins
chgrp luci-rs /var/run/luci-rs-broker /var/run/luci-rs-plugins
chmod 0750 /var/run/luci-rs-broker /var/run/luci-rs-plugins
chmod 0700 /var/run/luci-rs-broker/staging

# Start ubusd and rpcd in background (no procd/systemd/privileged required!)
/sbin/ubusd -s /var/run/ubus/ubus.sock &
wait_for_socket /var/run/ubus/ubus.sock
/sbin/rpcd -s /var/run/ubus/ubus.sock -t 30 &
ubus -t 10 wait_for session

# The Web Server page shows the policy mode from UCI.
policy_mode="${LUCI_RS_POLICY_MODE:-learning}"
uci set luci-rs.main.policy_mode="$policy_mode"
uci commit luci-rs

# Start privileged broker as root:root
/usr/sbin/luci-rs-broker \
  --socket /var/run/luci-rs-broker/broker.sock \
  --gateway-user luci-rs \
  --policy-mode "$policy_mode" &
wait_for_socket /var/run/luci-rs-broker/broker.sock

# Start unprivileged gateway as luci-rs:luci-rs in coexistence mode (:8443).
# OpenWrt's BusyBox has no `su`.
exec start-stop-daemon -S -c luci-rs:luci-rs -x /usr/bin/luci-rs -- \
  --coexist --listen-https 0.0.0.0:8443 --broker-sock /var/run/luci-rs-broker/broker.sock
