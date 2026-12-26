#!/bin/sh
set -eu

# Create unprivileged luci-rs account dynamically (never hardcode UID 6000)
if ! grep -q '^luci-rs:' /etc/group 2>/dev/null; then
    echo "luci-rs:x:942:" >> /etc/group
fi
if ! grep -q '^luci-rs:' /etc/passwd 2>/dev/null; then
    echo "luci-rs:x:942:942:luci-rs webui:/nonexistent:/bin/false" >> /etc/passwd
fi

mkdir -p /var/run/ubus /var/run/luci-rs-broker/staging
chmod 0750 /var/run/luci-rs-broker
chgrp luci-rs /var/run/luci-rs-broker
chmod 0700 /var/run/luci-rs-broker/staging

# Start ubusd and rpcd in background (no procd/systemd/privileged required!)
/sbin/ubusd -s /var/run/ubus/ubus.sock &
sleep 0.5
/sbin/rpcd -s /var/run/ubus/ubus.sock -t 30 &
sleep 0.5

# Start privileged broker as root:root
/usr/sbin/luci-rs-broker \
  --socket /var/run/luci-rs-broker/broker.sock \
  --gateway-user luci-rs \
  --policy-mode "${LUCI_RS_POLICY_MODE:-learning}" &
sleep 0.5

# Start unprivileged gateway as luci-rs:luci-rs in coexistence mode (:8443)
exec su -s /bin/sh luci-rs -c "/usr/bin/luci-rs --coexist --listen-https 0.0.0.0:8443 --broker-sock /var/run/luci-rs-broker/broker.sock"
