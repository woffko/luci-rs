# SPDX-License-Identifier: GPL-2.0-only
#
# OpenWrt 25.12+ (apk) package Makefile for luci-rs (gateway + privileged broker).
# Supports all 5 target architecture families: aarch64, x86_64, arm, mips/mipsel, riscv64.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-rs
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

LUCI_RS_REPO ?= /home/w0w/luci-rs
PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=file://$(LUCI_RS_REPO)
PKG_SOURCE_VERSION:=HEAD

PKG_MAINTAINER:=woffko <woffko@users.noreply.github.com>
PKG_LICENSE:=GPL-2.0-only

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

# Select pure-Rust rustls-rustcrypto on MIPS/MIPSEL (where ring has no assembly backend),
# and audited ring on x86_64, aarch64, arm, and riscv64.
ifneq ($(filter mips mipsel mips64 mips64el,$(ARCH)),)
  LUCI_RS_GW_CARGO_FLAGS:=--no-default-features --features tls-rustcrypto
else
  LUCI_RS_GW_CARGO_FLAGS:=--features tls-ring
endif

# Keep panic=unwind (from workspace Cargo.toml) so an unexpected panic in one
# request task never crashes the entire daemon.
CARGO_RUSTFLAGS += -Ctarget-feature=+crt-static

define Package/luci-rs
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=1. Collections
  TITLE:=Modern Rust WebUI gateway, sandbox runtime, and privileged broker for OpenWrt 25.12+
  URL:=https://github.com/woffko/luci-rs
  USERID:=luci-rs:luci-rs
  DEPENDS:=$(RUST_ARCH_DEPENDS) +rpcd +rpcd-mod-file +rpcd-mod-ucode +rpcd-mod-luci +procd-ujail +procd-seccomp
endef

define Package/luci-rs/description
  Privilege-separated Rust WebUI engine for OpenWrt 25.12+ that runs unmodified
  luci-app-* packages inside null-origin browser sandboxes with a Per-App
  Capability Firewall, zero unsafe-eval JS module wrapping, authenticated ttyd
  WebSocket proxying, native Commands/OpenVPN replacements, and luci.main.accent
  color theme compatibility. No ambient ubus access is granted to the web server.
endef

define Package/luci-rs/conffiles
/etc/config/luci-rs
endef

define Build/Compile
	$(call Build/Compile/Cargo,--manifest-path $(PKG_BUILD_DIR)/Cargo.toml --bin luci-rs-broker)
	$(call Build/Compile/Cargo,--manifest-path $(PKG_BUILD_DIR)/Cargo.toml --bin luci-rs $(LUCI_RS_GW_CARGO_FLAGS))
endef

define Package/luci-rs/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/luci-rs $(1)/usr/bin/luci-rs
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/luci-rs-broker $(1)/usr/sbin/luci-rs-broker

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/luci-rs-broker.init $(1)/etc/init.d/luci-rs-broker
	$(INSTALL_BIN) ./files/luci-rs.init $(1)/etc/init.d/luci-rs

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/luci-rs.config $(1)/etc/config/luci-rs

	$(INSTALL_DIR) $(1)/etc/capabilities
	$(INSTALL_DATA) ./files/luci-rs.capabilities $(1)/etc/capabilities/luci-rs.json

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/luci-rs.uci-defaults $(1)/etc/uci-defaults/99-luci-rs

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/luci-rs.keep $(1)/lib/upgrade/keep.d/luci-rs

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/luci-rs.rpcd-acl.json $(1)/usr/share/rpcd/acl.d/luci-rs.json

	$(INSTALL_DIR) $(1)/usr/share/luci-rs/apps
	# Intentionally NO /usr/share/acl.d/luci-rs.json — gateway must never have ambient ubus access.
endef

define Package/luci-rs/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ -x /etc/uci-defaults/99-luci-rs ]; then
	/etc/uci-defaults/99-luci-rs && rm -f /etc/uci-defaults/99-luci-rs
fi
if [ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd running >/dev/null 2>&1; then
	/etc/init.d/rpcd reload >/dev/null 2>&1 || true
fi
for svc in luci-rs-broker luci-rs; do
	if [ -x "/etc/init.d/$${svc}" ]; then
		"/etc/init.d/$${svc}" enabled >/dev/null 2>&1 || "/etc/init.d/$${svc}" enable >/dev/null 2>&1 || true
		"/etc/init.d/$${svc}" restart >/dev/null 2>&1 || true
	fi
done
exit 0
endef

define Package/luci-rs/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	[ -x /etc/init.d/luci-rs ] && /etc/init.d/luci-rs stop >/dev/null 2>&1 || true
	[ -x /etc/init.d/luci-rs-broker ] && /etc/init.d/luci-rs-broker stop >/dev/null 2>&1 || true
fi
exit 0
endef

$(eval $(call BuildPackage,luci-rs))
