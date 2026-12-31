# SPDX-License-Identifier: Apache-2.0
#
# OpenWrt 25.12+ (apk) package Makefile for luci-rs (gateway + privileged broker).
# Supports all 5 target architecture families: aarch64, x86_64, arm, mips/mipsel, riscv64.

# When built from a git checkout (directly or via a `src-link` feed),
# automatically use the enclosing repository unless LUCI_RS_FROM_TARBALL=1 is set.
# When copied standalone into an OpenWrt package feed, fetch the tagged release
# tarball verified by PKG_HASH (or override with LUCI_RS_REPO=/path/to/luci-rs).
LUCI_RS_RECIPE_DIR := $(dir $(realpath $(lastword $(MAKEFILE_LIST))))
LUCI_RS_AUTO_REPO := $(abspath $(LUCI_RS_RECIPE_DIR)/../..)
ifeq ($(strip $(LUCI_RS_FROM_TARBALL)),)
  ifeq ($(origin LUCI_RS_REPO),undefined)
    ifneq ($(wildcard $(LUCI_RS_AUTO_REPO)/Cargo.lock),)
      LUCI_RS_REPO := $(LUCI_RS_AUTO_REPO)
    endif
  endif
endif

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-rs
PKG_VERSION:=0.1.0
PKG_RELEASE:=24

ifeq ($(strip $(LUCI_RS_REPO)),)
  PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
  PKG_SOURCE_URL:=https://codeload.github.com/woffko/luci-rs/tar.gz/v$(PKG_VERSION)?
  # "skip" verifies nothing. A recipe in a feed needs the SHA-256 digest of the
  # tarball of v$(PKG_VERSION) here, see the release steps in docs/INSTALL.md.
  PKG_HASH:=skip
endif

PKG_MAINTAINER:=woffko <woffko@users.noreply.github.com>
PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=LICENSE NOTICE

PKG_BUILD_DEPENDS:=rust/host luci-base/host
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

# Select pure-Rust rustls-rustcrypto on MIPS/MIPSEL (where ring has no assembly backend),
# and audited ring on x86_64, aarch64, arm, and riscv64. The feature ephemeral-cert
# stays off everywhere: the init script makes certificates with px5g.
ifneq ($(filter mips mipsel mips64 mips64el,$(ARCH)),)
  LUCI_RS_CARGO_FLAGS:=--no-default-features --features tls-rustcrypto
else
  LUCI_RS_CARGO_FLAGS:=--no-default-features --features tls-ring
endif

# panic=unwind comes from the workspace Cargo.toml, so an unexpected panic in
# one request task never takes the whole daemon down. The binary links
# dynamically against musl like every other Rust package of the feed
# (rust-values.mk sets -crt-static; a static PIE does not link on x86_64).

define Package/luci-rs
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=1. Collections
  TITLE:=Privilege-separated Rust WebUI gateway and LuCI sandbox
  URL:=https://github.com/woffko/luci-rs
  # Fixed numbers: a dynamic one depends on the image, and sysupgrade can bring
  # it to a system where another account already has it. An account that exists
  # keeps its number. luci-rs-terminal has to name the same number.
  USERID:=luci-rs=6443:luci-rs=6443
  DEPENDS:=$(RUST_ARCH_DEPENDS) +luci-base +rpcd +rpcd-mod-file +rpcd-mod-ucode +rpcd-mod-luci +procd-ujail +px5g-mbedtls
endef

define Package/luci-rs/description
  Privilege-separated Rust WebUI engine for OpenWrt 25.12+ that runs unmodified
  luci-app-* packages inside null-origin browser sandboxes with a Per-App
  Capability Firewall, zero unsafe-eval JS module wrapping, full-text settings
  search, Port 443 cutover with automatic rollback, OpenWrt ACME TLS integration,
  native Commands/OpenVPN replacements, and luci.main.accent theming. No ambient
  ubus access is granted to the web server.
endef

define Package/luci-rs/conffiles
/etc/config/luci-rs
endef

# The catalogs of the same sources as the binary and the shell, wherever those
# come from. The recipe may have no po directory of its own.
LUCI_RS_PO:=$(PKG_BUILD_DIR)/openwrt/luci-rs/po

ifneq ($(strip $(LUCI_RS_REPO)),)
# Local checkout build: copy workspace sources, LICENSE and NOTICE into PKG_BUILD_DIR.
# Cargo.lock is tracked, so rust-package.mk's default --locked pins every crate.
define Build/Prepare
	[ -f "$(LUCI_RS_REPO)/Cargo.lock" ] || { \
		echo "luci-rs: no Cargo.lock in LUCI_RS_REPO=$(LUCI_RS_REPO)" >&2; exit 1; }
	$(INSTALL_DIR) $(PKG_BUILD_DIR) $(LUCI_RS_PO)
	$(CP) $(LUCI_RS_REPO)/Cargo.toml $(LUCI_RS_REPO)/Cargo.lock $(LUCI_RS_REPO)/LICENSE $(LUCI_RS_REPO)/NOTICE \
		$(LUCI_RS_REPO)/crates $(LUCI_RS_REPO)/frontend $(LUCI_RS_REPO)/examples \
		$(PKG_BUILD_DIR)/
	$(CP) $(LUCI_RS_REPO)/openwrt/luci-rs/po/. $(LUCI_RS_PO)/
endef
else
# download.pl says nothing about a tarball that it did not verify.
define Build/Prepare
	$(if $(filter skip,$(PKG_HASH)),$(call ERROR_MESSAGE,WARNING: PKG_HASH of luci-rs is skip: $(PKG_SOURCE) was not verified))
	$(call Build/Prepare/Default)
endef
endif

# The page shows the version with the release, which Cargo does not know.
CARGO_PKG_VARS+=LUCI_RS_PKG_RELEASE=$(PKG_RELEASE)

# The release profile of Cargo.toml, whatever the packages feed sets for all Rust
# packages: the last of several assignments counts. Overflow checks stay as the
# feed has them, switched on.
CARGO_PKG_VARS+= \
	CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
	CARGO_PROFILE_RELEASE_LTO=true \
	CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
	CARGO_PROFILE_RELEASE_PANIC=unwind \
	CARGO_PROFILE_RELEASE_STRIP=symbols

# OpenWrt links its packages with packed relative relocations where linker and C
# library can do that. It tells the C compiler only; in a Rust program of this
# size they take some 200 KiB otherwise.
ifeq ($(CONFIG_PKG_DT_RELR),y)
  CARGO_RUSTFLAGS+=-Clink-arg=-Wl,-z,pack-relative-relocs
endif

# For ARMv7 the Rust target emits 32-bit ARM code. Thumb-2 makes the executable a
# fifth smaller and the package 8 %, but takes 6 % more room in a firmware image,
# where the filter that OpenWrt gives to SquashFS fits ARM code only. rustc warns
# that the feature is unstable: a later version may name it differently. ARMv6 and
# older have the first Thumb only, which is not enough here. The C and assembly
# code of ring stays as it is, the linker connects the two.
ifeq ($(CONFIG_arm_v7),y)
  CARGO_RUSTFLAGS+=-Ctarget-feature=+thumb-mode
endif

# Build/Compile/Cargo takes the crate directory (relative to PKG_BUILD_DIR)
# and extra `cargo install` arguments.
define Build/Compile
	$(call Build/Compile/Cargo,crates/luci-rs-bin,$(LUCI_RS_CARGO_FLAGS))
endef

# One package per language, as LuCI has them: the spelling of the directory in po
# and, after the colon, that of the package and the file. They are listed here
# because a tarball is not unpacked yet when make reads this.
LUCI_RS_LANGUAGES:=de:de es:es fr:fr it:it pl:pl pt_BR:pt-br ru:ru uk:uk zh_Hans:zh-cn

# Adapted from LuciTranslation in luci.mk, see NOTICE. The packages follow the
# languages that are chosen for LuCI. The catalogs stay apart from LuCI's
# directory, which determines the installed languages. po2lmo writes no file for a
# catalog without translations and calls that a success, so the result is tested.
# Up to r15 luci-rs itself had these files, and an upgrade from there would take
# away the one of a language package that came first.
define LuciRsTranslation
  define Package/luci-i18n-luci-rs-$(2)
    SECTION:=luci
    CATEGORY:=LuCI
    TITLE:=luci-rs - $(2) translation
    URL:=https://github.com/woffko/luci-rs
    HIDDEN:=1
    DEFAULT:=LUCI_LANG_$(1)||(ALL&&m)
    DEPENDS:=luci-rs
    EXTRA_DEPENDS:=luci-rs (>=0.1.0-r16)
    PKGARCH:=all
  endef

  define Package/luci-i18n-luci-rs-$(2)/description
    Translation ($(2)) of the texts of luci-rs itself. The pages and the menu
    have theirs from the language packages of LuCI.
  endef

  define Package/luci-i18n-luci-rs-$(2)/install
	[ -f $$(LUCI_RS_PO)/$(1)/luci-rs.po ] || { \
		echo "luci-rs: no translation catalog $$(LUCI_RS_PO)/$(1)/luci-rs.po" >&2; exit 1; }
	$$(INSTALL_DIR) $$(1)/usr/share/luci-rs/i18n
	po2lmo $$(LUCI_RS_PO)/$(1)/luci-rs.po $$(1)/usr/share/luci-rs/i18n/luci-rs.$(2).lmo
	[ -s $$(1)/usr/share/luci-rs/i18n/luci-rs.$(2).lmo ] || { \
		echo "luci-rs: no translations in $$(LUCI_RS_PO)/$(1)/luci-rs.po" >&2; exit 1; }
  endef

  LUCI_RS_PACKAGES+=luci-i18n-luci-rs-$(2)
endef

$(foreach lang,$(LUCI_RS_LANGUAGES),$(eval $(call LuciRsTranslation,$(firstword $(subst :, ,$(lang))),$(lastword $(subst :, ,$(lang))))))

define Package/luci-rs/install
	# One executable for both daemons: the name of the link selects the daemon. It
	# has a name of its own, or `pidof luci-rs` would find the broker as well.
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/sbin $(1)/usr/libexec
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/luci-rs-bin $(1)/usr/libexec/luci-rs-bin
	$(LN) ../libexec/luci-rs-bin $(1)/usr/bin/luci-rs
	$(LN) ../libexec/luci-rs-bin $(1)/usr/sbin/luci-rs-broker

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/luci-rs-broker.init $(1)/etc/init.d/luci-rs-broker
	$(INSTALL_BIN) ./files/luci-rs.init $(1)/etc/init.d/luci-rs

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/luci-rs.config $(1)/etc/config/luci-rs

	$(INSTALL_DIR) $(1)/etc/capabilities
	$(INSTALL_DATA) ./files/luci-rs.capabilities $(1)/etc/capabilities/luci-rs.json

	$(INSTALL_DIR) $(1)/etc/hotplug.d/acme
	$(INSTALL_BIN) ./files/luci-rs.acme-hotplug $(1)/etc/hotplug.d/acme/99-luci-rs

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/luci-rs.keep $(1)/lib/upgrade/keep.d/luci-rs

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/luci-rs.rpcd-acl.json $(1)/usr/share/rpcd/acl.d/luci-rs.json

	# The language packs of LuCI go here. init mounts it into the jail, so it has
	# to exist before the first pack is installed and after the last is removed.
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n

	# For the language packages of luci-rs and for plugins.
	$(INSTALL_DIR) $(1)/usr/share/luci-rs/i18n $(1)/usr/share/luci-rs/apps
	# Intentionally NO /usr/share/acl.d/luci-rs.json — gateway must never have ambient ubus access.
endef

# No uci-defaults script: default_postinst would commit whatever UCI changes are
# staged on the device. The colour of stock LuCI (luci.main.accent) needs none,
# the broker reads it there.
define Package/luci-rs/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
# default_postinst has run before this text: on a first install it enabled and
# started both services. Left to do: rpcd reads the new ACL file, and whatever
# runs or is enabled moves to the new binary, the broker first (the gateway's
# jail mounts the directory of the broker's socket, which has to exist by then).
if [ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd running >/dev/null 2>&1; then
	/etc/init.d/rpcd reload >/dev/null 2>&1 || true
fi
# Started from the Software page of luci-rs, apk runs below the broker, which
# ended its commands with itself up to 0.1.0-r11: apk was killed in the middle.
# The restart leaves this process group, and the cgroup of the broker, which
# procd clears when the broker stops. It waits until apk is through and the page
# has its answer.
start-stop-daemon -S -b -m -p "/var/run/luci-rs-restart.$$$$.pid" -x /bin/sh -- -c '
[ ! -w /sys/fs/cgroup/cgroup.procs ] || echo $$$$ >/sys/fs/cgroup/cgroup.procs
for i in $$(seq 60); do pidof apk >/dev/null || break; sleep 1; done
sleep 2
for svc in luci-rs-broker luci-rs; do
	[ -x "/etc/init.d/$${svc}" ] || continue
	if "/etc/init.d/$${svc}" enabled >/dev/null 2>&1 || "/etc/init.d/$${svc}" running >/dev/null 2>&1; then
		"/etc/init.d/$${svc}" restart >/dev/null 2>&1 || true
	fi
done
'
exit 0
endef

define Package/luci-rs/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	[ -x /etc/init.d/luci-rs ] && /etc/init.d/luci-rs stop >/dev/null 2>&1 || true
	[ -x /etc/init.d/luci-rs-broker ] && /etc/init.d/luci-rs-broker stop >/dev/null 2>&1 || true
	# On the standard ports luci-rs stands in for uhttpd, which it stopped and
	# disabled: the device would be left with no web interface. uhttpd never
	# tries a port again that was taken, so the gateway has to be gone first.
	config_load luci-rs
	config_get_bool coexist main coexist 1
	if [ "$${PKG_UPGRADE}" != 1 ] && [ "$${coexist}" -eq 0 ] && [ -x /etc/init.d/uhttpd ]; then
		for i in 1 2 3 4 5 6 7 8; do
			pidof luci-rs >/dev/null || break
			sleep 1
		done
		# The settings stay behind: installed again, luci-rs would ask for the
		# ports that uhttpd has now.
		uci -q batch <<-EOC
			set luci-rs.main.coexist='1'
			set luci-rs.main.https_port='8443'
			commit luci-rs
		EOC
		/etc/init.d/uhttpd enable
		/etc/init.d/uhttpd start
	fi
fi
exit 0
endef

$(eval $(call BuildPackage,luci-rs))
$(foreach pkg,$(LUCI_RS_PACKAGES),$(eval $(call BuildPackage,$(pkg))))
