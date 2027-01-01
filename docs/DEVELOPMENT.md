# Development checks

Run these from a checkout of luci-rs.

```bash
# Formatting, strict Clippy, and full workspace unit + integration test suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# The same for the features of the package: tls-ring, and tls-rustcrypto on MIPS
for tls in tls-ring tls-rustcrypto; do
  cargo clippy -p luci-rs-gateway -p luci-rs-bin --no-default-features --features "$tls" --all-targets --locked -- -D warnings
  cargo test -p luci-rs-gateway -p luci-rs-bin --no-default-features --features "$tls" --locked
done

# Unsafe code outside peercred.rs, and 64-bit atomics, which 32-bit MIPS lacks
sh .github/scripts/check-sources.sh

# Frontend tests; those that need a browser are skipped without Playwright and Chromium
node frontend/tests/run.js

# Translations: catalogs and tools
node tools/i18n check
node --test tools/i18n/*.test.js

# OpenWrt service scripts: the paths they accept and mount
sh openwrt/luci-rs/tests/path-checks.sh

# Unprivileged OpenWrt 25.12 container lab (no --privileged)
cd docker && docker compose up --build
```
