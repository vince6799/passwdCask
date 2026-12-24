.PHONY: check test lint fmt fmt-check audit verify run-cli install-pi-ext

check:
	cargo check --workspace --all-targets

test:
	cargo test --workspace

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

audit:
	cargo audit

verify: fmt-check lint test

run-cli:
	cargo run -p passwdcask-cli --bin passwdcask -- --help

install-pi-ext:
	bash scripts/install-pi-ext.sh

uninstall-pi-ext:
	bash scripts/install-pi-ext.sh --uninstall
