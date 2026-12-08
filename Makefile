LEAN_BIN ?= $(HOME)/.elan/bin
LAKE ?= $(shell command -v lake 2>/dev/null || echo $(LEAN_BIN)/lake)

.PHONY: check check-lean check-sorry check-rust diff-fast diff-deep clean

check: check-lean check-sorry check-rust

check-lean:
	cd airlock-spec && $(LAKE) build

check-sorry:
	@if grep -rnE '(^|[^A-Za-z0-9_])sorry([^A-Za-z0-9_]|$$)' airlock-spec/Airlock airlock-spec/Airlock.lean 2>/dev/null; then \
		echo "ERROR: found sorry in airlock-spec"; \
		exit 1; \
	fi
	@echo "OK: zero sorrys in airlock-spec"

check-rust:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace

diff-fast: check-lean
	AIRLOCK_DIFF_CASES=10000 cargo test -p airlock-diff --release -- --nocapture

diff-deep: check-lean
	AIRLOCK_DIFF_CASES=1000000 cargo test -p airlock-diff --release -- --nocapture

clean:
	cd airlock-spec && $(LAKE) clean
	cargo clean
