set shell := ["bash", "-euo", "pipefail", "-c"]

lake := `command -v lake || echo "$HOME/.elan/bin/lake"`

check: check-lean check-sorry check-rust

check-lean:
    cd airlock-spec && {{lake}} build

check-sorry:
    @if grep -rnE '(^|[^A-Za-z0-9_])sorry([^A-Za-z0-9_]|$)' airlock-spec/Airlock airlock-spec/Airlock.lean 2>/dev/null; then \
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
