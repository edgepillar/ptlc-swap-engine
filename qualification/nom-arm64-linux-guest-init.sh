#!/usr/bin/busybox sh
set -eu

finish() {
    result=$?
    trap - EXIT
    echo "PTLC_NATIVE_DONE $result"
    /usr/bin/busybox poweroff -f
    exit "$result"
}
trap finish EXIT

export PATH=/ptlc/toolchain/bin:/usr/bin:/usr/sbin:/bin:/sbin
export LC_ALL=C
/usr/bin/busybox mount -t proc proc /proc
/usr/bin/busybox mount -t sysfs sysfs /sys
/usr/bin/busybox mount -t devtmpfs devtmpfs /dev
/usr/bin/busybox --install -s /usr/bin
ln -s ld-musl-aarch64.so.1 /lib/libc.musl-aarch64.so.1
ln -s ../../lib/ld-musl-aarch64.so.1 /usr/lib/libc.so
ln -s libgcc_s.so.1 /usr/lib/libgcc_s.so
mkdir -p /ptlc/tmp
export TMPDIR=/ptlc/tmp

echo PTLC_NATIVE_KERNEL
uname -srm
cat /proc/net/dev

target=aarch64-unknown-linux-musl

cat > /ptlc/cc <<'SH'
#!/usr/bin/busybox sh
for argument do
    shift
    case "$argument" in
        --target=aarch64-unknown-linux-musl|-Wl,--fix-cortex-a53-843419) ;;
        *) set -- "$@" "$argument" ;;
    esac
done
exec /ptlc/zig/zig cc -target aarch64-linux-musl "$@"
SH
cat > /ptlc/ar <<'SH'
#!/usr/bin/busybox sh
exec /ptlc/zig/zig ar "$@"
SH
chmod 700 /ptlc/cc /ptlc/ar

export CARGO_HOME=/ptlc/cargo-home
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=none CARGO_TERM_COLOR=never
export RUST_MIN_STACK=16777216
export ZIG_GLOBAL_CACHE_DIR=/ptlc/zig-cache ZIG_LOCAL_CACHE_DIR=/ptlc/zig-local
export CC=/ptlc/cc AR=/ptlc/ar
export RUSTFLAGS="-C linker=/ptlc/cc -C linker-flavor=gcc -C link-self-contained=no -C target-feature=-crt-static -C link-arg=-L/usr/lib"

echo PTLC_NATIVE_TOOLS
rustc -vV
cargo --version
/ptlc/zig/zig version

cd /ptlc/bundle/workspace
echo PTLC_NATIVE_WORKSPACE_LOCK
sha256sum Cargo.lock
echo PTLC_NATIVE_METADATA_BEGIN
cargo metadata --offline --locked --format-version 1 --filter-platform "$target"
echo PTLC_NATIVE_METADATA_END

echo PTLC_NATIVE_LINK_BEGIN
printf 'fn main() { println!("PTLC_NATIVE_LINK_OK"); }\n' > /ptlc/link-smoke.rs
rustc $RUSTFLAGS /ptlc/link-smoke.rs -o /ptlc/link-smoke
/ptlc/link-smoke
cat > /ptlc/proc-macro-smoke.rs <<'RS'
extern crate proc_macro;
#[proc_macro]
pub fn identity(tokens: proc_macro::TokenStream) -> proc_macro::TokenStream { tokens }
RS
rustc $RUSTFLAGS --crate-name=proc_macro_smoke --crate-type=proc-macro \
    /ptlc/proc-macro-smoke.rs -o /ptlc/libproc_macro_smoke.so
cat > /ptlc/proc-macro-consumer.rs <<'RS'
proc_macro_smoke::identity!(fn main() { println!("PTLC_NATIVE_PROC_MACRO_LINK_OK"); });
RS
rustc $RUSTFLAGS --edition=2024 --extern proc_macro_smoke=/ptlc/libproc_macro_smoke.so \
    /ptlc/proc-macro-consumer.rs -o /ptlc/proc-macro-consumer
/ptlc/proc-macro-consumer

echo PTLC_NATIVE_BUILD_BEGIN
cargo test --offline --locked --release --jobs 4 -p ptlc-swap-engine \
    --no-run --lib --bin ptlc-review --test review_cli --message-format=json
echo PTLC_NATIVE_BUILD_END

echo PTLC_NATIVE_TESTS_LIBRARY
cargo test --offline --locked --release --jobs 4 -p ptlc-swap-engine --lib -- --exact --test-threads=1 \
    exchange::resolution::review::tests::delayed_short_receive_and_rollback_preserve_the_retained_long_original \
    exchange::resolution::review::tests::explicit_short_receive_rejection_is_distinct_from_a_pending_receive \
    exchange::resolution::review::tests::omitted_short_rejection_stays_in_effect_only_in_the_same_execution_context \
    exchange::resolution::review::tests::post_claim_confirmation_uses_checked_reference_time_and_a_strict_expiry \
    exchange::tests::refuses_success_at_expiry_but_reports_an_observed_method_error

echo PTLC_NATIVE_TESTS_REVIEW
cargo test --offline --locked --release --jobs 4 -p ptlc-swap-engine --bin ptlc-review -- --exact --test-threads=1 \
    report::tests::handoff_checks_distinguish_short_refund_from_claim_and_long_funding \
    report::tests::report_keeps_a_late_short_receive_and_the_long_bound_distinct

echo PTLC_NATIVE_TESTS_CLI
cargo test --offline --locked --release --jobs 4 -p ptlc-swap-engine --test review_cli -- --exact --test-threads=1 \
    offline_disclosure_timing_is_bound_into_the_review_receipt \
    retained_long_review_binds_the_exact_tail_and_same_view_membership \
    same_source_capture_comparison_replays_each_checkpoint_without_advancing_custody
