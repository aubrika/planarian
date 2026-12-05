#!/usr/bin/env bash
# tools/lane/check.sh <command> …   (the repo's own checks, as CI runs them)
#   fmt                      cargo fmt --all (rewrites files)
#   fmt-check                cargo fmt --check
#   clippy                   both of CI's clippy runs
#   build [crate]            cargo build
#   test [crate [filter]]    cargo test; filter is a test-name substring
#   kani <crate>             cargo kani -p <crate>
#   mutants <crate> [file]   cargo mutants -p <crate> [--file crates/….rs]
#   gym                      the fake-harness catalog (cargo run -p planarian-gym -- run --strict)
#   verification             cargo run -p planarian-gym -- verification
#   demo                     crates/gym/demo.sh --harness fake
#   boundaries               nix/tests/boundaries.sh and boundaries-test.sh
#   nix-build <attr>         nix build -L --no-link .#<attr>
#   flake-check              nix flake check -L
# crate is a planarian-* package name. Nothing else is passed through.
set -euo pipefail
. "$(dirname "$0")/common.sh"
cd "$repo_root"
usage() { sed -n '2,17s/^# \{0,1\}//p' "$0" >&2; exit 2; }
opt_crate() { if [ $# -ge 1 ]; then crate "$1"; echo "-p $1"; else echo --workspace; fi; }

[ $# -ge 1 ] || usage
cmd=$1; shift
case $cmd in
  fmt)        [ $# -eq 0 ] || usage; exec cargo fmt --all ;;
  fmt-check)  [ $# -eq 0 ] || usage; exec cargo fmt --all --check ;;
  clippy)     [ $# -eq 0 ] || usage
              cargo clippy --workspace --all-targets -- -D warnings
              exec cargo clippy -p planarian-daemon -p planarian-backend-linux --all-targets \
                --features planarian-daemon/gym-hooks -- -D warnings ;;
  build)      [ $# -le 1 ] || usage; exec cargo build $(opt_crate "$@") ;;
  test)       [ $# -le 2 ] || usage
              if [ $# -eq 2 ]; then
                [[ $2 =~ ^[A-Za-z0-9_:]+$ ]] || die "filter must be a test-name substring: $2"
                crate "$1"; exec cargo test -p "$1" -- "$2"
              fi
              exec cargo test $(opt_crate "$@") ;;
  kani)       [ $# -eq 1 ] || usage; crate "$1"; exec cargo kani -p "$1" ;;
  mutants)    [ $# -ge 1 ] && [ $# -le 2 ] || usage; crate "$1"
              if [ $# -eq 2 ]; then
                [[ $2 =~ ^crates/[A-Za-z0-9_/-]+\.rs$ && $2 != *..* && -f $2 ]] || die "not a crates/….rs file: $2"
                exec cargo mutants -p "$1" --file "$2"
              fi
              exec cargo mutants -p "$1" ;;
  gym)        [ $# -eq 0 ] || usage; exec cargo run -q -p planarian-gym -- run --strict ;;
  verification) [ $# -eq 0 ] || usage; exec cargo run -q -p planarian-gym -- verification ;;
  demo)       [ $# -eq 0 ] || usage; exec crates/gym/demo.sh --harness fake ;;
  boundaries) [ $# -eq 0 ] || usage
              bash nix/tests/boundaries.sh .; exec bash nix/tests/boundaries-test.sh . ;;
  nix-build)  [ $# -eq 1 ] || usage
              [[ $1 =~ ^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$ ]] || die "not a flake attribute: $1"
              exec nix build -L --no-link ".#$1" ;;
  flake-check) [ $# -eq 0 ] || usage; exec nix flake check -L ;;
  *) usage ;;
esac
