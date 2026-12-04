# Shared checks for the tools/lane wrappers. Sourced, not run.
#
# .claude/settings.json pre-approves these wrappers, and only these, so that
# lane sessions can push, update their PRs and run the checks without a
# permission prompt. Each wrapper takes a fixed set of arguments, validates
# every one, and passes no flags through: a pre-approval on a raw `git push`,
# `gh api` or `nix eval` could not pin its arguments (#119's review).

die() { echo "${0##*/}: $*" >&2; exit 2; }

repo_root=$(git rev-parse --show-toplevel)

# lane-<name>/<topic...> or prop/<topic...>, as git check-ref-format allows.
lane_branch() {
  local re='^(lane-[a-z0-9]+(-[a-z0-9]+)*|prop)/[A-Za-z0-9_-]+([./][A-Za-z0-9_-]+)*$'
  [[ $1 =~ $re ]] || die "not a lane-*/… or prop/… branch: $1"
  [[ $1 != *.lock ]] || die "bad branch name: $1"
}

pr_number() { [[ $1 =~ ^[1-9][0-9]{0,5}$ ]] || die "not a PR number: $1"; }

crate() { [[ $1 =~ ^planarian-[a-z0-9]+(-[a-z0-9]+)*$ ]] || die "not a planarian-* crate: $1"; }

# A body file must be a regular file under /tmp or the working tree, and small.
body_file() {
  local p
  p=$(realpath -e -- "$1" 2>/dev/null) || die "no such file: $1"
  [[ -f $p && ! -L $1 ]] || die "not a regular file: $1"
  case $p in /tmp/*|"$repo_root"/*) ;; *) die "body file must be under /tmp or the repo: $1";; esac
  case $p in "$repo_root"/.git/*) die "body file inside .git: $1";; esac
  (( $(stat -c %s -- "$p") <= 65536 )) || die "body file over 64 KiB: $1"
  printf '%s\n' "$p"
}
