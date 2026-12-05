#!/usr/bin/env bash
# tools/lane/push.sh <branch>
# Push a local lane-*/… or prop/… branch to the branch of the same name on
# origin (aubrika/planarian), fast-forward only, and set it as upstream.
# No force, no tags, no other refs.
set -euo pipefail
. "$(dirname "$0")/common.sh"
[ $# -eq 1 ] || die "usage: tools/lane/push.sh <lane-*/… or prop/… branch>"
b=$1
lane_branch "$b"
git rev-parse --verify -q "refs/heads/$b" >/dev/null || die "no local branch $b"
url=$(git remote get-url --push origin)
[[ ${url%.git} =~ [/:]aubrika/planarian$ ]] || die "origin is not aubrika/planarian"
exec git -c push.followTags=false -c remote.origin.mirror=false \
  push --no-tags -u origin "refs/heads/$b:refs/heads/$b"
