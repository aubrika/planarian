#!/usr/bin/env bash
# tools/lane/pr.sh <command> …   (aubrika/planarian pull requests, via gh api)
#   create <branch> <title> <body-file>  open a DRAFT PR from a lane/prop branch into main
#   edit <n> <body-file>                 replace the description of a lane/prop PR
#   comment <n> <body-file>              add a conversation comment to PR n
#   view <n>                             the PR (state, head, draft, mergeable)
#   comments <n>                         its conversation and review comments
#   checks <n>                           check runs on its head commit
# Never merges, approves, undrafts, closes or retargets. Body files live in /tmp/lane-pr/.
set -euo pipefail
. "$(dirname "$0")/common.sh"
R=repos/aubrika/planarian
usage() { sed -n '2,10s/^# \{0,1\}//p' "$0" >&2; exit 2; }

# The PR exists and its head is a lane/prop branch of this repository.
lane_pr() {
  local head
  head=$(gh api "$R/pulls/$1" --jq '"\(.head.repo.full_name) \(.head.ref)"')
  [[ ${head%% *} == aubrika/planarian ]] || die "PR $1's head is not in aubrika/planarian"
  lane_branch "${head#* }"
}

[ $# -ge 1 ] || usage
cmd=$1; shift
case $cmd in
  create)
    [ $# -eq 3 ] || usage
    lane_branch "$1"; f=$(body_file "$3")
    [[ -n $2 && ${#2} -le 200 ]] || die "title must be 1–200 characters"
    gh api -X POST "$R/pulls" -f base=main -f head="$1" -f title="$2" \
      -F draft=true -F body=@"$f" --jq '"#\(.number) \(.html_url)"' ;;
  edit)
    [ $# -eq 2 ] || usage
    pr_number "$1"; f=$(body_file "$2"); lane_pr "$1"
    gh api -X PATCH "$R/pulls/$1" -F body=@"$f" --jq '"#\(.number) updated"' ;;
  comment)
    [ $# -eq 2 ] || usage
    pr_number "$1"; f=$(body_file "$2")
    gh api "$R/pulls/$1" --jq .number >/dev/null   # a PR, not an issue
    gh api -X POST "$R/issues/$1/comments" -F body=@"$f" --jq .html_url ;;
  view)
    [ $# -eq 1 ] || usage; pr_number "$1"
    gh api "$R/pulls/$1" --jq '{number, state, draft, merged, mergeable, title,
      head: .head.ref, sha: .head.sha, base: .base.ref, html_url}' ;;
  comments)
    [ $# -eq 1 ] || usage; pr_number "$1"
    gh api --paginate "$R/issues/$1/comments" --jq '.[] | {user: .user.login, created_at, body}'
    gh api --paginate "$R/pulls/$1/comments" --jq '.[] | {user: .user.login, path, line, created_at, body}' ;;
  checks)
    [ $# -eq 1 ] || usage; pr_number "$1"
    sha=$(gh api "$R/pulls/$1" --jq .head.sha)
    gh api --paginate "$R/commits/$sha/check-runs" --jq '.check_runs[] | "\(.status) \(.conclusion // "-") \(.name)"' ;;
  *) usage ;;
esac
