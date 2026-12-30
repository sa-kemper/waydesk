#!/bin/sh
# Fetches the binaries the CI built (the artifact waydesk-server-debian13 of .github/workflows/ci.yml) from the newest successful run of a
# branch into .artifact/ next to this script, with curl and the GitHub API. Nothing is compiled: the server image copies the binary from there.
#
#   contrib/lab-kerberos/fetch-artifact.sh [--repo OWNER/NAME] [--branch NAME]
#
# Defaults: the repository of the git remote `fork`, else `origin` (a GitHub URL); the branch checked out here. The token comes from
# GITHUB_TOKEN, else from git's credential store for github.com (what `git push` over https uses); it needs the `repo` scope (classic) or
# `actions: read` (fine-grained). GitHub asks for a token even for a public repository's artifacts.
#
# The download is treated as untrusted: it is unpacked into its own directory and nothing in it is run on this machine. curl sends the
# token to api.github.com only: the artifact itself comes from a storage host the API redirects to, and curl drops the Authorization
# header on a redirect to another host (that is curl's default; --location-trusted would undo it).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$HERE/.artifact"
ARTIFACT=waydesk-server-debian13
REPO=${LAB_REPO:-}
BRANCH=${LAB_BRANCH:-}

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
    case "$1" in
        --repo) REPO=${2:?--repo needs OWNER/NAME}; shift 2 ;;
        --branch) BRANCH=${2:?--branch needs a name}; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument $1" >&2; usage >&2; exit 2 ;;
    esac
done

command -v curl >/dev/null || { echo "curl is needed" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is needed (it reads the API's answers and unpacks the zip)" >&2; exit 1; }

# OWNER/NAME from the remote's URL, in the https, ssh and git@ forms.
repo_of_remote() {
    url=$(git -C "$HERE" remote get-url "$1" 2>/dev/null) || return 1
    case "$url" in
        https://github.com/*|ssh://git@github.com/*|git@github.com:*) ;;
        *) return 1 ;;
    esac
    printf '%s\n' "$url" | sed -e 's#^https://github\.com/##' -e 's#^ssh://git@github\.com/##' -e 's#^git@github\.com:##' -e 's#\.git$##' -e 's#/$##'
}
if [ -z "$REPO" ]; then
    REPO=$(repo_of_remote fork || repo_of_remote origin || true)
    [ -n "$REPO" ] || { echo "no GitHub remote named fork or origin here: give --repo OWNER/NAME" >&2; exit 1; }
fi
if [ -z "$BRANCH" ]; then
    BRANCH=$(git -C "$HERE" rev-parse --abbrev-ref HEAD 2>/dev/null || true)
    [ -n "$BRANCH" ] && [ "$BRANCH" != HEAD ] || { echo "no branch is checked out here: give --branch NAME" >&2; exit 1; }
fi

TOKEN=${GITHUB_TOKEN:-}
if [ -z "$TOKEN" ]; then
    # GIT_TERMINAL_PROMPT=0 and an askpass that says nothing: when no helper has a token, fail instead of asking at the terminal or in a dialog.
    TOKEN=$(printf 'protocol=https\nhost=github.com\n\n' | GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=true git credential fill 2>/dev/null | sed -n 's/^password=//p' | head -n 1 || true)
fi
if [ -z "$TOKEN" ]; then
    echo "no GitHub token: set GITHUB_TOKEN, or store one for github.com with git (git credential approve, or a push over https with a credential helper)" >&2
    exit 1
fi

API="https://api.github.com/repos/$REPO"
api() {
    curl -sS -f -H "Accept: application/vnd.github+json" -H "Authorization: Bearer $TOKEN" -H "X-GitHub-Api-Version: 2022-11-28" "$@"
}
# One value of a JSON document, by a small Python expression over the parsed document `d`; -I keeps Python from loading anything from here.
pick() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }

echo "fetching $ARTIFACT of $REPO, branch $BRANCH"
runs=$(api "$API/actions/runs?branch=$BRANCH&status=success&per_page=10") || {
    echo "GitHub did not answer for $REPO: check the repository name and the token (repo scope)" >&2
    exit 1
}
run_ids=$(printf '%s' "$runs" | pick '"\n".join(str(r["id"]) for r in d["workflow_runs"])')
if [ -z "$run_ids" ]; then
    echo "no successful CI run on branch $BRANCH of $REPO yet: push the branch and wait for the workflow (https://github.com/$REPO/actions)" >&2
    exit 1
fi

# The newest successful run whose artifact is still there (they are kept 7 days).
ART_ID=""
for run_id in $run_ids; do
    arts=$(api "$API/actions/runs/$run_id/artifacts?name=$ARTIFACT")
    ART_ID=$(printf '%s' "$arts" | pick '"\n".join(str(a["id"]) for a in d["artifacts"] if not a["expired"])' | head -n 1)
    if [ -n "$ART_ID" ]; then
        RUN_ID=$run_id
        break
    fi
done
if [ -z "$ART_ID" ]; then
    echo "the successful runs on $BRANCH have no artifact $ARTIFACT any more (it is kept 7 days): run the workflow again (push, or Re-run jobs at https://github.com/$REPO/actions)" >&2
    exit 1
fi
run=$(printf '%s' "$runs" | pick "[r for r in d['workflow_runs'] if r['id']==$RUN_ID][0]")
sha=$(printf '%s' "$runs" | pick "[r['head_sha'] for r in d['workflow_runs'] if r['id']==$RUN_ID][0]")
when=$(printf '%s' "$runs" | pick "[r['updated_at'] for r in d['workflow_runs'] if r['id']==$RUN_ID][0]")
echo "run $RUN_ID of $when, commit $sha (https://github.com/$REPO/actions/runs/$RUN_ID)"

rm -rf "$OUT"
mkdir -p "$OUT"
api -L -o "$OUT/artifact.zip" "$API/actions/artifacts/$ART_ID/zip"
python3 -I -m zipfile -e "$OUT/artifact.zip" "$OUT"
rm -f "$OUT/artifact.zip"
# The zip keeps no mode bits and may keep a directory: the binaries go to the top of .artifact/, executable.
for name in waydesk-server waydesk-passwd waydesk-admin; do
    found=$(find "$OUT" -type f -name "$name" | head -n 1)
    [ -n "$found" ] || continue
    [ "$found" = "$OUT/$name" ] || mv "$found" "$OUT/$name"
    chmod 755 "$OUT/$name"
done
[ -x "$OUT/waydesk-server" ] || { echo "the artifact has no waydesk-server in it: $(ls -R "$OUT")" >&2; exit 1; }
printf 'repo %s\nbranch %s\nrun %s\ncommit %s\nbuilt %s\n' "$REPO" "$BRANCH" "$RUN_ID" "$sha" "$when" > "$OUT/SOURCE"
echo "in $OUT:"
ls -l "$OUT"
