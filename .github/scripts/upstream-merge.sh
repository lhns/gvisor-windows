#!/usr/bin/env bash
# Merges google/gvisor's `go` branch into a new branch cut from `windows`, builds it for
# Windows and Linux like build.yml does, and pushes that branch. On a merge conflict or a build
# failure the run fails with the report (files, commit count) in the job summary and an error
# annotation; issues are disabled on the repository, so the red run is the alert.
# It never pushes to `windows` and never writes to google/gvisor (the upstream remote is only fetched).
# Needs: a checkout of this repository with full history and Go.
# Env: BASE_BRANCH (windows), UPSTREAM_URL, UPSTREAM_BRANCH (go), DRY_RUN=1 (no push).
set -uo pipefail

base=${BASE_BRANCH:-windows}
up_url=${UPSTREAM_URL:-https://github.com/google/gvisor.git}
up_branch=${UPSTREAM_BRANCH:-go}
branch="upstream-merge-$(date -u +%Y-%m-%d)"
repo=${GITHUB_REPOSITORY:-lhns/gvisor-windows}
run_url="${GITHUB_SERVER_URL:-https://github.com}/$repo/actions/runs/${GITHUB_RUN_ID:-0}"
body=$(mktemp)
summary=${GITHUB_STEP_SUMMARY:-/dev/null}

git config user.name "upstream-merge"
git config user.email "upstream-merge@users.noreply.github.com"
git remote remove upstream 2>/dev/null
git remote add upstream "$up_url"
git fetch --no-tags upstream "+refs/heads/$up_branch:refs/remotes/upstream/$up_branch" || { echo "fetching $up_url $up_branch failed"; exit 1; }

if git merge-base --is-ancestor "upstream/$up_branch" "origin/$base"; then
	echo "origin/$base already contains upstream/$up_branch"
	exit 0
fi

git checkout -q -B "$branch" "origin/$base"
behind=$(git rev-list --count "origin/$base..upstream/$up_branch")
echo "merging $behind upstream commits ($(git rev-parse --short "upstream/$up_branch")) into $branch"

problem=""
if git merge --no-edit -m "Merge upstream $up_url $up_branch ($(git rev-parse --short "upstream/$up_branch"))" "upstream/$up_branch"; then
	for step in "windows|go build -p 2 ./runsc/boot/..." "linux|go build -p 2 ./runsc/..."; do
		os=${step%%|*}
		cmd=${step#*|}
		echo "::group::GOOS=$os $cmd"
		out=$(GOOS=$os CGO_ENABLED=0 $cmd 2>&1)
		rc=$?
		echo "$out" | tail -n 80
		echo "::endgroup::"
		if [ $rc -ne 0 ]; then
			problem="build"
			{
				echo "Merging upstream \`$up_branch\` into \`$base\` succeeded without conflicts, but \`GOOS=$os $cmd\` fails on branch \`$branch\`:"
				echo
				echo '```'
				echo "$out" | tail -n 60
				echo '```'
			} >"$body"
			break
		fi
	done
else
	problem="conflict"
	files=$(git diff --name-only --diff-filter=U)
	git merge --abort
	{
		echo "Merging upstream \`$up_branch\` ($(git rev-parse --short "upstream/$up_branch"), $behind new commits) into \`$base\` conflicts in:"
		echo
		echo "$files" | sed 's/^/- `/; s/$/`/'
		echo
		echo "Reproduce: \`git fetch $up_url $up_branch && git merge FETCH_HEAD\` on a branch from \`$base\`."
	} >"$body"
fi

if [ "$problem" != conflict ]; then
	if [ -n "${DRY_RUN:-}" ]; then
		echo "dry run: would push $branch"
	else
		# Only the new branch; windows is merged by hand.
		git push --force origin "HEAD:refs/heads/$branch" || exit 1
	fi
fi

if [ -z "$problem" ]; then
	echo "ok: $branch is $behind upstream commits ahead of $base and builds"
	echo "Upstream merge OK: \`$branch\` is $behind upstream commits ahead of \`$base\` and builds." >>"$summary"
	exit 0
fi

{
	echo
	[ "$problem" = build ] && echo "The merge is pushed as branch \`$branch\`."
	echo "Run: $run_url"
} >>"$body"
echo "problem: $problem"
cat "$body"
{
	echo "## Upstream merge needs attention ($problem)"
	echo
	cat "$body"
} >>"$summary"
if [ "$problem" = conflict ]; then
	msg="$behind upstream commits conflict in $(echo "$files" | wc -l) files: $(echo "$files" | paste -sd' ')"
else
	msg="$behind upstream commits merge cleanly but the build fails; see branch $branch"
fi
echo "::error title=Upstream merge needs attention ($problem)::$msg"
exit 1
