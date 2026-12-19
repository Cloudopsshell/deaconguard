#!/bin/sh
# Makes a release's tags on the right commit (RELEASING.md).
#
#   sh scripts/release-tag.sh X.Y.Z-rc.N          tag main as a release candidate
#   sh scripts/release-tag.sh X.Y.Z               tag the tested candidate's commit as the release
#   sh scripts/release-tag.sh X.Y.Z[-rc.N] --push the same, and push the tag
#
# The release is the commit that was tested: the newest candidate's, not
# whatever main has now. The exception is a candidate whose date in
# CHANGELOG.md has passed: when only documentation changed on main since, such
# as that date, the release is main.
set -eu

usage() { echo "usage: sh scripts/release-tag.sh X.Y.Z[-rc.N] [--push]" >&2; exit 2; }
fail() { echo "$*" >&2; exit 1; }

[ $# -ge 1 ] && [ $# -le 2 ] || usage
version=$1
[ "${2:---push}" = --push ] || usage
printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$' || usage
final=${version%%-*}
tag="v$version"

git fetch --quiet --tags origin
main=$(git rev-parse --verify --quiet 'origin/main^{commit}') || fail "there is no origin/main"
if git rev-parse --verify --quiet "refs/tags/$tag" >/dev/null; then fail "$tag already exists"; fi
if git rev-parse --verify --quiet "refs/tags/v$final" >/dev/null; then fail "$final is already released"; fi

released_on() { # the date of this release in CHANGELOG.md at a commit
	git show "$1:CHANGELOG.md" | sed -n "s/^## \[$(printf '%s' "$final" | sed 's/\./\\./g')\] - \([0-9-]*\)\$/\1/p"
}

if [ "$version" != "$final" ]; then
	commit=$main
	[ -n "$(released_on "$commit")" ] || fail "CHANGELOG.md on main has no dated section for $final"
	why="main"
else
	candidate=$(git tag -l "v$final-rc.*" | sort -V | tail -1)
	[ -n "$candidate" ] || fail "there is no v$final-rc.N: tag and test a release candidate first"
	commit=$(git rev-parse "$candidate^{commit}")
	why="$candidate"
	today=$(date -u +%Y-%m-%d)
	if [ "$(released_on "$commit")" != "$today" ]; then
		git merge-base --is-ancestor "$commit" "$main" || fail "$candidate is not on main"
		other=$(git diff --name-only "$commit" "$main" | grep -Ev '^(docs/|[^/]+\.md$)' || true)
		if [ "$(released_on "$main")" != "$today" ] || [ -n "$other" ]; then
			echo "CHANGELOG.md at $candidate doesn't date $final today ($today, UTC)." >&2
			echo "Merge the date to main, with no other change but documentation, and run this again." >&2
			[ -z "$other" ] || printf 'Changed on main since %s:\n%s\n' "$candidate" "$other" >&2
			exit 1
		fi
		commit=$main
		why="main, only documentation since $candidate"
	fi
fi
git merge-base --is-ancestor "$commit" "$main" || fail "$commit is not on main"

# The deploy files at that commit must pin the version, or the release workflow stops.
pinned=$(git show "$commit:deploy/helm/deaconguard/Chart.yaml" | sed -n 's/^version: //p')
[ "$pinned" = "$final" ] || fail "the deploy files pin $pinned, not $final: run scripts/set-version.sh $final in a pull request"

kind=-a
[ -z "$(git config --get user.signingkey || true)" ] || kind=-s
git tag "$kind" "$tag" -m "DeaconGuard $version" "$commit"
echo "Tagged $tag on $commit ($why)."
if [ "${2:-}" = --push ]; then
	git push --quiet origin "refs/tags/$tag"
	echo "Pushed $tag: the Release packages workflow builds it."
else
	echo "Push it with: git push origin $tag"
fi
