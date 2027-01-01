#!/bin/sh
# Puts the file of one channel (Homebrew cask, Scoop manifest) in its repository:
#
#   sh scripts/publish-channel.sh URL FILE DESTINATION v0.3.4 checksums.txt
#
# One commit, one push: a channel has the new version or the old one, nothing
# in between. Started again, it finds the file in place and does nothing. Every
# checksum of the file must be one of the signed release (check-release.sh).
# CHANNEL_TOKEN: the token that may push, given to git without being written.
set -eu

[ $# -eq 5 ] || {
	echo "usage: publish-channel.sh URL FILE DESTINATION vX.Y.Z checksums.txt" >&2
	exit 2
}
url=$1 file=$2 dest=$3 tag=$4 sums=$5

die() {
	echo "::error title=$dest was not published::$1" >&2
	exit 1
}

[ -s "$file" ] || die "$file is missing or empty"
[ -s "$sums" ] || die "$sums is missing or empty"
grep -qF "\"${tag#v}\"" "$file" || die "$file is not the one of $tag"
hashes=$(grep -oE '[0-9a-f]{64}' "$file" | sort -u)
[ -n "$hashes" ] || die "$file has no checksum"
for h in $hashes; do
	grep -q "^$h " "$sums" || die "$file names a file that is not in the release: $h"
done

remote() {
	# shellcheck disable=SC2016 # read by the shell of the helper
	git -c credential.helper= -c credential.helper='!f() { echo username=x-access-token; echo "password=${CHANNEL_TOKEN}"; }; f' "$@"
}

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
remote clone --quiet --depth 1 "$url" "$work/repository" || die "the repository cannot be read"
mkdir -p "$work/repository/$(dirname "$dest")"
cp "$file" "$work/repository/$dest"
cd "$work/repository"
git add -- "$dest"
if git diff --cached --quiet; then
	echo "$dest: $tag is already there, nothing to do"
	exit 0
fi
git -c user.name=AttackScout -c user.email=attackscout.official@gmail.com commit --quiet -m "attackscout-agent $tag"
remote push --quiet origin HEAD || die "the push was refused"
echo "$dest: $tag published"
