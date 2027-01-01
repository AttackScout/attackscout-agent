#!/bin/sh
# The gate of every channel (Docker, PyPI, Homebrew, Scoop): nothing leaves
# before the release is published on GitHub with all of its files signed.
#
#   sh scripts/check-release.sh v0.3.4 [DIRECTORY]
#   sh scripts/check-release.sh v0.3.4 --draft    by the maintainer, just before publishing
#
# Refuses: a draft, a version that is not the latest one (an old run started
# again would take the channels back), a file that is missing, changed, unknown to
# checksums.txt or without a valid signature. Reads only. Needs GH_TOKEN.
set -eu

tag=${1:?usage: check-release.sh vX.Y.Z [DIRECTORY]}
repo=${GITHUB_REPOSITORY:-AttackScout/attackscout-agent}
expected=false
if [ "${2:-}" = --draft ]; then
	expected=true
	shift
fi
dir=${2:-$(mktemp -d)}
bundle=attackscout-agent_${tag#v}.sigstore.json

die() {
	echo "::error title=Nothing was published::$1" >&2
	exit 1
}

draft=$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft) || die "the release $tag cannot be read"
if [ "$expected" = true ]; then
	[ "$draft" = true ] || die "the release $tag is not a draft"
else
	[ "$draft" = false ] || die "the release $tag is still a draft"
fi

# GitHub may need a few seconds to change its latest release
tries=0
while [ "$expected" = false ] && { latest=$(gh api "repos/$repo/releases/latest" --jq .tag_name) || die "the latest release cannot be read"; [ "$latest" != "$tag" ]; }; do
	tries=$((tries + 1))
	[ "$tries" -lt 6 ] || die "$tag is not the latest release, which is $latest"
	sleep "${CHECK_RELEASE_WAIT:-5}"
done

mkdir -p "$dir"
gh release download "$tag" --repo "$repo" --dir "$dir" --clobber || die "the files of $tag cannot be downloaded"
[ -s "$dir/checksums.txt" ] || die "$tag has no checksums.txt"
[ -s "$dir/$bundle" ] || die "$tag is not signed: $bundle is missing. Run the job \"attest\" of release.yml again, then this one"
(cd "$dir" && sha256sum --check --strict --quiet checksums.txt) || die "a file of $tag is missing or is not the one of checksums.txt"

signed=0
for path in "$dir"/*; do
	file=${path##*/}
	case $file in checksums.txt | "$bundle") continue ;; esac
	# two spaces, or a space and a star: the formats of sha256sum
	grep -qxE "[0-9a-f]{64} [ *]$(printf '%s' "$file" | sed 's/[.]/[.]/g')" "$dir/checksums.txt" || die "$file is not in checksums.txt"
	gh attestation verify "$path" --repo "$repo" --bundle "$dir/$bundle" \
		--signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" >/dev/null ||
		die "the signature of $file is not valid"
	signed=$((signed + 1))
done
[ "$signed" -gt 0 ] || die "$tag has no file"
echo "release $tag: $([ "$draft" = true ] && echo draft || echo published), $signed files signed"
