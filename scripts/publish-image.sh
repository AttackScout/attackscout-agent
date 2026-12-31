#!/bin/sh
# The two ends of the publication of the container image (docker.yml):
#
#   sh scripts/publish-image.sh digest 0.3.4            the digest of this version if it
#                                                       is published, nothing if it is not
#   sh scripts/publish-image.sh tag 0.3.4 sha256:...    signature, then the tags
#
# Between the two, the image is pushed without any tag: nobody receives it. The
# tag X.Y.Z comes after the signature, so a version that has its tag is signed,
# and it is never built a second time. "latest" comes last.
# HUB: not empty, Docker Hub receives the tags too.
set -eu

image=${IMAGE:-ghcr.io/attackscout/attackscout-agent}
hub=${HUB_IMAGE:-attackscout/agent}
repo=${GITHUB_REPOSITORY:-AttackScout/attackscout-agent}

die() {
	echo "::error title=The image was not published::$1" >&2
	exit 1
}

command=${1:-} version=${2:-}
echo "$version" | grep -qxE '[0-9]+\.[0-9]+\.[0-9]+' || die "usage: publish-image.sh digest|tag X.Y.Z [sha256:...]"
case $command in
digest)
	errors=$(mktemp)
	trap 'rm -f "$errors"' EXIT
	if docker buildx imagetools inspect "$image:$version" --format '{{.Manifest.Digest}}' 2>"$errors"; then
		exit 0
	fi
	# only a clear "there is no such tag" allows to build: not a registry that fails
	grep -qiE 'not found|manifest unknown' "$errors" && exit 0
	cat "$errors" >&2
	die "the registry does not say whether $version exists"
	;;
tag)
	digest=${3:-}
	echo "$digest" | grep -qxE 'sha256:[0-9a-f]{64}' || die "no digest"
	gh attestation verify "oci://$image@$digest" --repo "$repo" \
		--signer-workflow "$repo/.github/workflows/docker.yml" >/dev/null || die "the image $digest is not signed"
	for name in "$image" ${HUB:+"$hub"}; do
		for tag in "$version" "${version%.*}" latest; do
			docker buildx imagetools create --tag "$name:$tag" "$image@$digest" || die "$name:$tag could not be written: run this job again, it goes on from here"
			echo "$name:$tag is $digest"
		done
	done
	;;
*) die "usage: publish-image.sh digest|tag X.Y.Z [sha256:...]" ;;
esac
