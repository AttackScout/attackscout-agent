#!/bin/sh
# Refuses to publish a version that offers the anonymous sharing (Available =
# true in internal/share/share.go) while the site is not ready for it: the
# address that receives the summaries must exist, and the privacy page must have
# the section that the question cites. A version already installed cannot be
# corrected, and the tool must not contact the site to find out before the user
# has agreed.
#
# Nothing is recorded: the empty object sent here is refused by the server (400).
set -eu

src=${SHARE_SOURCE:-internal/share/share.go}
value() { sed -n "s/^const $1 = \"\(.*\)\"\$/\1/p" "$src"; }

if ! grep -qx 'var Available = true' "$src"; then
	echo "sharing: not offered by this version"
	exit 0
fi
endpoint=${SHARE_ENDPOINT:-$(value Endpoint)}
privacy=${SHARE_PRIVACY:-$(value PrivacyURL)}
[ -n "$endpoint" ] && [ -n "$privacy" ] || {
	echo "sharing: addresses not found in $src" >&2
	exit 1
}
fail=0

code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 20 --retry 2 -X POST -H 'Content-Type: application/json' -d '{}' "$endpoint") || code=000
if [ "$code" = 400 ]; then
	echo "sharing: $endpoint receives the summaries"
else
	echo "sharing: $endpoint answered HTTP $code instead of 400: it does not receive the summaries yet" >&2
	fail=1
fi

anchor=${privacy#*#}
if curl -fsSL --max-time 20 --retry 2 "${privacy%%#*}" | grep -q "id=\"$anchor\""; then
	echo "sharing: $privacy exists"
else
	echo "sharing: $privacy does not exist yet (no element with this identifier in the page)" >&2
	fail=1
fi

if [ "$fail" != 0 ]; then
	echo "sharing: put the site in service first, or set Available = false in $src to publish without the question" >&2
	exit 1
fi
