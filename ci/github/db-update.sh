#!/usr/bin/env bash
# Downloads the vulnerability databases of the languages, and stops the job when
# one is missing: a scan without data finds nothing, and looks like good news.
#
# Not the database of the runner's own distribution: its packages are not
# scanned (see scan.sh).
#   AS_ECOSYSTEMS   comma-separated, empty for the languages below
#   AS_RETRY_DELAY  seconds before the second try
set -uo pipefail

ecosystems="${AS_ECOSYSTEMS:-npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven}"
log="$(mktemp)"
trap 'rm -f "${log}"' EXIT

# prints the lines of the agent that start with $1
says() { awk -v start="$1" 'index($0, start) == 1 { print; found = 1 } END { exit !found }' "${log}"; }

# prints the wanted sources that the agent did not say it has
missing() {
  local source
  while IFS= read -r source; do
    source="${source#"${source%%[![:space:]]*}"}"
    source="${source%"${source##*[![:space:]]}"}"
    [ -n "${source}" ] || continue
    says "${source}: ok" > /dev/null && continue
    # downloaded, with a few records that this version cannot read: the report says it
    says "${source}: " | grep -q "cannot be read (.*some CVEs may be missing" && continue
    printf '%s\n' "${source}"
  done < <(printf '%s\n' "${ecosystems}" | tr ',' '\n'; echo "CISA KEV")
}

for try in 1 2; do
  attackscout-agent db update --ecosystems "${ecosystems}" 2>&1 | tee "${log}"
  code=${PIPESTATUS[0]}
  absent="$(missing | paste -sd, - | sed 's/,/, /g')"
  [ -n "${absent}" ] || break
  if [ "${try}" = 1 ]; then
    echo "not downloaded: ${absent}. Second try."
    sleep "${AS_RETRY_DELAY:-15}"
  fi
done

if [ -n "${absent}" ]; then
  echo "::error title=Vulnerability data not downloaded::attackscout-agent could not download: ${absent}. Nothing was scanned: without this data, the scan would find no vulnerability, whatever the project contains. The lines above give the reason; run the job again, or check the name in the input 'ecosystems'."
  exit 1
fi
if [ "${code}" -ne 0 ]; then
  echo "::warning::some secondary data could not be downloaded (end-of-life dates or EPSS scores): the scan uses the dates inside the agent, and may miss the scores"
fi
