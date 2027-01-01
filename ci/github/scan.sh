#!/usr/bin/env bash
# Scans the repository, not the runner: --sysroot "" leaves out the packages of
# the machine and, with agent 0.3.4 or later, its PHP, Node.js, nginx and Apache.
# --repository, new in 0.3.4, says that this is a checkout: its .git is normal, and
# the permissions of its files are the ones of the runner.
#   AS_PATH, AS_ARGS, AS_FAIL_ON, AS_SARIF   the inputs of the action
set -uo pipefail

if [ ! -d "${AS_PATH}" ]; then
  echo "::error title=Nothing to scan::the directory '${AS_PATH}' (input 'path') does not exist: is actions/checkout missing before this action?"
  exit 1
fi

repository=""
case "$(attackscout-agent help 2> /dev/null)" in
*--repository*) repository="--repository" ;;
*)
  echo "::warning title=Old version of attackscout-agent::before 0.3.4, the agent takes this checkout for a site that is served: it reports its .git directory, and the software of the runner. Remove the input 'version', or set it to 0.3.4 or later."
  ;;
esac

scan() {
  # AS_ARGS is a list of arguments. It comes last: --sysroot / brings the machine back.
  # shellcheck disable=SC2086
  attackscout-agent scan ${repository} --sysroot "" --root "${AS_PATH}" --project "${AS_PATH}" "$@" ${AS_ARGS}
}

scan --format sarif --output "${AS_SARIF}" --fail-on "${AS_FAIL_ON}"
code=$?
echo "exit-code=${code}" >> "${GITHUB_OUTPUT}"
if [ "${code}" -ge 2 ]; then
  echo "::error title=The scan did not run::attackscout-agent stopped with the code ${code}: see the lines above (input 'args' or 'fail-on'?)"
  exit "${code}"
fi
echo "sarif-file=${AS_SARIF}" >> "${GITHUB_OUTPUT}"
if grep -qE 'no local database|local database (cannot be read|is not read)' "${AS_SARIF}"; then
  echo "::warning title=Vulnerabilities not checked::the vulnerability data is missing for a part of the project (see the report). Leave the input 'db-update' to true, or restore the databases before this action."
fi
# the text report goes to the job log
scan --no-audit-link || true
# the Markdown report feeds the job summary and the pull request comment
md="${RUNNER_TEMP}/attackscout-agent.md"
scan --format markdown --output "${md}" --quiet
if [ $? -le 1 ] && [ -s "${md}" ]; then
  echo "markdown-file=${md}" >> "${GITHUB_OUTPUT}"
fi
exit 0
