# Use attackscout-agent in CI to fail a pipeline on security findings

`--fail-on` turns the report into a gate. The command exits with code `1` when at least one finding is at the given severity or above, and `0` otherwise.

```sh
attackscout-agent scan --repository --fail-on high
```

Severities, from lowest: `info`, `low`, `medium`, `high`, `critical`. The default is `none`: the command never fails because of findings.

Ready-made integrations, with SARIF reports:

- [GitHub Actions](github-actions.md): `uses: AttackScout/attackscout-agent@v0.3.4`, alerts in the Security tab.
- [GitLab CI](gitlab-ci.md): `include:` the template, SARIF and JSON artifacts.
- [Azure DevOps](azure-devops.md): YAML template or the `AttackScoutAgent@0` task, Scans tab.

## GitHub Actions

```yaml
name: security-check
on: [push]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AttackScout/attackscout-agent@v0.3.4
        with:
          fail-on: high
```

## GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/AttackScout/attackscout-agent/v0.3.4/ci/gitlab/attackscout-agent.gitlab-ci.yml
```

## Azure Pipelines

```yaml
steps:
  - checkout: self
  - template: ci/attackscout-agent.yml   # copied from ci/azure-devops/
    parameters:
      failOn: high
```

## Cron on a server

Cron looks for programs in `/usr/bin` and `/bin` only: give the whole path. The install script puts the tool in `/usr/local/bin`, the `.deb`, `.rpm` and `.apk` packages in `/usr/bin`; `command -v attackscout-agent` tells which one is yours. In the crontab of root (`sudo crontab -e`):

```sh
0 5 * * 1 /usr/local/bin/attackscout-agent db update > /var/log/attackscout-agent-db.log 2>&1
0 6 * * 1 /usr/local/bin/attackscout-agent scan --json --quiet > /var/log/attackscout-agent.json
```

## Leave out an example file

A repository often holds a `.env` or a key that are examples or fixtures. `--fail-on` leaves out no file: it only sets the severity that fails. To accept the files that you know, and to be told of the next ones, write a reference once, read it, and commit it:

```sh
# an empty database directory: the reference then holds no CVE, only files
attackscout-agent scan --repository --db "$(mktemp -d)" --format json --output .attackscout-baseline.json
grep '"path"' .attackscout-baseline.json      # what you are about to accept
```

Then, in CI:

```sh
attackscout-agent scan --repository --fail-on high --baseline .attackscout-baseline.json
```

Each finding that the reference hides is named in the report, with its severity and its file: read this list. A new `.env`, or the same name in another directory, still fails. Do not accept a real secret this way: remove it from the repository and its history, and change it.

In doubt, the tool hides nothing, and one line of the report says why. The reference is used in two cases only:

- `--root` is the same relative path as in the reference (`.` with `--repository`), and the scan runs from the directory where the reference stands: keep it at the root of the repository, and run the scan from there. With the Azure DevOps template, set `path` to `.`;
- `--root` is exactly the same full path (`/var/www/html`): the nightly scan of one server. **A reference belongs to one machine: do not copy it to another one.** The same path there may hold another `.env`, and the tool cannot know it.

## Notes

- In CI, use `--repository`: a checkout has a `.git` directory and the permissions of the runner, which a site that is served must not have. Files that hold secrets (`.env`, private keys, Terraform state), dumps and archives are still reported.
- `--repository`, or `--sysroot ""` with `--root` or `--project`, leaves the runner out: its system packages, and since 0.3.4 its PHP, Node.js, .NET, Terraform, nginx and Apache too. What you name (`--nginx`, `--apache`, `--cert`) is still read. The ready-made integrations do it.
- The ready-made integrations stop, with a message, when the vulnerability data cannot be downloaded after two tries: without it, a scan finds nothing and looks like good news. In your own scripts, check the exit code of `db update`.
- A CI runner sees the checked-out project, not your production server. In CI it is most useful for lockfiles and Terraform files (`--project`); the file and configuration checks need the real web root and configuration, so run those on the server.
- `attackscout-agent db update` is the only step that needs the network. Keep the database directory (`--db DIR`) between runs to avoid downloading it each time. See [network and offline use](offline-and-network.md).
- Exit code `2` means a usage error (unknown flag, unknown language, unknown severity). `3`: a directory given with `--root` or `--project` does not exist or cannot be read. Nothing was checked there: do not take it for a success.
- `--format json` gives a structure with `checks`, `findings` and `components` for scripts; `--format sarif --output results.sarif` feeds code scanning tools.
- `--no-audit-link` removes the closing link of the text report from CI logs.

---

## Check your site from the outside too

attackscout-agent sees the inside of your server. To see what the Internet sees of your domain, run the free external audit at [attackscout.com/en](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=docs&utm_campaign=docs).

[Documentation index](index.md) | [Command line](command-line-reference.md) | [Network](offline-and-network.md) | [Known vulnerabilities](known-vulnerabilities-cve.md)
