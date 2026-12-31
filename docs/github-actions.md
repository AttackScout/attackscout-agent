# GitHub Actions: scan a website repository for CVEs and upload SARIF to code scanning

The `AttackScout/attackscout-agent` action installs the released binary (checked against `checksums.txt`), downloads the OSV, CISA KEV, EPSS and endoflife.date data, scans the repository offline and uploads a SARIF report to the **Security > Code scanning** tab. It also writes the Markdown report to the **job summary** and, on a pull request, posts it as **one comment** that is updated at each run (never a new comment per push).

`attackscout-agent init github` writes the workflow below for you. Each CVE becomes an alert with its CVSS-based `security-severity`, the fixed version and a link to the advisory; vulnerabilities exploited in the wild (CISA KEV) are raised to critical.

## Minimal workflow

```yaml
# .github/workflows/attackscout-agent.yml
name: attackscout-agent
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "17 5 * * 1"   # weekly: new CVEs appear without code changes

permissions:
  contents: read
  security-events: write   # upload the SARIF report
  pull-requests: write     # one comment per pull request, updated in place

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AttackScout/attackscout-agent@v0.3.4
        with:
          fail-on: high
```

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `version` | `latest` | Release to install, for example `0.3.4` |
| `path` | `.` | Directory scanned as web root and project |
| `args` | | Extra `scan` arguments, for example `--nginx deploy/nginx --lang fr`, or `--sysroot DIR` to scan the packages of an extracted image |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low`, `info` or `none` |
| `db-update` | `true` | Download the databases before the scan. The job stops, with a message, when the vulnerability data cannot be downloaded after two tries |
| `ecosystems` | | OSV ecosystems to download, comma-separated; empty for npm, Packagist, PyPI, NuGet, Go, RubyGems and Maven |
| `upload-sarif` | `true` | Upload to code scanning (needs `security-events: write`) |
| `sarif-file` | `attackscout-agent.sarif` | Path of the report |
| `category` | `attackscout-agent` | Code scanning category; also tells the pull request comments of several scans apart |
| `summary` | `true` | Write the Markdown report to the job summary |
| `pr-comment` | `auto` | On a `pull_request` event, post the Markdown report as one comment updated at each run; `false` turns it off. Needs `pull-requests: write`; pull requests from forks get a read-only token, so the action only warns |
| `github-token` | `${{ github.token }}` | Token to download the release and to comment |

To accept an example file (a `.env` or a key of the tests), use a reference: `args: --baseline .attackscout-baseline.json`. See [leave out an example file](ci-integration.md#leave-out-an-example-file).

Outputs: `sarif-file`, `exit-code` and `markdown-file` (the Markdown report).

The SARIF report is uploaded even when the threshold fails the job, so the alerts are always visible. Private repositories need GitHub Advanced Security (or GitHub Code Security) for code scanning; set `upload-sarif: false` otherwise and keep the report with `actions/upload-artifact`.

## Without the action

```yaml
      - run: |
          curl -fsSLO https://github.com/AttackScout/attackscout-agent/releases/download/v0.3.4/attackscout-agent_0.3.4_linux_amd64.tar.gz
          tar -xzf attackscout-agent_0.3.4_linux_amd64.tar.gz
          ./attackscout-agent db update --ecosystems npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven
          ./attackscout-agent scan --repository --format sarif --output results.sarif || true
          ./attackscout-agent scan --repository --fail-on high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: results.sarif
```

## Which alerts appear

Every finding of severity `low` and above: CVEs in lockfiles (npm, Composer, PyPI, Poetry, RubyGems, Go, NuGet, Maven), end-of-life runtimes and CMS, `.env`, `.git` and backups committed in the web root, phpinfo pages, `wp-config.php` settings and nginx / Apache / IIS configuration. `info` findings (detected versions) stay in the text and JSON reports. See [how deep the CVE scan goes](cve-scanning-depth.md).

The packages of the runner itself (`ubuntu-latest`) are not scanned: they are not the ones of your server. To check the packages of an image that you build, extract it and add its distribution to the databases:

```yaml
      - run: |
          mkdir rootfs && docker export "$(docker create my-image)" | tar -x -C rootfs
      - uses: AttackScout/attackscout-agent@v0.3.4
        with:
          args: --sysroot rootfs
          ecosystems: npm,Packagist,Debian
```

What could not be checked (a database that did not download, a distribution that is not covered) is listed in the job summary and in the pull request comment, under "Not fully checked".

---

## Check your site from the outside too

The repository is only half of the picture. To see what the Internet sees of your domain, run the free external audit at [attackscout.com/en](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=docs&utm_campaign=github-actions).

[Documentation index](index.md) | [GitLab CI](gitlab-ci.md) | [Azure DevOps](azure-devops.md) | [Use in CI](ci-integration.md)
