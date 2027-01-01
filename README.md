# attackscout-agent: website security check from the server (self-hosted security audit CLI)

This tool checks a website from inside its server. It complements [AttackScout](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=readme&utm_campaign=readme&utm_content=top), which audits what the Internet sees of a domain. This tool is separate and free; it is not part of the AttackScout service.

[![CI](https://github.com/AttackScout/attackscout-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/AttackScout/attackscout-agent/actions/workflows/ci.yml)
[![Test coverage: 95%, checked by the CI](https://img.shields.io/badge/coverage-95%25-brightgreen)](https://github.com/AttackScout/attackscout-agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AttackScout/attackscout-agent)](https://github.com/AttackScout/attackscout-agent/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/attackscout/attackscout-agent.svg)](https://pkg.go.dev/github.com/attackscout/attackscout-agent)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Downloads](https://img.shields.io/github/downloads/AttackScout/attackscout-agent/total)](https://github.com/AttackScout/attackscout-agent/releases)
[![PyPI](https://img.shields.io/pypi/v/attackscout)](https://pypi.org/project/attackscout/)
[![Docker Hub](https://img.shields.io/docker/v/attackscout/agent?sort=semver&label=docker%20hub)](https://hub.docker.com/r/attackscout/agent)

[Français](README.fr.md) | [Documentation](docs/index.md) | **[How deep the CVE scan goes, and what was verified](docs/cve-scanning-depth.md)** | [Changelog](CHANGELOG.md) | [Security policy](SECURITY.md)

```sh
curl -fsSL https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.sh | sh
attackscout-agent db update
attackscout-agent scan --explain
```

Without administrator rights, the script installs in `~/.local/bin` and says whether you must add that directory to your `PATH`.

![attackscout-agent scan --explain on a test WordPress site](docs/demo.svg)

**attackscout-agent is a free, open source, self-hosted security audit CLI.** Run it on a Linux, macOS or Windows server, or in CI, to check a website from the inside: known CVEs in lockfiles and system packages (flagged when CISA lists them as exploited in the wild), end-of-life software, exposed `.git`, `.env`, backups and phpinfo pages in the web root, file permissions, nginx / Apache / IIS configuration, `wp-config.php` and TLS certificate files. Text, JSON or SARIF reports.

- **Read only.** It never modifies, deletes or fixes a file.
- **Nothing is sent by default.** No telemetry, no update check, no call home. Two explicit options use the network (`db update`, `--online`), described in [Network: what leaves the machine](#network-what-leaves-the-machine).
- **One static binary**, written in Go. No agent, no account, no service to install.
- **Explained for everyone.** `--explain` adds, under each finding, what is wrong in plain words, the business risk, the first step and a guide: for the developer and for the manager who just became responsible for security.
- **Prioritised.** CVEs exploited in the wild (CISA KEV) first, then by [EPSS](https://www.first.org/epss/) probability of exploitation and CVSS score. `affected CVE-...` answers "is this server hit by today's CVE?" in one command; `--baseline` shows only what is new since the last scan, and `diff` compares two reports (new, fixed, unchanged), with a Markdown output ready for a pull request comment.

> **Ubuntu users of 0.3.1 and earlier:** these versions said "no known CVE" for every Ubuntu package, which was false. Upgrade to 0.3.4, run `attackscout-agent db update` and scan again ([changelog](CHANGELOG.md)).
>
> **Everyone, up to 0.3.2:** `affected` could say "not affected", and `scan` could say "pass", for something that the tool had not looked at: a file that it could not read, WordPress downloaded from wordpress.org, a Laravel project above its `public` directory, `.jar` files... Since 0.3.3 it reads it, or says "unknown" or "partial" and names the place. Ask again about the CVEs that matter to you.

> **Everyone, up to 0.3.3:** when a lockfile holds the address of a private registry in the place of a version, with a token in it, that address was written in the reports, and sent with `--online`. Upgrade, write your reference reports (`--baseline`, `diff`) again, and [see whether it concerns you](CHANGELOG.md#034---2027-01-01).

## Contents

- [Install](#install-on-linux-macos-and-windows)
- [Quick start and example output](#quick-start-and-example-output)
- [What it checks](#what-it-checks)
- [Options and exit codes](#options-and-exit-codes)
- [Use it in CI](#use-it-in-ci)
- [Docker](#docker)
- [Network: what leaves the machine](#network-what-leaves-the-machine)
- [FAQ](#faq)
- [Badge for your README](#badge-for-your-readme)
- [Check your site from the outside too](#check-your-site-from-the-outside-too)
- [Limits](#limits)
- [Documentation](#documentation)

## Install on Linux, macOS and Windows

Linux and macOS (checks the SHA-256 against `checksums.txt`, installs to `/usr/local/bin` or `~/.local/bin`):

```sh
curl -fsSL https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.sh | sh
```

Windows (PowerShell, no administrator rights):

```powershell
irm https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.ps1 | iex
```

Packages:

| Channel | Command |
|---|---|
| Homebrew (macOS, Linux) | `brew install --cask attackscout/tap/attackscout-agent` |
| Scoop (Windows) | `scoop bucket add attackscout https://github.com/AttackScout/scoop-bucket` then `scoop install attackscout-agent` |
| Debian, Ubuntu | `sudo apt install ./attackscout-agent_0.3.4_amd64.deb` (from the release) |
| Red Hat, Rocky, AlmaLinux, Fedora | `sudo dnf install ./attackscout-agent-0.3.4-1.x86_64.rpm` (from the release) |
| Alpine | `apk add --allow-untrusted ./attackscout-agent_0.3.4_x86_64.apk` (from the release) |
| PyPI (pip, pipx, uv) | `pipx install attackscout` or `pip install attackscout` (wheel per platform, the Go binary inside; since 0.3.1) |
| Go 1.26.12+ | `go install github.com/attackscout/attackscout-agent@latest` |
| Docker | `docker run --rm -v "$PWD:/src:ro" attackscout/agent` (Docker Hub), or `ghcr.io/attackscout/attackscout-agent:0.3.4` (GHCR) |
| winget (Windows) | Coming soon: the package is not yet accepted in `microsoft/winget-pkgs`. Use the script or Scoop meanwhile. |
| pre-commit | `repo: https://github.com/AttackScout/attackscout-agent`, `rev: v0.3.4`, hook `attackscout-agent` |

Prebuilt archives for Linux, macOS and Windows (amd64 and arm64) and `checksums.txt` are attached to each [GitHub release](https://github.com/AttackScout/attackscout-agent/releases). Check the install with `attackscout-agent version`. Details, manual install and checksum verification: [install](docs/install.md).

**Room on the disk.** The scan needs only the binary. The vulnerability data that `db update` downloads takes, on 31 December 2026: **1.4 GB on Ubuntu**, 450 MB on Debian, 360 MB on Alpine, AlmaLinux and Rocky Linux, 350 MB for the languages alone (`--ecosystems npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven`). `db update` says the size before it downloads anything. An update downloads only what has changed, and keeps the old file until the new one is complete: have 1 GB more free on Ubuntu.

**Signed files.** From 0.3.4 on, every file of a release is signed by the identity of this repository on GitHub, without a key that could be stolen. To verify one with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify attackscout-agent_0.3.4_linux_amd64.tar.gz --repo AttackScout/attackscout-agent
```

Details, container image and offline check: [verify what you download](docs/install.md#verify-what-you-download).

## Quick start and example output

```sh
# automatic detection of the web root and of nginx / Apache
attackscout-agent scan

# explicit paths, French output, fail the job on high findings
attackscout-agent scan --root /var/www/site --nginx /etc/nginx --cert /etc/ssl/site.pem --lang fr --fail-on high

# JSON for scripts, SARIF for code scanning
attackscout-agent scan --root /var/www/site --format json --output report.json
attackscout-agent scan --root /var/www/site --format sarif --output report.sarif

# download the OSV, CISA KEV, EPSS and endoflife.date data (network), then scan offline
attackscout-agent db update
attackscout-agent scan --root /var/www/site --project /srv/app

# each finding explained in plain words (risk, first step, guide)
attackscout-agent scan --explain

# is this server affected by one CVE? (exit 1 if yes, 0 if a source says no, 3 if it cannot tell)
attackscout-agent affected CVE-2024-4577

# only what is new since a reference report, only CVEs likely to be exploited
attackscout-agent scan --format json --output baseline.json
attackscout-agent scan --baseline baseline.json --min-epss 0.1 --fail-on high

# what changed between two reports: new, fixed, unchanged (Markdown for a pull request comment)
attackscout-agent scan --format json --output now.json
attackscout-agent diff baseline.json now.json --format markdown --fail-on high

# a report ready to paste into a pull request, an issue or a ticket
attackscout-agent scan --format markdown --output report.md

# run it on every push and pull request: writes .github/workflows/attackscout-agent.yml
attackscout-agent init github

# the code of a README badge (with the state of a report: "no high finding", "2 critical")
attackscout-agent badge --report now.json
```

The real output below comes from running the tool on the fake WordPress site and the nginx configuration in `testdata/` of this repository, on a Windows machine (hence the "not applicable" line for permissions; on Linux they are checked). It is shortened: the list of findings is cut where marked.

```text
AttackScout agent 0.3.4 - local scan, read only
Network: nothing was sent
root: wordpress
nginx: nginx

Checks
  [fail          ] End of life - End-of-life table embedded in the binary, dated 2026-11-25
  [not checked   ] CVE (OSV) - CVEs not checked for 5 components that OSV does not track (WordPress, Joomla extensions, ...)
  [fail          ] Sensitive files
  [pass          ] phpinfo pages
  [not applicable] File permissions - Not applicable on Windows: Unix permission bits do not exist there and ACLs are not read
  [fail          ] wp-config.php
  [fail          ] Web server configuration
  [fail          ] Certificates

Findings
  [CRITICAL] sensitive-env: Sensitive environment file in the web root: .env (content not read)
      wordpress/.env
      fix: Move the .env file outside the web root, then rotate every secret it contains
  [CRITICAL] wpconfig-salt-default: wp-config.php keys or salts empty or left at the default value: AUTH_KEY, SECURE_AUTH_KEY (values not shown)
      wordpress/wp-config.php
      fix: Generate new keys and salts (wp config shuffle-salts)
  [HIGH] php-eol: PHP 7.4 is end of life (branch 7.4, since 2022-11-28)
      configuration hint
      certainty: medium
      fix: Upgrade PHP to a supported branch: https://www.php.net/supported-versions.php
  [MEDIUM] header-hsts-missing: nginx configuration does not set Strict-Transport-Security
      nginx
      fix: Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS (add_header Strict-Transport-Security "..." always;)
  [...]

Summary: 4 critical, 4 high, 5 medium, 10 low, 0 info
Checks: 6 complete, 0 partial, 1 not done
CISA KEV list not downloaded: run "attackscout-agent db update" to flag exploited vulnerabilities.

This scan sees the inside of the server. To see what the Internet sees, run the free external audit:
https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=cli&utm_campaign=report
```

Since 0.2.4 a second link follows: a free account on attackscout.com that follows the domain from the outside and alerts you when its exposure changes. Both closing links appear only in the text report; `--no-audit-link` hides them.

With `--fail-on high`, that same run exits with code `1`.

### Is this server affected by today's CVE?

Example with CVE-2026-136270 (glibc, privilege escalation, December 2026), in a container of an Ubuntu 24.04 image of January 2026 (`ubuntu:noble-20260113`). The output is real; the lines of `db update` and the two closing links are left out:

```text
$ attackscout-agent db update
$ attackscout-agent affected CVE-2026-136270
CVE-2026-136270: AFFECTED (2 component(s))

  libc-bin 2.39-0ubuntu8.6 (system-package, Ubuntu)
      found in: /var/lib/dpkg
      fix: Upgrade libc-bin to 2.39-0ubuntu8.13 or later
      EPSS: 0.3% chance of exploitation in 30 days (percentile 17)
      advisory: https://osv.dev/vulnerability/UBUNTU-CVE-2026-136270

  libc6 2.39-0ubuntu8.6 (system-package, Ubuntu)
      found in: /var/lib/dpkg
      fix: Upgrade libc6 to 2.39-0ubuntu8.13 or later
      EPSS: 0.3% chance of exploitation in 30 days (percentile 17)
      advisory: https://osv.dev/vulnerability/UBUNTU-CVE-2026-136270
```

The exit code is `1` here, `0` when the server is not affected, `3` when the tool cannot tell.

"Not affected" needs a source: the record of the distribution (or of npm, PyPI...) says it, or the installed version is out of the range that this record gives. The answer names that record. In every other case the answer is "unknown", with the reason and the page to read. That is normal in these cases:

- Alpine, Red Hat, AlmaLinux and Rocky Linux publish a CVE only once it is fixed: before that, the tool cannot know whether you are affected;
- the flaw is in the Linux kernel and you ask from a container: the kernel is the one of the host machine, ask there;
- the number is not in the data: too recent, not public yet, or without any package of your distribution;
- a file or a directory could not be read: forbidden, cut short, too large, named pipe, link to another place, mistyped `--project`. The answer names it;
- the software was installed without a package of the distribution: WordPress downloaded from wordpress.org, PHP in the official Docker images, another repository;
- the CVE is about a library, and a file of the project does not list every package (`pom.xml`, `requirements.txt` without `==`, `package.json` or `node_modules` without a lockfile, `.jar` files), or no project of this language was read.

"Not affected" is about what the tool read: the packages of the system, and the projects found or named with `--project`. A program copied by hand (in `/opt`, for example) is not seen.

## What it checks

Every finding has a stable identifier, a severity (`info`, `low`, `medium`, `high`, `critical`), a short message and a fix. Each check reports one status: `pass`, `fail`, `partial`, `not_applicable` or `not_checked`. A check that makes no sense on a system says `not_applicable`; a check that could not run says `not_checked`; a check that found nothing, without having read everything, says `partial`. None of them is ever shown as `pass`, and the report names each place that was not read.

| Check | What it looks at | Guide |
|---|---|---|
| End of life | PHP, Node.js, .NET, nginx, Apache httpd, IIS, WordPress (core, plugins, themes), Drupal, Joomla, PrestaShop, React, Next.js, against [endoflife.date](https://endoflife.date) data (embedded, refreshed by `db update`) | [End-of-life software](docs/end-of-life-software.md) |
| Known vulnerabilities | `composer.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Gemfile.lock`, `go.mod` / `go.sum`, `packages.lock.json`, `*.csproj`, `pom.xml`, dpkg / rpm / apk packages, Terraform providers, matched against [OSV](https://osv.dev), with CVSS severity, fixed version, advisory link and the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) flag | [Known vulnerabilities (CVE)](docs/known-vulnerabilities-cve.md), [depth](docs/cve-scanning-depth.md) |
| Sensitive files | `.env`, `.git/`, SQL dumps and archives, `phpinfo.php`, logs, private keys, `.htpasswd`, `terraform.tfstate`... Names only, contents are never read | [Exposed files in the web root](docs/exposed-files-web-root.md) |
| phpinfo pages | PHP files calling `phpinfo()` under any name | [Exposed files in the web root](docs/exposed-files-web-root.md) |
| File permissions | World-writable files and directories, `777`, world-readable secrets, group-writable `wp-config.php` (Unix only) | [File permissions](docs/file-permissions.md) |
| Web server configuration | nginx, Apache and IIS: HSTS, CSP, X-Content-Type-Options, frame protection, Referrer-Policy, version disclosure, directory listing | [Security headers](docs/web-server-security-headers.md) |
| wp-config.php | Default or missing keys and salts, `WP_DEBUG`, `WP_DEBUG_DISPLAY`, `DISALLOW_FILE_EDIT`. Secret values are never printed | [wp-config.php security](docs/wordpress-wp-config-security.md) |
| Certificates | Local PEM files: expiry, expiring in less than 30 days, expired chain, weak key, SHA-1 or MD5 signature | [Certificate check](docs/ssl-certificate-check.md) |

It reads certificate **files** on disk. It does not open a connection to your site, so it does not test the TLS protocol versions or cipher suites a visitor negotiates.

## Options and exit codes

| Flag | Meaning |
|---|---|
| `--root DIR` | Web root. Default: from the nginx / Apache configuration, then `/var/www/html`, `/srv/www`, `/usr/share/nginx/html`, `/var/www` (`C:\inetpub\wwwroot` on Windows), then the current directory if it looks like a site. The packages of the other sites of the configuration are read too, and the ones of the project above a `public`, `web`, `pub`... directory |
| `--project DIR` | Extra directory with lockfiles or Terraform files (repeatable) |
| `--nginx DIR` | nginx configuration. Default: `/etc/nginx`, `/usr/local/etc/nginx`, `/opt/homebrew/etc/nginx` (`C:\nginx\conf`) |
| `--apache DIR` | Apache configuration. Default: `/etc/apache2`, `/etc/httpd`, `/usr/local/etc/httpd`, `/opt/homebrew/etc/httpd` (`C:\Apache24\conf`) |
| `--cert FILE` | PEM certificate to check (repeatable). Certificates named in the nginx / Apache configuration are added |
| `--format F` | `text` (default), `json`, `sarif` or `markdown` (a table ready for a pull request, an issue or a CI job summary) |
| `--json` | Same as `--format json` |
| `--output FILE` | Write the report to a file |
| `--fail-on SEV` | Exit with code 1 when a finding is at least `critical`, `high`, `medium`, `low` or `info`. Default `none` |
| `--no-audit-link` | Hide the link to the free external audit at the end of the text and Markdown reports |
| `--sysroot DIR` | Where to read the dpkg, rpm and apk databases. Default `/` |
| `--lang en\|fr` | Report language. Default `en` |
| `--online` | Look up CVEs with api.osv.dev instead of the local database |
| `--db DIR` | Database directory (OSV, CISA KEV, EPSS, endoflife.date). Default: user cache directory + `attackscout-agent`; for root without `HOME`, or with the `HOME` of another account, `/var/cache/attackscout-agent`. Never in `/tmp`. Root refuses a database that another account can change |
| `--explain` | Under each finding: what is wrong in plain words, the risk, the first step and who to tell, and a guide. Always present in JSON (`explain`) |
| `--baseline FILE` | Show only the findings absent from `FILE`, a previous `--format json` report of the same machine and the same `--root`; the ones hidden are named. `--fail-on` then applies to new findings only |
| `--min-epss P` | Hide CVEs whose EPSS score is below `P` (0 to 1, for example `0.1`). CVEs exploited in the wild are always shown |
| `--repository` | The directory is a checkout of source code, not a site that is served (CI, pre-commit): its `.git` is normal, its permissions are not checked, and this machine is left out. Default directory: the current one |
| `--share on\|off` | Anonymous sharing for this run (see [anonymous statistics](#anonymous-statistics-only-with-your-consent)) |
| `--share-preview` | Print on stderr the exact anonymous summary that would be shared; send nothing |
| `--quiet`, `--verbose` | Progress on stderr: nothing but errors, or every file read |

Commands: `scan`, `affected CVE-ID` (`--root`, `--project`, `--db`, `--online`, `--json`, `--lang`), `db update` (`--db`, `--ecosystems`; default npm, Packagist, PyPI, NuGet, Go, RubyGems, Maven and the ecosystem of the system), `share status|on|off`, `init github|gitlab` (`--dir`, `--force`, `--stdout`), `badge` (`--report`, `--format markdown|html|url`), `version`, `help`.

Exit codes: `0` success, `1` a finding reached `--fail-on` (`affected`: the server is affected; `db update`: a source failed), `2` usage error, `3` unknown: `scan` could not read a directory that you named, or `affected` cannot tell (no source rules the CVE out: nothing published by the distribution, kernel of the host, databases missing or outdated...). In a script, treat `3` as "to check", never as "not affected". A check marked "partial" is not a green light: something named in the report was not read, and the code may still be `0`. Full reference: [command line](docs/command-line-reference.md).

## Use it in CI

Ready-made integrations write a SARIF report (one alert per CVE, with CVSS severity, fixed version, advisory link and the CISA KEV flag) and fail the job at the threshold you choose. The GitHub Action also writes the Markdown report to the job summary and, on a pull request, posts it as **one comment updated at each run** (`pr-comment: "false"` to turn it off).

`attackscout-agent init github` writes this file for you (`init gitlab` for GitLab):

```yaml
# .github/workflows/attackscout-agent.yml
name: attackscout-agent
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
  pull-requests: write # the pull request comment
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AttackScout/attackscout-agent@v0.3.4
        with:
          fail-on: high
```

| Platform | How | Guide |
|---|---|---|
| GitHub Actions | `uses: AttackScout/attackscout-agent@v0.3.4`, alerts in the Security tab | [GitHub Actions](docs/github-actions.md) |
| GitLab CI | `include:` `ci/gitlab/attackscout-agent.gitlab-ci.yml`, SARIF and JSON artifacts | [GitLab CI](docs/gitlab-ci.md) |
| Azure DevOps | `ci/azure-devops/attackscout-agent.yml` template or the `AttackScoutAgent@0` task | [Azure DevOps](docs/azure-devops.md) |
| Anything else | `attackscout-agent scan --repository --format sarif --output results.sarif --fail-on high` | [Use in CI](docs/ci-integration.md) |

An example `.env` or a key of the tests fails the job? [Leave it out with a reference](docs/ci-integration.md#leave-out-an-example-file).

On a server, the same command works from cron or a deployment hook; in cron, give [the whole path of the program](docs/ci-integration.md#cron-on-a-server).

## Docker

The image is a static binary on Alpine (linux/amd64 and linux/arm64), runs as an unprivileged user and scans `/src` by default. It is published on Docker Hub (`attackscout/agent`) and on GHCR (`ghcr.io/attackscout/attackscout-agent`) at every release, with the tags `X.Y.Z`, `X.Y` and `latest`.

```sh
# website security audit of the current directory (read-only mount)
docker run --rm -v "$PWD:/src:ro" attackscout/agent

# SSL certificate check, end of life software and exposed files in a web root
docker run --rm -v /var/www/html:/src:ro attackscout/agent scan --root /src --project /src --explain

# SARIF report for GitHub code scanning, failing the build on high findings
docker run --rm -v "$PWD:/src" attackscout/agent scan --repository --root /src --project /src --format sarif --fail-on high > attackscout.sarif

# keep the CVE databases between runs
docker run --rm -v attackscout-db:/home/scanner/.cache attackscout/agent db update --db /home/scanner/.cache/attackscout-agent
docker run --rm -v attackscout-db:/home/scanner/.cache -v "$PWD:/src:ro" attackscout/agent scan --root /src --project /src --db /home/scanner/.cache/attackscout-agent

# same image on GHCR, pinned to a version
docker run --rm -v "$PWD:/src:ro" ghcr.io/attackscout/attackscout-agent:0.3.4
```

Nothing is sent by default; see [Network: what leaves the machine](#network-what-leaves-the-machine). To check a domain from the outside too (DMARC, SPF, certificate, headers), use the free audit at [attackscout.com](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=readme&utm_campaign=docker).

## Network: what leaves the machine

**By default, nothing.** No HTTP call, no telemetry, no update check. The scan reads local files, runs a few local commands if they exist (`php -v`, `node --version`, `dotnet --list-runtimes`, `nginx -v`, `apache2 -v` / `httpd -v`, `terraform version`, `tofu version`; `reg query` for IIS on Windows), and writes nothing.

Two explicit commands use the network, and only them:

- `attackscout-agent db update` downloads the OSV archives (`all.zip`) of each ecosystem from `https://osv-vulnerabilities.storage.googleapis.com`, the CISA KEV list from `https://www.cisa.gov`, the FIRST EPSS scores from `https://epss.empiricalsecurity.com` and the endoflife.date data from `https://endoflife.date`, into the user cache directory (`--db` to change it). Nothing about your server is sent.
- `attackscout-agent scan --online` sends to `https://api.osv.dev` the **name, version and ecosystem** of each package, then fetches the details of the matching vulnerabilities by their identifiers. `affected --online` also sends the identifier of the CVE that you ask about. No path, file name, host name or domain name is sent. Local npm packages (`file:` links) are not sent.

Every request names the tool in its `User-Agent` header, and nothing else: `attackscout-agent/<version> (+https://github.com/AttackScout/attackscout-agent)`. It lets the operators of these servers, and AttackScout for the anonymous statistics below, know which versions are in use. There is no other identifier and no hidden telemetry. `badge` and `init` use no network: the badge is a static image address computed locally, the CI file comes from a template inside the binary.

Without a local database and without `--online`, the report says "CVEs not checked" instead of claiming there is no CVE. It also says when the database is old or partly unreadable, and when a distribution, a release or a package is not covered.

How this is guaranteed: `nonetwork_test.go` parses every source file and only `internal/vulns` (and `internal/share`, below) may import a networking package; `TestDefaultScanUsesNoNetwork` runs a full default scan with a guard on `http.DefaultTransport` and fails on any request. Details: [network and offline use](docs/offline-and-network.md).

### Anonymous statistics (only with your consent)

**Not in service: 0.3.4 asks nothing and sends nothing**, whatever you answered, saved or set before. The address does not receive the summaries yet. The rest of this section describes what a later version will do, once you have agreed.

**Off unless you say yes.** The first time you run a scan in a terminal, the agent asks once, says what it would send, why, and how to stop. Only the words that the question proposes (`yes` or `y`) turn sharing on; Enter or anything else means no. Your answer is saved in your user configuration directory (`attackscout-agent/share.json`) and the question is not asked again. A yes given to the shorter question of 0.2.6 to 0.3.3 no longer counts: the question is asked again. A no stays a no. Without a terminal (CI, cron, pipes) or with `--quiet`, no question is asked and **nothing is sent** unless you turned sharing on yourself (`attackscout-agent share on`, `--share on` or `ATTACKSCOUT_SHARE=1`).

- **What is sent, once per scan,** to `https://attackscout.com/api/v1/agent/partage`: agent version, operating system and architecture, command (`scan`, `affected`), duration, CVE mode, names and versions of runtimes, web servers, CMS, frameworks and Terraform, names and versions of dependencies and system packages **that have a public advisory**, finding and CVE identifiers with their severity and KEV flag, the count per severity, the day, and a random identifier renewed every calendar month.
- **Never sent:** host name, paths, file names, domain, IP address (the server does not store it), file contents, user names, private package names, or any identifier that lasts more than a month. A name or a version that has not the shape of one (the address of a private registry, a path) is left out, whole. The server keeps daily totals only, not the summaries.
- **See it:** `attackscout-agent scan --share-preview` prints the exact summary on stderr and sends nothing.
- **Withdraw at any time:** `attackscout-agent share off`, `--share off` for one run, `ATTACKSCOUT_SHARE=0`, or `DO_NOT_TRACK=1` (both win over everything else, including `--share on`). A saved no (`share off`, or your answer to the question) also wins over `ATTACKSCOUT_SHARE=1`, until you run `share on`. `attackscout-agent share status` shows the current choice. When a summary is sent, the report says so, with the address and what it held; a failed send is said too, and never changes the exit code.
- **Why:** to publish open statistics (which versions and CVEs are really out there) and to learn which checks matter. The [privacy notice](https://attackscout.com/privacy#agent) describes the processing (consent, GDPR art. 6.1.a).

`TestSharePathIsExplicit` checks that only one function can send the summary and that, without a terminal and without a choice, nothing is sent.

## FAQ

### Am I affected by this CVE?

`attackscout-agent affected CVE-2024-4577` scans the server and answers in one line: affected (with the component, version, where it was found and the fixed version), not affected (with the record that says so), or unknown (with the reason and the page to read). Exit codes `1`, `0` and `3` make it usable in a script or a fleet tool (Ansible, an SSH loop).

### How do I check my website security from the server?

Install `attackscout-agent` on the server and run `attackscout-agent scan`. It detects the web root and the nginx or Apache configuration, then reports end-of-life software, exposed files, risky permissions, missing security headers and certificate problems, each with a fix.

### Is there a free, open source, self-hosted security audit tool for a web server?

This one is MIT-licensed, free, and runs locally with no account. It checks the server side only; to see what visitors and scanners see, use an external scan too (see below).

### Does it send my data anywhere?

Nothing about your server unless you agree: the default scan makes no network request, and a test fails if it does. The anonymous statistics are not in service in 0.3.4: nothing is asked or sent. `db update` downloads public vulnerability data and sends nothing about your server. `--online` sends package names, versions and ecosystems to api.osv.dev, nothing else. Anonymous statistics: see [anonymous statistics](#anonymous-statistics-only-with-your-consent), withdraw with `attackscout-agent share off` or `DO_NOT_TRACK=1`.

### How do I check for exposed .env, .git or backup files in the web root?

`scan` walks the web root (64 levels deep, `node_modules` and `vendor` skipped) and reports `.env`, `.git/`, SQL dumps, archives, `phpinfo.php`, logs and private keys by name. It never opens their contents. See [exposed files](docs/exposed-files-web-root.md).

### How do I check security headers (HSTS, CSP) in nginx or Apache?

`scan` reads your nginx, Apache and IIS configuration files and reports headers that are not set. It reads the configuration, it does not request your site, so a header added by a proxy or CDN in front of the server is not seen. See [security headers](docs/web-server-security-headers.md).

### Can it check the TLS certificate of my server?

It checks PEM certificate files: those you pass with `--cert` and those named by `ssl_certificate` or `SSLCertificateFile`. It reports expiry, a certificate expiring in under 30 days, an expired chain, weak keys and SHA-1 or MD5 signatures. It does not connect to the site. See [certificate check](docs/ssl-certificate-check.md).

### Can I use it in a CI pipeline?

Yes. There is a GitHub Action with SARIF upload to code scanning, a GitLab CI template and an Azure DevOps template and task. Use `--fail-on high` (or another severity) and the job fails with exit code `1`. See [use in CI](docs/ci-integration.md).

### Does it work on Windows?

Yes. It runs on Windows and checks IIS `web.config`, nginx and Apache. File permissions are reported as `not_applicable` there, because Unix permission bits do not exist on Windows and ACLs are not read.

## Badge for your README

`attackscout-agent badge` prints the Markdown of a badge that links to this tool; `--report now.json` shows the state of a report ("no high finding", "2 critical"); `--format html|url` for other pages:

[![Checked with attackscout-agent](https://img.shields.io/badge/checked_with-attackscout--agent-1f6feb)](https://github.com/AttackScout/attackscout-agent)

Coming soon: `--domain`, the free grade badge of your domain as seen from the Internet, with a link to its public report (`attackscout.com/d/<domain>`), once these pages are live on attackscout.com.

## Check your site from the outside too

This tool sees the inside of your server. It cannot see what a visitor or a scanner sees: the headers your proxy or CDN actually sends, what is reachable from the Internet, or the certificate actually served. For that, run the external audit of your domain at [attackscout.com/en](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=readme&utm_campaign=readme).

## Limits

- System packages: Ubuntu, Debian, Alpine, Red Hat Enterprise Linux, Rocky Linux and AlmaLinux. On any other distribution (Fedora, SUSE, Arch, Amazon Linux...) the report says that their CVEs are not checked. What was compared with the official trackers, and what remains unproven: [CVE depth](docs/cve-scanning-depth.md#how-far-the-results-were-verified).
- Alpine, Red Hat, Rocky Linux and AlmaLinux publish a CVE once it is fixed: the tool finds the missing updates there, not the CVEs still without a fix. `scan` never shows the CVE check as `pass` there, and `affected` answers "unknown" for a CVE without a published fix. When a fix is published, the answer covers the packages that the advisory names: another package with the same flaw may still wait for its own fix.
- Linux kernel: the tool reads the installed packages and `/proc/sys/kernel/osrelease` (what `uname -r` prints). In a container, or with a kernel supplied by the hosting provider, it says that the kernel is not checked. Live patches (Livepatch, kpatch) are not seen: a CVE they fix is still reported.
- A database limited with `db update --ecosystems` knows only what it holds: with a distribution alone, `affected` answers "unknown" for every CVE that does not concern the server, and gives the command that adds the languages.
- A lockfile also lists the build tools. The one that Drupal ships in `core/yarn.lock` brings more than a hundred CVEs of packages that are not installed on the server, next to a few that are (jQuery): check whether `core/node_modules` exists.
- `affected` cannot link a package from another source to the CVE when its name differs from the one of the distribution (`docker-ce` and `docker.io`): it lists it as "not checked" next to the answer.
- For languages, version comparison is done by osv-scalibr: SemVer for npm, Composer rules for Packagist, PEP 440 for PyPI, NuGet and Go rules. Composer branch names (`dev-main`) cannot be compared.
- A constraint (`requests>=2.20`, `.csproj` reference, Terraform `~> 5.0`) is replaced by its smallest version: certainty `medium`.
- `vendor/composer/installed.json` and the content of `node_modules` are not read: `composer.lock`, `package-lock.json`, `yarn.lock` and `pnpm-lock.yaml` are. Without them, and with the formats that the tool does not read (`bun.lock`, `uv.lock`, `Pipfile.lock`, Gradle...), the report says which packages were left out.
- `pom.xml`, `.csproj` and a `requirements.txt` that is not fully pinned do not list the indirect dependencies: the report says so, and `affected` answers "unknown" when the CVE concerns that language.
- What is copied by hand is not seen: a program in `/opt`, a library inside a compiled program, a `jquery.min.js`. `.jar` files, published .NET programs (`*.deps.json`) and Python environments are not opened: the report says so.
- One site is checked for exposed files, phpinfo pages, permissions and `wp-config.php`: the one given with `--root`, or the first of the nginx or Apache configuration. The report names the others, and these checks are then `partial`: run `scan --root` for each.
- Links are followed inside the directory given, not out of it: name the other place with `--project` for its packages, with `--root` for the other checks. The report lists the links left aside.
- OSV does not cover WordPress plugins and themes, Joomla extensions or the PHP, nginx and Apache version numbers: those are checked for end of life only, and reported as "CVEs not checked". Distribution builds of PHP, nginx and Apache are matched through their dpkg / rpm / apk package.
- Terraform and OpenTofu: versions are listed, the configuration is not analysed. [tfsec](https://github.com/aquasecurity/tfsec) and [Checkov](https://github.com/bridgecrewio/checkov) do that.
- Without `db update`, the end-of-life table is as fresh as the release you run.
- Permissions are not checked on Windows.

## Documentation

[Index](docs/index.md): [install](docs/install.md), [end-of-life software](docs/end-of-life-software.md), [known vulnerabilities](docs/known-vulnerabilities-cve.md), [CVE depth](docs/cve-scanning-depth.md), [GitHub Actions](docs/github-actions.md), [GitLab CI](docs/gitlab-ci.md), [Azure DevOps](docs/azure-devops.md), [exposed files](docs/exposed-files-web-root.md), [file permissions](docs/file-permissions.md), [security headers](docs/web-server-security-headers.md), [wp-config.php](docs/wordpress-wp-config-security.md), [certificates](docs/ssl-certificate-check.md), [CI](docs/ci-integration.md), [network and offline use](docs/offline-and-network.md), [command line](docs/command-line-reference.md).

## Development

```sh
go test ./...
go vet ./...
```

Fixtures live in `testdata/` (fake WordPress, Drupal, Joomla and PrestaShop sites, nginx, Apache and IIS configurations, lockfiles, Terraform files). Tests never use the network: `db update` and `--online` are tested against local `httptest` servers.

<!-- Survey: remove this line after 2027-01-15. -->
How do you keep track of your servers? [10 questions, 3 minutes, anonymous](https://docs.google.com/forms/d/e/1FAIpQLSeJW9X2RG-yAFj4Ho_ukCk8wjiTBQu39Vgd6Tk8vKbgsF8O0g/viewform?hl=en): the answers help us decide what comes next for this tool.

## License

MIT, see [LICENSE](LICENSE). Third-party components are listed in [NOTICE](NOTICE): osv-scalibr and the OSV bindings are under the Apache License 2.0, which is compatible with the MIT license of this tool.
