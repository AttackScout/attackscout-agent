# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Every release has its own section: the release workflow refuses a tag without one
(`scripts/check-changelog.sh`).

## [Unreleased]

## [0.3.4] - 2027-01-01

**In short:**

- **A private address in a lockfile could leave with the version of a package**, access token included. Fixed; see Security below if you use a private registry with a token in its address. **Write again the reports that you keep for `--baseline` and `diff`.**
- Debian: `affected` no longer says "concerned" for a package that Debian says is not affected, because its maintainer has a private address (XZ, freetype, Wireshark, Thunderbird, Git...).
- A healthy repository passes in CI: neither the runner nor its own `.git` counts any more. And a job stops when the vulnerability data cannot be downloaded.
- The headers of the Linux kernel no longer count as a kernel, and a distribution without security fixes is now a finding.

After the upgrade, run `attackscout-agent db update`: the index of the databases changes, and the first scan would otherwise make it again.

### Security

- **The address of a private registry could be shown, or sent, as the version of a package.** Some lockfiles hold an address in the place of a version: a `package-lock.json` of npm 6 or older (`lockfileVersion` 1) does it for a package installed from the address of a tarball. When that address holds an access token, the token was in it. The other formats that the tool reads could do the same with a file written that way (`package-lock.json` of npm 7 and later, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `composer.lock`, `Gemfile.lock`, `pom.xml`, `packages.config`, `packages.lock.json`, `.csproj`, a `go.sum` alone, `.terraform.lock.hcl`), and so could the `package.json` of Next.js or React in `node_modules`.
  - Every version up to 0.3.3 wrote it in its reports (text, JSON, SARIF, Markdown): look at the logs of your CI jobs, the job summaries, the pull request comments, the code scanning alerts and the reports that you keep.
  - `diff` wrote it again from an old JSON report. 0.3.4 applies the same rules to every report that it reads. The old files still hold it: delete them, and write your reference reports again with 0.3.4 (`scan --format json`).
  - From 0.2.0 to 0.3.3, with `--online` only, the address was sent to api.osv.dev as the version of the package.
  - From 0.2.6 to 0.3.3, with the anonymous sharing turned on only, the address without its `/` and `@` was in the summary sent to attackscout.com. The service that receives them was not turned on: it answered 404 before reading the summary, and recorded nothing. The request still went through Cloudflare, which carries the traffic of the site.
  - What to do: search `://` in your lockfiles. If the address of a package holds a token, and one of the cases above is yours, replace that token.
  - Now, a version or a name that has not the shape of one is left out, whole, never cleaned. The package stays in the report as "not checked", with its reason. The messages of the parsers no longer quote the line that they do not understand. A bare token inside of a sentence or of a path (a directory with the name of a token) is not recognized: the paths of your files are written as they are.
- **A package pinned from another release could be "not affected", wrongly.** On Debian 12, a package taken from Debian testing was compared with the data of Debian 12. When the lists of apt or the version show where it comes from, it is now "from another source, not checked", and `affected` answers "unknown".
- **A package of another repository could be "not affected", wrongly, when its maintainer is the one of Debian.** PHP, Apache and BIND from packages.sury.org (`8.4.1-1+debsuryorg12.1+1`), Tor from deb.torproject.org, LLVM from apt.llvm.org, NeuroDebian, the packages that Raspberry Pi rebuilds, and the Launchpad PPAs passed for packages of Debian or Ubuntu, and were compared with their data. They are now "from another source, not checked": the lists of apt decide first, then the version, which must have nothing but the marks of the distribution. The PPAs whose maintainer is Ubuntu too, when their version has their own mark: graphics drivers, savoury1 (`git`), LibreOffice, Mozilla. Without the lists of apt (`/var/lib/apt/lists` emptied, as in many container images), a package that is numbered exactly as the ones of the distribution cannot be told apart, the PPA of OpenJDK for example: see [what cannot be told](docs/cve-scanning-depth.md#where-a-package-comes-from).
- **Windows: every file check could pass without reading anything.** When the web root was a junction (`mklink /J`, a usual way to switch between two releases under IIS), the tool did not enter it, and exposed files, phpinfo pages and lockfiles were "pass". Below a junction (`C:\site\current\public`), it said "does not exist", with the exit code 0. In every version up to 0.3.3: **scan these sites again.** A junction in the path of `--root` or `--project` is now followed, wherever it stands; one inside of the site that leads to another place is reported as not read, like the symbolic links.
- **`scan` ends with the exit code 3 when a directory given with `--root` or `--project` does not exist or cannot be read**, instead of 0. Nothing was checked there. A finding that reaches `--fail-on` still gives 1.
- The files of the release and the container image are signed by the identity of this repository, without a long-lived key. `gh attestation verify` checks them (see [docs/install.md](docs/install.md#verify-what-you-download)).

### Fixed

- Debian: `affected CVE-2024-3094` (the backdoor of XZ) answered "concerned by this CVE [...] installed from another source" on an up-to-date Debian 12, which is not affected. The tool took every package whose maintainer has no Debian address for one from elsewhere: 2,592 source packages of Debian 12. The wrong answer concerned the CVEs that do not affect the installed release: 143 pairs of a CVE and a package on Debian 12, in 29 packages. It now reads the lists of apt and the version. A package whose origin nothing proves stays "unknown".
- Debian: `linux-minidisc` and `linux-firewire-utils` passed for the kernel, with all its CVEs.
- Ubuntu: the compilers that Ubuntu brings to its older releases (`cargo`, `rustc`: `1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.22.04.1`) were "from another source, not checked".
- `linux-libc-dev`, `linux-headers-*`, `kernel-headers` and `kernel-devel` brought all the CVEs of the kernel: 1,021 more on Debian 12, in containers that have no kernel. They are now in one line of their own, not in the counts, and the whole list stays in the JSON report. `affected` no longer answers "affected" because of them.
- A distribution that no longer gets security fixes was only mentioned under the CVE check. It is now a finding, `system-eol` (`high`), and `system-eol-soon` (`medium`) in its last 90 days: Debian, Ubuntu, Alpine, Red Hat, AlmaLinux and Rocky Linux.
- CI: with `--sysroot ""`, the PHP, Node.js, nginx and Apache of the runner were still judged as if they were yours. An empty project failed on a runner with PHP 8.1. With `--root` or `--project`, only what you name is now read.
- CI: a checkout was taken for a site that is served, and its `.git` directory made every job fail (`sensitive-vcs`, `high`). The new option `--repository` says that the directory is a checkout: `.git` only counts in a directory made to be served (`public`, `web`, `htdocs`...), the permissions are not checked (Git does not keep them, and a GitLab job gets all its files writable by everybody), and the machine is left out. The report names each `.git` that was accepted (`accepted_vcs` in JSON), and the option does not clear the one of a known web root (`/var/www`, `public_html`, `httpdocs`...). The integrations and the pre-commit hook use it. On a server, nothing changes: a `.git` in the web root stays `high`.
- GitLab: the template failed on every project. The databases that the job keeps there were reported as a backup in the web root: the archives that `db update` downloaded, recognized one by one, are no longer. Any other file next to them still is. Run as root, the job also refused these databases, because GitLab makes every file writable by everybody, and checked no CVE: the template now closes them.
- CI (GitHub Actions, GitLab, Azure DevOps): when the vulnerability data could not be downloaded, the job went on, found nothing and passed. It now tries twice, then stops and names what is missing. End-of-life dates and EPSS scores stay optional.
- The report said "Network: nothing was sent" after it had sent the anonymous summary to which you had agreed. It now says what was sent, how much and where, or that the server did not take it, in the text and JSON reports.
- Anonymous summary: the names of Maven packages lost their ":" (`org.apache.logging.log4j:log4j-core`).
- NuGet: a reference with an interval or a `*` in a `.csproj` (`[12.0.1]`, `[12.0.1,13.0.0)`, `12.0.*`) is compared with the smallest version that it accepts, like the other constraints.
- pip: a package taken from an address or a directory (`flask @ https://...`, `-e ../lib`) is announced for that reason, and no longer as "indirect dependencies".
- **`--baseline` hides a finding only when it is sure that the reference speaks of the same directory**: the same full `--root`, or the same relative one (`.`) from the directory where the reference stands. Before, with `--root .`, a reference used from another directory could hide the `.env` of that one. In every other case nothing is hidden, and the report says why (`baseline_not_used` in JSON).
- The report names each finding that `--baseline` hides, with its severity and its file (`baseline_hidden_findings` in JSON).
- `--baseline`: a reference written on Windows works on Linux, and the reverse. The documentation says how to accept an example `.env` or a key of the tests.
- Releases: Docker, PyPI, Homebrew and Scoop receive a version only once its files are signed and the release is published. The image receives its tags after its own signature.
- The cron example of the documentation failed with "not found" after an installation by script.

### Changed

- **Your refusal wins:** after `attackscout-agent share off`, or a no to the question, `ATTACKSCOUT_SHARE=1` no longer turns the sharing on. The tool says that the variable is ignored; `attackscout-agent share on` changes the choice. `--share on` still applies to one run.
- **Scripts:** `scan --fail-on high` now fails on a system without security fixes (Debian 11, Alpine 3.20...), and `--fail-on medium` in the 90 days before that date. For example, a server on Alpine 3.22 will fail at `medium` from 31 January 2027.
- **The anonymous sharing is off in this version:** nothing is asked and nothing is sent, whatever you answered or set, because the address that receives the summaries is not in service. The release workflow refuses to publish the contrary.
- For the version that will turn it on: the question is complete (what is sent, the system, the duration and the random number of the month included, why, how to stop) and cites https://attackscout.com/privacy#agent. It is asked again to those who had said yes to the shorter one of 0.2.6 to 0.3.3; a no stays a no. Only the words that it proposes mean yes.
- The anonymous summary only holds names of packages, versions and identifiers that have the shape expected; a version with an unusual word (`2.1.0-customer.3`) is left out with its package.
- `db update` says how much room the data takes before it downloads it: 1.4 GB on Ubuntu, 450 MB on Debian, about 360 MB elsewhere.
- **JSON:** new fields `anonymous_summary`, `cve_without_update.kernel_headers` and `kernel_headers` on a component; new reason `other_name` in `affected`. `network_used` is `true` when a summary was sent.

## [0.3.3] - 2026-12-31

**In three lines:**

- "Not affected" and `pass` now mean that the tool looked. When it could not read something, it says "unknown" or `partial`, and names the file.
- **Every earlier version could reassure you wrongly**: a lockfile cut short or forbidden, a mistyped directory, a flaw that the distribution had not published yet. Upgrade, run `attackscout-agent db update`, and ask again about the CVEs that matter to you.
- In your scripts, expect the exit code `3` ("to check") more often, and the new status `partial`.

**The worst case:** `affected CVE-2026-157840` (Linux kernel) answered "not affected", exit code `0`, on AlmaLinux 9, whose kernel had no fix, and in the containers without a kernel package (Debian, Ubuntu, AlmaLinux, Alpine).

### Security

- **A database planted by another account.** Without `HOME`, the usual case of a systemd service, the CVE database was read in `/tmp/attackscout-agent`, where any account of the machine can write: it could make a scan run by root answer "not affected". The temporary directory is no longer used: root reads `/var/cache/attackscout-agent`, any other account must name a directory with `--db`. Root now refuses a database that another account, or a group, can change. The answer to the question on anonymous statistics was read in the same place, and no longer is.
- **A file of the site could stop the tool for ever.** A named pipe called by a `requirements.txt` (`-r pipe`), or in the place of a plugin file, was opened and never answered. Only regular files are opened now; reading a file stops after one minute, a directory after five, and a local command (`php -v`...) after ten seconds.
- A `requirements.txt` could include, through a link, a file outside of the project, whose lines then appeared in the report as dependencies. The links that leave the directory are no longer followed.
- Built with Go 1.27.5 instead of 1.26.3, and with up-to-date modules: with the previous ones, `govulncheck` found 29 known vulnerabilities that the code reaches; it finds none now. The CI checks it on every change.
- The container image is based on Alpine 3.25: Alpine 3.20 has no longer had security fixes since 1 April 2026.

### Fixed

- `affected` answered "not affected", and `scan` showed `pass`, when a file or a directory could not be read: forbidden, cut short, malformed, larger than 64 MB, more than 8 levels deep, or `--project` and `--root` that do not exist. `affected` now answers "unknown", exit code `3`, with the name of the file; the checks of `scan` are `partial`, or `not_checked` when the web root itself cannot be read.
- `affected` answered "not affected" for software that was there, and that no package of the distribution holds. It is now read, or the answer is "unknown" with its place:
  - WordPress downloaded from wordpress.org (Drupal 7 and Joomla too), because the package `wordpress` of Debian or Ubuntu was not installed;
  - the project above the web root (Laravel, Symfony, Magento: `public`, `web`, `pub`...), and the other sites of the nginx or Apache configuration: their packages are now read;
  - `.jar`, `.war` and `.ear` files, published .NET programs, Python environments, the `vendor` directory of a module next to the `composer.lock` of the site;
  - a `package.json`, `composer.json`, `Gemfile`, `Pipfile`, `pyproject.toml` or `setup.py` without a lockfile;
  - a library of a language that the tool met nowhere, when you did not name the directories.
- With a database limited to a distribution (`db update --ecosystems Debian`), or without recent data on a language, the CVE of a library was "not affected" because the package of the distribution was absent. The answer is now "unknown", with the command that completes the database.
- A site of the nginx or Apache configuration that could not be read, or without an index file (Rails), was left out without a word.
- A link of the web root to another place made the checks of exposed files `partial`, then `pass` once that place was named with `--project`, although it was never searched. It stays `partial`: use `--root` for it.
- With several sites in the nginx or Apache configuration, the checks of exposed files, permissions and `wp-config.php` cover the first one: they are now `partial`, and the report names the others.
- A file name, or the name of a package or a plugin, could erase lines of the report in a terminal, add a false one, or become a link in the Markdown report.
- A new WordPress 7.2 had 66 false alarms: the tools that built its default themes, listed in their `package-lock.json` and never installed.
- Next to WordPress and the other components that OSV does not track, the text report said "run db update", also right after it. It says that there is no data.
- What could not be read was only in the JSON report. It is now in the text, Markdown and SARIF reports too.
- A directory given with `--root` or `--project` that is a link (`/var/www/site` to `releases/42`) was not entered at all, and every check passed.
- npm: a package written without `resolved` in `package-lock.json` (packages bundled inside another one, or npm set to leave it out) was taken for a part of the project, and its CVEs were never reported.
- A package that is there without a comparable version (taken from Git, version set outside of the file) was left out. It is now listed, and "not checked".
- The packages that no file lists were not mentioned: `node_modules` or `vendor` without a lockfile, indirect dependencies of a `pom.xml`, a `.csproj` or a `requirements.txt` that is not fully pinned, formats not read (`bun.lock`, `uv.lock`, Gradle...). The report now says so, and `affected` answers "unknown" when the CVE concerns that language. It also does when no project was read.
- A package database of the system (dpkg, apk, rpm) that could not be opened, or cut short, was skipped without a word.
- An index of the CVE database that lost one of its files gave no CVE, and no error.
- `wp-config.php` that cannot be read was `pass`; it is `not_checked`. A runtime whose version is not in the end-of-life table was `pass`; the check is `partial` or `not_checked`. A nginx or Apache file that cannot be read makes the check `partial`. A certificate file with a damaged certificate says so.
- Container image: the documented command that keeps the databases in a volume failed (`permission denied`), because the volume belonged to root.
- `diff` said "fixed" for a finding that the new scan could not check. It is now "not verified". The badge is yellow, not green, when the CVEs were not checked or something could not be read.
- `affected` wrongly answered "not affected", with exit code `0`, when no source said so. It now needs one: the record of the distribution, or an installed version that has the published fix. The answer names the record. Otherwise it is "unknown", exit code `3`, with the reason and the page or the command of the distribution:
  - Alpine, Red Hat, AlmaLinux and Rocky Linux publish a CVE only once it is fixed: without an advisory for this number, the answer is unknown (Rocky Linux already said so, but blamed the database);
  - a number absent from the data (too recent, not public, mistyped) is unknown, on every distribution and for the projects (npm, Composer, PyPI...);
  - a flaw of the Linux kernel is unknown in a container, without a kernel package, or when the kernel that runs is not an installed package (host, hosting provider, server not restarted after an update). The answer says to look at `uname -r` on the machine that runs it;
  - a package concerned that comes from another source (PPA, vendor repository), or PHP, Node.js, .NET, nginx or Apache installed without a package, is unknown.
- `affected` on Rocky Linux now answers "not affected" when the published fix is installed: it always answered "unknown".
- `scan`: the CVE check could be `pass` on Alpine, Red Hat and AlmaLinux, whose data does not list the CVEs without a fix. It no longer is, and their packages have the `cve_status` `partial`, as on Rocky Linux.
- `scan` said nothing of the kernel in a container, nor of a server that still runs an older kernel than the one installed. One line now says it, in every format (`no_kernel_package`, `other_kernel` and `kernel_restart` in `cve_gaps`).
- For a kernel without a fix, the advice was "replace or isolate it". It is now to watch the advisory of the distribution, then to update and restart.
- Ubuntu 24.04, up to date: `apt` and `libapt-pkg` were announced as packages from another source and not checked, because their maintainer has a Debian address.
- In a minimal system without root certificates (`debian:12-slim`, `ubuntu:24.04`...), `db update` failed and `affected` answered "unknown" without saying why. Both now say what to install, with the command of the distribution. When the certificates are installed and a proxy replaces the ones of the servers, `db update` says so. The exit codes do not change.
- `db update`: the 10-minute limit applied to the download of a whole archive, too short for the 1 GB of Ubuntu below about 14 Mbit/s. It now applies to each part of 16 MB.
- `go install` failed with Go 1.27 (`undefined: http2.TrailerPrefix` in gRPC, through `golang.org/x/net` 0.54.0). CI now compiles the agent with the minimum Go version and with the latest one.

### Changed

- **Scripts:** `affected` returns `3` in many cases where it returned `0`. Treat `3` as "to check", not as an error of the tool.
- **JSON:** a check can have the status `partial`, and the field `not_read`. `diff --format json` has the list `unverified`.
- Lockfiles and exposed files are searched 64 levels deep, instead of 8 and 10.
- **Services:** root without `HOME` now looks for the database in `/var/cache/attackscout-agent`. Run `db update` once in the same service, or name the directory with `--db`.
- The text and Markdown reports count the checks that are complete, partial and not done, under the count of the findings.
- Building from source needs Go 1.26.12.
- `affected --online` also sends to osv.dev the identifier of the CVE, to read its record.
- `db update` takes about 50 seconds instead of 1 min 53 in a new Ubuntu 24.04 container, and 19 seconds instead of 41 on Debian 12 (measured on 30 December 2026 on one fast line; a line slower than about 100 Mbit/s gains less). The archives larger than 32 MB are downloaded through four connections to the same server, then checked against their checksum, and an archive is indexed while the next one is downloaded. The data and the results are the same.

### Added

- A [security policy](SECURITY.md), and a form to report a wrong result.
- README: the test coverage, which the CI compares with the measure, and links to what was verified and to this changelog.
- `affected --json`: the field `read_errors`.
- `affected --json`: the fields `reasons` (why the answer is unknown, with `url` and `command`) and `sources` (the records that allow "not affected").
- `affected --json`: the field `hint`, when the answer is `unknown` because the databases cannot be downloaded.
- README: an example with CVE-2026-136270 (glibc).

## [0.3.2] - 2026-12-30

**Who is concerned:** everyone who scanned the system packages of a server with 0.2.0 to 0.3.1. On **Ubuntu**, the report said "no known CVE" for every package, whatever its state: that was false. `affected CVE-...` also answered "not affected" for Ubuntu packages. On **Rocky Linux**, about half of the packages to update were missed, and some were reported by mistake; on **Red Hat**, about a quarter of the packages reported were up to date. On Debian, Alpine and AlmaLinux the CVEs were found, but often without the version that fixes them, and those exploited in the wild (CISA KEV) were not flagged. Upgrade, run `attackscout-agent db update`, then scan again. The CVEs of lockfiles (npm, Composer, PyPI, NuGet, Go, RubyGems, Maven) were not concerned.

### Fixed

- Ubuntu: no CVE was ever found on an LTS release. OSV names it `Ubuntu:24.04:LTS`, the inventory `Ubuntu:24.04`, and the two were compared as different systems. In addition, about 84% of the Ubuntu records were silently dropped because of a field that the reader did not know (`source`, in the severities).
- A record with an unknown field is now read. A record that still cannot be read is counted and the report says so.
- Debian and Ubuntu: the version of the source package is compared, as the security trackers do, instead of the version of the binary package (`bsdutils 1:2.39` is built from `util-linux 2.39`: its CVEs were missed). The fixed version is now given for every package. A CVE and the advisories that mention it are counted once.
- Rocky Linux: releases 8, 9 and 10 were mixed, and the advisories that name only the source package (`bzip2` for `bzip2-libs`) were ignored. On a Rocky Linux 9 test server, 131 of the 276 packages now reported were missed, and 20 were reported by mistake.
- Red Hat: the advisories of other products and support streams were mixed with the ones of the system. On a Red Hat 9 test system, 26 of the 100 packages reported were up to date.
- Red Hat, Rocky Linux and AlmaLinux: a package is no longer compared with the builds of another module stream (`nodejs:18` with `nodejs:20`).
- CISA KEV and EPSS: they were never matched with the packages of a distribution, whose records are named `UBUNTU-CVE-...`, `DEBIAN-CVE-...` or `RLSA-...`. A CVE exploited in the wild is now critical there too.
- `--online`: same corrections for the packages of a distribution, and one unreadable record no longer makes the whole lookup fail.
- `db update` always ended with an error (exit code 1), because it asked endoflife.date for IIS and PrestaShop, which are not there: `attackscout-agent db update && attackscout-agent scan` never started the scan. Their end of life still comes from the table of the binary.
- `diff`: the flag of the CVEs exploited in the wild was not read from the reports.

### Added

- The tool says what it could not check, in every format (`cve_gaps` in JSON, tool notifications in SARIF): database absent, unreadable, more than 7 days old or partly unreadable; distribution not covered; release without data or no longer followed; packages of third-party repositories (Docker, PostgreSQL, NodeSource, PPAs...); package database that cannot be read; module streams. In these cases it never says "no known CVE" and the check is never `pass`; `affected` exits with `3`, unless only packages from another source are concerned.
- `cve_status` can be `partial` (looked up, with incomplete data). New JSON fields: `release`, `cve_without_update`, `old_kernel`, and on vulnerabilities `fixed_ubuntu_pro` and `vendor_severity`.

### Changed

- System packages: one entry per source package to update, with the number of CVEs that the update fixes. The CVEs that the distribution has not fixed yet are summed up in one line, and so are the ones fixed for Ubuntu Pro subscribers only; all of them are in the JSON report. They no longer count for `--fail-on`, except when they are exploited in the wild.
- `db update` prepares an index next to each archive. On an Ubuntu 24.04 server with 1,065 packages, a scan takes about 1 second instead of 5 minutes, with about 120 MB of memory instead of 2.8 GB. The index of Ubuntu takes about 25 seconds with two cores; the first scan makes it when `db update` was not run again after the upgrade.
- A CVE that Debian calls "unimportant" or Ubuntu "negligible" is `low`, whatever its CVSS score.
- The GitHub Action, the GitLab and Azure DevOps templates and the default command of the Docker image no longer scan the packages of the CI machine or of the image, and no longer download the database of its distribution. Add `--sysroot /` to the arguments, and the distribution to `ecosystems`, to do it anyway.
- SUSE Linux Enterprise and openSUSE are no longer announced as covered: their results were not verified. Their packages are listed, and the report says that their CVEs are not checked.
- README: PyPI and Docker Hub badges, `pip install attackscout` in the install table (the package is published since 0.3.1).
- winget: manifests for 0.3.1 in `packaging/winget` (hashes from the release `checksums.txt`), ready for a pull request to `microsoft/winget-pkgs`; the French README no longer announces winget as available.

## [0.3.1] - 2026-12-10

### Added

- PyPI package `attackscout` (`pip install attackscout`, `pipx install attackscout`, `uv tool install attackscout`): one wheel per platform (manylinux and musllinux, macOS, Windows; amd64 and arm64) with the Go binary inside; the commands `attackscout` and `attackscout-agent` start it. Built by `scripts/build_wheels.py` (sources in `packaging/pypi`).
- `.github/workflows/pypi.yml`: builds and tests the wheels at every `v*` tag and publishes them by PyPI trusted publishing (OIDC, no token). It publishes once the PyPI project exists and trusts this workflow.
- Docker Hub image `attackscout/agent`, published with the GHCR image at every `v*` tag by the new `.github/workflows/docker.yml` (linux/amd64 and linux/arm64, tags `X.Y.Z`, `X.Y`, `latest`). The Docker Hub step is skipped, without failure, when the `DOCKERHUB_TOKEN` secret is absent. The image is tested (`version`, then a scan) before it is pushed.
- README: a Docker section with examples.

### Changed

- `Dockerfile` is now multi-stage and builds the binary from the sources (it no longer needs a prebuilt binary); `.dockerignore` added. The image gets a home directory for the `scanner` user, so a mounted `/home/scanner/.cache` volume is writable.
- The GHCR image is no longer built by goreleaser (`dockers_v2` removed): `docker.yml` publishes it, so the two registries always carry the same image.

## [0.3.0] - 2026-12-10

### Added

- `scan --format markdown` (or `md`): a report ready to paste into a pull request, an issue or a CI job summary: the count per severity, the vulnerabilities exploited in the wild, a table of the findings (severity, finding with its advisory link, where, fix; at most 50 rows), the link to the free external audit (hidden by `--no-audit-link`) and the version of the tool. English or French (`--lang`).
- GitHub Action: the Markdown report goes to the job summary (`summary`, default `true`) and, on a pull request, to one comment updated at each run, never a new one per push (`pr-comment`, default `auto`; needs `pull-requests: write`, and only warns on a read-only token). New inputs `summary`, `pr-comment`, `github-token`; new output `markdown-file`. The SARIF upload is unchanged.
- `init github|gitlab`: writes a ready-to-use CI file pinned to the running version: `.github/workflows/attackscout-agent.yml` (push, pull request, every Monday; SARIF, job summary, pull request comment, fails on `high`) or `.gitlab-ci.yml`. Never overwrites a file without `--force`; `--stdout` prints it; `--dir` sets the repository root.
- `badge`: prints the code of a README badge that links to the tool (`--format markdown|html|url`); with `--report FILE` it shows the state of a JSON report (`no high finding`, `2 high`, `1 critical`). Static shields.io image computed locally: no network. Coming soon: `--domain`, the grade badge of a domain on attackscout.com.

### Changed

- Every request (`db update`, `--online`, the anonymous summary sent only after a yes) carries `User-Agent: attackscout-agent/<version> (+https://github.com/AttackScout/attackscout-agent)` instead of `attackscout-agent` without a version. Nothing else is added: no identifier, no hidden telemetry. Documented in the README and `docs/offline-and-network.md`.
- The README, `docs/github-actions.md` and the command line reference describe the Markdown report, the pull request comment, `init` and `badge`.

### Fixed

- `action.yml`: the description is quoted, so the metadata is valid YAML (it contains a colon).

## [0.2.6] - 2026-12-04

### Changed

- Anonymous statistics are now opt-in and switched on in this build: the first scan run in an interactive terminal asks once "Share your results anonymously to enrich the AttackScout database (statistics and studies)? [y/N]" and only a yes shares; Enter means no. Without a terminal, in CI (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `TF_BUILD`, `JENKINS_URL`...) or with `--quiet`, nothing is asked and nothing is sent unless you run `share on`, pass `--share on` or set `ATTACKSCOUT_SHARE=1`. Withdraw with `share off`, `--share off`, `ATTACKSCOUT_SHARE=0` or `DO_NOT_TRACK=1`; `DO_NOT_TRACK=1` always wins. The one-time notice of the previous design is removed.
- `share status` says "off (not asked yet)" when no choice is saved; the built-in help, the README and `docs/offline-and-network.md` describe the consent.

## [0.2.5] - 2026-12-03

### Added

- `diff OLD.json NEW.json`: compares two JSON reports of the same server and lists the new, fixed and unchanged findings, the most severe first. `--format text|json|markdown` (Markdown: a table ready for a pull request comment), `--fail-on` on the new findings only, `--unchanged`, `--lang en|fr`. Same matching as `--baseline`: an upgrade that keeps the CVE is not new.

### Changed

- `CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), with one section per version; the CI and the release workflow refuse a release without its section (`scripts/check-changelog.sh`).
- Built-in help: the anonymous statistics are described as they will work once active (on by default, one-time notice, `share off` or `DO_NOT_TRACK=1` to turn them off). Still not active: nothing is sent.

## [0.2.4] - 2026-12-03

### Added

- `--explain`: under each finding, the plain-language level for someone who is not a security specialist: what is wrong, the risk for the business, the first step and who to tell, and a guide on attackscout.com. The JSON report always carries it in `explain`.
- `affected CVE-ID`: tells whether the server is affected by one CVE (or GHSA), with the component, version, where it was found, the fixed version, the CISA KEV flag and the EPSS score. Exit code `1` affected, `0` not affected, `3` cannot tell.
- EPSS: `db update` downloads the FIRST EPSS scores; each CVE shows its probability of exploitation in the next 30 days. CVEs of the same severity are sorted exploited in the wild first, then by EPSS, then by CVSS. `--min-epss P` hides the CVEs below `P` (those exploited in the wild stay).
- `--baseline FILE`: shows only the findings absent from a previous JSON report; `--fail-on` applies to the new findings only.
- Anonymous statistics, **compiled in but not active in this version**: nothing is ever sent. Once switched on (after its privacy notice is published), they are on by default, with a one-time notice and no question; turn them off with `share off`, `--share off`, `ATTACKSCOUT_SHARE=0` or `DO_NOT_TRACK=1`. `share status|on|off`, `--share on|off` and `--share-preview` are already there; what it will send is documented in the README and in `docs/offline-and-network.md`.
- JSON report: `epss_loaded`, `epss_date`, `baseline_hidden`, `epss_filtered`, and `epss`, `epss_percentile` on vulnerabilities (schema updated).
- End of the text report (and of `affected`): after the free external audit, a link to follow the domain with a free AttackScout account (`utm_campaign=monitor`); `--no-audit-link` hides both.
- README: badges, one-line install, terminal capture (`docs/demo.svg`, made by `scripts/demo-svg.py` from real output).

## [0.2.3] - 2026-12-01

### Added

- Every component and finding shows where it was found: `install_path` and `detected_by` (file, command or hint) next to `source`, in the text, JSON and SARIF reports (SARIF: `install_path`, `detection_source`, `detected_by` properties).
- Live progress on stderr (step, project n/N, elapsed time) and a final summary: projects, files, packages, duration. `--verbose` lists every file read; `--quiet` prints nothing but errors. The standard output is unchanged.

### Changed

- The CVE column says to run `attackscout-agent db update` instead of "CVEs not checked".

## [0.2.2] - 2026-12-01

### Added

- Linux packages attached to each release: `.deb` (Debian, Ubuntu), `.rpm` (Red Hat, Rocky Linux, AlmaLinux, Fedora, SUSE), `.apk` (Alpine) and Arch Linux, for amd64 and arm64.
- Install scripts that check the SHA-256 of the download against `checksums.txt`: `install.sh` (Linux, macOS) and `install.ps1` (Windows, no administrator rights).
- pre-commit hook (`.pre-commit-hooks.yaml`).
- JSON Schema of the JSON report (`docs/report.schema.json`); the CI validates the JSON reports against it and the SARIF reports against the SARIF 2.1.0 schema.
- `--help` on every command, and the exit codes and examples in the help text.
- Release workflow: goreleaser runs on each version tag; AUR (`attackscout-agent-bin`) and winget manifests are generated with the release.

### Changed

- `attackscout-agent scan --help` and `db update --help` print the help on the standard output and exit 0 (they exited 2).
- The version comes from the build: `go install ...@v0.2.2` prints `0.2.2` instead of the version written in the source.
- The GitHub Action uploads SARIF with `github/codeql-action/upload-sarif@v4` (v3 is deprecated).
- `go.mod` is tidy, and the CI checks it.

## [0.2.0] - 2026-11-26

### Added

- CVE depth: `poetry.lock`, `Gemfile.lock`, `go.mod` and `go.sum`, `pom.xml` (Maven), and the system packages of dpkg, rpm and apk (Debian, Ubuntu, Alpine, Red Hat, Rocky Linux, AlmaLinux, SUSE), on top of the npm, Yarn, pnpm, Composer, pip and NuGet files.
- nginx, Apache httpd and IIS versions, checked for end of life.
- CISA Known Exploited Vulnerabilities: a CVE exploited in the wild becomes critical, with the date it was added and its ransomware use; the text summary counts them.
- endoflife.date data downloaded by `db update`, used instead of the embedded table when present.
- Advisory link (`osv.dev/vulnerability/<id>`) on every vulnerability.
- `phpinfo-exposed`: PHP files that call `phpinfo()` under any name.
- `perm-wpconfig-group-writable`: `wp-config.php` writable by its group.
- `--format text|json|sarif`, `--output FILE`, `--no-audit-link`, `--sysroot DIR`.
- SARIF 2.1.0 output with `security-severity`, fixed version and KEV flag, for GitHub code scanning, GitLab and Azure DevOps.
- GitHub Action (`action.yml`), GitLab CI template, Azure Pipelines template and Azure DevOps task.
- Packages: Homebrew cask, Scoop manifest, Docker image on ghcr.io, winget manifests.
- Documentation: one page per CI integration, the depth of the CVE scan, installation.

### Changed

- `db update` downloads the OSV archives directly (skipped when the checksum is unchanged), plus the CISA KEV list and the endoflife.date data. Default ecosystems: npm, Packagist, PyPI, NuGet, Go, RubyGems, Maven and the ecosystem of the system.
- The link to the free external audit points to `attackscout.com/en`, appears only at the end of the text report, and is no longer in the JSON report or the usage text.
- `--json` is kept as a shortcut for `--format json`.

## [0.1.0] - 2026-11-25

### Added

- First release: end of life, CVEs (OSV) in lockfiles, sensitive files, permissions, web server headers, `wp-config.php` and certificates. Read only, no network by default.

[Unreleased]: https://github.com/AttackScout/attackscout-agent/compare/v0.3.4...HEAD
[0.3.4]: https://github.com/AttackScout/attackscout-agent/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/AttackScout/attackscout-agent/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/AttackScout/attackscout-agent/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/AttackScout/attackscout-agent/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/AttackScout/attackscout-agent/compare/v0.2.6...v0.3.0
[0.2.6]: https://github.com/AttackScout/attackscout-agent/compare/v0.2.5...v0.2.6
[0.2.5]: https://github.com/AttackScout/attackscout-agent/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/AttackScout/attackscout-agent/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/AttackScout/attackscout-agent/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/AttackScout/attackscout-agent/compare/v0.2.0...v0.2.2
[0.2.0]: https://github.com/AttackScout/attackscout-agent/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/AttackScout/attackscout-agent/releases/tag/v0.1.0
