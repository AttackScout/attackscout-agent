# attackscout-agent command line reference: flags, statuses and exit codes

## Commands

```text
attackscout-agent scan [flags]       scan the server
attackscout-agent affected CVE-ID    tell whether this server is affected by one CVE
attackscout-agent diff OLD NEW       compare two JSON reports: new, fixed and unchanged findings
attackscout-agent db update [flags]  download the OSV, CISA KEV, EPSS and endoflife.date data (network)
attackscout-agent share status|on|off  anonymous statistics, only with your consent
attackscout-agent init github|gitlab  write a ready-to-use CI file (scan on every push)
attackscout-agent badge [flags]      print the code of a README badge
attackscout-agent version            print the version
attackscout-agent help               print the usage
```

## scan flags

| Flag | Meaning |
|---|---|
| `--root DIR` | Web root. Default: from the nginx / Apache configuration, then `/var/www/html`, `/srv/www`, `/usr/share/nginx/html`, `/var/www` (`C:\inetpub\wwwroot` on Windows), then the current directory if it contains `wp-config.php`, `index.php`, `index.html`, `web.config`, `composer.json`, `package.json` or `wp-includes` |
| `--project DIR` | Extra directory with lockfiles or Terraform files (repeatable) |
| `--nginx DIR` | nginx configuration directory. Default: `/etc/nginx`, `/usr/local/etc/nginx`, `/opt/homebrew/etc/nginx` (`C:\nginx\conf`) |
| `--apache DIR` | Apache configuration directory. Default: `/etc/apache2`, `/etc/httpd`, `/usr/local/etc/httpd`, `/opt/homebrew/etc/httpd` (`C:\Apache24\conf`) |
| `--cert FILE` | PEM certificate to check (repeatable) |
| `--format F` | `text` (default), `json`, `sarif` (SARIF 2.1.0, for GitHub code scanning, GitLab and Azure DevOps) or `markdown` (`md`: the summary and a table of the findings, ready for a pull request, an issue or a CI job summary; at most 50 rows) |
| `--json` | Same as `--format json` |
| `--output FILE` | Write the report to a file instead of the standard output |
| `--fail-on SEV` | Exit 1 when a finding is at least `critical`, `high`, `medium`, `low` or `info`. Default `none` |
| `--no-audit-link` | Hide the closing link to the free external audit (text output only; JSON and SARIF never contain it) |
| `--sysroot DIR` | Where the dpkg, rpm and apk databases and `etc/os-release` are read. Default `/` (none on Windows). `--sysroot ""` skips the system packages (CI runner, container image); with `--root` or `--project`, it also leaves out the PHP, Node.js, .NET, Terraform, nginx and Apache of the machine, unless you name their directories |
| `--repository` | The directory given with `--root` or `--project` (default: the current one) is a checkout of source code, not a site that is served. Its `.git` only counts in a directory made to be served (`public`, `web`, `pub`, `webroot`, `docroot`, `wwwroot`, `dist`, `build`, `www`, `htdocs`, `httpdocs`, `public_html`, `html`), and the report names the ones that it accepted; the permissions are not checked, because Git does not keep them; the machine is left out as with `--sysroot ""`, unless you give `--sysroot DIR`. Do not use it on a server: a `.git` in the web root is a leak there. When `--root` itself is a known web root (`/var/www`, `/srv/www`, `/usr/share/nginx/html`, `public_html`, `httpdocs`, `htdocs`...), the option does not clear it |
| `--lang LANG` | `en` (default) or `fr` |
| `--online` | Query api.osv.dev (sends package names, versions and ecosystems only; `affected` also sends the CVE identifier) |
| `--db DIR` | Database directory (OSV archives, CISA KEV, EPSS, endoflife.date). Default: user cache directory + `attackscout-agent`. For root without `HOME` (a systemd service) or with the `HOME` of another account: `/var/cache/attackscout-agent` (`/Library/Caches/attackscout-agent` on macOS). It is never in `/tmp`; without `HOME`, another account must name one. Root refuses a database that another account can change |
| `--explain` | Under each finding of the text report: what is wrong in plain words, the risk for the business, the first step and who to tell, and a guide on attackscout.com. The JSON report always has it in `explain` |
| `--baseline FILE` | Show only the findings absent from `FILE`, a JSON report written earlier by `scan --format json`. A finding is the same when its identifier, path, component name and CVE are the same (an upgrade that keeps the CVE is not new). The report names each finding that is hidden. The reference is used only with the same full `--root`, or with the same relative one from the directory of `FILE`; otherwise nothing is hidden and the report says why. It belongs to one machine: do not copy it to another. See [leave out an example file](ci-integration.md#leave-out-an-example-file). `--fail-on` applies to the findings left |
| `--min-epss P` | Hide the CVE findings whose EPSS score is below `P` (0 to 1). CVEs listed by CISA as exploited, and CVEs without an EPSS score, are always shown. Ignored, with a warning, when the EPSS file is not downloaded |
| `--share on\|off` | Anonymous sharing for this run only; see [network](offline-and-network.md#anonymous-statistics-only-with-your-consent) |
| `--share-preview` | Print on stderr the anonymous summary that would be shared, and send nothing |
| `--quiet` | Print nothing on stderr except errors (progress and summary hidden) |
| `--verbose` | Also print every file read on stderr |

## db update flags

| Flag | Meaning |
|---|---|
| `--db DIR` | Database directory |
| `--ecosystems LIST` | Comma-separated OSV ecosystems. Default `npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven` plus the ecosystem of the system read in `/etc/os-release` (Debian, Ubuntu, Alpine, Red Hat, Rocky Linux, AlmaLinux, SUSE) |

`db update` also downloads the CISA KEV list, the FIRST EPSS scores (all CVEs, about 2 MB compressed) and the endoflife.date data of each product; each source is reported on its own line. Before the download, it writes on stderr the room that the data takes (1.4 GB on Ubuntu, 450 MB on Debian, 360 MB on Alpine, AlmaLinux and Rocky Linux).

## affected

```text
attackscout-agent affected CVE-2024-4577 [--root DIR] [--project DIR] [--db DIR] [--online] [--json] [--lang fr]
```

Runs the same inventory as `scan`, then looks for the CVE (or GHSA, or another OSV identifier) in the vulnerabilities of every component, by identifier and aliases. It prints the components affected, their version, where they were found, the fixed version, the CISA KEV flag and the EPSS score. Exit code `1` when affected, `0` when not, `3` when it cannot tell.

Finding nothing is not an answer. "Not affected" needs a source, which the answer names (`sources` in JSON):

| Source | What allows "not affected" |
|---|---|
| Debian, Ubuntu | The record of the CVE exists. It does not list this release, or the packages that it lists are not installed, or their installed version has the fix |
| Alpine, Red Hat, AlmaLinux, Rocky Linux | An advisory for this release names the CVE, and the packages that it lists are not installed, or their installed version has the fix |
| Projects (npm, Composer, PyPI, NuGet, Go, RubyGems, Maven), when no system packages are scanned | A record names the CVE, and the packages that it lists are not in the projects, or their version is out of the affected range |

Everything else is "unknown", exit code `3`, with the reasons and where to look (`reasons` in JSON, each with `reason`, `message`, `url` and, for the rpm distributions, `command`):

| `reason` | Meaning |
|---|---|
| `no_record` | The number is not in the data: too recent, not public yet, or without any package of this distribution |
| `not_published` | Alpine, Red Hat, AlmaLinux and Rocky Linux publish a CVE only once it is fixed: nothing on this one |
| `no_kernel_package` | The flaw is in the Linux kernel, and no kernel package is installed: the kernel is the one of the host (container) or of the hosting provider. Ask there, `uname -r` gives its version |
| `other_kernel` | The flaw is in the Linux kernel, and the one that runs is none of the installed packages: kernel of the host, or server not restarted after an update |
| `unknown_kernel` | The flaw is in the Linux kernel, and nothing says which one runs (another `--sysroot` than `/`) |
| `not_comparable` | A package concerned comes from another source, from another module stream, or was installed without a package (WordPress downloaded from wordpress.org, PHP in the official Docker images) |
| `other_name` | The record names a package with a close name (`dhcpcd`), and the distribution says nothing of the one that is installed (`dhcpcd5`) |
| `advisories_only` | `--online` only: osv.dev cannot be asked which advisory of Red Hat, AlmaLinux or Rocky Linux names a CVE. Use the local database |
| `lookup_failed` | The data could not be read |
| `incomplete_list` | The CVE concerns a package of this language, and a file of the projects does not list them all (`packages` names the file): `pom.xml`, `.csproj` or `requirements.txt` without the indirect dependencies, `package.json` (and the like), `node_modules`, `vendor` or a Python environment without a lockfile, `.jar` files, published .NET programs, format not read |
| `no_project` | The CVE concerns a library, and no project of its language was found: name its directory with `--project` or `--root` |
| `no_language_data` | The databases of these languages (`packages`) are missing or more than 7 days old: nothing says whether the CVE concerns a library. `command` completes the database |
| `no_site` | The CVE concerns WordPress, Drupal or Joomla, and no web root was found: use `--root` |

Without `reasons`, something could not be read (`read_errors` in JSON names each file or directory, and `cve_gaps` has the reason `unread_files`), the databases are missing, refused, more than 7 days old or partly unreadable, or the distribution is not covered: see `cve_gaps`, and run `db update` (or use `--online`).

On a server with projects, the system must be ruled out too: a flaw of a library that npm knows can also be in a package of the distribution. To ask about the projects only: `--sysroot ""`.

## Order of the findings

Findings are sorted by severity. Among CVEs of the same severity: exploited in the wild (CISA KEV) first, then by EPSS score, then by CVSS score. A CVE listed by CISA is always `critical`.

## diff

`attackscout-agent diff OLD.json NEW.json` compares two reports written by `scan --format json` on the same server, for example before and after a deployment, or yesterday's nightly scan and today's. A finding is the same in both when its identifier, path, component name and CVE are the same, as for `--baseline`: an upgrade that keeps the same CVE is unchanged, not new. Each list is sorted from the most severe. A finding that is gone, while the new report could not do the check or read everything, is "not verified", never "fixed".

| Flag | Meaning |
|---|---|
| `--format F` | `text` (default), `json` (`counts`, `new`, `fixed`, `unverified`, `unchanged`) or `markdown` (a table of new and fixed findings, ready for a pull request or merge request comment) |
| `--fail-on SEV` | Exit `1` when a **new** finding is at least `critical`, `high`, `medium`, `low` or `info` (default `none`) |
| `--unchanged` | Also list the unchanged findings (text output) |
| `--lang LANG` | `en` (default) or `fr`; titles keep the language of the reports |

Flags may come before, between or after the two files. `diff` reads two files and makes no network request.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success; `affected`: a source says that the server is not affected |
| `1` | A finding reached `--fail-on` (`diff`: a new finding); `affected`: the server is affected; `db update`: a source failed |
| `2` | Usage error: no command, unknown command or flag, unknown format, severity or language, output file not writable, unreadable `--baseline` or `diff` report |
| `3` | `affected` cannot tell: no source rules the CVE out (nothing published by the distribution, kernel of the host, package from another source), a file or a directory that could not be read, CVE databases missing, outdated or partly unreadable, distribution or release not covered. Treat it as "to check", never as "not affected". `scan`: a directory given with `--root` or `--project` does not exist or cannot be read, and no finding reached `--fail-on`: nothing was checked there |

**A partial check is not a green light.** When a directory inside of the site cannot be read (forbidden, too deep, a link to another place), the check is "partial", the report names the place, and the exit code stays the one of the findings: `0` when nothing else was found. Read "Not read, or not completely" before you trust a `0`.

`attackscout-agent help`, `--help` and `scan --help` or `db update --help` print the usage, with these codes and examples, on the standard output and exit `0`.

## Report formats

- `text`: for people, in English or French (`--lang`).
- `json`: described by the JSON Schema [report.schema.json](report.schema.json). New optional fields may come in a minor version; existing fields are not removed or renamed.
- `sarif`: SARIF 2.1.0, valid against the OASIS schema, for GitHub code scanning, GitLab and Azure DevOps.
- `markdown`: for a pull request, an issue or a CI job summary: the count per severity, the vulnerabilities exploited in the wild, a table (severity, finding with its advisory link, where, fix) of at most 50 findings, the link to the free external audit (hidden by `--no-audit-link`) and the version of the tool.

## init

`attackscout-agent init github|gitlab` writes a CI file from a template inside the binary, pinned to the running version: `.github/workflows/attackscout-agent.yml` (push, pull request and every Monday; SARIF, job summary and pull request comment; fails on `high`) or `.gitlab-ci.yml` (includes `ci/gitlab/attackscout-agent.gitlab-ci.yml`). An existing file is never overwritten without `--force`; `--stdout` prints the file instead; `--dir DIR` is the repository root (default: the current directory).

## badge

`attackscout-agent badge` prints the code of a README badge that links to this repository: `--format markdown` (default), `html` or `url`. With `--report FILE` (a `scan --format json` report), the badge shows its state: `1 critical` (red), `2 high` (orange) `no high finding` (green) or `no high finding, partial check` (yellow: the CVEs were not checked, or something could not be read). The image is a static shields.io address computed locally: the command uses no network. Coming soon: `--domain`, the grade badge of a domain on attackscout.com.

The CI checks both formats against their schemas on every change (`scripts/validate-reports.py`).

## Statuses and severities

Check statuses: `pass`, `fail`, `partial`, `not_applicable`, `not_checked`. A check is `fail` when it has at least one finding of severity `low` or above, and `partial` when it has none but could not read everything. In JSON, `not_read` is the number of places that a check could not read, also when it is `fail`, and `read_errors` names them all. The text, Markdown and SARIF reports name the first 20. Severities: `info`, `low`, `medium`, `high`, `critical`.

Check identifiers in the JSON report: `end-of-life`, `vulnerabilities`, `sensitive-files`, `phpinfo`, `permissions`, `wp-config`, `web-server`, `certificates`.

In SARIF, findings of severity `info` are left out; `critical` and `high` are `error`, `medium` is `warning`, `low` is `note`, and each rule carries a `security-severity` (the CVSS score, or 9.5 / 8.0 / 5.5 / 3.0).

See the guides: [end of life](end-of-life-software.md), [CVE](known-vulnerabilities-cve.md), [exposed files](exposed-files-web-root.md), [permissions](file-permissions.md), [headers](web-server-security-headers.md), [wp-config.php](wordpress-wp-config-security.md), [certificates](ssl-certificate-check.md).

---

## Check your site from the outside too

attackscout-agent sees the inside of your server. To see what the Internet sees of your domain, run the free external audit at [attackscout.com/en](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=docs&utm_campaign=docs).

[Documentation index](index.md) | [CI](ci-integration.md) | [Network](offline-and-network.md)
