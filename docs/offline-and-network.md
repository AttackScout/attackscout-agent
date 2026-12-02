# What attackscout-agent sends over the network, and how to run it offline

**By default, nothing.** No HTTP call, no telemetry, no update check. The scan reads local files, runs a few local commands if they exist (`php -v`, `node --version`, `dotnet --list-runtimes`, `nginx -v`, `apache2 -v`, `httpd -v`, `terraform version`, `tofu version`, and on Windows `reg query` for the IIS version), and writes nothing.

## The commands that use the network

| Command | Contacts | Sends |
|---|---|---|
| `attackscout-agent db update` | `osv-vulnerabilities.storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com`, `endoflife.date` | Nothing about your server: it downloads the public OSV archives (`all.zip`) of each ecosystem, the CISA Known Exploited Vulnerabilities list, the FIRST EPSS scores and the endoflife.date data of each product into the user cache directory. An OSV archive whose checksum has not changed is not downloaded again |
| `attackscout-agent scan --online` | `api.osv.dev` | The name, version and ecosystem of each package, then the identifiers of matching vulnerabilities. No path, file name, host name or domain name. Local npm packages (`file:` links) are not sent |

## Anonymous sharing (off by default)

**Not active in 0.2.4.** In this version the feature is compiled in but unavailable: no question is asked and nothing is sent, whatever the flags, variables or saved choice. It will be switched on in a later release, after the privacy notice that describes it is published on attackscout.com. Until then, this section documents what it will do.

How the decision is taken, from the strongest rule to the weakest:

1. `DO_NOT_TRACK=1` or `ATTACKSCOUT_SHARE=0`: never.
2. `--share on` or `--share off`: for this run.
3. `ATTACKSCOUT_SHARE=1`: yes.
4. The saved choice (`attackscout-agent share on|off`, or the answer to the question).
5. Otherwise, at the first interactive run only (standard input and error are terminals, no CI variable), one question: *Share your results anonymously to enrich the AttackScout database (statistics and studies)? [y/N]*. No answer is **no**. In CI, cron or a pipe: **no**, without asking.

What one summary contains (schema 1, one `POST` to `https://attackscout.com/api/v1/agent/partage` per `scan` or `affected`, 5 second timeout, never retried, never changes the exit code):

| Field | Example | Note |
|---|---|---|
| `agent_version`, `os`, `arch` | `0.2.4`, `linux`, `amd64` | |
| `command`, `duration_ms`, `cve_mode` | `scan`, `5300`, `offline` | |
| `date` | `2026-12-02` | the day only |
| `month_id` | `a1b2c3d4e5f6a7b8` | random, renewed each calendar month, to count distinct installs per month |
| `technologies` | `{"kind":"runtime","name":"php","version":"8.1.2"}` | runtimes, web servers, CMS, frameworks, Terraform; dependencies and system packages **only when they have a public advisory**, so that a private package name never leaves the machine |
| `findings` | `{"id":"CVE-2024-4577","severity":"critical","kev":true}` | identifier and severity only, no message, no path |
| `counts` | `{"critical":1,"high":0,...}` | |

Never sent: host name, paths, file names, domain, IP address, file contents, user names, private package names, any identifier lasting more than a month. On the server side, the address is used only to limit the rate and is not written to the database or the access logs; only daily totals are kept (launches per version and system, technologies, CVEs, distinct monthly identifiers deleted after 40 days).

`attackscout-agent scan --share-preview` prints the exact summary and sends nothing. `attackscout-agent share status` shows the choice; `share off` turns it off for good.

## Offline workflow

1. On a machine with network access: `attackscout-agent db update --db ./osv --ecosystems npm,Packagist,Debian`
2. Copy the `osv` directory to the server.
3. On the server: `attackscout-agent scan --db ./osv --root /var/www/site`

Pick ecosystems with `--ecosystems npm,Packagist`. Without a database and without `--online`, the report says "CVEs not checked".

## How the guarantee is enforced

- `nonetwork_test.go` parses every source file: only `internal/vulns` and `internal/share` may import a networking package; the network functions of `internal/vulns` are called only by the `--online` matcher and `db update`, and `share.Send` only by `sendShare`, after a yes. The same test fails if the sharing feature is made available without a deliberate change.
- `TestDefaultScanUsesNoNetwork` replaces `http.DefaultTransport` with a guard that counts requests, runs a full default scan with a local database, and fails on any request.
- On the default path, osv-scalibr receives an HTTP client that refuses every request.

You can read the tests in the repository and check this yourself. See also [known vulnerabilities](known-vulnerabilities-cve.md).

---

## Check your site from the outside too

attackscout-agent sees the inside of your server. To see what the Internet sees of your domain, run the free external audit at [attackscout.com/en](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=docs&utm_campaign=docs).

[Documentation index](index.md) | [Known vulnerabilities](known-vulnerabilities-cve.md) | [CI](ci-integration.md) | [Command line](command-line-reference.md)
