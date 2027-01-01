# What attackscout-agent sends over the network, and how to run it offline

**By default, nothing.** No HTTP call, no telemetry, no update check. The scan reads local files, runs a few local commands if they exist (`php -v`, `node --version`, `dotnet --list-runtimes`, `nginx -v`, `apache2 -v`, `httpd -v`, `terraform version`, `tofu version`, and on Windows `reg query` for the IIS version), and writes nothing.

## The commands that use the network

| Command | Contacts | Sends |
|---|---|---|
| `attackscout-agent db update` | `osv-vulnerabilities.storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com`, `endoflife.date` | Nothing about your server: it downloads the public OSV archives (`all.zip`) of each ecosystem, the CISA Known Exploited Vulnerabilities list, the FIRST EPSS scores and the endoflife.date data of each product into the user cache directory. An OSV archive whose checksum has not changed is not downloaded again; one larger than 32 MB is downloaded through four connections to the same server, then checked against its checksum |
| `attackscout-agent scan --online` | `api.osv.dev` | The name, version and ecosystem of each package, then the identifiers of matching vulnerabilities. No path, file name, host name or domain name. Local npm packages (`file:` links) are not sent, nor a name or a version that is an address or a path. `affected --online` also sends the identifier of the CVE that you ask about |

### In a minimal system or container

The downloads use HTTPS and need the root certificates of the system. Minimal images (`debian:12-slim`, `ubuntu:24.04`...) do not have them: `db update` then fails with "certificate signed by unknown authority", and says what to install for your distribution. On Debian and Ubuntu: `apt-get update && apt-get install -y ca-certificates`. A PEM file named in `SSL_CERT_FILE` works too. The exit codes are the usual ones (`1` for `db update`, `3` for `affected`).

## Anonymous statistics (only with your consent)

**Not in service: 0.3.4 asks nothing and sends nothing**, whatever you answered, saved or set before. What follows describes what a later version will do.

Sharing is off until you agree. How the decision is taken, from the strongest rule to the weakest:

1. `DO_NOT_TRACK=1` or `ATTACKSCOUT_SHARE=0`: never, even with `--share on`.
2. `--share on` or `--share off`: for this run.
3. A saved no (`attackscout-agent share off`, or a no to the question): it holds until `attackscout-agent share on`, even with `ATTACKSCOUT_SHARE=1`.
4. `ATTACKSCOUT_SHARE=1`, or a saved yes. A yes given to 0.2.6 to 0.3.3 no longer counts: their question did not name the operating system, the duration and the random number of the month.
5. Otherwise, in an interactive terminal (standard input and error are a terminal, not CI, not `--quiet`): the question is asked once. It says what is sent, why and how to stop. Only the words that it proposes share (`yes` or `y`, `oui` or `o` in French); Enter or any other answer means no. The answer is saved and not asked again. Closed input (no answer at all) means no and is not saved.
6. Otherwise (no terminal, CI, cron, `--quiet`): **no**, nothing is asked, nothing is saved, nothing is sent.

What one summary contains (schema 1, one `POST` to `https://attackscout.com/api/v1/agent/partage` per `scan` or `affected`, 5 second timeout, never retried, never changes the exit code):

| Field | Example | Note |
|---|---|---|
| `agent_version`, `os`, `arch` | `0.3.0`, `linux`, `amd64` | |
| `command`, `duration_ms`, `cve_mode` | `scan`, `5300`, `offline` | |
| `date` | `2026-12-02` | the day only |
| `month_id` | `a1b2c3d4e5f6a7b8` | random, renewed each calendar month, to count distinct installs per month |
| `technologies` | `{"kind":"runtime","name":"php","version":"8.1.2"}` | runtimes, web servers, CMS, frameworks, Terraform; dependencies and system packages **only when they have a public advisory**, so that a private package name never leaves the machine |
| `findings` | `{"id":"CVE-2024-4577","severity":"critical","kev":true}` | identifier and severity only, no message, no path |
| `counts` | `{"critical":1,"high":0,...}` | |

The report says when a summary was sent, to which address, and how many names and identifiers it held (`anonymous_summary` in JSON); it also says when the server did not take it. The question cites the page that describes the processing: [attackscout.com/privacy#agent](https://attackscout.com/privacy#agent). The release workflow refuses to publish a version that asks the question while this page or this address does not exist (`scripts/check-sharing.sh`).

A name must have the shape of the names of its ecosystem, and a version must be made of numbers and of the usual words (`beta`, `rc`, `deb12u2`...). Anything else, such as the address of a private registry in a `package-lock.json` of npm 6, is left out, whole.

Never sent: host name, paths, file names, domain, IP address, file contents, user names, private package names, any identifier lasting more than a month. On the server side, the address is used only to limit the rate and is not written to the database or the access logs; only daily totals are kept (launches per version and system, technologies, CVEs, distinct monthly identifiers deleted after 40 days).

`attackscout-agent scan --share-preview` prints the exact summary and sends nothing. `attackscout-agent share status` shows the choice; `share off` withdraws your consent for good. In CI nothing is sent unless you set `ATTACKSCOUT_SHARE=1` or pass `--share on`.

## Offline workflow

1. On a machine with network access: `attackscout-agent db update --db ./osv --ecosystems npm,Packagist,Debian`
2. Copy the `osv` directory to the server.
3. On the server: `attackscout-agent scan --db ./osv --root /var/www/site`

Pick ecosystems with `--ecosystems npm,Packagist`. The directory holds the OSV archives and the index that `db update` makes from them. Without a database and without `--online`, the report says "CVEs not checked"; a database more than 7 days old is announced as outdated.

Every request of these commands, and the anonymous summary below, carries the header `User-Agent: attackscout-agent/<version> (+https://github.com/AttackScout/attackscout-agent)`: the name of the tool, its version and where its source is. Nothing else identifies you or your server. `init` and `badge` use no network.

## How the guarantee is enforced

- `nonetwork_test.go` parses every source file: only `internal/vulns` and `internal/share` may import a networking package; the network functions of `internal/vulns` are called only by the `--online` matcher and `db update`, and `share.Send` only by `sendShare`, after a yes. The same test fails if the sharing feature is made available without a deliberate change.
- `TestDefaultScanUsesNoNetwork` replaces `http.DefaultTransport` with a guard that counts requests, runs a full default scan with a local database, and fails on any request.
- On the default path, osv-scalibr receives an HTTP client that refuses every request.

You can read the tests in the repository and check this yourself. See also [known vulnerabilities](known-vulnerabilities-cve.md).

---

## Check your site from the outside too

attackscout-agent sees the inside of your server. To see what the Internet sees of your domain, run the free external audit at [attackscout.com/en](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=docs&utm_campaign=docs).

[Documentation index](index.md) | [Known vulnerabilities](known-vulnerabilities-cve.md) | [CI](ci-integration.md) | [Command line](command-line-reference.md)
