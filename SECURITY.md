# Security policy

## Report a vulnerability

Write to **attackscout.official@gmail.com** with "security" in the subject. If the [Security tab](https://github.com/AttackScout/attackscout-agent/security) of this repository shows "Report a vulnerability", you can use it too: the report stays private. Please do not open a public issue.

Useful in a report: the version (`attackscout-agent version`), the system, what you did, what happened, and what somebody could do with it. Never send a password, a key or the content of a server.

We aim to answer within 48 hours, and to say within 7 days whether we confirm the problem and what comes next. With your agreement, the changelog names you.

## What counts as a vulnerability here

- **A reassuring answer that is false:** `affected` says "not affected", or a check says `pass`, while the server is exposed or while the tool could not look. It is the worst defect of a tool like this one. When the details are already public, the [wrong result](https://github.com/AttackScout/attackscout-agent/issues/new?template=wrong-result.yml) form is the fastest way.
- A file of the scanned site, or another account of the machine, that makes the tool run something, write somewhere, print a secret, hang, or give another answer.
- A network request that the documentation does not announce.
- A problem in what we publish: archives, packages, container images, install scripts.

## Supported versions

Only the latest release gets fixes. The [changelog](CHANGELOG.md) says, for each defect, which versions gave a wrong answer and what to do.

## Signed releases

From 0.3.4 on, every file of a release and the container image are signed by the identity of this repository on GitHub, without a long-lived key: `gh attestation verify FILE --repo AttackScout/attackscout-agent`. See [verify what you download](docs/install.md#verify-what-you-download). A file whose verification fails is a vulnerability: please report it.

## What the tool does with its rights

It reads files and never changes the ones of the site. Run as root, it sees more and trusts less: it refuses a CVE database that another account can change, never opens a named pipe or a device, and does not follow a dependency file out of the directories that it reads (the ones you give, the sites of the nginx or Apache configuration, and the project above a `public` directory). It still runs a few local programs found in the `PATH` (`php -v`, `node --version`, `nginx -v`...): run it as root only with a `PATH` whose directories belong to root.
