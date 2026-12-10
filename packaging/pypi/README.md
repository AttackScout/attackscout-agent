# attackscout

Read-only website security check from inside the server: known CVEs (OSV) flagged with the CISA KEV list, end of life software, exposed files (`.git`, `.env`, backups), file permissions, `wp-config.php`, web server headers and SSL certificates. Text, JSON, SARIF and Markdown reports. Nothing is sent by default.

This package installs the [AttackScout agent](https://github.com/AttackScout/attackscout-agent), a static Go binary, for your platform (Linux, macOS, Windows; amd64 and arm64). No Python code runs the scan.

```sh
pip install attackscout          # or: pipx install attackscout, uv tool install attackscout
attackscout version
attackscout scan --root /var/www/html --project /var/www/html --explain
```

Both `attackscout` and `attackscout-agent` start the binary. Documentation, options and exit codes: <https://github.com/AttackScout/attackscout-agent>. To check a domain from the outside too (DMARC, SPF, certificate, headers): <https://attackscout.com/en?utm_source=pypi&utm_medium=package&utm_campaign=pypi>.

MIT license.
