# Install attackscout-agent: script, Homebrew, Scoop, deb, rpm, apk, Docker or Go (winget coming soon)

attackscout-agent is one static binary for Linux, macOS and Windows (amd64 and arm64). Pick the channel of your system.

| Channel | Command |
|---|---|
| Script (Linux, macOS) | `curl -fsSL https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.sh \| sh` |
| Script (Windows) | `irm https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.ps1 \| iex` |
| Homebrew (macOS, Linux) | `brew install --cask attackscout/tap/attackscout-agent` |
| Scoop (Windows) | `scoop bucket add attackscout https://github.com/AttackScout/scoop-bucket` then `scoop install attackscout-agent` |
| Debian, Ubuntu | `sudo apt install ./attackscout-agent_0.3.4_amd64.deb` |
| Red Hat, Rocky, AlmaLinux, Fedora, SUSE | `sudo dnf install ./attackscout-agent-0.3.4-1.x86_64.rpm` (or `zypper install`) |
| Alpine | `apk add --allow-untrusted ./attackscout-agent_0.3.4_x86_64.apk` |
| Arch Linux | `sudo pacman -U ./attackscout-agent-0.3.4-1-x86_64.pkg.tar.zst` |
| Docker | `docker run --rm -v "$PWD:/src:ro" attackscout/agent` (Docker Hub), or `ghcr.io/attackscout/attackscout-agent:0.3.4` (GHCR) |
| PyPI (pip, pipx, uv) | `pipx install attackscout` |
| Go 1.26.12+ | `go install github.com/attackscout/attackscout-agent@latest` |
| winget (Windows) | Coming soon: the package is not yet accepted in `microsoft/winget-pkgs`. Use the script or Scoop meanwhile. |
| Binary | archives and `checksums.txt` on the [GitHub releases](https://github.com/AttackScout/attackscout-agent/releases) |

The `.deb`, `.rpm`, `.apk` and Arch packages are attached to each release, for amd64 and arm64 (`arm64`, `aarch64`). Check the install with `attackscout-agent version`.

## Install scripts

`install.sh` (Linux, macOS) and `install.ps1` (Windows) download the archive of your system and `checksums.txt` from the GitHub release, stop when the SHA-256 does not match, and install one binary. They send nothing else.

| Variable | Default | Effect |
|---|---|---|
| `ATTACKSCOUT_VERSION` | `latest` | Version to install, for example `0.3.4` |
| `ATTACKSCOUT_INSTALL_DIR` | `/usr/local/bin` when writable (or with `sudo` without password), else `~/.local/bin`; on Windows `%LOCALAPPDATA%\Programs\attackscout-agent` | Target directory |
| `ATTACKSCOUT_NO_MODIFY_PATH` | unset | Windows: `1` leaves the user `PATH` unchanged |

To read the script before running it:

```sh
curl -fsSLO https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.sh
less install.sh
ATTACKSCOUT_VERSION=0.3.4 sh install.sh
```

## Docker

The image is published on Docker Hub (`attackscout/agent`) and GHCR (`ghcr.io/attackscout/attackscout-agent`); the commands below work with both names. It runs as an unprivileged user and scans `/src` by default. Mount the directory read-only, and a volume for the databases:

```sh
docker run --rm -v attackscout-db:/home/scanner/.cache -v "$PWD:/src:ro" \
  ghcr.io/attackscout/attackscout-agent:0.3.4 db update --db /home/scanner/.cache/attackscout-agent
docker run --rm -v attackscout-db:/home/scanner/.cache -v "$PWD:/src:ro" \
  ghcr.io/attackscout/attackscout-agent:0.3.4 scan --root /src --project /src --db /home/scanner/.cache/attackscout-agent
```

To read the system packages of the host, mount its root read-only and pass `--sysroot /host`; to leave out the packages of the image itself, pass `--sysroot ""` (the default command does).

## pre-commit

```yaml
repos:
  - repo: https://github.com/AttackScout/attackscout-agent
    rev: v0.3.4
    hooks:
      - id: attackscout-agent
```

The hook builds the tool with Go and fails the commit on a `high` or `critical` finding. Run `attackscout-agent db update` once so that the CVEs are checked too.

## Manual install and verification

```sh
curl -LO https://github.com/AttackScout/attackscout-agent/releases/download/v0.3.4/attackscout-agent_0.3.4_linux_amd64.tar.gz
curl -LO https://github.com/AttackScout/attackscout-agent/releases/download/v0.3.4/checksums.txt
sha256sum --check --ignore-missing checksums.txt          # Linux
shasum -a 256 --check --ignore-missing checksums.txt      # macOS
tar -xzf attackscout-agent_0.3.4_linux_amd64.tar.gz
sudo install attackscout-agent /usr/local/bin/
```

`checksums.txt` proves that the file arrived whole. It does not prove who made it: see below.

### Verify what you download

From 0.3.4 on, the workflow of this repository signs every file of a release, and the container image, with the identity that GitHub gives it for a few minutes ([artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations), Sigstore). There is no key to trust or to steal: the signature says which repository, which workflow and which tag built the file.

```sh
# an archive, a .deb, a .rpm or an .apk; needs the GitHub CLI
gh attestation verify attackscout-agent_0.3.4_linux_amd64.tar.gz \
  --repo AttackScout/attackscout-agent \
  --signer-workflow AttackScout/attackscout-agent/.github/workflows/release.yml

# the container image (sign in to ghcr.io first: docker login ghcr.io)
gh attestation verify oci://ghcr.io/attackscout/attackscout-agent:0.3.4 --repo AttackScout/attackscout-agent
```

The answer is the exit code: `0` when the file comes from this repository, `1` otherwise. Without access to the API of GitHub, download `attackscout-agent_0.3.4.sigstore.json` from the release and add `--bundle attackscout-agent_0.3.4.sigstore.json`. The versions before 0.3.4 are not signed.

On Windows: `Get-FileHash -Algorithm SHA256 attackscout-agent_0.3.4_windows_amd64.zip` and compare with `checksums.txt`.

On macOS, a binary downloaded with a browser is blocked by Gatekeeper; the script, Homebrew and `curl` are not affected. Otherwise run `xattr -d com.apple.quarantine attackscout-agent`.

## For maintainers

1. A `v*` tag builds the release: `.github/workflows/release.yml` runs goreleaser (archives, checksums, `.deb`, `.rpm`, `.apk` and Arch packages), makes a **draft**, then signs every file. The image and the wheels are built and tested. Nothing leaves.
2. Check the draft: `sh scripts/check-release.sh vX.Y.Z --draft`. It refuses a file that is missing, changed or not signed.
3. Publish the draft. This starts `docker.yml`, `pypi.yml` and `channels.yml` (cask in `AttackScout/homebrew-tap`, manifest in `AttackScout/scoop-bucket`); each one checks the release and its signatures again before it sends anything.

After a failure, "Re-run failed jobs": what is already published is recognized and left as it is. The files for the AUR and winget are only written to `dist/`.

The winget manifests of 0.2.0 are in `packaging/winget`, with their SHA-256 values (`pwsh packaging/winget/fill-checksums.ps1 -Version 0.2.0 -Checksums checksums.txt`).

---

## Check your site from the outside too

To see what the Internet sees of your domain, run the free external audit at [attackscout.com/en](https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=docs&utm_campaign=install).

[Documentation index](index.md) | [Command line](command-line-reference.md) | [GitHub Actions](github-actions.md)
