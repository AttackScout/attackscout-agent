# Canaux d'installation d'attackscout-agent : état, preuves, priorités

État vérifié le 30/11/2026 sur la branche `release/v0.2.2` (base `origin/main` 67a4656), à partir du dépôt, de `.goreleaser.yaml`, des workflows et des pages publiques lues sans compte. Dernière version publiée : v0.2.0 (26/11/2026).

Légende : **marche** (vérifié de bout en bout ou fichiers publics identiques aux sommes de la version), **cassé** (annoncé mais inutilisable), **absent** (n'existe pas publiquement), **prêt** (préparé et testé en local, non publié).

## Tableau des canaux

| # | Canal | État public | Preuve | Prêt en local (0.2.2) | Effort restant | Ce qui demande un mainteneur |
|---|---|---|---|---|---|---|
| 1 | GitHub Releases (Windows, macOS, Linux, amd64 et arm64, sommes) | **marche** | v0.2.0 : 6 archives + `checksums.txt`. Sommes recalculées identiques. Binaires Linux amd64 et arm64 lancés dans Alpine (`version` puis `scan`, code 0), Windows amd64 lancé en local. macOS non exécuté (pas de Mac). | Paquets `.deb`, `.rpm`, `.apk`, Arch ajoutés à chaque version | 0 | Pousser le tag `v0.2.2` et publier le brouillon |
| 2 | Homebrew (tap 0.2.0) | **marche** | `AttackScout/homebrew-tap/Casks/attackscout-agent.rb` en 0.2.0, les 4 sha256 sont ceux de `checksums.txt`. Non exécuté (pas de Mac) ; le cask sous Linux n'a pas été essayé. | Mis à jour par la release | 0 | Aucun (jeton `HOMEBREW_TAP_GITHUB_TOKEN` en secret du dépôt) |
| 3 | Scoop | **marche** | `AttackScout/scoop-bucket/attackscout-agent.json` en 0.2.0, les 2 hash sont ceux de `checksums.txt`. Scoop non installé ici. | Mis à jour par la release | 0 | Aucun (jeton `SCOOP_BUCKET_GITHUB_TOKEN` en secret) |
| 4 | winget | **absent** (README : « Coming soon ») | Aucun dossier `manifests/a/AttackScout` ni PR dans `microsoft/winget-pkgs`. | Manifestes 0.2.0 complétés avec les vrais SHA-256 et valides contre les schémas officiels 1.9.0 ; section `winget` de goreleaser qui produira les manifestes 0.2.2 et pourra ouvrir la PR en brouillon | 15 min | Créer le fork `AttackScout/winget-pkgs`, un jeton `WINGET_GITHUB_TOKEN`, accepter le CLA Microsoft sur la PR, puis la sortir du brouillon |
| 5 | `go install` | **marche** | `go install github.com/attackscout/attackscout-agent@latest` installe v0.2.0 (proxy.golang.org : v0.1.0, v0.2.0). Demande Go ≥ 1.26.3 (téléchargé automatiquement par la chaîne Go). | La version affichée vient désormais du module (`@v0.2.2` affiche 0.2.2) | 0 | Aucun |
| 6 | Docker / GHCR | **cassé** | Annoncé dans le README et `docs/install.md`, mais `docker manifest inspect ghcr.io/attackscout/attackscout-agent:0.2.0` (anonyme) répond « manifest unknown » pour `0.2.0`, `latest`, `v0.2.0` ; le jeton anonyme est refusé (DENIED) ; la page du paquet répond 404. L'image est privée ou n'a jamais été poussée. | Images amd64 et arm64 construites par goreleaser et lancées (`version`, `scan` sur `testdata/wordpress`, code 0) ; le workflow de release pousse sur GHCR avec `GITHUB_TOKEN` | 5 min | Ouvrir les paquets de l'organisation AttackScout ; s'il existe, le passer en public ; sinon la release 0.2.2 le crée, puis le passer en public |
| 7 | GitHub Action | **marche**, hors Marketplace | `action.yml` à la racine, `uses: AttackScout/attackscout-agent@v0.2.0` pointe sur un tag existant. Page Marketplace : 404. Pas exécutée dans une vraie CI depuis ici. | `upload-sarif` passé de v3 (déprécié) à v4 | 5 min | Cocher « Publish this Action to the GitHub Marketplace » sur la version, accepter l'accord développeur Marketplace (2FA obligatoire) |
| 8 | Paquets Linux `.deb`, `.rpm`, `.apk`, Arch | **absent** | Aucun paquet dans la v0.2.0. | **prêt** : `nfpms` dans goreleaser ; installés et lancés dans Debian 12 (`dpkg -i`), Rocky Linux 9 (`rpm -i`), Alpine 3.20 (`apk add`), Arch Linux (`pacman -U`) | 0 | Rien de plus que la release |
| 9 | Script `curl \| sh` et `irm \| iex` | **absent** | Pas de script dans le dépôt. | **prêt** : `install.sh` (sha256 vérifié, curl ou wget, sudo sans mot de passe sinon `~/.local/bin`) testé dans Alpine, Debian 12, Ubuntu 24.04 ; `install.ps1` testé sous Windows 11 ; version inconnue : message clair et code 1 ; shellcheck propre | 0 | Rien de plus que le push sur main |
| 10 | pre-commit | **absent** | Pas de `.pre-commit-hooks.yaml`. | **prêt** : crochet `attackscout-agent` (`language: golang`) ; essai `pre-commit try-repo` arrêté après 40 min de construction Go sur ce poste Windows, à refaire en CI Linux | 0 | Rien de plus que le tag |
| 11 | AUR (Arch) | **absent** | API AUR : aucun paquet `attackscout-agent` ni `-bin`. | **prêt** : section `aurs` ; `PKGBUILD` et `.SRCINFO` générés dans `dist/aur` | 10 min | Compte AUR + clé SSH, secret `AUR_KEY` |
| 12 | npm / npx | **absent** | `registry.npmjs.org/attackscout-agent` : 404 (nom libre). | Non préparé | 1 j | Compte ou organisation npm, jeton de publication |
| 13 | Chocolatey | **absent** | Aucun paquet `attackscout-agent`. | Non préparé (goreleaser sait le faire) | 0,5 j + modération de plusieurs jours | Compte Chocolatey, clé d'API |
| 14 | pipx / PyPI | **absent** | `pypi.org/pypi/attackscout-agent` : 404 (nom libre). | Non préparé (roue par plateforme embarquant le binaire) | 1 j | Compte PyPI (publication de confiance depuis GitHub) |
| 15 | Nix | **absent** | Rien dans nixpkgs. | Non préparé | 0,5 j + revue nixpkgs de plusieurs semaines | PR sur `NixOS/nixpkgs` |
| 16 | snap | **absent** | API Snap Store : « No snap named attackscout-agent ». | Non préparé | 1 j + demande de confinement `classic` (l'outil lit `/etc` et `/var/www`) | Compte Snapcraft, demande de confinement |
| 17 | Dépôt apt ou rpm hébergé (`apt install attackscout-agent` sans fichier) | **absent** | — | Les paquets existent (ligne 8), pas le dépôt | 0,5 j | Hébergeur gratuit pour l'open source (Cloudsmith, packagecloud) ou dépôt signé sur GitHub Pages, clé GPG |

## Ordre de priorité (installations attendues pour l'effort)

Les volumes sont des estimations **incertaines** : aucun compteur d'installations n'existe aujourd'hui, sauf les téléchargements des versions GitHub.

| Priorité | Action | Gain estimé | Effort | Qui |
|---|---|---|---|---|
| P0 | Rendre l'image GHCR publique (canal annoncé mais cassé) | Supprime un échec pour chaque utilisateur Docker, GitLab CI et Azure (les modèles CI utilisent l'image) ; 20 à 100 tirages par mois | 5 min | Mainteneur |
| P0 | Publier 0.2.2 (tag, release, brouillon publié) : paquets Linux, scripts, aide corrigée | Le script et les `.deb`/`.rpm` sont la voie la plus courante pour un outil qui s'installe sur un serveur ; 50 à 200 installations par mois | 10 min | Mainteneur (tag et publication) |
| P1 | Soumettre winget (0.2.2 via goreleaser, ou 0.2.0 déjà prêt) | Canal Windows par défaut, 20 à 80 installations par mois | 15 min | Mainteneur (fork, jeton, CLA) |
| P1 | Lister l'action sur la Marketplace GitHub | Visibilité dans la recherche Marketplace, 10 à 50 dépôts par mois | 5 min | Mainteneur |
| P2 | AUR `attackscout-agent-bin` | 5 à 20 installations par mois | 10 min | Mainteneur (compte AUR) |
| P2 | npm (`npx attackscout-agent scan`) | 20 à 100 par mois chez les développeurs JavaScript | 1 j | Préparation, puis mainteneur (compte npm) |
| P2 | Dépôt apt/rpm hébergé | 10 à 50 par mois, mises à jour par `apt upgrade` | 0,5 j | Préparation, puis mainteneur (compte) |
| P3 | Chocolatey, PyPI/pipx, Nix, snap | Moins de 10 par mois chacun au début | 0,5 à 1 j chacun + revues tierces | Préparation, puis mainteneur |

## Qualité vitrine (0.2.2, en local)

- `scan --help`, `db update --help`, `db --help` : aide sur la sortie standard et code 0 (avant : code 2 sur la sortie d'erreur). Codes de sortie et exemples dans l'aide, testés (`TestHelp`, `TestExitCodes`).
- Version : vient du build (`go install @v0.2.2` affiche 0.2.2) ; plus de version écrite à la main dans le code.
- Rapports : schéma JSON du rapport (`docs/report.schema.json`) ; 20 rapports (5 sites, JSON et SARIF, anglais et français) valides contre ce schéma et contre le schéma SARIF 2.1.0 officiel, plus les règles de GitHub code scanning ; le validateur rejette bien un rapport faussé. Contrôle ajouté à la CI.
- CI : `go mod tidy` (le `go.mod` de main n'était pas propre : 9 dépendances indirectes manquaient), golangci-lint, `goreleaser check`, shellcheck et essai réel de `install.sh` et `install.ps1`. Workflow de release sur tag.
- README anglais et français : installation en une ligne en tête ; le README français annonçait encore `winget install`, corrigé.
- Notes de version : `CHANGELOG.md`, section 0.2.2 (date à fixer le jour de la release).

## Hors périmètre, signalé

La description du dépôt public `AttackScout/attackscout-cli` annonce `npx attackscout check example.com`, mais le paquet npm `attackscout` n'existe pas (404). Cet autre outil n'est pas traité ici.
