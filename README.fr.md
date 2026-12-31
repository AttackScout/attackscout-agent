# attackscout-agent : vérifier la sécurité d'un site web depuis le serveur (audit de sécurité auto-hébergé en ligne de commande)

Cet outil vérifie un site web depuis l'intérieur de son serveur. Il complète [AttackScout](https://attackscout.com/fr?utm_source=attackscout-agent&utm_medium=readme&utm_campaign=readme&utm_content=top), qui audite ce qu'Internet voit d'un domaine. Cet outil est à part et gratuit ; il ne fait pas partie du service AttackScout.

[![CI](https://github.com/AttackScout/attackscout-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/AttackScout/attackscout-agent/actions/workflows/ci.yml)
[![Couverture des tests : 95 %, vérifiée par la CI](https://img.shields.io/badge/couverture-95%25-brightgreen)](https://github.com/AttackScout/attackscout-agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AttackScout/attackscout-agent)](https://github.com/AttackScout/attackscout-agent/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/attackscout/attackscout-agent.svg)](https://pkg.go.dev/github.com/attackscout/attackscout-agent)
[![Licence : MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

[English](README.md) | [Documentation (en anglais)](docs/index.md) | **[Jusqu'où va la recherche de CVE, et ce qui a été vérifié (en anglais)](docs/cve-scanning-depth.md)** | [Journal des versions](CHANGELOG.md) | [Signaler une faille](SECURITY.md)

[![PyPI](https://img.shields.io/pypi/v/attackscout)](https://pypi.org/project/attackscout/)
[![Docker Hub](https://img.shields.io/docker/v/attackscout/agent?sort=semver&label=docker%20hub)](https://hub.docker.com/r/attackscout/agent)

```sh
curl -fsSL https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.sh | sh
attackscout-agent db update
attackscout-agent scan --explain --lang fr
```

Sans droits d'administrateur, le script installe dans `~/.local/bin` et dit s'il faut ajouter ce dossier à votre `PATH`.

![attackscout-agent scan --explain sur un site WordPress de test](docs/demo.svg)

**attackscout-agent est un outil libre et gratuit d'audit de sécurité en ligne de commande, auto-hébergé.** Lancez-le sur un serveur Linux, macOS ou Windows pour vérifier un site depuis l'intérieur : logiciels en fin de vie, CVE connues dans les fichiers de verrouillage, fichiers exposés dans la racine web, droits des fichiers, en-têtes de sécurité nginx / Apache / IIS, `wp-config.php` et fichiers de certificats TLS.

- **Lecture seule.** Il ne modifie, ne supprime et ne corrige aucun fichier.
- **Rien n'est envoyé par défaut.** Ni télémétrie, ni vérification de mise à jour. Deux options explicites utilisent le réseau (`db update`, `--online`), décrites dans [Réseau : ce qui sort de la machine](#réseau--ce-qui-sort-de-la-machine).
- **Un seul binaire statique**, écrit en Go. Pas d'agent, pas de compte, pas de service à installer.
- **Expliqué pour tous.** `--explain` ajoute sous chaque constat ce qui pèche en mots simples, le risque pour l'activité, la première action et un guide : pour le développeur, et pour le dirigeant devenu responsable de la sécurité du jour au lendemain.
- **Priorisé.** Les CVE exploitées activement (liste KEV de la CISA) d'abord, puis par probabilité d'exploitation [EPSS](https://www.first.org/epss/) et score CVSS. `affected CVE-...` répond en une commande à « ce serveur est-il touché par la CVE du jour ? » ; `--baseline` n'affiche que ce qui est nouveau depuis la dernière analyse, et `diff` compare deux rapports (nouveaux, corrigés, inchangés), avec une sortie Markdown prête pour un commentaire de pull request.

> **Utilisateurs d'Ubuntu avec la 0.3.1 ou une version antérieure :** ces versions annonçaient « aucune CVE connue » pour tous les paquets Ubuntu, ce qui était faux. Passez à la 0.3.4, lancez `attackscout-agent db update` et refaites l'analyse ([journal des versions](CHANGELOG.md)).
>
> **Tout le monde, jusqu'à la 0.3.2 :** `affected` pouvait répondre « non concerné », et `scan` « ok », pour quelque chose que l'outil n'avait pas regardé : un fichier impossible à lire, un WordPress téléchargé sur wordpress.org, un projet Laravel au-dessus de son dossier `public`, des fichiers `.jar`... Depuis la 0.3.3, il le lit, ou dit « inconnu » ou « partiel » et nomme l'endroit. Reposez la question pour les CVE qui comptent pour vous.

> **Tout le monde, jusqu'à la 0.3.3 :** quand un fichier de verrouillage contient l'adresse d'un registre privé à la place d'une version, avec un jeton dedans, cette adresse était écrite dans les rapports, et envoyée avec `--online`. Mettez à jour, refaites vos rapports de référence (`--baseline`, `diff`), et [voyez si cela vous concerne](CHANGELOG.md#034---2026-12-31) (en anglais).

## Sommaire

- [Installation](#installation-sous-linux-macos-et-windows)
- [Démarrage rapide et exemple de sortie](#démarrage-rapide-et-exemple-de-sortie)
- [Ce qu'il contrôle](#ce-quil-contrôle)
- [Options et codes de sortie](#options-et-codes-de-sortie)
- [Utilisation en CI](#utilisation-en-ci)
- [Réseau : ce qui sort de la machine](#réseau--ce-qui-sort-de-la-machine)
- [FAQ](#faq)
- [Badge pour votre README](#badge-pour-votre-readme)
- [Vérifiez aussi votre site depuis l'extérieur](#vérifiez-aussi-votre-site-depuis-lextérieur)
- [Limites](#limites)

## Installation sous Linux, macOS et Windows

Linux et macOS (vérifie le SHA-256 avec `checksums.txt`, installe dans `/usr/local/bin` ou `~/.local/bin`) :

```sh
curl -fsSL https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.sh | sh
```

Windows (PowerShell, sans droits d'administrateur) :

```powershell
irm https://raw.githubusercontent.com/AttackScout/attackscout-agent/main/install.ps1 | iex
```

Paquets :

| Canal | Commande |
|---|---|
| Homebrew (macOS, Linux) | `brew install --cask attackscout/tap/attackscout-agent` |
| Scoop (Windows) | `scoop bucket add attackscout https://github.com/AttackScout/scoop-bucket` puis `scoop install attackscout-agent` |
| Debian, Ubuntu | `sudo apt install ./attackscout-agent_0.3.4_amd64.deb` (joint à la version) |
| Red Hat, Rocky, AlmaLinux, Fedora | `sudo dnf install ./attackscout-agent-0.3.4-1.x86_64.rpm` (joint à la version) |
| Alpine | `apk add --allow-untrusted ./attackscout-agent_0.3.4_x86_64.apk` (joint à la version) |
| Go 1.26.12+ | `go install github.com/attackscout/attackscout-agent@latest` |
| Docker | `docker run --rm -v "$PWD:/src:ro" ghcr.io/attackscout/attackscout-agent:0.3.4` |
| winget (Windows) | Bientôt : le paquet n'est pas encore accepté dans `microsoft/winget-pkgs`. En attendant, utilisez le script ou Scoop. |
| pre-commit | `repo: https://github.com/AttackScout/attackscout-agent`, `rev: v0.3.4`, crochet `attackscout-agent` |

Des archives pour Linux, macOS et Windows (amd64 et arm64) et `checksums.txt` sont jointes à chaque [version GitHub](https://github.com/AttackScout/attackscout-agent/releases). Vérifiez l'installation avec `attackscout-agent version`. Détails, installation manuelle et vérification des sommes (en anglais) : [install](docs/install.md).

**Place sur le disque.** L'analyse ne demande que le binaire. Les données de vulnérabilités téléchargées par `db update` prennent, au 31 décembre 2026 : **1,4 Go sous Ubuntu**, 450 Mo sous Debian, 360 Mo sous Alpine, AlmaLinux et Rocky Linux, 350 Mo pour les langages seuls (`--ecosystems npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven`). `db update` annonce la taille avant de télécharger. Une mise à jour ne télécharge que ce qui a changé, et garde l'ancien fichier jusqu'à ce que le nouveau soit complet : prévoyez 1 Go libre de plus sous Ubuntu.

**Fichiers signés.** À partir de la 0.3.4, chaque fichier d'une version est signé par l'identité de ce dépôt sur GitHub, sans clé qui pourrait être volée. Pour en vérifier un avec l'[outil en ligne de commande de GitHub](https://cli.github.com) :

```sh
gh attestation verify attackscout-agent_0.3.4_linux_amd64.tar.gz --repo AttackScout/attackscout-agent
```

Détails, image Docker et vérification hors ligne (en anglais) : [verify what you download](docs/install.md#verify-what-you-download).

## Démarrage rapide et exemple de sortie

```sh
# analyse avec détection automatique de la racine web et de nginx / Apache
attackscout-agent scan

# chemins explicites, rapport en français, échec du job sur les constats élevés
attackscout-agent scan --root /var/www/site --nginx /etc/nginx --cert /etc/ssl/site.pem --lang fr --fail-on high

# JSON pour les scripts, SARIF pour l'analyse de code
attackscout-agent scan --root /var/www/site --format json --output rapport.json
attackscout-agent scan --root /var/www/site --format sarif --output rapport.sarif

# télécharger les données OSV, KEV de la CISA, EPSS et endoflife.date (réseau), puis analyser hors ligne
attackscout-agent db update
attackscout-agent scan --root /var/www/site --project /srv/app

# chaque constat expliqué en mots simples (risque, première action, guide)
attackscout-agent scan --explain --lang fr

# ce serveur est-il concerné par une CVE ? (code 1 si oui, 0 si une source dit non, 3 si impossible à dire)
attackscout-agent affected CVE-2024-4577 --lang fr

# seulement ce qui est nouveau depuis un rapport de référence, seulement les CVE probablement exploitées
attackscout-agent scan --format json --output reference.json
attackscout-agent scan --baseline reference.json --min-epss 0.1 --fail-on high

# ce qui a changé entre deux rapports : nouveaux, corrigés, inchangés (Markdown pour un commentaire de pull request)
attackscout-agent scan --format json --output maintenant.json
attackscout-agent diff reference.json maintenant.json --format markdown --fail-on high --lang fr

# un rapport prêt à coller dans une pull request, une issue ou un ticket
attackscout-agent scan --format markdown --lang fr --output rapport.md

# l'analyse à chaque push et pull request : écrit .github/workflows/attackscout-agent.yml
attackscout-agent init github

# le code d'un badge pour le README (avec l'état d'un rapport : « no high finding », « 2 critical »)
attackscout-agent badge --report maintenant.json
```

La sortie ci-dessous est réelle : elle vient de l'outil lancé sur le faux site WordPress et la configuration nginx du dossier `testdata/` de ce dépôt, sur une machine Windows (d'où la ligne « non applicable » pour les droits ; sous Linux ils sont contrôlés). Elle est abrégée : la liste des constats est coupée là où c'est indiqué.

```text
AttackScout agent 0.3.4 - analyse locale, en lecture seule
Réseau : rien n'a été envoyé
root: wordpress
nginx: nginx

Contrôles
  [échec         ] Fin de vie - Table de fin de vie embarquée dans le binaire, datée du 2026-11-25
  [non vérifié   ] CVE (OSV) - CVE non vérifiées pour 5 composants que OSV ne suit pas (WordPress, extensions Joomla, ...)
  [échec         ] Fichiers sensibles
  [ok            ] Pages phpinfo
  [non applicable] Droits des fichiers - Non applicable sous Windows : les droits Unix n'y existent pas et les ACL ne sont pas lues
  [échec         ] wp-config.php
  [échec         ] Configuration du serveur web
  [échec         ] Certificats

Constats
  [CRITIQUE] sensitive-env: Fichier d'environnement sensible dans la racine web : .env (contenu non lu)
      wordpress/.env
      correctif : Sortez le fichier .env de la racine web, puis changez tous les secrets qu'il contient
  [CRITIQUE] wpconfig-salt-default: Clés ou sels de wp-config.php vides ou laissés par défaut : AUTH_KEY, SECURE_AUTH_KEY (valeurs non affichées)
      wordpress/wp-config.php
      correctif : Générez de nouvelles clés et de nouveaux sels (wp config shuffle-salts)
  [ÉLEVÉ] php-eol: PHP 7.4 est en fin de vie (branche 7.4, depuis le 2022-11-28)
      configuration hint
      certitude : moyenne
      correctif : Passez PHP sur une branche maintenue : https://www.php.net/supported-versions.php
  [MOYEN] header-hsts-missing: La configuration nginx ne définit pas Strict-Transport-Security
      nginx
      correctif : Envoyez Strict-Transport-Security: max-age=31536000; includeSubDomains en HTTPS (add_header Strict-Transport-Security "..." always;)
  [...]

Bilan : 4 critique, 4 élevé, 5 moyen, 10 faible, 0 info
Contrôles : 6 complets, 0 partiels, 1 non faits
Liste KEV de la CISA absente : lancez « attackscout-agent db update » pour signaler les failles exploitées.

Cette analyse voit l'intérieur du serveur. Pour voir ce qu'Internet en voit, lancez l'audit externe gratuit :
https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=cli&utm_campaign=report
```

Depuis la 0.2.4, un second lien suit : un compte gratuit sur attackscout.com qui suit le domaine depuis l'extérieur et vous alerte quand son exposition change. Ces deux liens n'apparaissent que dans le rapport texte ; `--no-audit-link` les masque.

Avec `--fail-on high`, la même exécution se termine avec le code `1`.

### Ce serveur est-il concerné par la CVE du jour ?

Exemple avec CVE-2026-136270 (glibc, élévation de privilèges, décembre 2026), dans un conteneur d'une image Ubuntu 24.04 de janvier 2026 (`ubuntu:noble-20260113`). La sortie est réelle ; les lignes de `db update` et les deux liens de fin sont retirés :

```text
$ attackscout-agent db update
$ attackscout-agent affected CVE-2026-136270 --lang fr
CVE-2026-136270 : CONCERNÉ (2 composant(s))

  libc-bin 2.39-0ubuntu8.6 (system-package, Ubuntu)
      trouvé dans : /var/lib/dpkg
      correctif : Mettez libc-bin à jour en version 2.39-0ubuntu8.13 ou plus récente
      EPSS : 0.3 % de probabilité d'exploitation sous 30 jours (centile 17)
      avis : https://osv.dev/vulnerability/UBUNTU-CVE-2026-136270

  libc6 2.39-0ubuntu8.6 (system-package, Ubuntu)
      trouvé dans : /var/lib/dpkg
      correctif : Mettez libc6 à jour en version 2.39-0ubuntu8.13 ou plus récente
      EPSS : 0.3 % de probabilité d'exploitation sous 30 jours (centile 17)
      avis : https://osv.dev/vulnerability/UBUNTU-CVE-2026-136270
```

Le code de sortie est `1` ici, `0` quand le serveur n'est pas concerné, `3` quand l'outil ne peut pas le dire.

« Non concerné » demande une source : la fiche de la distribution (ou de npm, PyPI...) le dit, ou la version installée est hors de la plage que donne cette fiche. La réponse nomme cette fiche. Dans tous les autres cas, la réponse est « inconnu », avec la raison et la page à consulter. C'est normal dans ces cas :

- Alpine, Red Hat, AlmaLinux et Rocky Linux ne publient une CVE qu'une fois corrigée : avant, l'outil ne peut pas savoir si vous êtes touché ;
- la faille est dans le noyau Linux et vous posez la question depuis un conteneur : le noyau est celui de la machine hôte, posez-la là-bas ;
- le numéro n'est pas dans les données : trop récent, pas encore public, ou sans rapport avec un paquet de votre distribution ;
- un fichier ou un dossier n'a pas pu être lu : interdit, coupé, trop gros, tube nommé, lien vers un autre endroit, `--project` mal tapé. La réponse le nomme ;
- le logiciel a été installé sans paquet de la distribution : WordPress téléchargé sur wordpress.org, PHP dans les images Docker officielles, autre dépôt ;
- la CVE concerne une bibliothèque, et un fichier du projet ne cite pas tous les paquets (`pom.xml`, `requirements.txt` sans `==`, `package.json` ou `node_modules` sans fichier de verrouillage, fichiers `.jar`), ou aucun projet de ce langage n'a été lu.

« Non concerné » porte sur ce que l'outil a lu : les paquets du système, et les projets trouvés ou indiqués avec `--project`. Un programme copié à la main (dans `/opt`, par exemple) n'est pas vu.

## Ce qu'il contrôle

Chaque constat a un identifiant stable, une sévérité (`info`, `low`, `medium`, `high`, `critical`), un message court et un correctif. Chaque contrôle donne un statut : `pass`, `fail`, `partial`, `not_applicable` ou `not_checked`. Un contrôle qui n'a pas de sens sur un système est `not_applicable` ; un contrôle qui n'a pas pu s'exécuter est `not_checked` ; un contrôle qui n'a rien trouvé, sans avoir tout lu, est `partial`. Aucun n'est affiché comme `pass`, et le rapport nomme chaque endroit qui n'a pas été lu.

| Contrôle | Ce qui est regardé | Guide (en anglais) |
|---|---|---|
| Fin de vie | PHP, Node.js, .NET, nginx, Apache httpd, IIS, WordPress (cœur, extensions, thèmes), Drupal, Joomla, PrestaShop, React, Next.js, d'après les données [endoflife.date](https://endoflife.date) (embarquées, rafraîchies par `db update`) | [End-of-life software](docs/end-of-life-software.md) |
| Vulnérabilités connues | `composer.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Gemfile.lock`, `go.mod` / `go.sum`, `packages.lock.json`, `*.csproj`, `pom.xml`, paquets dpkg / rpm / apk, fournisseurs Terraform, comparés à [OSV](https://osv.dev), avec sévérité CVSS, version corrigée, lien vers l'avis et signalement [KEV de la CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | [Known vulnerabilities (CVE)](docs/known-vulnerabilities-cve.md), [depth](docs/cve-scanning-depth.md) |
| Fichiers sensibles | `.env`, `.git/`, dumps SQL et archives, `phpinfo.php`, journaux, clés privées, `.htpasswd`, `terraform.tfstate`... Les noms seulement : le contenu n'est jamais lu | [Exposed files in the web root](docs/exposed-files-web-root.md) |
| Pages phpinfo | Fichiers PHP qui appellent `phpinfo()`, quel que soit leur nom | [Exposed files in the web root](docs/exposed-files-web-root.md) |
| Droits des fichiers | Fichiers et répertoires modifiables par tous, `777`, secrets lisibles par tous, `wp-config.php` modifiable par son groupe (Unix seulement) | [File permissions](docs/file-permissions.md) |
| Configuration du serveur web | nginx, Apache et IIS : HSTS, CSP, X-Content-Type-Options, protection contre l'inclusion en cadre, Referrer-Policy, version affichée, liste des répertoires | [Security headers](docs/web-server-security-headers.md) |
| wp-config.php | Clés et sels par défaut ou absents, `WP_DEBUG`, `WP_DEBUG_DISPLAY`, `DISALLOW_FILE_EDIT`. Les valeurs secrètes ne sont jamais affichées | [wp-config.php security](docs/wordpress-wp-config-security.md) |
| Certificats | Fichiers PEM locaux : expiration, expiration dans moins de 30 jours, chaîne expirée, clé faible, signature SHA-1 ou MD5 | [Certificate check](docs/ssl-certificate-check.md) |

Il lit les **fichiers** de certificats sur le disque. Il n'ouvre aucune connexion vers votre site : il ne teste donc pas les versions du protocole TLS ni les suites de chiffrement qu'un visiteur négocie.

## Options et codes de sortie

| Option | Rôle |
|---|---|
| `--root DIR` | Racine web. Par défaut : celle de la configuration nginx / Apache, puis `/var/www/html`, `/srv/www`, `/usr/share/nginx/html`, `/var/www` (`C:\inetpub\wwwroot` sous Windows), puis le répertoire courant s'il ressemble à un site. Les paquets des autres sites de la configuration sont lus aussi, et ceux du projet situé au-dessus d'un dossier `public`, `web`, `pub`... |
| `--project DIR` | Répertoire supplémentaire avec des fichiers de verrouillage ou Terraform (répétable) |
| `--nginx DIR` | Configuration nginx. Par défaut : `/etc/nginx`, `/usr/local/etc/nginx`, `/opt/homebrew/etc/nginx` (`C:\nginx\conf`) |
| `--apache DIR` | Configuration Apache. Par défaut : `/etc/apache2`, `/etc/httpd`, `/usr/local/etc/httpd`, `/opt/homebrew/etc/httpd` (`C:\Apache24\conf`) |
| `--cert FILE` | Certificat PEM à vérifier (répétable). Les certificats cités dans la configuration nginx / Apache sont ajoutés |
| `--format F` | `text` (par défaut), `json`, `sarif` ou `markdown` (un tableau prêt pour une pull request, une issue ou le résumé d'un job de CI) |
| `--json` | Équivaut à `--format json` |
| `--output FILE` | Écrit le rapport dans un fichier |
| `--fail-on SEV` | Code de sortie 1 si un constat atteint `critical`, `high`, `medium`, `low` ou `info`. Par défaut `none` |
| `--no-audit-link` | Masque le lien vers l'audit externe gratuit à la fin des rapports texte et Markdown |
| `--sysroot DIR` | Où lire les bases dpkg, rpm et apk. Par défaut `/` |
| `--lang en\|fr` | Langue du rapport. Par défaut `en` |
| `--online` | Cherche les CVE avec api.osv.dev au lieu de la base locale |
| `--db DIR` | Répertoire des bases (OSV, KEV de la CISA, EPSS, endoflife.date). Par défaut : cache utilisateur + `attackscout-agent` ; pour root sans `HOME`, ou avec le `HOME` d'un autre compte, `/var/cache/attackscout-agent`. Jamais dans `/tmp`. Root refuse une base qu'un autre compte peut modifier |
| `--explain` | Sous chaque constat : ce qui pèche en mots simples, le risque, la première action et qui prévenir, et un guide. Toujours présent en JSON (`explain`) |
| `--baseline FILE` | N'affiche que les constats absents de `FILE`, un rapport `--format json` précédent de la même machine et du même `--root` ; ceux qu'il écarte sont nommés. `--fail-on` ne porte alors que sur les nouveaux constats |
| `--min-epss P` | Masque les CVE dont le score EPSS est sous `P` (0 à 1, par exemple `0.1`). Les CVE exploitées activement restent affichées |
| `--repository` | Le dossier est une copie de code source, pas un site servi (CI, pre-commit) : son `.git` est normal, ses droits ne sont pas contrôlés, et cette machine est laissée de côté. Dossier par défaut : le dossier courant |
| `--share on\|off` | Partage anonyme pour cette exécution (voir [statistiques anonymes](#statistiques-anonymes-seulement-avec-votre-accord)) |
| `--share-preview` | Affiche sur stderr le résumé anonyme exact qui serait partagé ; n'envoie rien |
| `--quiet`, `--verbose` | Progression sur stderr : seulement les erreurs, ou chaque fichier lu |

Commandes : `scan`, `affected CVE-ID` (`--root`, `--project`, `--db`, `--online`, `--json`, `--lang`), `db update` (`--db`, `--ecosystems` ; par défaut npm, Packagist, PyPI, NuGet, Go, RubyGems, Maven et l'écosystème du système), `share status|on|off`, `init github|gitlab` (`--dir`, `--force`, `--stdout`), `badge` (`--report`, `--format markdown|html|url`), `version`, `help`.

Codes de sortie : `0` succès, `1` un constat atteint `--fail-on` (`affected` : le serveur est concerné ; `db update` : une source a échoué), `2` erreur d'usage, `3` inconnu : `scan` n'a pas pu lire un dossier que vous avez nommé, ou `affected` ne peut pas conclure (aucune source n'exclut la CVE : rien de publié par la distribution, noyau de la machine hôte, fichier ou dossier illisible, bases absentes ou trop vieilles...). Dans un script, traitez `3` comme « à vérifier », jamais comme « non concerné ». Un contrôle « partiel » n'est pas un feu vert : quelque chose, nommé dans le rapport, n'a pas été lu, et le code peut rester `0`. Référence complète (en anglais) : [command line](docs/command-line-reference.md).

## Utilisation en CI

Des intégrations prêtes à l'emploi produisent un rapport SARIF (une alerte par CVE, avec la sévérité CVSS, la version corrigée, le lien vers l'avis et le signalement KEV de la CISA) et font échouer le job au seuil choisi. L'action GitHub écrit aussi le rapport Markdown dans le résumé du job et, sur une pull request, le publie en **un seul commentaire mis à jour à chaque passage** (`pr-comment: "false"` pour le couper).

`attackscout-agent init github` écrit ce fichier pour vous (`init gitlab` pour GitLab) :

```yaml
# .github/workflows/attackscout-agent.yml
name: attackscout-agent
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
  pull-requests: write # le commentaire de pull request
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AttackScout/attackscout-agent@v0.3.4
        with:
          fail-on: high
          args: --lang fr
```

| Plateforme | Comment | Guide (en anglais) |
|---|---|---|
| GitHub Actions | `uses: AttackScout/attackscout-agent@v0.3.4`, alertes dans l'onglet Sécurité | [GitHub Actions](docs/github-actions.md) |
| GitLab CI | `include:` de `ci/gitlab/attackscout-agent.gitlab-ci.yml`, artefacts SARIF et JSON | [GitLab CI](docs/gitlab-ci.md) |
| Azure DevOps | modèle `ci/azure-devops/attackscout-agent.yml` ou tâche `AttackScoutAgent@0` | [Azure DevOps](docs/azure-devops.md) |
| Autre | `attackscout-agent scan --repository --format sarif --output results.sarif --fail-on high` | [Use in CI](docs/ci-integration.md) |

Un `.env` d'exemple ou une clé des tests fait échouer le job ? [Écartez-le avec une référence](docs/ci-integration.md#leave-out-an-example-file) (en anglais).

Sur un serveur, la même commande fonctionne depuis cron ou un script de déploiement ; dans cron, donnez [le chemin complet du programme](docs/ci-integration.md#cron-on-a-server).

## Réseau : ce qui sort de la machine

**Par défaut, rien.** Aucun appel HTTP, aucune télémétrie, aucune vérification de mise à jour. L'analyse lit des fichiers locaux, lance quelques commandes locales si elles existent (`php -v`, `node --version`, `dotnet --list-runtimes`, `nginx -v`, `apache2 -v` / `httpd -v`, `terraform version`, `tofu version` ; `reg query` pour IIS sous Windows), et n'écrit rien.

Deux commandes explicites utilisent le réseau, et elles seules :

- `attackscout-agent db update` télécharge les archives OSV (`all.zip`) de chaque écosystème depuis `https://osv-vulnerabilities.storage.googleapis.com`, la liste KEV depuis `https://www.cisa.gov`, les scores EPSS de FIRST depuis `https://epss.empiricalsecurity.com` et les données de `https://endoflife.date`, dans le répertoire de cache de l'utilisateur (`--db` pour le changer). Rien sur votre serveur n'est envoyé.
- `attackscout-agent scan --online` envoie à `https://api.osv.dev` le **nom, la version et l'écosystème** de chaque paquet, puis récupère le détail des vulnérabilités correspondantes par leur identifiant. `affected --online` envoie aussi l'identifiant de la CVE demandée. Aucun chemin, nom de fichier, nom de machine ni nom de domaine n'est envoyé. Les paquets npm locaux (liens `file:`) ne sont pas envoyés.

Chaque requête nomme l'outil dans son en-tête `User-Agent`, et rien d'autre : `attackscout-agent/<version> (+https://github.com/AttackScout/attackscout-agent)`. Les exploitants de ces serveurs, et AttackScout pour les statistiques anonymes ci-dessous, savent ainsi quelles versions sont utilisées. Aucun autre identifiant, aucune télémétrie cachée. `badge` et `init` n'utilisent pas le réseau : le badge est une adresse d'image statique calculée sur place, le fichier de CI vient d'un modèle inclus dans le binaire.

Sans base locale et sans `--online`, le rapport indique « CVE non vérifiées » au lieu d'affirmer qu'il n'y en a pas.

Comment c'est garanti : `nonetwork_test.go` analyse chaque fichier source et seuls `internal/vulns` (et `internal/share`, ci-dessous) peuvent importer un paquet réseau ; `TestDefaultScanUsesNoNetwork` lance une analyse par défaut complète avec une garde sur `http.DefaultTransport` et échoue à la moindre requête. Détails (en anglais) : [network and offline use](docs/offline-and-network.md).

### Statistiques anonymes (seulement avec votre accord)

**Pas en service : la 0.3.4 ne pose aucune question et n'envoie rien**, quoi que vous ayez répondu, enregistré ou réglé avant. L'adresse ne reçoit pas encore les résumés. La suite de cette section décrit ce que fera une version ultérieure, une fois votre accord donné.

**Rien sans votre oui.** À la première analyse lancée dans un terminal, l'agent pose une seule question : ce qu'il enverrait, pourquoi, et comment arrêter. Seuls les mots proposés par la question (`oui` ou `o`) activent le partage ; Entrée ou toute autre réponse vaut non. La réponse est enregistrée dans le répertoire de configuration de l'utilisateur (`attackscout-agent/share.json`) et la question n'est plus posée. Un oui donné à la question plus courte des versions 0.2.6 à 0.3.3 ne compte plus : la question est reposée. Un non reste un non. Sans terminal (CI, cron, redirections) ou avec `--quiet`, aucune question et **aucun envoi**, sauf si vous avez activé le partage vous-même (`attackscout-agent share on`, `--share on` ou `ATTACKSCOUT_SHARE=1`).

- **Ce qui est envoyé, une fois par analyse,** à `https://attackscout.com/api/v1/agent/partage` : version de l'agent, système et architecture, commande (`scan`, `affected`), durée, mode CVE, noms et versions des environnements d'exécution, serveurs web, CMS, frameworks et Terraform, noms et versions des dépendances et paquets système **qui ont un avis public**, identifiants des constats et des CVE avec leur gravité et le drapeau KEV, le nombre par gravité, le jour, et un identifiant aléatoire renouvelé chaque mois calendaire.
- **Jamais envoyé :** nom d'hôte, chemins, noms de fichiers, domaine, adresse IP (le serveur ne la conserve pas), contenu des fichiers, noms d'utilisateurs, noms de paquets privés, ni aucun identifiant qui dure plus d'un mois. Un nom ou une version qui n'en a pas la forme (adresse d'un registre privé, chemin) est écarté en entier. Le serveur ne garde que des totaux par jour, pas les résumés.
- **Le voir :** `attackscout-agent scan --share-preview` affiche le résumé exact sur stderr et n'envoie rien.
- **Retirer votre accord à tout moment :** `attackscout-agent share off`, `--share off` pour une exécution, `ATTACKSCOUT_SHARE=0` ou `DO_NOT_TRACK=1` (ces deux variables l'emportent sur tout le reste, `--share on` compris). Un non enregistré (`share off`, ou votre réponse à la question) l'emporte aussi sur `ATTACKSCOUT_SHARE=1`, jusqu'à `share on`. `attackscout-agent share status` montre le choix en cours. Quand un résumé est envoyé, le rapport le dit, avec l'adresse et ce qu'il contenait ; un envoi raté est dit aussi, et ne change jamais le code de sortie.
- **Pourquoi :** publier des statistiques ouvertes (quelles versions et quelles CVE circulent vraiment) et savoir quels contrôles comptent. La [politique de confidentialité](https://attackscout.com/privacy#agent) décrit ce traitement (consentement, RGPD art. 6.1.a).

`TestSharePathIsExplicit` vérifie qu'une seule fonction peut envoyer le résumé et que, sans terminal ni choix enregistré, rien n'est envoyé.

## FAQ

### Suis-je concerné par cette CVE ?

`attackscout-agent affected CVE-2024-4577` analyse le serveur et répond en une ligne : concerné (avec le composant, la version, l'endroit où il a été trouvé et la version corrigée), non concerné (avec la fiche qui le dit), ou inconnu (avec la raison et la page à consulter). Les codes de sortie `1`, `0` et `3` le rendent utilisable dans un script ou un outil de flotte (Ansible, boucle SSH).

### Comment vérifier la sécurité de mon site web depuis le serveur ?

Installez `attackscout-agent` sur le serveur et lancez `attackscout-agent scan`. Il détecte la racine web et la configuration nginx ou Apache, puis signale les logiciels en fin de vie, les fichiers exposés, les droits risqués, les en-têtes de sécurité absents et les problèmes de certificat, chacun avec un correctif.

### Existe-t-il un outil libre, gratuit et auto-hébergé d'audit de sécurité pour un serveur web ?

Celui-ci est sous licence MIT, gratuit, et s'exécute en local sans compte. Il ne contrôle que le côté serveur ; pour voir ce que voient les visiteurs et les scanners, utilisez aussi une analyse externe (voir plus bas).

### Envoie-t-il mes données quelque part ?

Rien sur votre serveur sans votre accord : l'analyse par défaut ne fait aucune requête réseau, et un test échoue si elle en fait. Les statistiques anonymes ne sont pas en service dans la 0.3.4 : rien n'est demandé ni envoyé. `db update` télécharge des données publiques de vulnérabilités et n'envoie rien sur votre serveur. `--online` envoie à api.osv.dev des noms de paquets, des versions et des écosystèmes, rien d'autre. Statistiques anonymes : voir [statistiques anonymes](#statistiques-anonymes-seulement-avec-votre-accord), accord à retirer avec `attackscout-agent share off` ou `DO_NOT_TRACK=1`.

### Comment repérer des fichiers .env, .git ou de sauvegarde exposés dans la racine web ?

`scan` parcourt la racine web (64 niveaux de profondeur, `node_modules` et `vendor` ignorés) et signale par leur nom les `.env`, `.git/`, dumps SQL, archives, `phpinfo.php`, journaux et clés privées. Il n'ouvre jamais leur contenu. Voir [exposed files](docs/exposed-files-web-root.md) (en anglais).

### Comment vérifier les en-têtes de sécurité (HSTS, CSP) dans nginx ou Apache ?

`scan` lit vos fichiers de configuration nginx, Apache et IIS et signale les en-têtes non définis. Il lit la configuration, il n'interroge pas votre site : un en-tête ajouté par un proxy ou un CDN placé devant le serveur n'est donc pas vu. Voir [security headers](docs/web-server-security-headers.md) (en anglais).

### Peut-il vérifier le certificat TLS de mon serveur ?

Il vérifie des fichiers de certificats PEM : ceux que vous passez avec `--cert` et ceux cités par `ssl_certificate` ou `SSLCertificateFile`. Il signale l'expiration, un certificat qui expire dans moins de 30 jours, une chaîne expirée, les clés faibles et les signatures SHA-1 ou MD5. Il ne se connecte pas au site. Voir [certificate check](docs/ssl-certificate-check.md) (en anglais).

### Puis-je l'utiliser dans une chaîne de CI ?

Oui. Il existe une action GitHub avec envoi du SARIF vers l'onglet Sécurité, un modèle GitLab CI, et un modèle et une tâche Azure DevOps. Utilisez `--fail-on high` (ou une autre sévérité) : le job échoue avec le code `1`. Voir [use in CI](docs/ci-integration.md) (en anglais).

### Fonctionne-t-il sous Windows ?

Oui. Il s'exécute sous Windows et contrôle le `web.config` d'IIS, nginx et Apache. Les droits des fichiers y sont `not_applicable`, car les droits Unix n'existent pas sous Windows et les ACL ne sont pas lues.

## Badge pour votre README

`attackscout-agent badge` affiche le Markdown d'un badge qui pointe vers cet outil ; `--report maintenant.json` donne l'état d'un rapport (« no high finding », « 2 critical ») ; `--format html|url` pour les autres pages :

[![Checked with attackscout-agent](https://img.shields.io/badge/checked_with-attackscout--agent-1f6feb)](https://github.com/AttackScout/attackscout-agent)

Bientôt : `--domain`, le badge gratuit de la note de votre domaine vu depuis Internet, avec le lien vers son rapport public (`attackscout.com/d/<domaine>`), dès que ces pages seront en ligne sur attackscout.com.

## Vérifiez aussi votre site depuis l'extérieur

Cet outil voit l'intérieur de votre serveur. Il ne voit pas ce que voit un visiteur ou un scanner : les en-têtes réellement envoyés par votre proxy ou votre CDN, ce qui est joignable depuis Internet, ou le certificat réellement servi. Pour cela, lancez l'audit externe de votre domaine sur [attackscout.com/fr](https://attackscout.com/fr?utm_source=attackscout-agent&utm_medium=readme&utm_campaign=readme).

## Limites

- Paquets système : Ubuntu, Debian, Alpine, Red Hat Enterprise Linux, Rocky Linux et AlmaLinux. Sur toute autre distribution (Fedora, SUSE, Arch, Amazon Linux...), le rapport dit que leurs CVE ne sont pas vérifiées. Ce qui a été comparé aux suivis officiels, et ce qui reste non prouvé : [profondeur des CVE](docs/cve-scanning-depth.md#how-far-the-results-were-verified).
- Alpine, Red Hat, Rocky Linux et AlmaLinux publient une CVE une fois corrigée : l'outil y trouve les mises à jour manquantes, pas les CVE encore sans correctif. `scan` n'y affiche jamais « ok » pour le contrôle des CVE, et `affected` répond « inconnu » pour une CVE sans correctif publié. Quand un correctif est publié, la réponse porte sur les paquets que l'avis nomme : un autre paquet qui a la même faille attend peut-être encore le sien.
- Noyau Linux : l'outil lit les paquets installés et `/proc/sys/kernel/osrelease` (ce qu'affiche `uname -r`). Dans un conteneur, ou avec un noyau fourni par l'hébergeur, il dit que le noyau n'est pas vérifié. Les correctifs à chaud (Livepatch, kpatch) ne sont pas vus : une CVE qu'ils corrigent reste signalée.
- Une base limitée par `db update --ecosystems` ne connaît que ce qu'elle contient : avec une distribution seule, `affected` répond « inconnu » pour toute CVE qui ne touche pas le serveur, et donne la commande qui ajoute les langages.
- Un fichier de verrouillage liste aussi les outils de construction. Celui que Drupal livre dans `core/yarn.lock` apporte plus de cent CVE de paquets absents du serveur, à côté de quelques-uns présents (jQuery) : regardez si `core/node_modules` existe.
- `affected` ne sait pas relier à la CVE un paquet venu d'une autre source quand son nom diffère de celui de la distribution (`docker-ce` et `docker.io`) : il le liste comme « non vérifié » à côté de la réponse.
- Pour les langages, la comparaison des versions est faite par osv-scalibr : SemVer pour npm, règles Composer pour Packagist, PEP 440 pour PyPI, règles NuGet et Go. Les noms de branches Composer (`dev-main`) ne sont pas comparables.
- Une contrainte (`requests>=2.20`, référence `.csproj`, Terraform `~> 5.0`) est remplacée par sa plus petite version : certitude `medium`.
- `vendor/composer/installed.json` et le contenu de `node_modules` ne sont pas lus : `composer.lock`, `package-lock.json`, `yarn.lock` et `pnpm-lock.yaml` le sont. Sans eux, et avec les formats que l'outil ne lit pas (`bun.lock`, `uv.lock`, `Pipfile.lock`, Gradle...), le rapport dit quels paquets sont laissés de côté.
- `pom.xml`, `.csproj` et un `requirements.txt` dont les versions ne sont pas toutes fixées ne citent pas les dépendances indirectes : le rapport le dit, et `affected` répond « inconnu » quand la CVE concerne ce langage.
- Ce qui est copié à la main n'est pas vu : un programme dans `/opt`, une bibliothèque dans un programme compilé, un `jquery.min.js`. Les fichiers `.jar`, les programmes .NET publiés (`*.deps.json`) et les environnements Python ne sont pas ouverts : le rapport le dit.
- Un seul site est contrôlé pour les fichiers exposés, les pages phpinfo, les droits et `wp-config.php` : celui de `--root`, ou le premier de la configuration nginx ou Apache. Le rapport nomme les autres, et ces contrôles sont alors `partial` : lancez `scan --root` pour chacun.
- Les liens sont suivis dans le dossier donné, pas au-dehors : indiquez l'autre endroit avec `--project` pour ses paquets, avec `--root` pour les autres contrôles. Le rapport cite les liens laissés de côté.
- OSV ne couvre ni les extensions et thèmes WordPress, ni les extensions Joomla, ni les numéros de version de PHP, nginx et Apache : ils ne sont contrôlés que pour la fin de vie, et signalés « CVE non vérifiées ». Les versions de PHP, nginx et Apache fournies par la distribution sont vérifiées via leur paquet dpkg / rpm / apk.
- Terraform et OpenTofu : les versions sont listées, la configuration n'est pas analysée. [tfsec](https://github.com/aquasecurity/tfsec) et [Checkov](https://github.com/bridgecrewio/checkov) le font.
- Sans `db update`, la table de fin de vie est aussi récente que la version que vous utilisez.
- Les droits ne sont pas contrôlés sous Windows.

## Développement

```sh
go test ./...
go vet ./...
```

Les jeux d'essai sont dans `testdata/` (faux sites WordPress, Drupal, Joomla et PrestaShop, configurations nginx, Apache et IIS, fichiers de verrouillage, fichiers Terraform). Les tests n'utilisent jamais le réseau : `db update` et `--online` sont testés contre des serveurs `httptest` locaux.

<!-- Questionnaire : ligne à retirer après le 15/01/2027. -->
Comment suivez-vous vos serveurs ? [10 questions, 3 minutes, anonyme](https://forms.gle/68V2AeerXr2LGcEU6) : les réponses nous aident à décider de la suite de cet outil.

## Licence

MIT, voir [LICENSE](LICENSE). Les composants tiers sont listés dans [NOTICE](NOTICE) : osv-scalibr et les liaisons OSV sont sous licence Apache 2.0, compatible avec la licence MIT de cet outil.
