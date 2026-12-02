package i18n

import (
	"strings"
)

// Explanation is the plain-language level of a finding, for someone who is
// not a security specialist: what is wrong, the concrete risk for the
// business, what to do first and who to tell, and a guide to read.
type Explanation struct {
	Plain  string `json:"plain"`
	Risk   string `json:"risk"`
	Action string `json:"action"`
	Guide  string `json:"guide,omitempty"`
}

type family struct {
	plain, risk, action [2]string
	guide               [2]string // path on attackscout.com, en and fr
}

const guideBase = "https://attackscout.com"
const guideQuery = "?utm_source=attackscout-agent&utm_medium=cli&utm_campaign=explain"

var families = map[string]family{
	"eol": {
		plain:  [2]string{"This software no longer receives security fixes from its authors.", "Ce logiciel ne reçoit plus de correctifs de sécurité de ses auteurs."},
		risk:   [2]string{"Every new flaw found in it stays open for good: attackers scan the Internet for these old versions.", "Chaque nouvelle faille découverte reste ouverte pour toujours : les attaquants cherchent ces vieilles versions sur Internet."},
		action: [2]string{"Ask the person who hosts or maintains the site to plan the upgrade this month; tell management it is a known, dated risk.", "Demandez à la personne qui héberge ou maintient le site de planifier la mise à niveau ce mois-ci ; dites à la direction que c'est un risque connu et daté."},
		guide:  [2]string{"/en/end-of-life-software", "/fr/logiciels-fin-de-vie"},
	},
	"eol-soon": {
		plain:  [2]string{"This software will stop receiving security fixes soon.", "Ce logiciel va bientôt cesser de recevoir des correctifs de sécurité."},
		risk:   [2]string{"No immediate danger, but after that date every new flaw stays open.", "Pas de danger immédiat, mais après cette date chaque nouvelle faille restera ouverte."},
		action: [2]string{"Put the upgrade in the plan before the date; ask for a cost estimate now.", "Inscrivez la mise à niveau au planning avant la date ; demandez une estimation dès maintenant."},
		guide:  [2]string{"/en/end-of-life-software", "/fr/logiciels-fin-de-vie"},
	},
	"patch": {
		plain:  [2]string{"A newer security release of the same version exists and is not installed.", "Une version de sécurité plus récente de la même branche existe et n'est pas installée."},
		risk:   [2]string{"Fixed flaws are public: attackers know exactly what to try on servers that are behind.", "Les failles corrigées sont publiques : les attaquants savent quoi essayer sur les serveurs en retard."},
		action: [2]string{"Ask for the routine update to be applied; it usually takes minutes and is low risk.", "Demandez l'application de la mise à jour courante ; c'est en général rapide et peu risqué."},
		guide:  [2]string{"/en/end-of-life-software", "/fr/logiciels-fin-de-vie"},
	},
	"cve": {
		plain:  [2]string{"A component of the server has a publicly known security flaw.", "Un composant du serveur a une faille de sécurité connue publiquement."},
		risk:   [2]string{"Depending on the flaw, an attacker may read data, take over the site or stop it.", "Selon la faille, un attaquant peut lire des données, prendre le contrôle du site ou l'arrêter."},
		action: [2]string{"Ask the developer or host to install the fixed version shown above, starting with critical ones.", "Demandez au développeur ou à l'hébergeur d'installer la version corrigée indiquée ci-dessus, en commençant par les critiques."},
		guide:  [2]string{"/en/end-of-life-software", "/fr/logiciels-fin-de-vie"},
	},
	"kev": {
		plain:  [2]string{"This flaw is being used by attackers right now (US CISA list of exploited flaws).", "Cette faille est utilisée par des attaquants en ce moment (liste de la CISA américaine)."},
		risk:   [2]string{"This is not theoretical: automated attacks already try it against servers like this one.", "Ce n'est pas théorique : des attaques automatisées l'essaient déjà sur des serveurs comme celui-ci."},
		action: [2]string{"Treat it today: update, or isolate the service until it is fixed. Tell management and your host now.", "À traiter aujourd'hui : mettez à jour, ou isolez le service jusqu'à la correction. Prévenez la direction et l'hébergeur maintenant."},
		guide:  [2]string{"/en/end-of-life-software", "/fr/logiciels-fin-de-vie"},
	},
	"sensitive": {
		plain:  [2]string{"A file that should stay private sits in the public folder of the website.", "Un fichier qui devrait rester privé se trouve dans le dossier public du site."},
		risk:   [2]string{"Anyone who guesses its name can download it: passwords, keys or customer data may leak.", "Quiconque devine son nom peut le télécharger : mots de passe, clés ou données clients peuvent fuiter."},
		action: [2]string{"Have the file moved out of the web folder today, then change any password or key it contained.", "Faites sortir le fichier du dossier web aujourd'hui, puis changez les mots de passe ou clés qu'il contenait."},
		guide:  [2]string{"/en", "/fr"},
	},
	"phpinfo": {
		plain:  [2]string{"A diagnostic page shows the full server configuration to anyone.", "Une page de diagnostic montre toute la configuration du serveur à n'importe qui."},
		risk:   [2]string{"It gives attackers the exact versions and settings to target.", "Elle donne aux attaquants les versions et réglages exacts à viser."},
		action: [2]string{"Ask for the page to be deleted; it is never needed on a live site.", "Demandez la suppression de cette page ; elle n'est jamais utile sur un site en production."},
		guide:  [2]string{"/en", "/fr"},
	},
	"perm": {
		plain:  [2]string{"Some files or folders can be changed by any account on the server.", "Des fichiers ou dossiers peuvent être modifiés par n'importe quel compte du serveur."},
		risk:   [2]string{"A flaw elsewhere on the server is enough to plant malicious code in the site.", "Une faille ailleurs sur le serveur suffit pour glisser du code malveillant dans le site."},
		action: [2]string{"Ask the administrator to tighten the permissions shown above.", "Demandez à l'administrateur de restreindre les droits indiqués ci-dessus."},
		guide:  [2]string{"/en", "/fr"},
	},
	"headers": {
		plain:  [2]string{"The web server does not send a protection the browser understands.", "Le serveur web n'envoie pas une protection que le navigateur sait appliquer."},
		risk:   [2]string{"Visitors are less protected against interception, fake pages built on top of yours, or injected scripts.", "Les visiteurs sont moins protégés contre l'interception, les fausses pages bâties sur la vôtre ou les scripts injectés."},
		action: [2]string{"Ask for the header to be added to the server configuration; it is a few lines.", "Demandez l'ajout de l'en-tête dans la configuration du serveur ; ce sont quelques lignes."},
		guide:  [2]string{"/en/http-security-headers", "/fr/en-tetes-securite-http"},
	},
	"hsts": {
		plain:  [2]string{"The server does not force browsers to always use the secure (HTTPS) connection.", "Le serveur n'oblige pas les navigateurs à toujours utiliser la connexion sécurisée (HTTPS)."},
		risk:   [2]string{"On a public Wi-Fi, a visitor can be sent to an insecure copy and have a password intercepted.", "Sur un Wi-Fi public, un visiteur peut être envoyé vers une copie non sécurisée et se faire voler un mot de passe."},
		action: [2]string{"Ask for HSTS to be enabled once HTTPS works on every page.", "Demandez l'activation de HSTS une fois le HTTPS en place sur toutes les pages."},
		guide:  [2]string{"/en/blog/enable-hsts", "/fr/blog/activer-hsts"},
	},
	"banner": {
		plain:  [2]string{"The server tells everyone which software and version it runs, or lists folder contents.", "Le serveur annonce à tous le logiciel et la version qu'il utilise, ou affiche le contenu des dossiers."},
		risk:   [2]string{"Low on its own, but it saves attackers time to find a matching flaw or a forgotten file.", "Faible en soi, mais cela fait gagner du temps aux attaquants pour trouver une faille ou un fichier oublié."},
		action: [2]string{"Ask for this to be turned off in the server configuration at the next maintenance.", "Demandez la désactivation dans la configuration du serveur à la prochaine maintenance."},
		guide:  [2]string{"/en/http-security-headers", "/fr/en-tetes-securite-http"},
	},
	"cert": {
		plain:  [2]string{"A certificate that proves the site's identity is expired, close to expiry or weak.", "Un certificat qui prouve l'identité du site est expiré, proche de l'expiration ou faible."},
		risk:   [2]string{"Browsers show a full-page warning and visitors leave; a weak one can be forged.", "Les navigateurs affichent une alerte plein écran et les visiteurs partent ; un certificat faible peut être falsifié."},
		action: [2]string{"Ask for the certificate to be renewed now and for automatic renewal to be checked.", "Demandez le renouvellement immédiat et la vérification du renouvellement automatique."},
		guide:  [2]string{"/en/ssl-certificate-expiry", "/fr/certificats-ssl-echeances"},
	},
	"wordpress": {
		plain:  [2]string{"A WordPress setting weakens the site.", "Un réglage de WordPress affaiblit le site."},
		risk:   [2]string{"Depending on the setting: sessions can be forged, errors reveal internals, or an admin account can edit code.", "Selon le réglage : des sessions peuvent être forgées, les erreurs révèlent l'intérieur, ou un compte admin peut modifier le code."},
		action: [2]string{"Ask the person who manages WordPress to change wp-config.php as shown above.", "Demandez à la personne qui gère WordPress de modifier wp-config.php comme indiqué ci-dessus."},
		guide:  [2]string{"/en/wordpress-security-audit-online", "/fr/audit-securite-wordpress-en-ligne"},
	},
}

// familyOf maps a finding identifier to its family.
func familyOf(id string, kev bool) string {
	switch {
	case id == "vulnerable-component" && kev:
		return "kev"
	case id == "vulnerable-component":
		return "cve"
	case strings.HasSuffix(id, "-eol"):
		return "eol"
	case strings.HasSuffix(id, "-eol-soon"):
		return "eol-soon"
	case strings.HasSuffix(id, "-patch-behind"):
		return "patch"
	case id == "header-hsts-missing":
		return "hsts"
	case strings.HasPrefix(id, "header-"):
		return "headers"
	case id == "server-tokens" || id == "server-signature" || id == "x-powered-by" || id == "directory-listing" || strings.HasPrefix(id, "iis-"):
		return "banner"
	case id == "sensitive-phpinfo" || id == "phpinfo-exposed":
		return "phpinfo"
	case strings.HasPrefix(id, "sensitive-"):
		return "sensitive"
	case strings.HasPrefix(id, "perm-"):
		return "perm"
	case strings.HasPrefix(id, "cert-") && id != "cert-valid":
		return "cert"
	case strings.HasPrefix(id, "wpconfig-") && id != "wpconfig-unreadable":
		return "wordpress"
	}
	return ""
}

// Explain returns the plain-language explanation of a finding; ok is false
// for informational findings that need none.
func Explain(id string, kev bool, lang string) (Explanation, bool) {
	f, ok := families[familyOf(id, kev)]
	if !ok {
		return Explanation{}, false
	}
	i := 0
	if lang == "fr" {
		i = 1
	}
	return Explanation{Plain: f.plain[i], Risk: f.risk[i], Action: f.action[i], Guide: guideBase + f.guide[i] + guideQuery}, true
}
