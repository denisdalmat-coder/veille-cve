# Veille CVE · Météo des menaces

Système de veille et d'alerte sur les vulnérabilités (CVE) : ingestion NVD / CISA KEV / FIRST EPSS,
rapprochement avec l'inventaire, **score de priorité contextuel**, **indice « météo » global et par périmètre**,
tableau de bord filtrable, fiche de traitement par CVE et moteur d'alertes multicanal (webhook, Slack, Teams, e-mail, digest quotidien).

- **Analyse de ce PC** : logiciels installés comparés à NVD, 15 indicateurs de protection de Windows, liste d'actions classée. Rien à installer.
- **Actualité monde et France** : fil d'actualité, analyse par éditeur, tendances sur douze mois, alertes du CERT-FR, rapport imprimable.
- **Analyse SOC** : vous décrivez votre infrastructure une seule fois (la même liste sert à l'inventaire, à l'accueil et aux alertes), l'application ne garde que les failles récentes qui la concernent et les classe en P1, P2, P3, avec action, délai et requête de chasse Splunk. Les alertes urgentes s'affichent à l'accueil et les nouvelles peuvent être envoyées à vos canaux.
- **Suivi des alertes SOC** : un responsable, une échéance, les retards à l'accueil, le risque accepté pour une durée limitée, et un ticket préparé pour GLPI, Jira, ServiceNow ou un autre outil.
- **Rappels** : un message par jour au plus pour les alertes en retard et les risques acceptés qui prennent fin.
- **Depuis votre dernière visite** : l'accueil résume les failles nouvelles, aggravées, corrigées ou traitées.
- **Mises à jour automatiques** : nouvelles failles toutes les 2 h, analyse du PC chaque jour, clôture des failles corrigées.
- **Trois façons de l'utiliser** : le lanceur Windows (avec analyse du PC), le fichier HTML seul, ou un serveur Node.js.
- Zéro dépendance. Le serveur demande Node.js ≥ 22.15 (SQLite intégré `node:sqlite`, `fetch`, `node:test`). Testé avec Node 26.
- **Démarrage sans données fictives** : l'accueil propose de décrire votre infrastructure, d'analyser votre PC ou d'ouvrir une démonstration (49 CVE publiques réelles, 25 actifs fictifs).

---

## 1. Démarrage rapide

### 1.1 Sous Windows, avec l'analyse de ce PC (recommandé)

1. Télécharger le projet (sur GitHub : *Code*, puis *Download ZIP*) et **extraire** le dossier.
2. Double-cliquer sur `Lancer-Veille-CVE.cmd`. Windows peut demander une confirmation, car le fichier vient d'Internet.
3. Cliquer sur **Analyser ce PC**. Comptez une minute de lecture, puis environ 15 secondes par logiciel reconnu (NVD limite le rythme des questions).

Aucun droit administrateur n'est demandé et aucun réglage de Windows n'est modifié. Laisser la fenêtre réduite ouverte : la fermer arrête l'analyse locale. L'option « Ouvrir avec Windows » ajoute un raccourci dans le dossier Démarrage ; elle est désactivée par défaut.

Si l'entreprise bloque les scripts PowerShell, le lanceur ne fonctionnera pas : utiliser le fichier HTML seul (§ 1.2), sans analyse automatique du PC.

### 1.2 Fichier HTML seul

1. Télécharger `Veille-CVE.html` (sur GitHub : ouvrir le fichier, puis bouton *Download raw file*).
2. Double-cliquer dessus : l'application s'ouvre dans Edge, Chrome ou Firefox.

Une connexion Internet n'est nécessaire que pour synchroniser les sources. Le même fichier est fourni dans `docs/index.html` pour une publication par GitHub Pages (*Settings → Pages → Deploy from a branch → main, /docs*).

| | Lanceur ou fichier HTML | Serveur Node.js |
|---|---|---|
| Installation | Aucune | Node.js ≥ 22.15 |
| Analyse de ce PC | Avec le lanceur ; le fichier seul sait importer un relevé | Non |
| Données | Dans ce navigateur, sur ce poste (sauvegarde et restauration par fichier) | Base SQLite |
| Synchronisation NVD / KEV / EPSS | Automatique toutes les 2 h **tant que la page est ouverte** ; accès NVD sans clé | Planifiée, clé NVD possible |
| Slack, Teams, webhook | Envoi direct ; si le service refuse les appels d'une page web, envoi **sans accusé de réception ni signature HMAC** | Envoi confirmé, HMAC, reprises |
| E-mail | Ouvre un brouillon dans la messagerie | Envoi SMTP |
| Digest | Bouton « Envoyer maintenant » | Automatique chaque jour |

Le KEV est lu sur le miroir GitHub officiel de la CISA, car cisa.gov refuse les appels depuis une page web. Vider les données de navigation efface la base : télécharger régulièrement une sauvegarde (elle contient aussi les adresses et secrets des canaux, et la liste des logiciels du PC). Le lanceur et le fichier ouvert directement ont chacun leurs données : passer de l'un à l'autre avec une sauvegarde.

### 1.3 Avec le serveur Node.js

```bash
npm start            # http://127.0.0.1:8080 (base data/veille.db créée au 1er lancement, sans données fictives)
npm test             # 100 tests : formules, CVSS, SSVC, rapprochement CPE, analyse du PC, filtres, alertes, canaux, mode sans serveur
npm run build        # régénère Veille-CVE.html et docs/index.html après une modification
npm run seed         # réinitialise la base avec le jeu de démonstration
npm run sync         # synchronise KEV + NVD + EPSS (ou : npm run sync -- kev epss)
npm run dev          # redémarrage automatique à chaque modification
```

Variables d'environnement utiles (toutes facultatives) :

| Variable | Défaut | Rôle |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8080` | Adresse d'écoute (locale par défaut : l'application n'a pas d'authentification) |
| `DB_PATH` | `data/veille.db` | Fichier SQLite |
| `AUTO_SYNC` / `SYNC_INTERVAL_MIN` | `1` / `120` | Synchronisation automatique des sources (`AUTO_SYNC=0` pour la couper) |
| `NVD_API_KEY` | — | Clé NVD (50 requêtes / 30 s au lieu de 5) — [demande gratuite](https://nvd.nist.gov/developers/request-an-api-key) |
| `NVD_LOOKBACK_DAYS` | `7` | Fenêtre de la première synchronisation NVD |
| `DIGEST_HOUR` | `8` | Heure locale d'envoi du digest quotidien, et heure à partir de laquelle part le rappel SOC |
| `SMTP_HOST` `SMTP_PORT` `SMTP_SECURE` `SMTP_USER` `SMTP_PASS` `SMTP_FROM` | — / 587 | Serveur d'envoi des e-mails (secrets jamais stockés en base) |
| `PUBLIC_URL` | `http://localhost:8080` | Lien inséré dans les notifications |
| `HTTP_TIMEOUT_MS` / `HTTP_USER_AGENT` | `30000` / `veille-cve-meteo/1.0` | Appels sortants |

Exemple (PowerShell) : `$env:NVD_API_KEY="…"; npm start`

---

## 2. Architecture

```
                ┌──────────────────────── Ingestion (src/ingest) ────────────────────────┐
 CISA KEV ───►  │ kev.js   exploitation active, rançongiciels, échéances fédérales         │
 NVD API 2.0 ►  │ nvd.js   incrémental par lastModified, CVSS 3.1/4.0, CWE, CPE             │
 FIRST EPSS ─►  │ epss.js  probabilité d'exploitation à 30 j (lots de 100 CVE)              │
                │ matcher.js  rapprochement CPE / nom / mots-clés  →  store.js (upsert)     │
                └──────────────────────────────┬──────────────────────────────────────────┘
                                               ▼
                ┌──────────── Stockage SQLite (src/db.js) ────────────┐
                │ cve · asset · cve_asset · tracking · activity        │
                │ alert_rule · channel · alert_event · ingestion_run   │
                └──────────────┬───────────────────────────┬──────────┘
                               ▼                           ▼
   ┌─── Normalisation & scoring (src/shared/scoring.js) ───┐   ┌──── Moteur d'alertes (src/alerts) ────┐
   │ priorité contextuelle 0-100, niveaux, SLA, météo       │──►│ règles OU/ET, dédup + escalade         │
   │ (module partagé serveur + navigateur)                  │   │ temps réel / digest → log, webhook,   │
   └──────────────┬─────────────────────────────────────────┘   │ Slack, Teams, e-mail (SMTP intégré)   │
                  ▼                                             └────────────────────────────────────────┘
   ┌──── API REST (server.js, src/repository.js) ────┐
   │ /api/dashboard · /api/cves · /api/rules · …     │──► Interface web (public/) : météo, KPIs,
   └─────────────────────────────────────────────────┘    graphiques SVG, liste, fiche CVE, alertes
```

Pipeline de synchronisation (`src/ingest/sync.js`) : **KEV → enrichissement NVD des CVE importées depuis KEV → NVD incrémental → EPSS → recalcul des priorités → évaluation des règles d'alerte**. Chaque exécution est journalisée (`ingestion_run`) et visible dans la page *Réglages*.

| Dossier / fichier | Contenu |
|---|---|
| `server.js` | Serveur HTTP (API + fichiers statiques), en-têtes de sécurité, planificateur (digest, synchronisation) |
| `src/shared/scoring.js` | Formules de priorité et de météo, niveaux, SLA, calculateur CVSS 3.1 — servi tel quel au navigateur |
| `src/shared/model.js` | Filtres, tri, tableau de bord, règles d'alerte, import et export CSV — commun aux deux modes |
| `src/repository.js` | Accès SQLite : fiche, suivi, traitement groupé, import de l'inventaire |
| `Lancer-Veille-CVE.cmd`, `pc/agent.ps1` | Lanceur Windows : relevé du PC et serveur local (PowerShell 5.1, fourni avec Windows) |
| `src/shared/pc.js` | Reconnaissance des logiciels, requêtes NVD, indicateurs et score de protection |
| `public/js/local/` | Mode sans serveur : mêmes routes que l'API, données dans le navigateur |
| `scripts/build-standalone.js` | Assemble le fichier HTML unique |
| `src/shared/news.js`, `scripts/build-news.js` | Actualité : agrégation par éditeur, collecte des sources mondiales et françaises (`npm run news`, environ 5 minutes) |
| `src/shared/soc.js`, `public/js/soc.js` | Analyse SOC : catalogue de technologies, comparaison des versions, notation, rédaction des alertes, formulaire |
| `src/shared/infra.js` | Liste commune : passage de l'inventaire à l'analyse SOC, et du formulaire à l'inventaire |
| `src/shared/visit.js`, `public/js/visit.js` | Changements depuis la dernière visite : comparaison, puis encart de l'accueil |
| `src/shared/soc-follow.js` | Suivi des alertes SOC : responsable, échéance, risque accepté, numéro de ticket |
| `src/shared/soc-ticket.js` | Ticket préparé pour GLPI, Jira, ServiceNow ou un autre outil |
| `src/shared/soc-watch.js` | Surveillance SOC : résumé de l'accueil, détection et envoi des nouvelles alertes, rappel quotidien |
| `data/flux-soc.json` | Failles à croiser avec l'infrastructure, produites par la même collecte (`npm run news`) |
| `.github/workflows/actualite.yml` | Collecte automatique deux fois par jour, publiée dans la branche `actualite` |
| `data/actualite.json` | Relevé fourni avec l'application, utilisé tant qu'aucun plus récent n'est joignable |
| `src/ingest/` | Connecteurs NVD, KEV, EPSS, rapprochement inventaire, client HTTP avec reprises |
| `src/alerts/` | Règles et évaluation, canaux, client SMTP minimal (TLS implicite / STARTTLS) |
| `public/` | Interface (HTML/CSS/JS natifs, graphiques SVG faits main, thèmes clair et sombre) |
| `data/sample-dataset.json` | Jeu de démonstration (voir § 8) |
| `test/` | Tests `node:test` |

---

## 3. Logique de calcul

### 3.1 Score de priorité (0-100) d'une CVE

```
P = 100 × (0,45·S + 0,30·T + 0,15·E + 0,10·B) + ajustements
```

| Facteur | Calcul |
|---|---|
| **S — Sévérité** (45 %) | CVSS de base / 10 ; v4.0 si publié, sinon v3.1 ; 0,5 si la CVE n'est pas encore scorée |
| **T — Menace** (30 %) | 1 si exploitation active (CISA KEV ou autre source). Sinon `max(f(EPSS), 0,5 si PoC public, 0,05)` avec `f(p) = clamp((log10 p + 3) / 3)` : 0,1 % → 0 · 1 % → 0,33 · 10 % → 0,67 · 100 % → 1 (0,1 si EPSS inconnu). L'échelle logarithmique évite d'écraser les EPSS faibles mais significatifs. |
| **E — Exposition** (15 %) | Pire exposition des actifs touchés : externe 1 · interne 0,6 · isolé 0,3 · inconnue 0,6 |
| **B — Impact métier** (10 %) | Plus forte criticité des actifs touchés : vital 1 · important 0,8 · modéré 0,6 · faible 0,4 · inconnue 0,6 |

Ajustements : **+5** si la CVE est utilisée par des rançongiciels ; **plancher 90** si exploitée *et* exposée sur Internet ; **plancher 70** si exploitée.
Exposition et criticité peuvent être corrigées à la main dans la fiche (ex. actif finalement non exposé).

Niveaux : **Critique ≥ 80 · Élevée ≥ 60 · Moyenne ≥ 40 · Faible < 40**. Échéances SLA par défaut (modifiables dans l'interface) : 7 / 30 / 90 / 180 jours après détection.

Exemples tirés du jeu de démonstration : NetScaler CVE-2025-7775 (CVSS 4.0 9,2, KEV, passerelle exposée) → 94 Critique ; Terrapin CVE-2023-48795 (CVSS 5,9, PoC public, bastion exposé) → 70 Élevée ; une CVE 9,8 sans exploitation connue sur un actif isolé et peu critique reste sous 60.

### 3.2 Indice météo (0-100)

```
W = 100 × (1 − Π (1 − rᵢ))          rᵢ = 0,85 / (1 + e^(−(Pᵢ − 78) / 5)) × statut × SLA   (plafonné à 0,95)
```

- Chaque CVE contribue par une **courbe logistique** de sa priorité : P = 90 → 0,78 ; P = 70 → 0,14 ; P = 50 → 0,003. Les vulnérabilités moyennes ne « font pas la météo » ; une seule CVE critique exploitée suffit.
- Agrégation **« au moins un » (noisy-OR)** : l'indice mesure la probabilité qu'au moins une vulnérabilité non traitée soit exploitée — il croît avec le volume *et* la sévérité, sans jamais dépasser 100.
- **Statut** : Nouveau / En cours = 1 ; Mitigé = 0,25 (risque résiduel) ; Corrigé / Non applicable = 0. **SLA dépassé** : × 1,15.
- **Niveaux** : 🟥 Tempête critique ≥ 75 · 🟧 Alerte forte ≥ 50 · 🟨 Modérée ≥ 25 · 🟩 Calme < 25.
- **Garde-fous** : le rouge exige au moins une CVE *Critique* ouverte, l'orange au moins une *Élevée* ouverte ; sinon le niveau est plafonné au cran inférieur (et l'interface l'indique).
- **Contributeurs** : part de chaque CVE dans `−ln(1 − W/100)` (soit `ln(1 − rᵢ) / Σ ln(1 − rⱼ)`) — l'interface liste les 5 principales et explique ainsi « pourquoi il fait rouge ».
- **Météo par périmètre** : même calcul, mais la priorité est recalculée avec l'exposition et la criticité des seuls actifs du périmètre.
- **Historique 90 jours** : reconstitué jour par jour à partir des dates de détection et de résolution (approximation : scores actuels).

Le filtre de statut ne s'applique qu'à la liste ; la météo et les indicateurs suivent les autres filtres (périmètre, éditeur, niveau, dates…).

### 3.3 Décision SSVC

Chaque CVE reçoit une décision **Act / Attend / Track\* / Track** selon l'arbre officiel *CISA Coordinator* 2.0.3, affichée dans la liste et la fiche, filtrable et utilisable dans les règles d'alerte. Elle complète le score sans entrer dans l'indice météo.

Les entrées de l'arbre sont **estimées**, pas évaluées par la CISA :

| Critère | Estimation |
|---|---|
| Exploitation | active (KEV ou autre source), preuve de concept publique, aucune |
| Automatisable | oui si le vecteur CVSS indique réseau, complexité faible, sans privilège ni interaction |
| Impact technique | total si confidentialité *et* intégrité élevées ; sans vecteur, total si CVSS ≥ 9 |
| Impact sur la mission | criticité de l'actif : vital = fort ; important ou inconnu = moyen ; sinon faible |

### 3.4 Analyse de ce PC

**Failles des logiciels.** Chaque logiciel reconnu (environ 50 produits courants, plus Windows) est recherché dans NVD par deux requêtes : les failles décrites par plage de versions, et celles qui citent la version exacte. Trois cas sont distingués : vulnérable, aucune faille connue, *non vérifiable*. Les logiciels non reconnus sont listés : leur sécurité n'est pas évaluée. Les 30 failles les plus prioritaires de chaque logiciel sont suivies ; le total reste affiché.

Une faille publiée il y a plus de deux ans sans aucune version précisée est écartée, car NVD en garde des années 2000 pour des logiciels toujours vivants. Leur nombre est affiché sous le tableau.

**Score de protection (0-100).** Moyenne pondérée de 15 réglages : conforme = 1, à améliorer = 0,5, à corriger = 0. Les points non vérifiables sont exclus du calcul. Les failles logicielles n'entrent pas dans ce score.

| Poids | Indicateurs |
|---|---|
| 20 | Mises à jour Windows en attente, antivirus |
| 15 | Pare-feu |
| 8 à 10 | Version de Windows prise en charge, chiffrement du disque, dernier correctif, contrôle de compte |
| 5 | Démarrage sécurisé, compte administrateur, bureau à distance, ouverture de session automatique, SMBv1 |
| 3 | Protection LSA, redémarrage en attente, programmes à l'écoute du réseau |

**Clôture automatique.** Quand un logiciel est mis à jour ou désinstallé, ses failles passent à « Corrigé ». Elles sont rouvertes si la version vulnérable revient. Si NVD n'a pas pu être interrogé, rien n'est clôturé.

### 3.5 Analyse SOC

La collecte retient les failles publiées depuis 30 jours et celles ajoutées au catalogue KEV depuis 90 jours, pour une cinquantaine de technologies courantes. Au-delà, elle garde les failles exploitées ou dont l'EPSS atteint 10 %. Pour chaque technologie, seules les 14 failles récentes les plus menaçantes sont gardées, en plus des failles exploitées : ce n'est pas un inventaire exhaustif.

Score sur 100 = exploitation (40) + importance de l'actif (25) + exposition réseau (20) + protections manquantes (15).

| Priorité | Score | Délai proposé |
|---|---|---|
| P1 | 80 et plus | 24 h si l'actif est accessible depuis Internet ou si un rançongiciel utilise la faille, sinon 48 h |
| P2 | 60 à 79 | 7 jours |
| P3 | 40 à 59 | 30 jours |

- Une faille exploitée, sans compte, sur un actif accessible depuis Internet est toujours P1.
- Une faille n'est écartée pour sa version que si vous avez indiqué une version précise et que l'éditeur publie des plages. Sinon elle reste affichée « à vérifier ».
- Windows, Exchange, IIS, SharePoint et SQL Server se corrigent par numéro KB : l'application ne sait pas si le correctif est déjà installé. Utilisez « Marquer comme traitée ».
- Les failles réglées par un même correctif sont regroupées sous la plus grave. Les mises à jour de Windows étant cumulatives, l'application propose la dernière connue.
- Pour Ubuntu, l'avis de Canonical prime : une faille déclarée « non concerné » est écartée, et un correctif pas encore publié est signalé comme tel.
- Les textes sont rédigés automatiquement à partir des fiches publiques. Les requêtes Splunk sont des modèles non testés sur votre environnement. La pondération est propre au projet.
- **Une seule liste** : l'analyse lit l'inventaire. On le remplit depuis la page *Analyse SOC* (technologies à cocher, une ligne par machine) ou par un fichier CSV. Une description faite avant la version 1.6 rejoint l'inventaire au premier lancement. Les logiciels de *Mon PC* restent à part, avec leur propre analyse.
- **Plusieurs machines du même produit** : chacune est comparée avec sa version, seules celles qui sont touchées sont citées, et la plus exposée fixe le score.
- **Démonstration** : la quitter, ou enregistrer vos équipements, retire ceux de la démonstration et les failles qui leur étaient liées, sauf les failles importées que vous avez prises en charge.
- **À l'accueil**, un équipement ajouté depuis la page fait apparaître les failles du catalogue KEV ajoutées depuis 30 jours. Pour y suivre toutes les failles d'une version, ajoutez son CPE par CSV. Retirer un équipement ne clôt pas les failles déjà suivies.
- **Suivi** : chaque alerte peut recevoir un responsable et une échéance. Le délai conseillé est proposé, vous pouvez le changer. Les retards s'affichent à l'accueil, et la page se filtre par responsable ou par retard. Le suivi vaut pour toutes les failles réglées par le même correctif.
- **Risque accepté** : motif, personne qui décide et date de fin sont obligatoires, pour un an au plus. L'alerte quitte la liste et le compte des urgences, puis revient le lendemain de la date de fin, ou dès que sa priorité monte ou que des attaques apparaissent. Les risques acceptés figurent dans le rapport SOC. Une fin d'acceptation et un retard se voient dans l'application, et peuvent déclencher un rappel.
- **Tickets** : « Créer un ticket » ouvre votre outil et vous validez vous-même. L'application n'enregistre que l'adresse de l'outil, jamais de mot de passe ni de clé d'accès. Le numéro noté sur l'alerte devient un lien ; l'état du ticket n'est pas relu.
  - **GLPI** : titre et description remplis, pour les comptes qui ont l'interface technicien. Comportement lu dans le code de GLPI 10 et de la version en développement, non décrit dans sa documentation.
  - **ServiceNow** : nouvel incident avec titre et description remplis, par la méthode que décrit l'éditeur. L'affichage « workspace » peut l'ignorer.
  - **Jira** : les liens de création remplis sont [désactivés depuis la version 9](https://confluence.atlassian.com/jirakb/how-to-create-issues-using-direct-html-links-in-jira-159474.html). L'outil s'ouvre et la description est copiée, prête à coller.
  - Quand la description est remplie par le lien, le nom de vos équipements reste dans l'historique du navigateur et les journaux du serveur de tickets. Décochez « Remplir aussi la description » pour l'éviter.
- **Noms déclaratifs** : l'application n'a pas de comptes. Responsable et décideur sont du texte libre, sans valeur de signature. Seule la dernière décision est gardée.
- **Notifications** (page *Alertes*, désactivées par défaut) : une nouvelle alerte P1, ou P1 et P2, est envoyée une fois aux canaux choisis, puis de nouveau si sa priorité monte. Contrôle toutes les 30 minutes : avec le serveur en continu (sauf `AUTO_SYNC=0`), sans serveur tant que l'application est ouverte. Ce qui apparaît quand vous décrivez ou modifiez l'infrastructure n'est pas envoyé. Si tous les envois échouent, un nouvel essai a lieu au contrôle suivant. Le message contient le nom des équipements concernés, leur produit et leur version.
- **Rappels** (même endroit, désactivés par défaut) : un message par jour au plus, au premier contrôle à partir de 8 h, réunit les alertes en retard, les risques acceptés qui prennent fin dans 7 jours ou moins, et ceux à réexaminer parce que l'acceptation est finie ou que la faille s'est aggravée. Pour une acceptation de moins de 14 jours, le préavis est réduit à la moitié de sa durée. La même chose est répétée une fois par semaine tant qu'elle n'est pas réglée ; changer l'échéance ou la date de fin repart de zéro. Sans serveur, le rappel ne part que si l'application est ouverte, et jamais par e-mail. Le message contient en plus le responsable, le numéro de ticket et le motif d'acceptation.
- **Votre description reste sur votre poste** (navigateur, ou base du serveur), hormis les équipements cités dans les notifications que vous activez. L'application télécharge le même fichier public pour tout le monde et fait le tri localement.

### 3.6 Depuis votre dernière visite

- **Comparaison** : l'accueil garde une photo des failles suivies et des alertes SOC, et la compare à l'état actuel. Une pause de 30 minutes sépare deux visites. « Marquer comme vu » fait repartir la comparaison de maintenant.
- **Nouvelle** : absente de la photo. **Aggravée** : priorité plus haute, ou attaques désormais constatées. Les failles réglées par un même correctif sont réunies sur une ligne.
- **Vos propres changements ne comptent pas** : une faille n'est annoncée que si elle touche un équipement déjà présent et inchangé. Ajouter une machine ou préciser une version ne produit donc pas de fausses nouveautés.
- **La photo reste dans le navigateur**, aussi en mode serveur : chaque personne a son propre point de comparaison, et un autre navigateur repart de zéro. Elle n'est pas dans la sauvegarde. Restaurer, vider ou ouvrir la démonstration la remet à zéro.

---

## 4. Schéma de données (SQLite)

```
asset (id PK, name, vendor, product, version, cpe, perimeter, exposure[external|internal|isolated], criticality[1-4], owner)
cve   (id PK, title, description, vendor, product, cwe, published_at, modified_at,
       cvss31_score/vector, cvss40_score/vector, cvss_source, epss_score/percentile/date,
       kev, kev_date_added, kev_due_date, kev_ransomware, exploited, exploit_sources JSON, poc_public,
       affected JSON[{product, versions, fixed}], remediation, mitigation, refs JSON, source, ingested_at, updated_at)
cve_asset (cve_id FK, asset_id FK, matched_by[cpe|name|manual|…])           -- n-n CVE ↔ actifs
tracking  (cve_id PK FK, status[new|in_progress|mitigated|fixed|not_applicable], assignee,
           detected_at, status_changed_at, resolved_at, exposure_override, criticality_override,
           priority_score, priority_tier)                                    -- cycle de vie, séparé de la « connaissance »
activity  (id, cve_id, kind[note|status|alert|ingest|assign], author, body, from_status, to_status, created_at)
alert_rule  (id, name, enabled, match[any|all], conditions JSON, mode[realtime|digest], channel_ids JSON, …)
channel     (id, name, type[log|webhook|slack|teams|email], enabled, config JSON)
alert_event (id, rule_id, cve_id, tier, priority, reasons JSON, mode, status[pending_digest|sent|partial|failed|no_channel],
             delivery JSON, created_at, delivered_at, UNIQUE(rule_id, cve_id, tier))
ingestion_run (id, source, started_at, finished_at, status, stats JSON, error)
setting (key PK, value JSON)   -- sla_days, watch_keywords, last_digest_date, demo
```

Principes : l'ingestion ne touche jamais `tracking` (le travail des analystes n'est pas écrasé) ; les fiches rédigées localement ne sont pas remplacées par le NVD (seuls scores, exploitation et champs vides sont rafraîchis) ; le score calculé est persisté dans `tracking` pour les consommateurs SQL (BI, SIEM).

---

## 5. Sources de données et fréquences

| Source | Apport | Fréquence | Mise en œuvre |
|---|---|---|---|
| **CISA KEV** | Exploitation active confirmée, usage par rançongiciels, action requise | Quotidienne (jours ouvrés) | Fichier JSON complet ; met à jour les CVE suivies et importe les entrées des 30 derniers jours qui touchent l'inventaire (nom éditeur/produit) ou un mot-clé surveillé |
| **NVD API 2.0** | Nouvelles CVE, CVSS 3.1 / 4.0, CWE, configurations CPE | Toutes les 2 h | Incrémental par `lastModStartDate/EndDate` (fenêtre ≤ 120 j, pages de 2 000, pause 6,5 s sans clé / 0,7 s avec clé) |
| **FIRST EPSS** | Probabilité d'exploitation à 30 jours et centile | Quotidienne (publication vers 00 h UTC) | API par lots de 100 CVE suivies |
| **CERT-FR (ANSSI)** | Alertes et avis en français | Deux fois par jour | Données ouvertes JSON, lues par `scripts/build-news.js` (le site n'autorise pas la lecture depuis une page web) |
| À ajouter | Avis éditeurs, CVE List V5 (cvelistV5), OSV, EUVD (ENISA) | — | Voir § 9 |

Rapprochement avec l'inventaire (`src/shared/matcher.js`) :
1. **CPE 2.3** : même éditeur et produit, version exacte ou plage `versionStart/End{Including,Excluding}` ; comparaison de versions tolérante (`7.2.10`, `22.7R2.5`, `9.6p1`, `14.1-47.46`, `2.15.0-rc1`) ; une version CPE « - » n'est jamais traitée comme « toutes versions ».
2. **Nom éditeur / produit** pour KEV, qui ne publie pas de CPE.
3. **Mots-clés surveillés** : CVE suivie même sans actif (exposition inconnue) — utile car le NVD met souvent plusieurs jours à publier les CPE. L'éditeur est alors déduit du CNA (`psirt@fortinet.com` → Fortinet) ; quand l'analyse NVD arrive, la CVE est automatiquement rattachée aux actifs concernés et sa priorité recalculée.

### Page Actualité : comment lire les chiffres

- **Période** : 30 jours complets, comparés aux 30 précédents. En dessous de 10 cas, l'écart est donné en nombre et non en pourcentage.
- **Monde** : CVE publiées par NVD, hors CVE rejetées. Une CVE qui touche plusieurs éditeurs compte pour chacun d'eux, donc la somme des éditeurs dépasse le total.
- **Attaques constatées** : entrées du catalogue CISA KEV, à leur date d'ajout. Le délai affiché va de la publication de la faille à cet ajout, pas à la première attaque réelle.
- **France** : publications du CERT-FR. Elles ne mesurent pas les attaques subies en France. Les avis mensuels de l'année sont datés d'après la numérotation, car la liste publique ne donne que la dernière révision.
- **Un volume élevé n'est pas une mauvaise note** : certains éditeurs, comme le noyau Linux, déclarent une CVE pour presque chaque correctif.
- **« Dans votre inventaire »** est calculé sur votre poste ; rien n'est envoyé.

La collecte (NVD : plus de 35 000 fiches) est trop lourde pour un navigateur. Elle tourne donc dans GitHub Actions, et l'application télécharge un seul fichier d'environ 250 Ko. Si la collecte s'arrête, la page affiche le dernier relevé avec sa date et un avertissement au bout de trois jours. GitHub suspend les tâches planifiées après 60 jours sans activité sur le dépôt : il suffit de les réactiver dans l'onglet *Actions*.

**Ce qui sort de votre poste.** La synchronisation ne transmet aucune donnée d'inventaire, hormis les identifiants CVE suivis (EPSS). L'analyse du PC envoie à NVD le **nom et la version des logiciels reconnus**, rien d'autre : ni nom du PC, ni compte, ni fichiers, ni logiciels non reconnus. Le relevé reste dans `%LOCALAPPDATA%\VeilleCVE` et dans le navigateur.

---

## 6. Alertes

**Conditions** (combinables en OU / ET) : CVSS min., EPSS min., priorité min., niveaux, décision SSVC, exploitation active, CISA KEV, rançongiciel, exposition, mots-clés, éditeurs, périmètres ; statuts concernés (par défaut Nouveau + En cours).

**Modes** : *temps réel* (une notification par CVE, regroupées au-delà de 3 pour éviter l'inondation) ou *digest quotidien* (envoyé à `DIGEST_HOUR`, une CVE n'y figure qu'une fois par canal).

**Déduplication** : une alerte par (règle, CVE, niveau) ; une nouvelle alerte n'est émise que si le niveau **s'aggrave** (escalade Moyenne → Élevée → Critique). Chaque alerte est tracée dans l'historique de la CVE.

**Canaux** (onglet *Alertes*, bouton « Tester ») :

| Type | Configuration | Format |
|---|---|---|
| Journal local | — | Console du serveur (démo, tests) |
| Webhook | URL + secret HMAC facultatif | `POST` JSON `{type: "cve.alert" | "cve.digest" | "cve.reminder", sent_at, summary, alerts[]}` (chaque alerte : CVE, niveau, priorité, CVSS, EPSS, exploitation, actifs, règle, raisons, lien) ; en-tête `X-Veille-Signature: sha256=<hmac hex du corps>` — à brancher sur un SIEM/SOAR (Splunk HEC via proxy, Sentinel Logic App, TheHive, n8n…) |
| Slack | URL de webhook entrant | Message Block Kit |
| Microsoft Teams | URL d'un flux *Workflows* « Publier dans un canal lorsqu'une demande webhook est reçue » | Adaptive Card |
| E-mail | Destinataires ; serveur via `SMTP_*` | Texte + HTML ; authentification refusée sans TLS |

L'URL d'un webhook Slack/Teams valant secret, l'interface n'en affiche que l'hôte ; le secret HMAC est masqué et conservé tel quel à la modification.

---

## 7. API REST (extrait)

| Méthode | Route | Rôle |
|---|---|---|
| GET | `/api/dashboard?…filtres` | Météo, contributeurs, périmètres, KPIs, tendance 90 j, détections hebdo, éditeurs |
| GET | `/api/news` | Actualité monde et France, par éditeur |
| GET / PUT | `/api/soc` | Failles, équipements et protections / enregistrement `{rows[], removed[], controls}` |
| GET | `/api/visit` | État que l'accueil compare à la visite précédente |
| PUT | `/api/soc/done` | Alertes traitées ou à reprendre `{ids[], done}` |
| PUT | `/api/soc/follow` | Suivi d'une alerte `{id, action}` : `assign` avec `{owner, due}`, `accept` avec `{reason, by, until}`, `ticket` avec `{ref}`, ou `resume` |
| PUT | `/api/soc/ticket-tool` | Outil de tickets `{tool, url, fill}`, `tool` valant `glpi`, `jira`, `servicenow` ou `other` |
| GET | `/api/soc/summary` | Alertes SOC par priorité, trois plus urgentes, derniers envois |
| PUT | `/api/soc/watch` | Notifications SOC `{enabled, remind, level: "P1" ou "P2", channel_ids[]}` |
| GET | `/api/cves?…filtres&sort=&dir=&page=&page_size=` | Liste paginée (tri : priority, cvss, epss, detected, published, sla, id, vendor, status) |
| GET | `/api/cves/export.csv?…` | Export CSV (UTF-8, `;`, protégé contre l'injection de formules) |
| GET / PATCH | `/api/cves/:id` | Fiche complète / statut, assignation, ajustements, note |
| POST | `/api/cves/:id/notes` | Ajout d'une note |
| PATCH | `/api/cves` | Traitement groupé `{ids[], status, assignee, note}`, tout ou rien |
| POST | `/api/assets/import` | Import CSV de l'inventaire `{csv, mode: "merge" ou "replace"}` |
| GET/POST/PUT/DELETE | `/api/rules[/:id]`, `/api/channels[/:id]` | Règles et canaux ; `POST /api/channels/:id/test` |
| GET / POST | `/api/alerts`, `/api/alerts/evaluate`, `/api/alerts/digest` | Historique, évaluation, envoi du digest |
| GET / POST | `/api/sources`, `/api/sync` | État des sources, synchronisation à la demande |
| POST / DELETE | `/api/demo` | Ouvrir la démonstration (application vide uniquement) / la quitter |
| PUT | `/api/settings` | Mots-clés surveillés, délais SLA |

Filtres : `q`, `tier`, `status`, `ssvc`, `exploited=yes|no`, `exposure`, `vendor`, `product`, `asset`, `perimeter`, `cvss_min`, `cvss_max`, `epss_min`, `published_from/to`, `detected_from/to`, `detected_within` (jours), `overdue=yes`. Dans l'interface, les filtres s'appliquent à la page *Vulnérabilités* ; l'accueil ne se filtre que par périmètre. L'URL reprend ces paramètres : une vue filtrée se partage par simple lien.

---

## 8. Premier démarrage et démonstration

Au premier lancement, l'application ne contient que les règles d'alerte et les canaux proposés (seul le journal local est actif). Tant que rien n'est renseigné, l'accueil montre par où commencer, sans indice, et aucune source n'est interrogée automatiquement pour l'inventaire.

La démonstration s'ouvre avec « Voir la démonstration » et se quitte depuis le bandeau. Elle n'est proposée que dans une application vide et refuse de s'ouvrir si un canal d'envoi est actif, pour ne pas lui envoyer de fausses alertes. Une application déjà ouverte avant la version 1.7 garde ses données, démonstration comprise.

Les CVE sont **réelles et publiques** (NetScaler CVE-2025-7775, React2Shell, WSUS, Redis « RediShell », Ivanti Connect Secure, regreSSHion, ESXi, Terrapin…) avec leurs vecteurs CVSS (vérifiés par les tests). Les résumés, les scores EPSS et les dates de détection sont **illustratifs** ; l'inventaire, les statuts, les équipes et les notes sont **fictifs**. Un bandeau le rappelle sur toutes les pages. Une synchronisation remplace scores, EPSS et statut KEV par les valeurs officielles.

Pour partir de votre propre inventaire : page *Analyse SOC*, ou page *Réglages* → *Modèle CSV*, compléter le fichier (avec les CPE si possible), puis *Importer un CSV*.

---

## 9. Sécurité

- Écoute sur `127.0.0.1` par défaut ; **aucune authentification** dans ce prototype : ne pas exposer sur un réseau sans reverse proxy authentifiant (voir § 10).
- En-têtes : CSP stricte (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`.
- Requêtes modifiantes : contrôle d'origine (anti-CSRF), `Content-Type: application/json` exigé, corps limité à 2 Mo.
- Fichier HTML : CSP n'autorisant que le script fourni (empreinte SHA-256). Les données et secrets de canaux y sont stockés **en clair** dans le navigateur : à réserver à un poste de confiance.
- Lanceur Windows : écoute sur `localhost` uniquement ; l'en-tête `Host` est contrôlé et un en-tête propre à l'application est exigé, donc un autre site web ne peut ni lire le relevé ni lancer une analyse. Un autre programme du même PC le pourrait.
- Données échappées à l'affichage ; liens externes en `rel="noopener noreferrer"` et limités à http/https.
- Le fichier de sauvegarde contient la description de votre infrastructure : ne le partagez pas.
- Secrets : SMTP uniquement par variables d'environnement ; URL de webhook et secret HMAC jamais renvoyés à l'interface.
- Export CSV neutralisé contre l'injection de formules (`=`, `+`, `-`, `@`).

---

## 10. Limites connues et pistes d'évolution

**Limites de l'analyse du PC** : Windows seulement ; failles de Microsoft 365 non comparables par version ; pas d'analyse des fichiers, des bibliothèques embarquées ni des extensions de navigateur ; l'automatisation s'arrête quand l'application est fermée. Elle complète un antivirus ou un outil d'entreprise, elle ne les remplace pas.

**Limites générales** : historique météo reconstitué avec les scores actuels (pas d'instantanés) ; pas de prise en compte des configurations CPE « ET » (plateforme) ni des mises à jour CPE (`h1`, `sp2`) — le rapprochement est volontairement prudent (faux positifs plutôt que faux négatifs) ; mono-utilisateur, mono-organisation.

**Évolutions proposées**, par ordre de valeur :

1. **Authentification et rôles** : SSO OIDC/SAML (Entra ID, Keycloak), rôles lecteur / analyste / administrateur, journal d'audit des actions.
2. **Ticketing** : création automatique de tickets Jira / ServiceNow / GLPI depuis une règle, synchronisation bidirectionnelle du statut et de l'assigné, lien dans la fiche.
3. **SIEM / SOAR** : export continu (syslog CEF, Splunk HEC, Sentinel), corrélation avec les détections (IoC KEV), enrichissement par la CTI interne.
4. **Inventaire vivant** : connecteurs CMDB (l'import CSV existe), scanners (Tenable, Qualys, Rapid7, Wazuh, Defender TVM) et SBOM CycloneDX/SPDX via OSV pour les dépendances applicatives.
5. **Sources** : avis éditeurs (Microsoft MSRC CVRF, Cisco openVuln, Fortinet PSIRT, Palo Alto), CVE List V5 pour les CVE en attente d'analyse NVD, EUVD (ENISA), exploits publics (ExploitDB, Metasploit, Nuclei templates).
6. **Pilotage** : table d'instantanés quotidiens (météo exacte dans le temps), envoi planifié du rapport de direction, SLA par périmètre, exceptions/risques acceptés avec date d'expiration.
7. **Exports** : XLSX, JSON, flux iCal des échéances SLA, API tokens pour la BI.
8. **Scoring** : évaluations SSVC publiées par la CISA (Vulnrichment) à la place des estimations, CVSS environnemental par actif, pondérations ajustables dans l'interface, historique EPSS.
9. **Industrialisation** : PostgreSQL, file de messages pour l'ingestion, conteneur Docker, multi-entités (filiales), haute disponibilité.
