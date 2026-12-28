<p align="center">
  <a href="https://anne-laures.github.io/Identity-Threat-Intelligence-Lab/">
    <img src="assets/cti-board-accueil.png" width="500" alt="CTI Board : traitez d'abord ce qui compte">
  </a>
</p>

# 🔭 Identity-Threat-Intelligence-Lab

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-C8102E?logoColor=white)
![STIX](https://img.shields.io/badge/STIX_2.1-4B0082?logoColor=white)
![Wazuh](https://img.shields.io/badge/Wazuh-3585F9?logoColor=white)
![AbuseIPDB](https://img.shields.io/badge/AbuseIPDB-FF5722?logoColor=white)
![AlienVault OTX](https://img.shields.io/badge/AlienVault_OTX-00C7B7?logoColor=white)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

---

### *Enrichir les alertes de détection par la Threat Intelligence, pour prioriser le risque identitaire*

Ce lab prolonge trois projets déjà en place :

- [**Kubernetes-Kind-HA-Lab**](https://github.com/Anne-LaureS/Kubernetes-Kind-HA-Lab) : la détection
  (SIEM Wazuh, réseau pfSense/Suricata, WAF, Zero Trust Okta) : la source des alertes.
- [**IAM-Governance-Roadmap**](https://github.com/Anne-LaureS/IAM-Governance-Roadmap) : le scoring du
  risque IAM : la source des identités. Ses fiches affichent en retour les alertes de CTI Board.
- [**IAM-Access-Recertification**](https://github.com/Anne-LaureS/IAM-Access-Recertification) : le registre
  des comptes techniques : leur propriétaire, leurs droits et le résultat de leur revue.

Ce repo ne reconstruit aucun d'eux. Son unique rôle : prendre une alerte de détection, l'enrichir
avec du renseignement sur la menace (CTI), la relier à une identité et ses privilèges puis produire un
résultat exploitable par le scoring existant.

**Le besoin en renseignement**, la question à laquelle ce lab répond : *parmi les alertes reçues,
lesquelles menacent un compte à privilèges ou déjà à risque et doivent être traitées en premier ?*

---

## 🖥️ L'application : CTI Board

*Lab expérimental : les alertes affichées sont des détections documentées, retranscrites au format Wazuh.*

**Quelle alerte traiter en premier, pourquoi et comment ?** CTI Board classe les alertes du lab,
explique chaque point du score, montre quel compte est visé puis accompagne le traitement.

**Ce que le contexte change :** sur les alertes du lab, Wazuh seul en place **5 à égalité** au niveau 12.
CTI Board en fait ressortir **3**, celles qui visent un compte à privilèges. Le bouton **Wazuh seul**
de l'onglet Alertes montre la différence.

**Traiter l'alerte :**

1. La passer de « À traiter » à « En cours » puis « Traitée ».
2. Cocher les mesures réalisées. Pour plusieurs règles, la commande est préparée : on la copie, on la
   relit et on la lance soi-même.
3. Ajouter un commentaire, donner son avis (il corrige le score) puis exporter le compte rendu en PDF.

Le board **n'exécute rien** : il est public et sans serveur, il ne doit détenir aucun identifiant
d'administrateur. Le suivi reste dans le navigateur.

![CTI Board, vue d'ensemble : chiffres clés, répartition par priorité et stades des attaques](assets/cti-board-ensemble.png)

![CTI Board, onglet Alertes : file classée et fiche détaillée](assets/cti-board-alertes.png)

| Écran | Ce qu'on y trouve |
|---|---|
| Accueil | Le problème, la méthode et les limites |
| Vue d'ensemble | Chiffres clés, répartition par priorité, courbe par heure (si les alertes sont datées), alertes à traiter (score de 12 ou plus), stades de la Kill Chain, alertes reliées par la même adresse |
| Alertes | File classée ou vue Wazuh seul, fiche (score, traitement, commandes, identité, Diamond Model, MITRE ATT&CK), export STIX et compte rendu PDF. Les répétitions d'une même alerte tiennent sur une ligne |
| Identités | Les 92 identités d'IAM-Governance-Roadmap et les comptes techniques, avec un filtre sur chaque colonne |
| Indicateurs | Adresses IP et techniques MITRE ATT&CK observées |
| Méthode | Calcul du score, réponses possibles, notation Admiralty, Pyramid of Pain, TLP |

### 👉 [Ouvrir CTI Board en ligne](https://anne-laures.github.io/Identity-Threat-Intelligence-Lab/)

🧭 **Première fois ?** Le bouton **Visite guidée**, en haut de l'application, la présente en 8 étapes.

Français et anglais. Pour l'ouvrir sur sa machine, sans installation ni serveur :

```bash
git clone https://github.com/Anne-LaureS/Identity-Threat-Intelligence-Lab.git
```

puis ouvrir `docs/index.html` dans un navigateur. Après une modification des données du dossier
`data/`, régénérer avec `python3 src/build_board.py`.

---

### 🗺️ En un coup d'œil

Le risque traité (en rouge), ce que fait le dépôt, ce qu'il apporte. Une couleur par dépôt, la même dans tout le portfolio.

```mermaid
%%{init: {"flowchart":{"wrappingWidth":150,"nodeSpacing":20,"rankSpacing":25}, "themeVariables":{"fontSize":"14px"}}}%%
flowchart LR
  R["❓ Alerte : qui est<br/>menacé, à quel point ?"]:::risk
  DET["☸️ Kubernetes-<br/>Kind-HA-Lab<br/>détection"]:::k8s
  CTI["🔭 Identity-Threat-<br/>Intelligence-Lab<br/>enrichissement"]:::aud
  GOV["⚖️ IAM-Governance-<br/>Roadmap<br/>scoring IAM"]:::gov
  V["✅ Risque priorisé<br/>par identité"]:::value
  REC["♻️ IAM-Access-<br/>Recertification<br/>comptes techniques"]:::rec
  R --> DET --> CTI --> GOV --> V
  REC --> CTI
  classDef risk fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d
  classDef value fill:#ffffff,stroke:#1f2328,stroke-width:2px,color:#1f2328
  classDef aud fill:#ccfbf1,stroke:#0d9488,stroke-width:2px,color:#1f2328
  classDef gov fill:#e2e8f0,stroke:#475569,stroke-width:2px,color:#1f2328
  classDef k8s fill:#ede9fe,stroke:#7c3aed,stroke-width:2px,color:#1f2328
  classDef rec fill:#dcfce7,stroke:#16a34a,stroke-width:2px,color:#1f2328
```

---

### 📑 Sommaire

1. [Concepts CTI utilisés](#-1-concepts-cti-utilisés)
2. [Architecture cible](#️-2-architecture-cible)
3. [Structure du repo](#️-3-structure-du-repo)
4. [Prérequis](#-4-prérequis)
5. [Mode opératoire](#️-5-mode-opératoire)
6. [État d'avancement](#-6-état-davancement)

---

# 📚 1. Concepts CTI utilisés

Avant le code, la méthode. Ces cadres structurent tout l'enrichissement produit par ce lab.
Sans eux, un pipeline qui appelle une API de réputation IP n'est qu'un script, pas de la Threat
Intelligence.

### 🔹 Cycle du renseignement (où se situe ce lab)

```mermaid
%%{init: {"flowchart":{"wrappingWidth":140,"nodeSpacing":18,"rankSpacing":22,"padding":6}, "themeVariables":{"fontSize":"12px"}}}%%
flowchart TB
  subgraph haut[" "]
    direction LR
    B["1. Besoin"] --> C["2. Collecte<br/>Wazuh"] --> T["3. Traitement<br/>normalisation"]
  end
  subgraph bas[" "]
    direction LR
    A["4. Analyse<br/>notation, score"] --> D["5. Diffusion<br/>CTI Board, STIX"] --> R["6. Retour<br/>avis dans le score"]
  end
  haut --> bas
  style haut fill:none,stroke:none
  style bas fill:none,stroke:none
```

Le **retour** : chaque alerte peut être notée « justifiée » (+2) ou « faux positif » (-5) dans CTI Board.
L'avis est retenu pour la même règle, le même compte et la même adresse : si l'alerte revient, son score en
tient compte. Il reste dans le navigateur.

### 🔹 Diamond Model (relier un évènement)

Chaque évènement de détection relie 4 éléments :

```mermaid
%%{init: {"flowchart":{"nodeSpacing":10,"rankSpacing":30,"padding":6}, "themeVariables":{"fontSize":"12px"}}}%%
flowchart LR
  A["Adversaire"] --- I["Infrastructure"] --- Vi["Victime"]
  A --- C["Capacité"] --- Vi
```

- **Adversaire** : qui attaque (souvent inconnu au départ).
- **Infrastructure** : IP, domaine, serveur C2 utilisé.
- **Capacité** : l'outil ou la technique (malware, script, exploit).
- **Victime** : le système ou l'identité ciblée.

Appliqué à l'alerte JA3 du lab purple team (`sid:9000010`, voir Kubernetes-Kind-HA-Lab section 15) :
**Capacité** = client scripté (`curl`), **Infrastructure** = `192.168.182.50`, **Victime** = la VM
cible. L'**Adversaire** est ici connu puisqu'il s'agit d'un test purple team. Sur une attaque réelle, il
resterait à qualifier.

### 🔹 Cyber Kill Chain (à quel stade l'attaque en est)

`Reconnaissance → Weaponization → Delivery → Exploitation → Installation → Command and Control → Actions on Objectives`

Plus l'interception a lieu tôt dans la chaîne, moins l'incident coûte cher. Un scan de ports
(`sid:9000001`) = étape 1. Une session RDP hors bastion (règle Wazuh `100201`) = bien plus tard,
proche de l'objectif final : la gravité n'est pas la même alerte à alerte, elle dépend du stade.

### 🔹 Pyramid of Pain (David Bianco) : ce qui distingue un vrai enrichissement CTI

<p align="center">
  <img src="assets/pyramid-of-pain.svg" width="640" alt="Pyramid of Pain : du hash, trivial à changer pour l'attaquant, au TTP, très difficile à changer">
</p>

Plus on monte, plus la détection gêne l'attaquant.

Un indicateur bas dans la pyramide (hash, IP) se contourne en quelques minutes. Un **TTP** (sa méthode
de travail) ne se change pas du jour au lendemain : détecter dessus a beaucoup plus de valeur. La
règle `100201` du lab (RDP en contournant le bastion) en est un bon exemple : elle ne dépend d'aucune
IP ni d'aucun hash, elle détecte un comportement. Chaque indicateur enrichi porte sa position dans
cette pyramide et pas seulement sa valeur brute.

### 🔹 Courses of Action (que faire)

La matrice de Lockheed Martin classe les réponses possibles à une attaque. CTI Board en retient deux
pour chaque alerte : **Perturber** (agir sur l'attaque en cours) et **Refuser** (empêcher qu'elle
recommence). Ce sont des propositions du lab : rien n'est exécuté automatiquement.

### 🔹 TLP (Traffic Light Protocol) : comment ce lab diffuse ses données

| Niveau | Diffusion |
|---|---|
| TLP:RED | Les seules personnes de l'échange |
| TLP:AMBER+STRICT | Organisation uniquement |
| TLP:AMBER | Organisation + partenaires directs |
| TLP:GREEN | Communauté sécurité, pas le public |
| TLP:CLEAR | Diffusion libre |

Ce repo est public : toute donnée qu'il publie (exemples, JSON de démonstration) est donc **TLP:CLEAR**
par construction : jamais une vraie IP de menace active ni un indicateur encore exploitable. Aucune
donnée brute de sécurité n'est publiée telle quelle (voir « Prérequis »).

### 🔹 Système Admiralty/OTAN : noter la fiabilité d'un indicateur

Un indicateur CTI n'est jamais simplement vrai/faux. Il porte deux notes indépendantes :

- **Fiabilité de la source** : `A` (toujours fiable) → `F` (ne peut être jugée)
- **Crédibilité de l'information** : `1` (confirmée par d'autres sources) → `6` (ne peut être jugée)

Un indicateur noté `B2` (source généralement fiable, info probablement vraie) n'a pas le même poids
qu'un `F6`. Le pipeline de ce lab attache cette note à chaque enrichissement plutôt qu'un simple
booléen `threat: true/false` (voir le format JSON en section 2).

### 🔹 Limites de l'analyse

- **La règle Wazuh pèse le plus lourd** : son niveau est repris tel quel (souvent 12), contre 3 points
  pour un compte à privilèges. Une règle mal calibrée fausse donc le classement.
- **Une IP interne n'apporte aucun renseignement externe** : c'est le cas des alertes publiées ici.
- **Une alerte sans compte identifié perd les points d'identité** : elle peut être sous-classée.
- **Le stade de la Kill Chain et les réponses sont choisis à la main**, règle par règle : une règle
  non prévue n'en a pas.
- **Risque de biais de confirmation** : la même personne a écrit les détections et le score.
- **Les commandes proposées ont été essayées une fois** sur le lab, pas dans toutes les situations.

### 🔹 Références

- Caltagirone, Pendergast, Betz : [The Diamond Model of Intrusion Analysis](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf)
- Lockheed Martin : [Cyber Kill Chain](https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html)
- Hutchins, Cloppert, Amin : [Intelligence-Driven Computer Network Defense](https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf) (Courses of Action)
- David Bianco : [The Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- FIRST : [Traffic Light Protocol](https://www.first.org/tlp/)
- MITRE : [ATT&CK](https://attack.mitre.org/)

---

# 🏗️ 2. Architecture cible

```mermaid
%%{init: {"flowchart":{"wrappingWidth":180,"nodeSpacing":20,"rankSpacing":25}, "themeVariables":{"fontSize":"12px"}}}%%
flowchart TB
  subgraph collecte[" "]
    direction LR
    W["☸️ Wazuh<br/>alerte brute"]:::k8s
    N["🔭 Normalisation<br/>event_id, compte, IOC"]:::aud
    E["🌐 Enrichissement<br/>AbuseIPDB, OTX"]:::aud
    P["📐 Notation<br/>Admiralty, Pyramid of Pain"]:::aud
    W --> N --> E --> P
  end
  subgraph exploitation[" "]
    direction LR
    I["🪪 Contexte identité<br/>comptes, privilèges"]:::okta
    J["📄 JSON enrichi, STIX<br/>et CTI Board"]:::value
    G["⚖️ IAM-Governance-Roadmap<br/>scoring existant"]:::gov
    I --> J --> G
  end
  collecte --> exploitation
  style collecte fill:none,stroke:none
  style exploitation fill:none,stroke:none
  classDef k8s fill:#ede9fe,stroke:#7c3aed,stroke-width:2px,color:#1f2328
  classDef aud fill:#ccfbf1,stroke:#0d9488,stroke-width:2px,color:#1f2328
  classDef okta fill:#dbeafe,stroke:#2563eb,stroke-width:2px,color:#1f2328
  classDef gov fill:#e2e8f0,stroke:#475569,stroke-width:2px,color:#1f2328
  classDef value fill:#ffffff,stroke:#1f2328,stroke-width:2px,color:#1f2328
```

**Format de sortie** (un élément, obtenu avec la démonstration de la section 5) :

```json
{
  "event_id": "wazuh-100201-1000000.1",
  "timestamp": "2026-12-27T10:00:00.000+0000",
  "rule": {
    "id": "100201",
    "level": 12,
    "description": "RDP hors bastion sur DC1.example.local (exemple)"
  },
  "host": "DC1.example.local",
  "identity": "demo-admin",
  "indicator": {
    "type": "ip",
    "value": "203.0.113.42",
    "scope": "documentation"
  },
  "mitre_techniques": [
    "T1021.001"
  ],
  "enrichment_status": "simule",
  "pyramid_of_pain": "ip",
  "source": {
    "name": "AbuseIPDB",
    "reliability": "B",
    "credibility": "2",
    "confidence_score": 90,
    "total_reports": 37
  },
  "iam_context": {
    "privileged": true,
    "roles": [
      "domain-admin"
    ]
  },
  "tlp": "CLEAR"
}
```

Le lien avec `IAM-Governance-Roadmap` passe par un fichier statique, sans serveur : CTI Board publie
[`docs/data/cti-alerts.json`](docs/data/cti-alerts.json) (compte, règle, description, score) et la fiche
identité d'AccessRisk le lit par `fetch()`. Seules les alertes publiées y figurent, jamais les vraies.

---

# 🗂️ 3. Structure du repo

```
Identity-Threat-Intelligence-Lab/
├── README.md
├── LICENSE
├── assets/           # illustrations
├── src/
│   ├── normalize.py  # 1. alerte Wazuh -> format unique
│   ├── enrich.py     # 2. réputation de l'IP (AbuseIPDB, OTX)
│   ├── rating.py     # 3. notation Admiralty, Pyramid of Pain
│   ├── identity.py   # 4. rôles et privilèges du compte
│   ├── pipeline.py   # 5. enchaînement et export JSON
│   ├── priority.py   # classement des alertes, point par point
│   ├── build_board.py # données de CTI Board
│   ├── commands.py   # commandes proposées à l'analyste
│   ├── okta_live.py  # utilisateurs et rôles lus dans Okta
│   └── export_stix.py # export STIX 2.1
├── data/             # alertes retranscrites, identités de Governance et comptes techniques
├── docs/             # CTI Board (ouvrir docs/index.html)
├── examples/         # données fictives de démonstration et export STIX du lab
└── tests/            # python3 -m unittest discover -s tests
```

---

# ✅ 4. Prérequis

Chaque niveau du mode opératoire ajoute un besoin au précédent.

| Niveau | Ce qu'il faut |
|---|---|
| 1. Démonstration | Git et Python 3.11 ou plus, sous Linux ou WSL. Aucune bibliothèque à installer |
| 2. AbuseIPDB | Une clé API gratuite [AbuseIPDB](https://www.abuseipdb.com/), toujours en variable d'environnement et jamais commitée |
| 2 bis. AlienVault OTX (facultatif) | Une clé API gratuite [AlienVault OTX](https://otx.alienvault.com/), dans la variable `OTX_API_KEY` |
| 3. Vraies alertes | Une instance Wazuh qui produit des alertes, ici celle de [Kubernetes-Kind-HA-Lab](https://github.com/Anne-LaureS/Kubernetes-Kind-HA-Lab) |

⚠️ Aucune IP ni aucun indicateur réel issu d'une source commerciale ou payante ne sera commité dans
`examples/` : uniquement des valeurs de démonstration (RFC 5737, `203.0.113.0/24` etc.), des adresses
privées du lab ou des indicateurs déjà publics et dépréciés.

---

# ▶️ 5. Mode opératoire

## Comment ça marche, sur un exemple

Un compte administrateur ouvre une session RDP sans passer par le bastion. Wazuh lève l'alerte
`100201`. Seule, elle dit *ce qui s'est passé*. Le pipeline ajoute de quoi décider *quoi traiter en
premier* :

| Étape | Question posée | Réponse dans l'exemple (données fictives) |
|---|---|---|
| 1. Normaliser | Qui, depuis où ? | `demo-admin`, depuis `203.0.113.42` |
| 2. Enrichir | Cette IP est-elle connue ? | 37 signalements, score de 90 sur 100 |
| 3. Noter | Peut-on le croire ? | `B2` : source généralement fiable, information probablement vraie |
| 4. Corréler | Que peut faire ce compte ? | Administrateur du domaine |
| 5. Exporter | Qui peut recevoir le résultat ? | JSON marqué TLP |

## Niveau 1 : la démonstration (sans clé ni cluster)

```bash
git clone https://github.com/Anne-LaureS/Identity-Threat-Intelligence-Lab.git
cd Identity-Threat-Intelligence-Lab

# Vérifier l'installation : la dernière ligne doit être « OK »
python3 -m unittest discover -s tests

# Lancer le pipeline sur les deux alertes d'exemple
python3 src/pipeline.py examples/alertes-wazuh.jsonl \
  --identities examples/identites.json \
  --simulate examples/abuseipdb-simule.json --tlp CLEAR
```

Deux évènements doivent s'afficher :

- `100201` : `credibility` à `2` et `privileged` à `true`. C'est l'alerte à traiter en premier.
- `100502` : IP interne (`non_interroge`) et aucun compte, donc `iam_context` à `null`.

## Exporter en STIX 2.1 (sans clé ni cluster)

[STIX](https://oasis-open.github.io/cti-documentation/) est le format standard d'échange du
renseignement sur la menace, lu par des plateformes comme
[OpenCTI](https://github.com/OpenCTI-Platform/opencti).

```bash
python3 src/export_stix.py
```

Le résultat est écrit dans [`examples/cti-board-stix.json`](examples/cti-board-stix.json). Le bouton
**Exporter en STIX** de l'onglet Alertes télécharge le même contenu depuis CTI Board.

| Dans CTI Board | Objet STIX |
|---|---|
| Alerte | `incident` |
| Compte visé | `user-account` |
| Adresse IP | `ipv4-addr` |
| Technique MITRE ATT&CK | `attack-pattern` |
| Que faire | `course-of-action` |
| Liens entre eux | `relationship` |
| Diffusion | `marking-definition` (TLP:CLEAR, nommé `white` dans la norme) |

Un `indicator` n'est créé que pour une IP publique jugée suspecte par la source externe. Les alertes
publiées ne contiennent que des IP internes : le fichier n'en a donc aucun. Il a été contrôlé avec le
validateur officiel d'OASIS (`stix2-validator`). L'import dans une plateforme reste à essayer.

Sur de vraies alertes, ajouter `--alerts /tmp/alerte-reelle.jsonl` : le fichier part alors dans `out/`,
ignoré par Git et marqué `AMBER`.

## Niveau 2 : interroger vraiment AbuseIPDB

<p align="center">
  <a href="https://www.abuseipdb.com/"><img src="assets/abuseipdb.png" width="240" alt="Logo AbuseIPDB"></a>
  <br>
  <sub>AbuseIPDB : la source de réputation IP utilisée par ce lab</sub>
</p>

[AbuseIPDB](https://www.abuseipdb.com/) est une application web où les administrateurs signalent les
IP qui les attaquent. Le pipeline l'interroge par son API, ce qui demande une clé personnelle.

1. **Créer la clé dans l'application web** :
   - créer un compte gratuit sur [abuseipdb.com](https://www.abuseipdb.com/register) et le confirmer
     par e-mail ;
   - une fois connecté, ouvrir l'onglet **API** de son compte ;
   - cliquer sur **Create Key** et la nommer, par exemple `identity-threat-intelligence-lab` ;
   - la copier dans un gestionnaire de mots de passe. Elle ne doit jamais aller dans le dépôt, une
     capture d'écran ou une discussion. En cas de fuite, la supprimer et en créer une autre.
2. La charger dans le terminal sans qu'elle s'affiche ni reste dans l'historique :

   ```bash
   read -rsp "Clé AbuseIPDB : " ABUSEIPDB_API_KEY && export ABUSEIPDB_API_KEY
   ```

3. Remplacer l'IP fictive par une IP publique inoffensive (`8.8.8.8`, le DNS de Google) et lancer
   sans `--simulate` :

   ```bash
   sed 's/203.0.113.42/8.8.8.8/' examples/alertes-wazuh.jsonl > /tmp/test-public.jsonl
   python3 src/pipeline.py /tmp/test-public.jsonl --identities examples/identites.json
   ```

4. Lire `enrichment_status` sur le premier évènement :

   | Valeur | Signification |
   |---|---|
   | `ok` | AbuseIPDB a répondu |
   | `cle_absente` | La variable n'est pas définie dans ce terminal |
   | `erreur : HTTP Error 401…` | Clé refusée |
   | `erreur : HTTP Error 429…` | Quota atteint |
   | `non_interroge` | IP interne : rien n'a été envoyé |

## Niveau 2 bis : la seconde source, AlienVault OTX (facultatif)

<p align="center">
  <a href="https://otx.alienvault.com/"><img src="assets/alienvault-otx.png" width="240" alt="Logo AlienVault OTX"></a>
  <br>
  <sub>AlienVault OTX : la seconde source, pour recouper</sub>
</p>

[AlienVault OTX](https://otx.alienvault.com/) est une application web communautaire de partage
d'indicateurs, regroupés par campagne (les « pulses »). Elle sert à **recouper** : la note Admiralty `1`
(« confirmée par d'autres sources ») n'est donnée que si OTX confirme une IP déjà notée `2` par
AbuseIPDB.

1. **Récupérer la clé dans l'application web** :
   - créer un compte gratuit sur [otx.alienvault.com](https://otx.alienvault.com/) et le confirmer par
     e-mail ;
   - une fois connecté, ouvrir les réglages de son compte (**Settings**) ;
   - copier la valeur **OTX Key** dans un gestionnaire de mots de passe. Comme pour AbuseIPDB, elle ne
     va ni dans le dépôt ni dans une capture d'écran.
2. La charger dans le terminal :

   ```bash
   read -rsp "Clé OTX : " OTX_API_KEY && export OTX_API_KEY
   ```

3. Vérifier que la source répond :

   ```bash
   PYTHONPATH=src python3 -c 'from enrich import confirmation; print(confirmation({"value": "8.8.8.8", "scope": "public"}))'
   ```

   Le résultat attendu est `('ok', {'pulses': 0})` : OTX répond et ne rattache cette adresse à aucune
   campagne.

Le pipeline ne consulte OTX que si AbuseIPDB a répondu et seulement pour une IP publique. Pour voir la
note `1` sans aucune clé, ajouter `--simulate-otx examples/otx-simule.json` à la commande du niveau 1 :
`credibility` passe de `2` à `1`.

## Niveau 3 : sur de vraies alertes

Il faut le cluster de
[Kubernetes-Kind-HA-Lab](https://github.com/Anne-LaureS/Kubernetes-Kind-HA-Lab) démarré.

1. Récupérer les alertes du lab sur chaque manager. Wazuh les range par jour : la commande lit aussi les
   jours précédents, compressés ou non.

   ```bash
   for p in master worker; do
     kubectl exec -n wazuh wazuh-manager-$p-0 -c wazuh-manager -- sh -c \
       'cd /var/ossec/logs/alerts; find . -mindepth 2 -name "*.json" -exec cat {} +; find . -name "*.json.gz" -exec zcat {} +' |
       grep -E '"id":"(100201|100211|100212|100303|100304|100312|100313|100401|100502)"'
   done > /tmp/alerte-reelle.jsonl
   ```

2. Décrire les comptes du lab dans un fichier **hors du dépôt**, sur le modèle de
   [`examples/identites.json`](examples/identites.json) :

   ```bash
   cp examples/identites.json ~/identites-lab.json
   nano ~/identites-lab.json
   ```

3. Lancer le pipeline. Le résultat reste dans `out/`, ignoré par Git et marqué `AMBER` :

   ```bash
   python3 src/pipeline.py /tmp/alerte-reelle.jsonl \
     --identities ~/identites-lab.json --out out/enrichi.json
   ```

4. Les voir dans CTI Board, depuis la racine du dépôt :

   ```bash
   python3 src/build_board.py --alerts /tmp/alerte-reelle.jsonl
   ```

   Ouvrir ensuite `docs/index.html` sur sa machine : le pied de page indique « Données locales ». Ces
   alertes sont écrites dans `docs/data/local.js`, ignoré par Git : elles ne sont jamais publiées.
   Supprimer ce fichier pour revenir aux données du lab.

5. Facultatif : lire les utilisateurs et les rôles d'administration directement dans Okta. Le jeton reste
   dans le terminal et le résultat dans `local.js`. Les rôles hérités d'un groupe ne sont pas lus.

   ```bash
   read -rp "Domaine Okta : " OKTA_DOMAIN && export OKTA_DOMAIN
   read -rsp "Jeton API Okta : " OKTA_API_TOKEN && export OKTA_API_TOKEN
   python3 src/build_board.py --alerts /tmp/alerte-reelle.jsonl --okta
   ```

⚠️ Une IP de lab privée n'est pas envoyée à AbuseIPDB : `non_interroge` est alors le résultat normal.

---

# 🚧 6. État d'avancement

Le pipeline, CTI Board et les deux sources externes fonctionnent. Voici ce qui reste à faire.

| Reste à faire | Aujourd'hui |
|---|---|
| Traiter de vraies alertes Okta | Essayé en local sur de vraies alertes de DC1 (avec leur compte), WAF et Suricata. Les vraies alertes restent sur la machine, elles ne sont pas publiées |
| Ajuster le score et les seuils de notation | Barèmes choisis pour le lab, confrontés à peu d'alertes réelles |
| Importer l'export STIX dans une plateforme comme OpenCTI | Fichier validé, import non essayé |
| Changer réellement un mot de passe depuis la commande proposée | Simulé avec `-WhatIf` sur DC1 |
| Ajouter une vidéo de démonstration | La visite guidée est dans l'application, la vidéo reste à tourner |

---

## 📜 Licence

Publié sous licence [MIT](LICENSE) © 2026 Anne-LaureS : réutilisation libre, à condition de conserver
la mention de l'auteur.
