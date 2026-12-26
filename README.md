# 🔭 Identity-Threat-Intelligence-Lab

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-C8102E?logoColor=white)
![STIX](https://img.shields.io/badge/STIX_2.1-4B0082?logoColor=white)
![Wazuh](https://img.shields.io/badge/Wazuh-3585F9?logoColor=white)
![AbuseIPDB](https://img.shields.io/badge/AbuseIPDB-FF5722?logoColor=white)
![AlienVault OTX](https://img.shields.io/badge/AlienVault_OTX-00C7B7?logoColor=white)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

---

> 🚧 **En construction.** Ce repo documente la méthode et l'architecture avant le code : le MVP
> (pipeline d'enrichissement IOC) n'est pas encore écrit. Rien ci-dessous n'est à exécuter pour
> l'instant — voir « État d'avancement » en fin de document pour ce qui existe réellement.

### *Enrichir les alertes de détection par la Threat Intelligence, pour prioriser le risque identitaire*

Ce lab prolonge deux projets déjà en place :

- [**Kubernetes-Kind-HA-Lab**](https://github.com/Anne-LaureS/Kubernetes-Kind-HA-Lab) : la détection
  (SIEM Wazuh, réseau pfSense/Suricata, WAF, Zero Trust Okta) — la source des alertes.
- [**IAM-Governance-Roadmap**](https://github.com/Anne-LaureS/IAM-Governance-Roadmap) : le scoring du
  risque IAM — le consommateur du renseignement produit ici.

Ce repo ne reconstruit ni l'un ni l'autre. Son unique rôle : prendre une alerte de détection, l'enrichir
avec du renseignement sur la menace (CTI), la relier à une identité et ses privilèges, et produire un
résultat exploitable par le scoring existant.

---

### 🗺️ En un coup d'œil

Le risque traité (en rouge), ce que fait le dépôt, ce qu'il apporte. Une couleur par dépôt, la même dans tout le portfolio.

```mermaid
%%{init: {"flowchart":{"wrappingWidth":220}}}%%
flowchart TB
  R["❓ Une alerte de détection ne dit pas\nqui est menacé, ni à quel point"]:::risk
  DET["☸️ Kubernetes-Kind-HA-Lab<br/>Wazuh, Suricata, WAF,<br/>Zero Trust Okta"]:::k8s
  CTI["🔭 Identity-Threat-Intelligence-Lab<br/>enrichissement IOC,<br/>corrélation identité"]:::aud
  GOV["⚖️ IAM-Governance-Roadmap<br/>scoring du risque IAM"]:::gov
  V["✅ Risque priorisé par identité,<br/>pas seulement par alerte"]:::value
  R --> DET --> CTI --> GOV --> V
  classDef risk fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d
  classDef value fill:#ffffff,stroke:#1f2328,stroke-width:2px,color:#1f2328
  classDef aud fill:#ccfbf1,stroke:#0d9488,stroke-width:2px,color:#1f2328
  classDef gov fill:#e2e8f0,stroke:#475569,stroke-width:2px,color:#1f2328
  classDef k8s fill:#ede9fe,stroke:#7c3aed,stroke-width:2px,color:#1f2328
```

---

### 📑 Sommaire

1. [Concepts CTI utilisés](#-1-concepts-cti-utilisés)
2. [Architecture cible](#-2-architecture-cible)
3. [Structure du repo](#-3-structure-du-repo)
4. [Prérequis](#-4-prérequis)
5. [État d'avancement](#-5-état-davancement)

---

# 📚 1. Concepts CTI utilisés

Avant le code, la méthode. Ces quatre cadres structurent tout l'enrichissement produit par ce lab —
sans eux, un pipeline qui appelle une API de réputation IP n'est qu'un script, pas de la Threat
Intelligence.

### 🔹 Diamond Model (relier un évènement)

Chaque évènement de détection relie 4 éléments :

```mermaid
flowchart TB
  A["Adversaire"] --- I["Infrastructure"]
  I --- C["Capacité"]
  C --- Vi["Victime"]
  Vi --- A
```

- **Adversaire** : qui attaque (souvent inconnu au départ).
- **Infrastructure** : IP, domaine, serveur C2 utilisé.
- **Capacité** : l'outil ou la technique (malware, script, exploit).
- **Victime** : le système ou l'identité ciblée.

Appliqué à l'alerte JA3 du lab purple team (`sid:9000010`, voir Kubernetes-Kind-HA-Lab section 15) :
**Capacité** = client scripté (`curl`), **Infrastructure** = `192.168.182.50`, **Victime** = la VM
cible. L'**Adversaire** reste à qualifier — c'est le rôle de l'enrichissement CTI externe.

### 🔹 Cyber Kill Chain (à quel stade l'attaque en est)

`Reconnaissance → Weaponization → Delivery → Exploitation → Installation → C2 → Actions on objectives`

Plus l'interception a lieu tôt dans la chaîne, moins l'incident coûte cher. Un scan de ports
(`sid:9000001`) = étape 1. Une session RDP hors bastion (règle Wazuh `100201`) = bien plus tard,
proche de l'objectif final : la gravité n'est pas la même alerte à alerte, elle dépend du stade.

### 🔹 Pyramid of Pain (David Bianco) — ce qui distingue un vrai enrichissement CTI

```
        TTP              ← coûteux à changer pour l'attaquant
       Outils
  Artefacts réseau/hôte
      Domaines
         IP
        Hash            ← trivial à changer pour l'attaquant
```

Un indicateur bas dans la pyramide (hash, IP) se contourne en quelques minutes. Un **TTP** (sa méthode
de travail) ne se change pas du jour au lendemain — détecter dessus a beaucoup plus de valeur. La
règle JA4 du lab (`sid:9000011`, accès direct par IP sans SNI) en est un bon exemple : elle ne dépend
d'aucune IP ni hash précis, elle détecte un comportement. Ce lab doit toujours indiquer, pour chaque
indicateur enrichi, sa position dans cette pyramide — pas seulement sa valeur brute.

### 🔹 TLP (Traffic Light Protocol) — comment ce lab diffuse ses données

| Niveau | Diffusion |
|---|---|
| TLP:RED | Les seules personnes de l'échange |
| TLP:AMBER+STRICT | Organisation uniquement |
| TLP:AMBER | Organisation + partenaires directs |
| TLP:GREEN | Communauté sécurité, pas le public |
| TLP:CLEAR | Diffusion libre |

Ce repo est public : toute donnée qu'il publie (exemples, JSON de démonstration) est donc **TLP:CLEAR**
par construction — jamais une vraie IP de menace active ni un indicateur encore exploitable. Aucune
donnée brute de sécurité n'est publiée telle quelle (voir « Prérequis »).

### 🔹 Système Admiralty/OTAN — noter la fiabilité d'un indicateur

Un indicateur CTI n'est jamais simplement vrai/faux. Il porte deux notes indépendantes :

- **Fiabilité de la source** : `A` (toujours fiable) → `F` (ne peut être jugée)
- **Crédibilité de l'information** : `1` (confirmée par d'autres sources) → `6` (ne peut être jugée)

Un indicateur noté `B2` (source généralement fiable, info probablement vraie) n'a pas le même poids
qu'un `F6`. Le pipeline de ce lab attache cette note à chaque enrichissement plutôt qu'un simple
booléen `threat: true/false` — voir le format JSON en section 2.

---

# 🏗️ 2. Architecture cible

```mermaid
%%{init: {"flowchart":{"wrappingWidth":180}, "themeVariables":{"fontSize":"12px"}}}%%
flowchart TB
  W["☸️ Wazuh<br/>alerte brute"]:::k8s
  N["🔭 Normalisation<br/>event_id, username, IOC"]:::aud
  E["🌐 Enrichissement IOC<br/>AbuseIPDB / OTX<br/>+ notation Admiralty"]:::aud
  P["📐 Position Pyramid of Pain<br/>de l'indicateur utilisé"]:::aud
  I["🪪 Contexte identité<br/>Okta : rôles, privilèges"]:::okta
  J["📄 JSON enrichi<br/>TLP:CLEAR"]:::value
  G["⚖️ IAM-Governance-Roadmap<br/>scoring existant"]:::gov
  W --> N --> E --> P --> I --> J --> G
  classDef k8s fill:#ede9fe,stroke:#7c3aed,stroke-width:2px,color:#1f2328
  classDef aud fill:#ccfbf1,stroke:#0d9488,stroke-width:2px,color:#1f2328
  classDef okta fill:#dbeafe,stroke:#2563eb,stroke-width:2px,color:#1f2328
  classDef gov fill:#e2e8f0,stroke:#475569,stroke-width:2px,color:#1f2328
  classDef value fill:#ffffff,stroke:#1f2328,stroke-width:2px,color:#1f2328
```

**Format de sortie prévu** (exemple, pas encore produit par du code réel) :

```json
{
  "event_id": "wazuh-100502-001",
  "identity": "purple-lab-ubunt-yuh",
  "indicator": { "type": "ip", "value": "203.0.113.42" },
  "pyramid_of_pain": "ip",
  "source": { "name": "AbuseIPDB", "reliability": "B", "credibility": "2" },
  "mitre_techniques": ["T1595"],
  "iam_context": { "privileged": false, "roles": ["standard-user"] },
  "tlp": "CLEAR"
}
```

Ce JSON est le contrat d'interface avec `IAM-Governance-Roadmap` (dashboard statique GitHub Pages) :
publié comme fichier statique, récupéré côté client par `fetch()`, jamais de backend à ajouter côté
Governance Roadmap.

---

# 🗂️ 3. Structure du repo

```
Identity-Threat-Intelligence-Lab/
├── README.md
├── LICENSE
├── src/              # pipeline d'enrichissement (à venir)
├── examples/         # alertes Wazuh et JSON enrichis d'exemple (TLP:CLEAR)
└── docs/             # notes complémentaires (sources CTI, méthodologie)
```

---

# ✅ 4. Prérequis

- Une instance Wazuh produisant déjà des alertes réelles (celle de
  [Kubernetes-Kind-HA-Lab](https://github.com/Anne-LaureS/Kubernetes-Kind-HA-Lab)).
- Une clé API gratuite [AbuseIPDB](https://www.abuseipdb.com/) et/ou
  [AlienVault OTX](https://otx.alienvault.com/) — jamais commitées, toujours en variable
  d'environnement.
- Python 3.11+.

⚠️ Aucune IP, aucun indicateur réel issu d'une source commerciale/payante ne sera commité dans
`examples/` : uniquement des valeurs de démonstration (RFC 5737, `203.0.113.0/24` etc.) ou des
indicateurs déjà publics et dépréciés.

---

# 🚧 5. État d'avancement

| Étape | Statut |
|---|---|
| Théorie et architecture (ce document) | ✅ Fait |
| Normalisation d'une alerte Wazuh réelle | ⬜ À faire |
| Enrichissement IOC (1 source externe) | ⬜ À faire |
| Notation Admiralty + position Pyramid of Pain | ⬜ À faire |
| Corrélation identité (contexte Okta) | ⬜ À faire |
| Export JSON consommé par IAM-Governance-Roadmap | ⬜ À faire |

---

## 📜 Licence

Publié sous licence [MIT](LICENSE) © 2026 Anne-LaureS : réutilisation libre, à condition de conserver
la mention de l'auteur.
