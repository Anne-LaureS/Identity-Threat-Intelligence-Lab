window.CTI_EVENTS = [
 {
  "event_id": "wazuh-100201-r1",
  "timestamp": null,
  "rule": {
   "id": "100201",
   "level": 12,
   "description": "RDP hors bastion sur DC1 : session ouverte par SOCIETY\\Administrateur"
  },
  "host": "DC1.society.local",
  "identity": "Administrateur",
  "indicator": {
   "type": "ip",
   "value": "192.168.10.1",
   "scope": "internal"
  },
  "mitre_techniques": [
   "T1021.001"
  ],
  "enrichment_status": "non_interroge",
  "pyramid_of_pain": "ip",
  "source": null,
  "iam_context": {
   "name": "Compte intégré Windows",
   "department": "",
   "level": null,
   "governance_score": null,
   "privileged": true,
   "factors": [
    "Absent du référentiel Governance"
   ],
   "origin": "Windows"
  },
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "Session RDP directe observée dans le dashboard Wazuh"
  },
  "priority": {
   "score": 15,
   "reasons": [
    [
     "Niveau de la règle Wazuh",
     12
    ],
    [
     "Compte à privilèges",
     3
    ]
   ]
  },
  "kill_chain": "Actions on Objectives",
  "actions": [
   [
    "Perturber",
    "Fermer la session et changer le mot de passe du compte Administrateur."
   ],
   [
    "Refuser",
    "N'autoriser le RDP vers DC1 que depuis le bastion."
   ]
  ]
 },
 {
  "event_id": "wazuh-100211-r2",
  "timestamp": null,
  "rule": {
   "id": "100211",
   "level": 12,
   "description": "Privilège accordé hors JIT : adm-cbonnin ajouté à PAM-Privileged-Test"
  },
  "host": "DC1.society.local",
  "identity": "adm-cbonnin",
  "indicator": null,
  "mitre_techniques": [
   "T1098"
  ],
  "enrichment_status": "sans_indicateur",
  "pyramid_of_pain": null,
  "source": null,
  "iam_context": {
   "name": "Christophe Bonnin",
   "department": "",
   "level": "LOW",
   "governance_score": 0,
   "privileged": true,
   "factors": [
    "Application critique",
    "Droit privilégié"
   ],
   "origin": "IAM-Governance-Roadmap"
  },
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "Ajout manuel par Administrateur, sans passer par le JIT"
  },
  "priority": {
   "score": 15,
   "reasons": [
    [
     "Niveau de la règle Wazuh",
     12
    ],
    [
     "Compte à privilèges",
     3
    ]
   ]
  },
  "kill_chain": "Installation",
  "actions": [
   [
    "Perturber",
    "Retirer adm-cbonnin du groupe PAM-Privileged-Test et vérifier l'origine de l'ajout."
   ],
   [
    "Refuser",
    "Réserver la modification des groupes PAM au circuit JIT."
   ]
  ]
 },
 {
  "event_id": "wazuh-100312-r3",
  "timestamp": "2026-11-28T13:41:00",
  "rule": {
   "id": "100312",
   "level": 12,
   "description": "Okta : jeton de rafraîchissement réutilisé après rotation"
  },
  "host": null,
  "identity": null,
  "indicator": null,
  "mitre_techniques": [
   "T1550.001"
  ],
  "enrichment_status": "sans_indicateur",
  "pyramid_of_pain": null,
  "source": null,
  "iam_context": null,
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "Journal système Okta réel du lab : Okta a révoqué la chaîne de jetons"
  },
  "priority": {
   "score": 12,
   "reasons": [
    [
     "Niveau de la règle Wazuh",
     12
    ]
   ]
  },
  "kill_chain": "Exploitation",
  "actions": [
   [
    "Perturber",
    "Révoquer les sessions et les jetons du compte puis vérifier son poste."
   ],
   [
    "Refuser",
    "Garder la rotation des jetons et raccourcir leur durée de vie."
   ]
  ]
 },
 {
  "event_id": "wazuh-100304-r5",
  "timestamp": null,
  "rule": {
   "id": "100304",
   "level": 12,
   "description": "Okta : rôle Read-only Admin accordé à wazuh-okta-logs"
  },
  "host": null,
  "identity": null,
  "indicator": null,
  "mitre_techniques": [
   "T1098.003"
  ],
  "enrichment_status": "sans_indicateur",
  "pyramid_of_pain": null,
  "source": null,
  "iam_context": null,
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "Journal Okta réel, semaine du 23 au 29/11/2026"
  },
  "priority": {
   "score": 12,
   "reasons": [
    [
     "Niveau de la règle Wazuh",
     12
    ]
   ]
  },
  "kill_chain": "Installation",
  "actions": [
   [
    "Perturber",
    "Vérifier que l'attribution est voulue, sinon retirer le rôle."
   ],
   [
    "Refuser",
    "Soumettre tout rôle d'administration à une approbation."
   ]
  ]
 },
 {
  "event_id": "wazuh-100502-r7",
  "timestamp": null,
  "rule": {
   "id": "100502",
   "level": 12,
   "description": "Suricata : empreintes JA3 et JA4 d'un client scripté"
  },
  "host": null,
  "identity": null,
  "indicator": {
   "type": "ip",
   "value": "192.168.182.50",
   "scope": "internal"
  },
  "mitre_techniques": [
   "T1190"
  ],
  "enrichment_status": "non_interroge",
  "pyramid_of_pain": "ip",
  "source": null,
  "iam_context": null,
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "curl lancé depuis Kali_PURPLE, sid 9000010 et 9000011"
  },
  "priority": {
   "score": 12,
   "reasons": [
    [
     "Niveau de la règle Wazuh",
     12
    ]
   ]
  },
  "kill_chain": "Reconnaissance",
  "actions": [
   [
    "Perturber",
    "Vérifier que ce client est attendu, sinon bloquer l'IP."
   ],
   [
    "Refuser",
    "Limiter l'accès à l'application aux noms d'hôte attendus."
   ]
  ]
 },
 {
  "event_id": "wazuh-100313-r4",
  "timestamp": "2026-11-30",
  "rule": {
   "id": "100313",
   "level": 10,
   "description": "Okta : utilisateur supprimé par iam-jml-provisioning"
  },
  "host": null,
  "identity": "iam-jml-provisioning",
  "indicator": null,
  "mitre_techniques": [
   "T1531"
  ],
  "enrichment_status": "sans_indicateur",
  "pyramid_of_pain": null,
  "source": null,
  "iam_context": null,
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "Erreur de mise au point, corrigée dans Okta depuis"
  },
  "priority": {
   "score": 10,
   "reasons": [
    [
     "Niveau de la règle Wazuh",
     10
    ]
   ]
  },
  "kill_chain": "Actions on Objectives",
  "actions": [
   [
    "Perturber",
    "Suspendre le provisionnement et lister les comptes supprimés."
   ],
   [
    "Refuser",
    "Limiter le compte de service à la désactivation, sans droit de suppression."
   ]
  ]
 },
 {
  "event_id": "wazuh-100401-r6",
  "timestamp": null,
  "rule": {
   "id": "100401",
   "level": 8,
   "description": "WAF : requête malveillante bloquée par ModSecurity"
  },
  "host": null,
  "identity": null,
  "indicator": {
   "type": "ip",
   "value": "192.168.182.50",
   "scope": "internal"
  },
  "mitre_techniques": [
   "T1190"
  ],
  "enrichment_status": "non_interroge",
  "pyramid_of_pain": "ip",
  "source": null,
  "iam_context": null,
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "Test purple team depuis Kali_PURPLE"
  },
  "priority": {
   "score": 8,
   "reasons": [
    [
     "Niveau de la règle Wazuh",
     8
    ]
   ]
  },
  "kill_chain": "Delivery",
  "actions": [
   [
    "Perturber",
    "Requête déjà bloquée : bloquer l'IP source si elle insiste."
   ],
   [
    "Refuser",
    "Tenir à jour les règles ModSecurity et corriger l'application visée."
   ]
  ]
 }
];
window.CTI_IDENTITIES = [
 {
  "name": "Mehdi Kaci",
  "department": "IT",
  "level": "MEDIUM",
  "governance_score": 8,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "mkaci",
  "alerts": 0
 },
 {
  "name": "Fabien Guillot",
  "department": "Risques",
  "level": "MEDIUM",
  "governance_score": 7,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié",
   "Recertification non faite"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "fguillot",
  "alerts": 0
 },
 {
  "name": "Karine Dupuis",
  "department": "",
  "level": "MEDIUM",
  "governance_score": 6,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié",
   "Recertification non faite"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "adm-kdupuis",
  "alerts": 0
 },
 {
  "name": "Laurent Roux",
  "department": "",
  "level": "MEDIUM",
  "governance_score": 6,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié",
   "Recertification non faite"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "adm-lroux",
  "alerts": 0
 },
 {
  "name": "Mathieu Fabre",
  "department": "",
  "level": "MEDIUM",
  "governance_score": 6,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié",
   "Recertification non faite"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "adm-mfabre",
  "alerts": 0
 },
 {
  "name": "Pierre Martel",
  "department": "",
  "level": "MEDIUM",
  "governance_score": 6,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié",
   "Recertification non faite"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "adm-pmartel",
  "alerts": 0
 },
 {
  "name": "Sophie Nguyen",
  "department": "",
  "level": "MEDIUM",
  "governance_score": 6,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié",
   "Recertification non faite"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "adm-snguyen",
  "alerts": 0
 },
 {
  "name": "Lucas Baron",
  "department": "Securite",
  "level": "MEDIUM",
  "governance_score": 6,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "lbaron",
  "alerts": 0
 },
 {
  "name": "Arthur Colas",
  "department": "Developpeurs",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "acolas",
  "alerts": 0
 },
 {
  "name": "Etienne Barbier",
  "department": "",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "adm-ebarbier",
  "alerts": 0
 },
 {
  "name": "Bertrand Caron",
  "department": "",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "bcaron",
  "alerts": 0
 },
 {
  "name": "cbenali",
  "department": "",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "cbenali",
  "alerts": 0
 },
 {
  "name": "Enzo Riou",
  "department": "Developpeurs",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "eriou",
  "alerts": 0
 },
 {
  "name": "jdupont",
  "department": "",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "jdupont",
  "alerts": 0
 },
 {
  "name": "Lucie Gaillard",
  "department": "Helpdesk",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "lgaillard",
  "alerts": 0
 },
 {
  "name": "lrousseau",
  "department": "",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "lrousseau",
  "alerts": 0
 },
 {
  "name": "Nicolas Aubert",
  "department": "IT",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "naubert",
  "alerts": 0
 },
 {
  "name": "rmoreau",
  "department": "",
  "level": "LOW",
  "governance_score": 4,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "rmoreau",
  "alerts": 0
 },
 {
  "name": "Julie Masson",
  "department": "Agences",
  "level": "LOW",
  "governance_score": 3,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Accès non justifié après mobilité"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "jmasson",
  "alerts": 0
 },
 {
  "name": "Cecile Durand",
  "department": "Direction",
  "level": "LOW",
  "governance_score": 3,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "cdurand",
  "alerts": 0
 },
 {
  "name": "Elodie Loiseau",
  "department": "Tresorerie",
  "level": "LOW",
  "governance_score": 3,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "eloiseau",
  "alerts": 0
 },
 {
  "name": "Jules Barre",
  "department": "Paiements",
  "level": "LOW",
  "governance_score": 3,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "jbarre",
  "alerts": 0
 },
 {
  "name": "agarcia",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "agarcia",
  "alerts": 0
 },
 {
  "name": "Ambre Jacob",
  "department": "Developpeurs",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "ajacob",
  "alerts": 0
 },
 {
  "name": "Alix Leclerc",
  "department": "Audit-Interne",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "aleclerc",
  "alerts": 0
 },
 {
  "name": "Baptiste Vasseur",
  "department": "Audit-Interne",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "bvasseur",
  "alerts": 0
 },
 {
  "name": "Camille Roussel",
  "department": "Agences",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "croussel",
  "alerts": 0
 },
 {
  "name": "Damien Roy",
  "department": "Achats",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "droy",
  "alerts": 0
 },
 {
  "name": "Emma Bonnet",
  "department": "Agences",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "ebonnet",
  "alerts": 0
 },
 {
  "name": "fandre",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "fandre",
  "alerts": 0
 },
 {
  "name": "Gaspard Fleury",
  "department": "Direction",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "gfleury",
  "alerts": 0
 },
 {
  "name": "Guillaume Renaud",
  "department": "Achats",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "grenaud",
  "alerts": 0
 },
 {
  "name": "Hamza Cherif",
  "department": "Securite",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "hcherif",
  "alerts": 0
 },
 {
  "name": "hlemoine",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "hlemoine",
  "alerts": 0
 },
 {
  "name": "Ines Mercier",
  "department": "Securite",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "imercier",
  "alerts": 0
 },
 {
  "name": "Julien Roche",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "jroche",
  "alerts": 0
 },
 {
  "name": "kdiallo",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "kdiallo",
  "alerts": 0
 },
 {
  "name": "Lena Faure",
  "department": "Developpeurs",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "lfaure",
  "alerts": 0
 },
 {
  "name": "Mathis Leroy",
  "department": "Helpdesk",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "mleroy",
  "alerts": 0
 },
 {
  "name": "Manon Marechal",
  "department": "Risques",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "mmarechal",
  "alerts": 0
 },
 {
  "name": "mmartin",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "mmartin",
  "alerts": 0
 },
 {
  "name": "Nadia Faure",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "nfaure",
  "alerts": 0
 },
 {
  "name": "pbernard",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "pbernard",
  "alerts": 0
 },
 {
  "name": "Pauline Renard",
  "department": "IT",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "prenard",
  "alerts": 0
 },
 {
  "name": "Sarah Colin",
  "department": "Agences",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "scolin",
  "alerts": 0
 },
 {
  "name": "sfontaine",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "sfontaine",
  "alerts": 0
 },
 {
  "name": "Stella Laporte",
  "department": "Risques",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "slaporte",
  "alerts": 0
 },
 {
  "name": "Sabrina Lopes",
  "department": "Achats",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "slopes",
  "alerts": 0
 },
 {
  "name": "Thomas Lambert",
  "department": "Agences",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "tlambert",
  "alerts": 0
 },
 {
  "name": "tnoel",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "tnoel",
  "alerts": 0
 },
 {
  "name": "vlefevre",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "vlefevre",
  "alerts": 0
 },
 {
  "name": "wroux",
  "department": "",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "wroux",
  "alerts": 0
 },
 {
  "name": "Yanis Collet",
  "department": "Risques",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "ycollet",
  "alerts": 0
 },
 {
  "name": "Zoe Petit",
  "department": "Helpdesk",
  "level": "LOW",
  "governance_score": 2,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "zpetit",
  "alerts": 0
 },
 {
  "name": "compte-perso",
  "department": "",
  "level": "LOW",
  "governance_score": 1,
  "privileged": false,
  "factors": [
   "Compte à risque"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "compte-perso",
  "alerts": 0
 },
 {
  "name": "Maxime Chevalier",
  "department": "Credit",
  "level": "LOW",
  "governance_score": 1,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Accès non justifié après mobilité"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "mchevalier",
  "alerts": 0
 },
 {
  "name": "nleroy",
  "department": "",
  "level": "LOW",
  "governance_score": 1,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "nleroy",
  "alerts": 0
 },
 {
  "name": "opetit",
  "department": "",
  "level": "LOW",
  "governance_score": 1,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "opetit",
  "alerts": 0
 },
 {
  "name": "tgirard",
  "department": "",
  "level": "LOW",
  "governance_score": 1,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "tgirard",
  "alerts": 0
 },
 {
  "name": "ymichel",
  "department": "",
  "level": "LOW",
  "governance_score": 1,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "ymichel",
  "alerts": 0
 },
 {
  "name": "Amelie Delmas",
  "department": "Credit",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "adelmas",
  "alerts": 0
 },
 {
  "name": "Christophe Bonnin",
  "department": "",
  "level": "LOW",
  "governance_score": 0,
  "privileged": true,
  "factors": [
   "Application critique",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "adm-cbonnin",
  "alerts": 1
 },
 {
  "name": "Alice Fontaine",
  "department": "ERP",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "afontaine",
  "alerts": 0
 },
 {
  "name": "Alexis Maillard",
  "department": "Tresorerie",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "amaillard",
  "alerts": 0
 },
 {
  "name": "Bastien Henry",
  "department": "Paiements",
  "level": "LOW",
  "governance_score": 0,
  "privileged": true,
  "factors": [
   "Application critique",
   "Séparation des tâches",
   "Cumuls supplémentaires",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "bhenry",
  "alerts": 0
 },
 {
  "name": "Chloe Marchand",
  "department": "Credit",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "cmarchand",
  "alerts": 0
 },
 {
  "name": "Clara Picard",
  "department": "Back-Office",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "cpicard",
  "alerts": 0
 },
 {
  "name": "David Fabre",
  "department": "Paiements",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "dfabre",
  "alerts": 0
 },
 {
  "name": "Ancien Collaborateur (former-employee)",
  "department": "",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique",
   "Compte à risque"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "former-employee",
  "alerts": 0
 },
 {
  "name": "Hector Bertin",
  "department": "Monetique",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "hbertin",
  "alerts": 0
 },
 {
  "name": "Hugo Guerin",
  "department": "Conformite",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "hguerin",
  "alerts": 0
 },
 {
  "name": "Ines Vidal",
  "department": "Credit",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "ividal",
  "alerts": 0
 },
 {
  "name": "Jade Moulin",
  "department": "Monetique",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "jmoulin",
  "alerts": 0
 },
 {
  "name": "Karim Benatia",
  "department": "RH",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [],
  "origin": "IAM-Governance-Roadmap",
  "login": "kbenatia",
  "alerts": 0
 },
 {
  "name": "Karl Meyer",
  "department": "Conformite",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "kmeyer",
  "alerts": 0
 },
 {
  "name": "Laura Carpentier",
  "department": "Conformite",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "lcarpentier",
  "alerts": 0
 },
 {
  "name": "Legacy Admin",
  "department": "",
  "level": "LOW",
  "governance_score": 0,
  "privileged": true,
  "factors": [
   "Application critique",
   "Compte à risque",
   "Droit privilégié"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "legacy-admin",
  "alerts": 0
 },
 {
  "name": "Lea Lemaire",
  "department": "Agences",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [],
  "origin": "IAM-Governance-Roadmap",
  "login": "llemaire",
  "alerts": 0
 },
 {
  "name": "Marion Riviere",
  "department": "Paiements",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "mriviere",
  "alerts": 0
 },
 {
  "name": "Nadir Hamon",
  "department": "Conformite",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "nhamon",
  "alerts": 0
 },
 {
  "name": "Nicolas Perrin",
  "department": "Credit",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "nperrin",
  "alerts": 0
 },
 {
  "name": "Olivier Bourgeois",
  "department": "Back-Office",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "obourgeois",
  "alerts": 0
 },
 {
  "name": "Ancien Utilisateur01",
  "department": "",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique",
   "Compte à risque"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "old-user01",
  "alerts": 0
 },
 {
  "name": "Ancien Utilisateur02",
  "department": "",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique",
   "Compte à risque"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "old-user02",
  "alerts": 0
 },
 {
  "name": "Oceane Zimmer",
  "department": "Paiements",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [],
  "origin": "IAM-Governance-Roadmap",
  "login": "ozimmer",
  "alerts": 0
 },
 {
  "name": "Paul Dumont",
  "department": "Credit",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "pdumont",
  "alerts": 0
 },
 {
  "name": "Romain Poirier",
  "department": "Credit",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "rpoirier",
  "alerts": 0
 },
 {
  "name": "Sofia Brunet",
  "department": "Conformite",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique",
   "Séparation des tâches"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "sbrunet",
  "alerts": 0
 },
 {
  "name": "Stagiaire Conformite2023 (stagiaire-2023)",
  "department": "",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique",
   "Compte à risque"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "stagiaire-2023",
  "alerts": 0
 },
 {
  "name": "Compte Test",
  "department": "",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique",
   "Compte à risque"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "test-user",
  "alerts": 0
 },
 {
  "name": "Theo Tessier",
  "department": "Monetique",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "ttessier",
  "alerts": 0
 },
 {
  "name": "Victor Navarro",
  "department": "Tresorerie",
  "level": "LOW",
  "governance_score": 0,
  "privileged": false,
  "factors": [
   "Application critique"
  ],
  "origin": "IAM-Governance-Roadmap",
  "login": "vnavarro",
  "alerts": 0
 }
];
