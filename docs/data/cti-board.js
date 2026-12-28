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
   "name": "Administrateur",
   "department": "Builtin",
   "level": null,
   "governance_score": null,
   "privileged": true,
   "factors": [],
   "origin": "IAM-Access-Recertification"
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
  ],
  "commands": [
   [
    "Voir les sessions ouvertes sur DC1",
    "quser /server:DC1"
   ],
   [
    "Fermer la session, avec l'identifiant lu ci-dessus",
    "logoff <ID> /server:DC1"
   ],
   [
    "Changer le mot de passe",
    "Set-ADAccountPassword -Identity Administrateur -Reset"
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
  ],
  "commands": [
   [
    "Retirer le compte du groupe",
    "Remove-ADGroupMember -Identity PAM-Privileged-Test -Members adm-cbonnin"
   ],
   [
    "Retrouver qui a fait l'ajout",
    "Get-WinEvent -ComputerName DC1 -FilterHashtable @{LogName='Security';Id=4728,4732,4756} -MaxEvents 20 | Format-List TimeCreated, Message"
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
  "identity": "wazuh-okta-logs",
  "indicator": null,
  "mitre_techniques": [
   "T1098.003"
  ],
  "enrichment_status": "sans_indicateur",
  "pyramid_of_pain": null,
  "source": null,
  "iam_context": {
   "name": "wazuh-okta-logs",
   "department": "Okta",
   "level": null,
   "governance_score": null,
   "privileged": true,
   "factors": [
    "Propriétaire : Lucas Baron",
    "Revue des accès : Conforme"
   ],
   "origin": "IAM-Access-Recertification"
  },
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "Journal Okta réel, semaine du 23 au 29/11/2026"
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
    "Vérifier que l'attribution est voulue, sinon retirer le rôle."
   ],
   [
    "Refuser",
    "Soumettre tout rôle d'administration à une approbation."
   ]
  ],
  "commands": []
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
  "iam_context": {
   "name": "iam-jml-provisioning",
   "department": "Okta",
   "level": null,
   "governance_score": null,
   "privileged": true,
   "factors": [
    "Propriétaire : Lucas Baron",
    "Revue des accès : Conforme"
   ],
   "origin": "IAM-Access-Recertification"
  },
  "tlp": "CLEAR",
  "origin": {
   "repo": "Kubernetes-Kind-HA-Lab",
   "detail": "Erreur de mise au point, corrigée dans Okta depuis"
  },
  "priority": {
   "score": 13,
   "reasons": [
    [
     "Niveau de la règle Wazuh",
     10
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
    "Suspendre le provisionnement et lister les comptes supprimés."
   ],
   [
    "Refuser",
    "Limiter le compte de service à la désactivation, sans droit de suppression."
   ]
  ],
  "commands": [
   [
    "Lister les suppressions dans le journal Okta",
    "curl -G \"https://$OKTA_DOMAIN/api/v1/logs\" --data-urlencode 'filter=eventType eq \"user.lifecycle.delete.initiated\"' -H \"Authorization: SSWS $OKTA_API_TOKEN\""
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
  ],
  "commands": [
   [
    "Révoquer les sessions et les jetons Okta",
    "curl -X DELETE \"https://$OKTA_DOMAIN/api/v1/users/<identifiant-00u>/sessions?oauthTokens=true\" -H \"Authorization: SSWS $OKTA_API_TOKEN\""
   ]
  ],
  "hours": {
   "2026-11-28T13": 1
  }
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
  ],
  "commands": [
   [
    "Bloquer l'adresse sur la VM cible",
    "sudo iptables -I DOCKER-USER -s 192.168.182.50 -j DROP"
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
  ],
  "commands": []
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
 },
 {
  "name": "Administrateur",
  "department": "Builtin",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [],
  "origin": "IAM-Access-Recertification",
  "login": "Administrateur",
  "alerts": 1
 },
 {
  "name": "Invité",
  "department": "Builtin",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [],
  "origin": "IAM-Access-Recertification",
  "login": "Invité",
  "alerts": 0
 },
 {
  "name": "krbtgt",
  "department": "Builtin",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [],
  "origin": "IAM-Access-Recertification",
  "login": "krbtgt",
  "alerts": 0
 },
 {
  "name": "Service Backup (svc-backup)",
  "department": "Service",
  "level": null,
  "governance_score": null,
  "privileged": false,
  "factors": [
   "Propriétaire : Olivier Bourgeois",
   "Revue des accès : Élevé"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "svc-backup",
  "alerts": 0
 },
 {
  "name": "Service BatchSepa (svc-batch-sepa)",
  "department": "Service",
  "level": null,
  "governance_score": null,
  "privileged": false,
  "factors": [
   "Propriétaire : Marion Riviere",
   "Revue des accès : Élevé"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "svc-batch-sepa",
  "alerts": 0
 },
 {
  "name": "Service Deploy (svc-deploy)",
  "department": "Service",
  "level": null,
  "governance_score": null,
  "privileged": false,
  "factors": [
   "Propriétaire : Olivier Bourgeois",
   "Revue des accès : Élevé"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "svc-deploy",
  "alerts": 0
 },
 {
  "name": "Service Monitoring (svc-monitoring)",
  "department": "Service",
  "level": null,
  "governance_score": null,
  "privileged": false,
  "factors": [
   "Propriétaire : Stella Laporte",
   "Revue des accès : Moyen"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "svc-monitoring",
  "alerts": 0
 },
 {
  "name": "Bind Test",
  "department": "Test",
  "level": null,
  "governance_score": null,
  "privileged": false,
  "factors": [
   "Propriétaire : IT",
   "Revue des accès : Désactivé"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "btest",
  "alerts": 0
 },
 {
  "name": "svc-vault-test",
  "department": "Test",
  "level": null,
  "governance_score": null,
  "privileged": false,
  "factors": [
   "Propriétaire : IT",
   "Revue des accès : Désactivé"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "svc-vault-test",
  "alerts": 0
 },
 {
  "name": "adm-bastion-dc",
  "department": "Service",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [
   "Propriétaire : Lucas Baron",
   "Revue des accès : Conforme"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "adm-bastion-dc",
  "alerts": 0
 },
 {
  "name": "svc-jit-pam",
  "department": "Service",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [
   "Propriétaire : Lucas Baron",
   "Revue des accès : Conforme"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "svc-jit-pam",
  "alerts": 0
 },
 {
  "name": "svc-midpoint",
  "department": "Service",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [
   "Propriétaire : Lucas Baron",
   "Revue des accès : Conforme"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "svc-midpoint",
  "alerts": 0
 },
 {
  "name": "iam-debug-m2m",
  "department": "Okta",
  "level": null,
  "governance_score": null,
  "privileged": false,
  "factors": [
   "Propriétaire : Lucas Baron",
   "Revue des accès : Conforme"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "iam-debug-m2m",
  "alerts": 0
 },
 {
  "name": "iam-lab-lecture",
  "department": "Okta",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [
   "Propriétaire : Lucas Baron",
   "Revue des accès : Conforme"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "iam-lab-lecture",
  "alerts": 0
 },
 {
  "name": "wazuh-okta-logs",
  "department": "Okta",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [
   "Propriétaire : Lucas Baron",
   "Revue des accès : Conforme"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "wazuh-okta-logs",
  "alerts": 1
 },
 {
  "name": "iam-jml-provisioning",
  "department": "Okta",
  "level": null,
  "governance_score": null,
  "privileged": true,
  "factors": [
   "Propriétaire : Lucas Baron",
   "Revue des accès : Conforme"
  ],
  "origin": "IAM-Access-Recertification",
  "login": "iam-jml-provisioning",
  "alerts": 1
 }
];
window.CTI_STIX = {
 "type": "bundle",
 "id": "bundle--2323bc49-106e-5c53-b3da-31c3adf49af0",
 "objects": [
  {
   "type": "marking-definition",
   "spec_version": "2.1",
   "id": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
   "created": "2017-01-20T00:00:00.000Z",
   "definition_type": "tlp",
   "name": "TLP:WHITE",
   "definition": {
    "tlp": "white"
   }
  },
  {
   "type": "identity",
   "spec_version": "2.1",
   "id": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "CTI Board",
   "identity_class": "system"
  },
  {
   "type": "incident",
   "spec_version": "2.1",
   "id": "incident--e01172f0-d707-533a-b4a6-79652b113c23",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "RDP hors bastion sur DC1 : session ouverte par SOCIETY\\Administrateur",
   "description": "Score de priorité CTI Board : 15",
   "external_references": [
    {
     "source_name": "wazuh-rule",
     "external_id": "100201"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "user-account",
   "spec_version": "2.1",
   "id": "user-account--e440b020-4d60-5719-8470-9a19c03e25e4",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "account_login": "Administrateur"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--cfd20293-f2a4-5c77-97dd-8ca0e2decd34",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--e01172f0-d707-533a-b4a6-79652b113c23",
   "target_ref": "user-account--e440b020-4d60-5719-8470-9a19c03e25e4",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "ipv4-addr",
   "spec_version": "2.1",
   "id": "ipv4-addr--07376801-e031-50c6-8140-29aaf0e46b82",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "value": "192.168.10.1"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--f9a1915d-c14f-5b07-a8de-2224eed7a409",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--e01172f0-d707-533a-b4a6-79652b113c23",
   "target_ref": "ipv4-addr--07376801-e031-50c6-8140-29aaf0e46b82",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "attack-pattern",
   "spec_version": "2.1",
   "id": "attack-pattern--7ef0d986-0ad1-536d-9332-b9c464c869cc",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Remote Desktop Protocol",
   "external_references": [
    {
     "source_name": "mitre-attack",
     "external_id": "T1021.001",
     "url": "https://attack.mitre.org/techniques/T1021/001/"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--fbef7291-f6ab-5ce3-be69-e2845077646f",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--e01172f0-d707-533a-b4a6-79652b113c23",
   "target_ref": "attack-pattern--7ef0d986-0ad1-536d-9332-b9c464c869cc",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--8d5fd6e9-3985-57ca-8207-a960cb1540c4",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Perturber : Fermer la session et changer le mot de passe du compte Administrateur.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--45bc54b3-d9b1-5320-bf63-8265d50f3e18",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--8d5fd6e9-3985-57ca-8207-a960cb1540c4",
   "target_ref": "incident--e01172f0-d707-533a-b4a6-79652b113c23",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--3a791f4a-46b6-575e-b209-f190042ffdf1",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Refuser : N'autoriser le RDP vers DC1 que depuis le bastion.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--72b70831-dcb6-5cb8-a669-3b9b55fd177e",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--3a791f4a-46b6-575e-b209-f190042ffdf1",
   "target_ref": "incident--e01172f0-d707-533a-b4a6-79652b113c23",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "incident",
   "spec_version": "2.1",
   "id": "incident--df22f38b-30e3-5b87-8051-e001eff4edfd",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Privilège accordé hors JIT : adm-cbonnin ajouté à PAM-Privileged-Test",
   "description": "Score de priorité CTI Board : 15",
   "external_references": [
    {
     "source_name": "wazuh-rule",
     "external_id": "100211"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "user-account",
   "spec_version": "2.1",
   "id": "user-account--8a9d8cb3-c250-5789-93ad-a8e81498bac9",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "account_login": "adm-cbonnin"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--bd601110-cc40-5e97-8cc1-be15c1992fe7",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--df22f38b-30e3-5b87-8051-e001eff4edfd",
   "target_ref": "user-account--8a9d8cb3-c250-5789-93ad-a8e81498bac9",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "attack-pattern",
   "spec_version": "2.1",
   "id": "attack-pattern--cf519e9a-3917-579d-a155-33e745f584f2",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Account Manipulation",
   "external_references": [
    {
     "source_name": "mitre-attack",
     "external_id": "T1098",
     "url": "https://attack.mitre.org/techniques/T1098/"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--76a726d5-6919-565b-a001-93dd114d36ba",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--df22f38b-30e3-5b87-8051-e001eff4edfd",
   "target_ref": "attack-pattern--cf519e9a-3917-579d-a155-33e745f584f2",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--93136529-01b1-56e7-9e77-ba8d5886bda5",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Perturber : Retirer adm-cbonnin du groupe PAM-Privileged-Test et vérifier l'origine de l'ajout.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--4835d295-d49b-55ef-9bc3-a8d44f8428d2",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--93136529-01b1-56e7-9e77-ba8d5886bda5",
   "target_ref": "incident--df22f38b-30e3-5b87-8051-e001eff4edfd",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--c8f04e05-1f09-5c78-9299-fbb50d4b5fe3",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Refuser : Réserver la modification des groupes PAM au circuit JIT.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--463d044c-1c10-5249-9e99-8d06caa65788",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--c8f04e05-1f09-5c78-9299-fbb50d4b5fe3",
   "target_ref": "incident--df22f38b-30e3-5b87-8051-e001eff4edfd",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "incident",
   "spec_version": "2.1",
   "id": "incident--e48c8da9-229c-52ed-8861-606dc29110e7",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Okta : rôle Read-only Admin accordé à wazuh-okta-logs",
   "description": "Score de priorité CTI Board : 15",
   "external_references": [
    {
     "source_name": "wazuh-rule",
     "external_id": "100304"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "user-account",
   "spec_version": "2.1",
   "id": "user-account--78ed505d-1605-53b4-a287-b32041e6048e",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "account_login": "wazuh-okta-logs"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--b1ab5175-8df9-545c-a90f-0e4d144422a4",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--e48c8da9-229c-52ed-8861-606dc29110e7",
   "target_ref": "user-account--78ed505d-1605-53b4-a287-b32041e6048e",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "attack-pattern",
   "spec_version": "2.1",
   "id": "attack-pattern--f4fe415a-3c0c-5f77-8a60-83f1b57e75d1",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Additional Cloud Roles",
   "external_references": [
    {
     "source_name": "mitre-attack",
     "external_id": "T1098.003",
     "url": "https://attack.mitre.org/techniques/T1098/003/"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--0dd7f58a-0c5e-538e-936a-d76cb01648c2",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--e48c8da9-229c-52ed-8861-606dc29110e7",
   "target_ref": "attack-pattern--f4fe415a-3c0c-5f77-8a60-83f1b57e75d1",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--592920a2-509d-5000-9fd7-33838ebf0683",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Perturber : Vérifier que l'attribution est voulue, sinon retirer le rôle.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--c4a9b9f9-9b05-5787-90a0-1095abecde6f",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--592920a2-509d-5000-9fd7-33838ebf0683",
   "target_ref": "incident--e48c8da9-229c-52ed-8861-606dc29110e7",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--1c0a9390-d32b-54de-8919-af400facad99",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Refuser : Soumettre tout rôle d'administration à une approbation.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--0c4be3bf-e669-52a9-a007-66d872648f6b",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--1c0a9390-d32b-54de-8919-af400facad99",
   "target_ref": "incident--e48c8da9-229c-52ed-8861-606dc29110e7",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "incident",
   "spec_version": "2.1",
   "id": "incident--9b06a9c2-82e3-5ad8-abc0-4790ddb3537a",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Okta : utilisateur supprimé par iam-jml-provisioning",
   "description": "Score de priorité CTI Board : 13",
   "external_references": [
    {
     "source_name": "wazuh-rule",
     "external_id": "100313"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "user-account",
   "spec_version": "2.1",
   "id": "user-account--67f1b804-a685-5ec7-b013-96ba57b1e1e6",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "account_login": "iam-jml-provisioning"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--3741d092-d4db-59f1-bc47-3f73553600c0",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--9b06a9c2-82e3-5ad8-abc0-4790ddb3537a",
   "target_ref": "user-account--67f1b804-a685-5ec7-b013-96ba57b1e1e6",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "attack-pattern",
   "spec_version": "2.1",
   "id": "attack-pattern--e0b4d95c-b220-5ff5-a860-d1a39f7973c9",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Account Access Removal",
   "external_references": [
    {
     "source_name": "mitre-attack",
     "external_id": "T1531",
     "url": "https://attack.mitre.org/techniques/T1531/"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--79e47199-8605-5b12-9e93-ee0a3965542f",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--9b06a9c2-82e3-5ad8-abc0-4790ddb3537a",
   "target_ref": "attack-pattern--e0b4d95c-b220-5ff5-a860-d1a39f7973c9",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--2a037f3e-af7f-54b3-a315-9ac6854312be",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Perturber : Suspendre le provisionnement et lister les comptes supprimés.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--2169596b-44af-5703-9356-643eafa23918",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--2a037f3e-af7f-54b3-a315-9ac6854312be",
   "target_ref": "incident--9b06a9c2-82e3-5ad8-abc0-4790ddb3537a",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--d90fc75c-4d79-5d9b-89d5-097f975976f1",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Refuser : Limiter le compte de service à la désactivation, sans droit de suppression.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--153ffb91-3bf9-5bda-9fb5-2f466b1a7fe5",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--d90fc75c-4d79-5d9b-89d5-097f975976f1",
   "target_ref": "incident--9b06a9c2-82e3-5ad8-abc0-4790ddb3537a",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "incident",
   "spec_version": "2.1",
   "id": "incident--bea07331-48de-59fe-ae61-88e245c33822",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Okta : jeton de rafraîchissement réutilisé après rotation",
   "description": "Score de priorité CTI Board : 12",
   "external_references": [
    {
     "source_name": "wazuh-rule",
     "external_id": "100312"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "attack-pattern",
   "spec_version": "2.1",
   "id": "attack-pattern--a00f2ce7-595b-57ef-b219-784d54e147ae",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Application Access Token",
   "external_references": [
    {
     "source_name": "mitre-attack",
     "external_id": "T1550.001",
     "url": "https://attack.mitre.org/techniques/T1550/001/"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--45e2cbdf-7a40-5fdc-a5a6-1ecd7999cd83",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--bea07331-48de-59fe-ae61-88e245c33822",
   "target_ref": "attack-pattern--a00f2ce7-595b-57ef-b219-784d54e147ae",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--c05c3042-e998-5c85-8d1f-79a1dd409245",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Perturber : Révoquer les sessions et les jetons du compte puis vérifier son poste.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--c46a66a1-71d1-54b9-8bbc-1bf3a691c78f",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--c05c3042-e998-5c85-8d1f-79a1dd409245",
   "target_ref": "incident--bea07331-48de-59fe-ae61-88e245c33822",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--9e7699cc-0b9f-5413-b2c7-22ff6962c973",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Refuser : Garder la rotation des jetons et raccourcir leur durée de vie.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--afedcd96-f6b0-5fd6-8952-483c2a2f499a",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--9e7699cc-0b9f-5413-b2c7-22ff6962c973",
   "target_ref": "incident--bea07331-48de-59fe-ae61-88e245c33822",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "incident",
   "spec_version": "2.1",
   "id": "incident--78ef59fb-08cc-5245-9225-b461a4329bd8",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Suricata : empreintes JA3 et JA4 d'un client scripté",
   "description": "Score de priorité CTI Board : 12",
   "external_references": [
    {
     "source_name": "wazuh-rule",
     "external_id": "100502"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "ipv4-addr",
   "spec_version": "2.1",
   "id": "ipv4-addr--fb7602d2-4214-5434-922a-2f6bcb0384b0",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "value": "192.168.182.50"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--7aa53e38-a81e-5e99-a134-f6ea898e823b",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--78ef59fb-08cc-5245-9225-b461a4329bd8",
   "target_ref": "ipv4-addr--fb7602d2-4214-5434-922a-2f6bcb0384b0",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "attack-pattern",
   "spec_version": "2.1",
   "id": "attack-pattern--93b16625-1cb8-5f04-a1cd-ad77467ae346",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Exploit Public-Facing Application",
   "external_references": [
    {
     "source_name": "mitre-attack",
     "external_id": "T1190",
     "url": "https://attack.mitre.org/techniques/T1190/"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--f68287d3-2701-5aba-814d-0004adce5a73",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--78ef59fb-08cc-5245-9225-b461a4329bd8",
   "target_ref": "attack-pattern--93b16625-1cb8-5f04-a1cd-ad77467ae346",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--5bb3d229-1da9-5d3d-9463-ac33c554f88d",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Perturber : Vérifier que ce client est attendu, sinon bloquer l'IP.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--caa38003-cf22-545d-970a-399ea2b37b5a",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--5bb3d229-1da9-5d3d-9463-ac33c554f88d",
   "target_ref": "incident--78ef59fb-08cc-5245-9225-b461a4329bd8",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--e05f9bf2-e7b4-5c4d-acbf-9a115aaa4f92",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Refuser : Limiter l'accès à l'application aux noms d'hôte attendus.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--f605b148-1940-5db1-9fb8-89b2a9074abe",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--e05f9bf2-e7b4-5c4d-acbf-9a115aaa4f92",
   "target_ref": "incident--78ef59fb-08cc-5245-9225-b461a4329bd8",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "incident",
   "spec_version": "2.1",
   "id": "incident--63dc76f5-9203-56e1-9b44-670f5e1b48ed",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "WAF : requête malveillante bloquée par ModSecurity",
   "description": "Score de priorité CTI Board : 8",
   "external_references": [
    {
     "source_name": "wazuh-rule",
     "external_id": "100401"
    }
   ],
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--3c80fcbd-4192-5478-8c35-dfcbcb0ec7b6",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--63dc76f5-9203-56e1-9b44-670f5e1b48ed",
   "target_ref": "ipv4-addr--fb7602d2-4214-5434-922a-2f6bcb0384b0",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--feecdbc7-6de6-595f-bcb4-8945457282e5",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "incident--63dc76f5-9203-56e1-9b44-670f5e1b48ed",
   "target_ref": "attack-pattern--93b16625-1cb8-5f04-a1cd-ad77467ae346",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--81e0a2db-6ba5-5766-80bc-165562858199",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Perturber : Requête déjà bloquée : bloquer l'IP source si elle insiste.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--bb7be540-ada9-5fbd-ab8c-c605994e6934",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--81e0a2db-6ba5-5766-80bc-165562858199",
   "target_ref": "incident--63dc76f5-9203-56e1-9b44-670f5e1b48ed",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "course-of-action",
   "spec_version": "2.1",
   "id": "course-of-action--045b18eb-dc41-5a28-b98f-ac53c0f2cca8",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "name": "Refuser : Tenir à jour les règles ModSecurity et corriger l'application visée.",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  },
  {
   "type": "relationship",
   "spec_version": "2.1",
   "id": "relationship--b178f78f-7b9f-5e7b-bdba-8bd29fceb492",
   "created": "2026-12-28T14:39:38.000Z",
   "modified": "2026-12-28T14:39:38.000Z",
   "object_marking_refs": [
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
   ],
   "relationship_type": "related-to",
   "source_ref": "course-of-action--045b18eb-dc41-5a28-b98f-ac53c0f2cca8",
   "target_ref": "incident--63dc76f5-9203-56e1-9b44-670f5e1b48ed",
   "created_by_ref": "identity--2e8d752f-2128-5db7-9e4e-291ab21a9680"
  }
 ]
};
