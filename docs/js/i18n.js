/* Le français est la langue source : chaque texte affiché sert de clé à sa traduction. */
const EN = {
  "Le problème": "The problem", "Comment ça marche": "How it works", "Les limites": "Limits",
  "Ouvrir l'application": "Open the app", "Ouvrir CTI Board": "Open CTI Board",
  "Traitez d'abord": "Handle first", "ce qui compte.": "what matters.",
  "CTI Board croise les alertes de détection, le renseignement sur la menace et les droits de chaque compte pour dire quoi traiter en premier et aider à le faire.": "CTI Board combines detection alerts, threat intelligence and each account's privileges to tell what to handle first and help do it.",
  "Voir la file d'alertes": "See the alert queue", "Comprendre le projet": "About the project",
  "Une alerte ne dit pas qui est menacé.": "An alert does not say who is at risk.",
  "Un SIEM signale une session RDP, un ajout à un groupe ou un jeton réutilisé. Il donne une gravité technique. Il ne dit pas si le compte visé a des privilèges, s'il est déjà à risque ou si l'adresse en cause est connue ailleurs.": "A SIEM reports an RDP session, a group change or a reused token. It gives a technical severity. It does not say whether the targeted account is privileged, already at risk or whether the address is known elsewhere.",
  "Six étapes, un score expliqué.": "Six steps, one explained score.",
  "1. Normaliser": "1. Normalise", "Des alertes Wazuh d'origines diverses deviennent un format unique.": "Wazuh alerts from various sources become a single format.",
  "2. Enrichir": "2. Enrich", "Les IP publiques sont recherchées sur AbuseIPDB et AlienVault OTX. Les IP internes ne sortent jamais.": "Public IPs are looked up on AbuseIPDB and AlienVault OTX. Internal IPs never leave.",
  "3. Noter": "3. Rate", "Chaque renseignement reçoit une note Admiralty et une place dans la Pyramid of Pain.": "Each finding gets an Admiralty rating and a place in the Pyramid of Pain.",
  "4. Corréler": "4. Correlate", "Le compte est rapproché de son niveau de risque et de ses privilèges.": "The account is matched with its risk level and privileges.",
  "5. Prioriser": "5. Prioritise", "Chaque point du score est affiché avec sa raison.": "Every point of the score is shown with its reason.",
  "Construit sur un lab IAM et SOC.": "Built on an IAM and SOC lab.",
  "La détection : Wazuh, Suricata, WAF et journal Okta.": "Detection: Wazuh, Suricata, WAF and Okta system log.",
  "Les identités, leurs droits et leur niveau de risque.": "Identities, their rights and their risk level.",
  "Le croisement de ces sources avec le renseignement sur la menace.": "All of these combined with threat intelligence.",
  "Les comptes techniques, leur propriétaire et leur revue.": "Technical accounts, their owner and their review.",
  "Voir le dépôt": "View the repository", "Honnête sur ce que c'est.": "Honest about what it is.",
  "Un lab expérimental, pas un produit en exploitation.": "An experimental lab, not a production product.",
  "Les alertes affichées sont des détections documentées, retranscrites au format Wazuh.": "The alerts shown are documented detections, transcribed in Wazuh format.",
  "Deux sources externes : AbuseIPDB et AlienVault OTX. Les deux appels ont été testés avec de vraies clés.": "Two external sources: AbuseIPDB and AlienVault OTX. Both calls were tested with real keys.",
  "Les barèmes du score sont des choix de ce lab, pas une norme.": "The scoring weights are this lab's choices, not a standard.",
  "Données locales": "Local data", ": alertes exportées de Wazuh · Identités :": ": alerts exported from Wazuh · Identities:",
  "Alerte exportée du SIEM": "Alert exported from the SIEM", "· TLP:AMBER": "· TLP:AMBER",
  "Alertes :": "Alerts:", "(détections documentées, retranscrites) · Identités :": "(documented detections, transcribed) · Identities:",
  "Vue d'ensemble": "Overview", "Alertes": "Alerts", "Identités": "Identities", "Indicateurs": "Indicators", "Méthode": "Method",
  "alertes": "alerts", "à traiter en premier": "to handle first", "sur un compte à privilèges": "on a privileged account", "identités suivies": "identities tracked",
  "À traiter": "To handle", "Où en sont les attaques": "Attack stages", "File d'alertes": "Alert queue",
  "compte non consigné": "account not recorded", "règle": "rule", "Règle": "Rule", "date non consignée": "date not recorded",
  "Pourquoi ce score": "Why this score", "Raison": "Reason", "Points": "Points",
  "Niveau de la règle Wazuh": "Wazuh rule level", "Niveau de la règle Wazuh (gravité, de 0 à 15)": "Wazuh rule level (severity, 0 to 15)", "Compte à privilèges": "Privileged account", "IP signalée sur AbuseIPDB": "IP reported on AbuseIPDB",
  "Risque MEDIUM dans IAM-Governance-Roadmap": "MEDIUM risk in IAM-Governance-Roadmap",
  "Risque HIGH dans IAM-Governance-Roadmap": "HIGH risk in IAM-Governance-Roadmap",
  "Risque CRITICAL dans IAM-Governance-Roadmap": "CRITICAL risk in IAM-Governance-Roadmap",
  "Identité concernée": "Affected identity", "compte à privilèges": "privileged account", "sans privilège connu": "no known privilege",
  "risque": "risk", "non évalué": "not assessed", "Compte intégré Windows": "Built-in Windows account",
  "Absent du référentiel Governance": "Not in the Governance directory",
  "Compte absent du référentiel Governance.": "Account not in the Governance directory.",
  "Aucun compte consigné pour cette alerte.": "No account recorded for this alert.",
  "Application critique": "Critical application", "Droit privilégié": "Privileged right", "Recertification non faite": "Recertification not done",
  "Séparation des tâches": "Segregation of duties", "Cumuls supplémentaires": "Additional conflicts", "Compte à risque": "Account at risk",
  "Accès non justifié après mobilité": "Unjustified access after a move",
  "Adversaire": "Adversary", "Non qualifié": "Not qualified", "Infrastructure": "Infrastructure", "Non consignée": "Not recorded",
  "Capacité (MITRE ATT&CK)": "Capability (MITRE ATT&CK)", "Victime": "Victim",
  "Pyramid of Pain (indicateur)": "Pyramid of Pain (indicator)", "domaine": "domain", "artefact": "artifact", "outil": "tool",
  "Renseignement externe": "External intelligence",
  "IP interne du lab : elle n'est pas envoyée à AbuseIPDB.": "Internal lab IP: it is not sent to AbuseIPDB.",
  "Aucune IP dans les informations consignées.": "No IP in the recorded information.", "Clé AbuseIPDB absente.": "AbuseIPDB key missing.",
  "RDP hors bastion sur DC1 : session ouverte par SOCIETY\\Administrateur": "RDP bypassing the bastion on DC1: session opened by SOCIETY\\Administrateur",
  "Privilège accordé hors JIT : adm-cbonnin ajouté à PAM-Privileged-Test": "Privilege granted outside JIT: adm-cbonnin added to PAM-Privileged-Test",
  "Okta : jeton de rafraîchissement réutilisé après rotation": "Okta: refresh token reused after rotation",
  "Okta : utilisateur supprimé par iam-jml-provisioning": "Okta: user deleted by iam-jml-provisioning",
  "Okta : rôle Read-only Admin accordé à wazuh-okta-logs": "Okta: Read-only Admin role granted to wazuh-okta-logs",
  "WAF : requête malveillante bloquée par ModSecurity": "WAF: malicious request blocked by ModSecurity",
  "Suricata : empreintes JA3 et JA4 d'un client scripté": "Suricata: JA3 and JA4 fingerprints of a scripted client",
  "Session RDP directe observée dans le dashboard Wazuh": "Direct RDP session seen in the Wazuh dashboard",
  "Ajout manuel par Administrateur, sans passer par le JIT": "Manual change by Administrateur, bypassing JIT",
  "Journal système Okta réel du lab : Okta a révoqué la chaîne de jetons": "Real Okta system log of the lab: Okta revoked the token chain",
  "Erreur de mise au point, corrigée dans Okta depuis": "Set-up mistake, since fixed in Okta",
  "Journal Okta réel, semaine du 23 au 29/11/2026": "Real Okta log, week of 23 to 29 November 2026",
  "Test purple team depuis Kali_PURPLE": "Purple team test from Kali_PURPLE",
  "curl lancé depuis Kali_PURPLE, sid 9000010 et 9000011": "curl run from Kali_PURPLE, sid 9000010 and 9000011",
  "Personnes et comptes techniques": "People and technical accounts",
  "Chercher un nom, un compte ou un département": "Search a name, account or department", "Chercher": "Search",
  "Comptes à privilèges seulement": "Privileged accounts only", "Compte": "Account", "Département": "Department",
  "Privilèges": "Privileges", "Risque": "Risk", "oui": "yes", "Aucune identité ne correspond.": "No matching identity.",
  "Adresses IP": "IP addresses", "Portée": "Scope", "Renseignement": "Intelligence", "interne": "internal",
  "Techniques MITRE ATT&CK": "MITRE ATT&CK techniques", "Technique": "Technique", "Règles Wazuh": "Wazuh rules",
  "Le score de priorité": "The priority score", "Élément": "Item", "repris tel quel": "taken as is",
  "Risque MEDIUM, HIGH ou CRITICAL dans Governance": "MEDIUM, HIGH or CRITICAL risk in Governance",
  "+3, +5 ou +8": "+3, +5 or +8", "Crédibilité AbuseIPDB 1, 2 ou 3": "AbuseIPDB credibility 1, 2 or 3", "+6, +5 ou +3": "+6, +5 or +3",
  "Rouge à partir de 15, ambre à partir de 12. Ces barèmes sont des choix de ce lab.": "Red from 15, amber from 12. These weights are this lab's choices.",
  "Noter un renseignement (Admiralty)": "Rating a finding (Admiralty)",
  "La lettre dit si la source est fiable (A à F), le chiffre si l'information est crédible (1 à 6). La note 1 demande qu'AlienVault OTX confirme AbuseIPDB.": "The letter says whether the source is reliable (A to F), the digit whether the information is credible (1 to 6). Rating 1 requires AlienVault OTX to confirm AbuseIPDB.",
  "Une IP ou un hash se changent vite. Une méthode d'attaque (TTP) coûte cher à changer : la détecter vaut plus.": "An IP or a hash is quickly changed. An attack method (TTP) is costly to change: detecting it is worth more.",
  "Diffusion (TLP)": "Sharing (TLP)",
  "Ce lab publie en TLP:CLEAR. Le pipeline marque les données réelles en AMBER par défaut.": "This lab publishes under TLP:CLEAR. The pipeline marks real data AMBER by default.",
  "Que faire": "What to do",
  "Action": "Action",
  "Mesure proposée": "Proposed measure",
  "Perturber": "Disrupt",
  "Refuser": "Deny",
  "Que faire (Courses of Action)": "What to do (Courses of Action)",
  "Perturber agit sur l'attaque en cours. Refuser empêche qu'elle recommence. Ces mesures sont proposées par le lab, rien n'est exécuté automatiquement.": "Disrupt acts on the ongoing attack. Deny stops it from happening again. These measures are suggested by the lab, nothing runs automatically.",
  "Fermer la session et changer le mot de passe du compte Administrateur.": "Close the session and change the Administrateur account password.",
  "N'autoriser le RDP vers DC1 que depuis le bastion.": "Allow RDP to DC1 from the bastion only.",
  "Retirer adm-cbonnin du groupe PAM-Privileged-Test et vérifier l'origine de l'ajout.": "Remove adm-cbonnin from PAM-Privileged-Test and check where the change came from.",
  "Réserver la modification des groupes PAM au circuit JIT.": "Only let the JIT workflow change PAM groups.",
  "Vérifier que l'attribution est voulue, sinon retirer le rôle.": "Check the grant is intended, otherwise remove the role.",
  "Soumettre tout rôle d'administration à une approbation.": "Require approval for any administrator role.",
  "Révoquer les sessions et les jetons du compte puis vérifier son poste.": "Revoke the account's sessions and tokens then check its workstation.",
  "Garder la rotation des jetons et raccourcir leur durée de vie.": "Keep token rotation and shorten token lifetime.",
  "Suspendre le provisionnement et lister les comptes supprimés.": "Pause provisioning and list the deleted accounts.",
  "Limiter le compte de service à la désactivation, sans droit de suppression.": "Limit the service account to deactivation, with no right to delete.",
  "Requête déjà bloquée : bloquer l'IP source si elle insiste.": "Request already blocked: block the source IP if it persists.",
  "Tenir à jour les règles ModSecurity et corriger l'application visée.": "Keep ModSecurity rules up to date and fix the targeted application.",
  "Vérifier que ce client est attendu, sinon bloquer l'IP.": "Check this client is expected, otherwise block the IP.",
  "Limiter l'accès à l'application aux noms d'hôte attendus.": "Only accept the expected host names on the application.",
  "Exporter en STIX": "Export to STIX",
  "Wazuh seul": "Wazuh only",
  "Wazuh seul : alertes à égalité en tête": "Wazuh only: alerts tied at the top",
  "CTI Board : alertes en tête": "CTI Board: alerts at the top",
  "niveau": "level",
  "score": "score",
  "Avis après traitement": "Verdict after handling",
  "Justifiée": "True positive",
  "Faux positif": "False positive",
  "Alertes reliées par la même adresse": "Alerts linked by the same address",
  "Traitement": "Handling",
  "En cours": "In progress",
  "Traitée": "Closed",
  "Commandes à lancer soi-même": "Commands to run yourself",
  "Proposées par le lab, non testées. À relire avant de les lancer avec ses propres droits.": "Suggested by the lab, not tested. Review them before running with your own rights.",
  "Copier": "Copy",
  "Commentaire": "Comment",
  "Afficher les alertes traitées": "Show closed alerts",
  "Toutes les alertes sont traitées.": "All alerts are closed.",
  "Exporter le compte rendu": "Export report",
  "Compte rendu de traitement": "Handling report",
  "Statut": "Status",
  "Score": "Score",
  "Mesures réalisées": "Measures done",
  "Journal": "Log",
  "Mesure faite": "Measure done",
  "Mesure annulée": "Measure undone",
  "Voir les sessions ouvertes sur DC1": "List open sessions on DC1",
  "Fermer la session, avec l'identifiant lu ci-dessus": "Close the session, with the ID read above",
  "Changer le mot de passe": "Change the password",
  "Retirer le compte du groupe": "Remove the account from the group",
  "Retrouver qui a fait l'ajout": "Find who made the change",
  "Révoquer les sessions et les jetons Okta": "Revoke Okta sessions and tokens",
  "Lister les suppressions dans le journal Okta": "List deletions in the Okta log",
  "Bloquer l'adresse sur la VM cible": "Block the address on the target VM",
  "6. Traiter": "6. Handle",
  "Suivre l'alerte, préparer la commande et garder la trace.": "Track the alert, prepare the command and keep a record.",
  "Le board n'exécute rien. Les commandes proposées ne sont pas encore testées.": "The board runs nothing. The suggested commands are not tested yet.",
  "Application de service Okta": "Okta service application",
  "Propriétaire : Lucas Baron": "Owner: Lucas Baron",
  "Revue des accès : Conforme": "Access review: compliant",
};
const LANG = (() => {
  const asked = new URLSearchParams(location.search).get("lang");
  if (asked) localStorage.setItem("cti-lang", asked);
  return asked || localStorage.getItem("cti-lang") || "fr";
})();
const t = (text) => (LANG === "en" ? EN[text] ?? text : text);

function translate(root) {
  if (LANG !== "en" || !root) return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    const key = node.nodeValue.replace(/\s+/g, " ").trim();
    if (EN[key]) node.nodeValue = node.nodeValue.replace(/^(\s*)[\s\S]*?(\s*)$/, (_, a, b) => a + EN[key] + b);
  }
  root.querySelectorAll("[placeholder], [aria-label]").forEach((element) => {
    for (const name of ["placeholder", "aria-label"]) {
      if (element.hasAttribute(name)) element.setAttribute(name, t(element.getAttribute(name)));
    }
  });
}

document.documentElement.lang = LANG;
const langButton = document.getElementById("lang");
if (langButton) {
  langButton.textContent = LANG === "en" ? "FR" : "EN";
  langButton.addEventListener("click", () => {
    const next = LANG === "en" ? "fr" : "en";
    localStorage.setItem("cti-lang", next);
    location.href = `${location.pathname}?lang=${next}${location.hash}`;
  });
}
