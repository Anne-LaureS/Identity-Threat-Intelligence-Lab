const events = window.CTI_EVENTS || [];
const people = window.CTI_IDENTITIES || [];
const view = document.getElementById("view");
if (window.CTI_LOCAL) {
  document.querySelector("footer").innerHTML = "<b>Données locales</b> : alertes exportées de Wazuh · Identités : <b>IAM-Governance-Roadmap</b> · TLP:AMBER";
}
const esc = (v) => String(v ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const tone = (score) => (score >= 15 ? "high" : score >= 12 ? "mid" : "low");
const steps = (list, active) => `<div class="steps">${list.map((s) => `<span class="${s === active ? "on" : ""}">${s}</span>`).join("")}</div>`;
const table = (heads, rows) => `<div class="scroll"><table><thead><tr>${heads.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
const tiles = (list) => `<div class="tiles">${list.map(([n, label]) => `<div class="tile"><b>${n}</b>${label}</div>`).join("")}</div>`;
const KILL_CHAIN = ["Reconnaissance", "Weaponization", "Delivery", "Exploitation", "Installation", "Command and Control", "Actions on Objectives"];
const PYRAMID = ["hash", "ip", "domaine", "artefact", "outil", "TTP"];
const STATUS = {
  non_interroge: "IP interne du lab : elle n'est pas envoyée à AbuseIPDB.",
  sans_indicateur: "Aucune IP dans les informations consignées.",
  cle_absente: "Clé AbuseIPDB absente.",
};
const card = (e, i) => `
  <li><button type="button" data-alert="${i}">
    <span class="score ${tone(e.priority.score)}">${e.priority.score}</span>
    <span>${esc(e.rule.description)}<small>${esc(e.identity || t("compte non consigné"))} · ${t("règle")} ${esc(e.rule.id)}</small></span>
  </button></li>`;

function detail(e) {
  const who = e.iam_context;
  const purple = e.origin.detail.includes("Kali_PURPLE");
  const source = e.source
    ? `AbuseIPDB, note ${esc(e.source.reliability)}${esc(e.source.credibility)}${e.source.confirmation ? ` · AlienVault OTX : ${e.source.confirmation.pulses} pulses` : ""}`
    : esc(STATUS[e.enrichment_status] || e.enrichment_status);
  return `
    <h2>${esc(e.rule.description)}</h2>
    <small>${t("Règle")} ${esc(e.rule.id)} · ${esc(e.timestamp || t("date non consignée"))} · ${esc(e.origin.repo)} : ${esc(t(e.origin.detail))}</small>
    <h3>${t("Pourquoi ce score")} : ${e.priority.score}</h3>
    ${table(["Raison", "Points"], e.priority.reasons.map(([label, points]) => `<tr><td>${esc(label)}</td><td>+${points}</td></tr>`))}
    ${e.actions ? `<h3>Que faire</h3>
    ${table(["Action", "Mesure proposée"], e.actions.map(([kind, text]) => `<tr><td>${esc(t(kind))}</td><td>${esc(t(text))}</td></tr>`))}` : ""}
    <h3>Identité concernée</h3>
    ${who
      ? `<b>${esc(e.identity)}</b> · ${esc(who.name)} ${who.department ? "· " + esc(who.department) : ""}
         <small>Source : ${esc(who.origin)} · ${t(who.privileged ? "compte à privilèges" : "sans privilège connu")} · ${t("risque")} ${esc(who.level || t("non évalué"))}</small>
         <small>${who.factors.map((f) => esc(t(f))).join(" · ")}</small>`
      : e.identity
        ? `<b>${esc(e.identity)}</b><small>Compte absent du référentiel Governance.</small>`
        : `<small>Aucun compte consigné pour cette alerte.</small>`}
    <h3>Diamond Model</h3>
    <div class="diamond">
      <div><small>Adversaire</small>${purple ? "Purple team (Kali_PURPLE)" : "Non qualifié"}</div>
      <div><small>Infrastructure</small>${esc(e.indicator?.value || "Non consignée")}</div>
      <div><small>Capacité (MITRE ATT&amp;CK)</small>${e.mitre_techniques.map(esc).join(", ")}</div>
      <div><small>Victime</small>${esc(e.identity || e.host || "Non consignée")}</div>
    </div>
    <h3>Cyber Kill Chain</h3>${steps(KILL_CHAIN, e.kill_chain)}
    <h3>Pyramid of Pain (indicateur)</h3>${steps(PYRAMID, e.pyramid_of_pain)}
    <h3>Renseignement externe</h3>${source}`;
}

const TABS = {
  ensemble: ["Vue d'ensemble", () => `
    ${tiles([[events.length, "alertes"],
             [events.filter((e) => tone(e.priority.score) === "high").length, "à traiter en premier"],
             [events.filter((e) => e.iam_context?.privileged).length, "sur un compte à privilèges"],
             [people.length, "identités suivies"]])}
    <div class="grid">
      <section class="panel"><h2>À traiter</h2><ol class="queue">${events.filter((e) => tone(e.priority.score) !== "low").map(card).join("")}</ol></section>
      <section class="panel"><h2>Où en sont les attaques</h2>
        ${KILL_CHAIN.map((stage) => {
          const n = events.filter((e) => e.kill_chain === stage).length;
          return `<div class="meter"><span>${stage}</span><i style="width:${(n / events.length) * 100}%"></i><b>${n}</b></div>`;
        }).join("")}
      </section>
    </div>`],
  alertes: ["Alertes", () => `
    <div class="split">
      <section class="panel"><h2>File d'alertes</h2><button class="btn" id="stix" type="button">Exporter en STIX</button><ol class="queue">${events.map(card).join("")}</ol></section>
      <article class="panel" id="detail" aria-live="polite"></article>
    </div>`],
  identites: ["Identités", () => `
    <section class="panel"><h2>Identités issues d'IAM-Governance-Roadmap</h2>
      <input id="search" type="search" placeholder="Chercher un nom, un compte ou un département" aria-label="Chercher">
      <label><input id="privileged" type="checkbox"> Comptes à privilèges seulement</label>
      <div id="people"></div></section>`],
  indicateurs: ["Indicateurs", () => {
    const by = (keys) => events.reduce((map, e) => (keys(e).forEach((k) => (map[k] ||= []).push(e)), map), {});
    const ips = by((e) => (e.indicator ? [e.indicator.value] : []));
    const techniques = by((e) => e.mitre_techniques);
    return `
      <section class="panel"><h2>Adresses IP</h2>
        ${table(["IP", "Portée", "Alertes", "Renseignement"], Object.entries(ips).map(([ip, list]) => `
          <tr><td>${esc(ip)}</td><td>${list[0].indicator.scope === "internal" ? "interne" : esc(list[0].indicator.scope)}</td>
          <td>${list.length}</td><td>${esc(STATUS[list[0].enrichment_status] || list[0].enrichment_status)}</td></tr>`))}
      </section>
      <section class="panel"><h2>Techniques MITRE ATT&amp;CK</h2>
        ${table(["Technique", "Alertes", "Règles Wazuh"], Object.entries(techniques).map(([id, list]) => `
          <tr><td><a href="https://attack.mitre.org/techniques/${esc(id.replace(".", "/"))}/" target="_blank" rel="noopener">${esc(id)}</a></td>
          <td>${list.length}</td><td>${list.map((e) => esc(e.rule.id)).join(", ")}</td></tr>`))}
      </section>`;
  }],
  methode: ["Méthode", () => `
    <section class="panel"><h2>Le score de priorité</h2>
      ${table(["Élément", "Points"], [["Niveau de la règle Wazuh (gravité, de 0 à 15)", "repris tel quel"], ["Compte à privilèges", "+3"],
        ["Risque MEDIUM, HIGH ou CRITICAL dans Governance", "+3, +5 ou +8"], ["Crédibilité AbuseIPDB 1, 2 ou 3", "+6, +5 ou +3"]]
        .map(([a, b]) => `<tr><td>${a}</td><td>${b}</td></tr>`))}
      <small>Rouge à partir de 15, ambre à partir de 12. Ces barèmes sont des choix de ce lab.</small></section>
    <section class="panel"><h2>Que faire (Courses of Action)</h2>
      <p>Perturber agit sur l'attaque en cours. Refuser empêche qu'elle recommence. Ces mesures sont proposées par le lab, rien n'est exécuté automatiquement.</p></section>
    <section class="panel"><h2>Noter un renseignement (Admiralty)</h2>
      <p>La lettre dit si la source est fiable (A à F), le chiffre si l'information est crédible (1 à 6). La note 1 demande qu'AlienVault OTX confirme AbuseIPDB.</p></section>
    <section class="panel"><h2>Pyramid of Pain</h2>
      <p>Une IP ou un hash se changent vite. Une méthode d'attaque (TTP) coûte cher à changer : la détecter vaut plus.</p>
      ${steps(PYRAMID)}</section>
    <section class="panel"><h2>Diffusion (TLP)</h2>
      <p>Ce lab publie en TLP:CLEAR. Le pipeline marque les données réelles en AMBER par défaut.</p></section>`],
};

function select(index) {
  document.getElementById("detail").innerHTML = detail(events[index]);
  view.querySelectorAll("[data-alert]").forEach((b) => b.setAttribute("aria-pressed", Number(b.dataset.alert) === index));
  translate(document.getElementById("detail"));
}

function showPeople() {
  const text = document.getElementById("search").value.toLowerCase();
  const only = document.getElementById("privileged").checked;
  const rows = people
    .filter((p) => (!only || p.privileged) && `${p.login} ${p.name} ${p.department}`.toLowerCase().includes(text))
    .sort((a, b) => b.alerts - a.alerts || b.governance_score - a.governance_score)
    .map((p) => `<tr><td><b>${esc(p.login)}</b><small>${esc(p.name)}</small></td><td>${esc(p.department)}</td>
      <td>${p.privileged ? "oui" : ""}</td><td>${esc(p.level)} (${p.governance_score})</td><td>${p.alerts || ""}</td></tr>`);
  document.getElementById("people").innerHTML = rows.length
    ? table(["Compte", "Département", "Privilèges", "Risque", "Alertes"], rows)
    : "<p>Aucune identité ne correspond.</p>";
  translate(document.getElementById("people"));
}

let wanted = 0;
function route() {
  const name = TABS[location.hash.slice(2)] ? location.hash.slice(2) : "ensemble";
  document.getElementById("nav").innerHTML = Object.entries(TABS)
    .map(([key, [label]]) => `<a href="#/${key}" ${key === name ? 'aria-current="page"' : ""}>${label}</a>`).join("");
  view.innerHTML = TABS[name][1]();
  if (name === "alertes" && events.length) select(wanted);
  if (name === "identites") showPeople();
  translate(document.body);
}

// Le fichier est préparé par src/build_board.py : le navigateur ne fait que l'enregistrer.
function downloadStix() {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify(window.CTI_STIX, null, 1)], { type: "application/json" }));
  link.download = "cti-board-stix.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

view.addEventListener("click", (event) => {
  if (event.target.id === "stix") return downloadStix();
  const button = event.target.closest("[data-alert]");
  if (!button) return;
  wanted = Number(button.dataset.alert);
  if (document.getElementById("detail")) select(wanted);
  else location.hash = "#/alertes";
});
view.addEventListener("input", (event) => {
  if (event.target.id === "search" || event.target.id === "privileged") showPeople();
});
window.addEventListener("hashchange", route);
route();
