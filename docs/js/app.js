const events = window.CTI_EVENTS || [];
const people = window.CTI_IDENTITIES || [];
const view = document.getElementById("view");
if (window.CTI_LOCAL) {
  document.querySelector("footer").innerHTML = "<b>Données locales</b> : alertes exportées de Wazuh · Identités : <b>IAM-Governance-Roadmap</b> et <b>IAM-Access-Recertification</b> · TLP:AMBER";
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
// Suivi du traitement : il reste dans ce navigateur et ne change pas le score.
const STATES = ["À traiter", "En cours", "Traitée"];
const VERDICTS = ["Justifiée", "Faux positif"];
const cases = JSON.parse(localStorage.getItem("cti-cases") || "{}");
const caseOf = (e) => cases[e.event_id] || { state: STATES[0], done: [], comment: "", verdict: "", log: [] };
const closed = (e) => caseOf(e).state === STATES[2];
let wazuhOnly = false;
let showClosed = false;

// Retour d'expérience : l'avis de l'analyste corrige le score de la même règle, du même compte et de la même adresse.
const ADJUST = { "Justifiée": ["Avis précédent : justifiée", 2], "Faux positif": ["Avis précédent : faux positif", -5] };
const learned = JSON.parse(localStorage.getItem("cti-learned") || "{}");
const keyOf = (e) => [e.rule.id, e.identity || "", e.indicator?.value || ""].join("|");
const base = new Map(events.map((e) => [e, e.priority]));
function rescore() {
  events.forEach((e) => {
    const { score, reasons } = base.get(e);
    const [label, points] = ADJUST[learned[keyOf(e)]] || [];
    e.priority = label ? { score: Math.max(score + points, 0), reasons: [...reasons, [label, points]] } : { score, reasons };
  });
}
events.forEach((e) => { if (cases[e.event_id]?.verdict) learned[keyOf(e)] ??= cases[e.event_id].verdict; });
rescore();
const ranked = () => [...events].sort((a, b) => b.priority.score - a.priority.score);

function record(e, change, entry) {
  const item = { ...caseOf(e), ...change };
  item.log = [...item.log, [new Date().toISOString(), entry]];
  cases[e.event_id] = item;
  localStorage.setItem("cti-cases", JSON.stringify(cases));
}
const card = (e, i, raw = false) => `
  <li><button type="button" data-alert="${i}">
    <span class="score ${raw ? "low" : tone(e.priority.score)}">${raw ? e.rule.level : e.priority.score}</span>
    <span>${esc(e.rule.description)}<small>${esc(e.identity || t("compte non consigné"))} · ${t("règle")} ${esc(e.rule.id)}${e.count ? " · × " + e.count : ""}${caseOf(e).state === STATES[0] ? "" : " · " + t(caseOf(e).state)}${caseOf(e).verdict ? " · " + t(caseOf(e).verdict) : ""}</small></span>
  </button></li>`;

const LEVELS = [["high", "À traiter en premier", "15 et plus"], ["mid", "Important", "12 à 14"], ["low", "À surveiller", "moins de 12"]];
const total = (list) => list.reduce((n, e) => n + (e.count || 1), 0);

// Combien de lignes dans chaque niveau de priorité, avec la légende des couleurs.
function priorities() {
  const rows = LEVELS.map(([key, label, range]) => [key, label, range, events.filter((e) => tone(e.priority.score) === key).length]);
  return `<section class="panel"><h2>${t("Répartition par priorité")}</h2>
    <div class="share">${rows.filter(([, , , n]) => n).map(([key, label, , n]) => `<i class="${key}" style="flex:${n}" title="${t(label)} : ${n}"></i>`).join("")}</div>
    <ul class="legend">${rows.map(([key, label, range, n]) => `<li><i class="${key}"></i>${t(label)} <b>${n}</b><small>${t("score")} ${t(range)}</small></li>`).join("")}</ul>
  </section>`;
}

// Le score a-t-il vu juste ? Parmi les alertes notées, la part jugée justifiée dans chaque niveau.
// Le niveau est celui d'avant les avis : sinon l'avis fausserait sa propre mesure.
function accuracy() {
  const judged = events.filter((e) => caseOf(e).verdict);
  const cards = LEVELS.map(([key, label]) => {
    const list = judged.filter((e) => tone(base.get(e).score) === key);
    const right = list.filter((e) => caseOf(e).verdict === VERDICTS[0]).length;
    const share = list.length ? Math.round((100 * right) / list.length) : null;
    return `<div class="judge ${key}-edge"><span>${t(label)}</span><b>${share === null ? "-" : share + " %"}</b>
      <div class="gauge"><i class="${key}" style="width:${share || 0}%"></i></div>
      <small>${list.length ? `${right} / ${list.length} ${t("jugées justifiées")}` : t("aucune alerte notée")}</small></div>`;
  });
  return `<section class="panel verdicts"><h2>${t("Le score a-t-il vu juste ?")}</h2>
    <p>${judged.length
      ? `${judged.length} / ${events.length} ${t("alertes notées")}. ${t("Un bon score a beaucoup d'alertes justifiées en haut et peu en bas.")}`
      : t("Notez les alertes « Justifiée » ou « Faux positif » pour mesurer le classement.")}</p>
    <div class="judges">${cards.join("")}</div></section>`;
}

// Courbe des alertes par heure. Sans assez de dates, rien n'est dessiné.
function timeline() {
  const hours = {};
  events.forEach((e) => Object.entries(e.hours || {}).forEach(([h, n]) => { hours[h] = (hours[h] || 0) + n; }));
  const keys = Object.keys(hours).sort();
  if (keys.length < 3) return "";
  const at = (h) => Date.parse(h + ":00:00Z") / 36e5;
  const first = at(keys[0]), span = Math.max(at(keys[keys.length - 1]) - first, 1);
  const series = Array.from({ length: span + 1 }, (_, i) => [new Date((first + i) * 36e5).toISOString().slice(0, 13), 0]);
  keys.forEach((h) => { series[at(h) - first][1] = hours[h]; });
  const max = Math.max(...Object.values(hours));
  const x = (i) => 10 + (i / span) * 980, y = (n) => 100 - (Math.log1p(n) / Math.log1p(max)) * 88; // logarithmique : un pic n'écrase pas le reste
  const line = series.map(([, n], i) => `${x(i).toFixed(1)},${y(n).toFixed(1)}`).join(" ");
  const label = (h) => `${h.slice(8, 10)}/${h.slice(5, 7)} ${h.slice(11)} h`;
  return `<section class="panel"><h2>${t("Alertes dans le temps")}</h2><small>${t("Par heure (UTC), échelle logarithmique")} · max ${max}</small>
    <svg class="curve" viewBox="0 0 1000 122" role="img" aria-label="${t("Alertes dans le temps")}">
      <path d="M10 100 H990" class="axis"/><polygon points="10,100 ${line} 990,100" class="area"/><polyline points="${line}"/>
      ${series.map(([h, n], i) => (n ? `<circle cx="${x(i)}" cy="${y(n)}" r="4"><title>${label(h)} : ${n}</title></circle>` : "")).join("")}
      <text x="10" y="118">${label(series[0][0])}</text><text x="990" y="118" text-anchor="end">${label(series[span][0])}</text>
    </svg></section>`;
}

// Le même lot d'alertes, classé par Wazuh seul ou avec le contexte.
function showQueue() {
  const value = (e) => (wazuhOnly ? e.rule.level : e.priority.score);
  const open = ranked().filter((e) => showClosed || !closed(e));
  const list = wazuhOnly
    ? [...open].sort((a, b) => b.rule.level - a.rule.level || a.rule.id.localeCompare(b.rule.id))
    : open;
  const best = Math.max(...open.map(value));
  const tied = open.filter((e) => value(e) === best).length;
  document.getElementById("queue").innerHTML = list.map((e) => card(e, events.indexOf(e), wazuhOnly)).join("");
  document.getElementById("verdict-line").textContent = !open.length
    ? t("Toutes les alertes sont traitées.")
    : wazuhOnly
      ? `${t("Wazuh seul : alertes à égalité en tête")} : ${tied} (${t("niveau")} ${best})`
      : `${t("CTI Board : alertes en tête")} : ${tied} (${t("score")} ${best})`;
  view.querySelectorAll("[data-mode]").forEach((b) => b.setAttribute("aria-pressed", (b.dataset.mode === "wazuh") === wazuhOnly));
  view.querySelectorAll("#queue [data-alert]").forEach((b) => b.setAttribute("aria-pressed", Number(b.dataset.alert) === wanted));
}

// Les alertes qui partagent une adresse IP, dans l'ordre de la Kill Chain.
function linked() {
  const groups = {};
  events.forEach((e, i) => e.indicator && (groups[e.indicator.value] ||= []).push([e, i]));
  const rank = ([e]) => KILL_CHAIN.indexOf(e.kill_chain);
  return Object.entries(groups).filter(([, list]) => list.length > 1)
    .map(([ip, list]) => `<h3>${esc(ip)}</h3><ol class="queue">${list.sort((a, b) => rank(a) - rank(b))
      .map(([e, i]) => `<li><button type="button" data-alert="${i}"><span class="stage">${esc(e.kill_chain || "?")}</span><span>${esc(e.rule.description)}</span></button></li>`).join("")}</ol>`)
    .join("");
}

function treatment(e) {
  const item = caseOf(e);
  const button = (kind, value, on) => `<button class="btn" type="button" data-${kind}="${value}" aria-pressed="${on}">${value}</button>`;
  return `
    <h3>Traitement</h3>
    <div class="choice">${STATES.map((s) => button("state", s, item.state === s)).join("")}</div>
    ${(e.actions || []).map(([kind, text], i) => `<label class="task"><input type="checkbox" data-done="${i}" ${item.done.includes(i) ? "checked" : ""}>
      <span><b>${esc(t(kind))}</b> : <span>${esc(t(text))}</span></span></label>`).join("")}
    ${(e.commands || []).length ? `<h3>Commandes à lancer soi-même</h3><small>Proposées par le lab et essayées dessus. À relire avant de les lancer avec ses propres droits.</small>
    ${e.commands.map(([label, command], i) => `<div class="cmd"><small>${esc(t(label))}</small><code>${esc(command)}</code><button class="btn" type="button" data-copy="${i}">Copier</button></div>`).join("")}` : ""}
    <h3>Commentaire</h3>
    <textarea id="comment" rows="2" aria-label="Commentaire">${esc(item.comment)}</textarea>
    <h3>Avis après traitement</h3>
    <div class="choice">${VERDICTS.map((v) => button("verdict", v, item.verdict === v)).join("")}</div>
    <div class="save"><button class="btn glow" id="save" type="button">Enregistrer</button><small id="saved" role="status"></small></div>`;
}

// Compte rendu de ce qui a été fait : une page autonome, lisible et imprimable en PDF.
// Tout texte venant d'une alerte passe par esc : une adresse bloquée par le WAF est écrite par l'attaquant.
function report() {
  const followed = events.filter((e) => cases[e.event_id]);
  const count = (key) => events.filter((e) => tone(e.priority.score) === key).length;
  const description = (e) => esc(e.rule.description) + (e.count ? ` <b class="times">× ${e.count}</b>` : "");
  const rows = ranked().map((e) => `<tr><td><span class="score ${tone(e.priority.score)}">${e.priority.score}</span></td>
    <td>${description(e)}<small>${t("Règle")} ${esc(e.rule.id)} · ${esc(e.identity || t("compte non consigné"))}</small></td>
    <td>${t(caseOf(e).state)}</td></tr>`).join("");
  const block = (e) => {
    const item = caseOf(e);
    return `<article class="${tone(e.priority.score)}"><h3>${description(e)}</h3>
      <p><b>${t("Statut")}</b> : ${t(item.state)} · <b>${t("Avis après traitement")}</b> : ${item.verdict ? t(item.verdict) : "-"}</p>
      <p><b>${t("Commentaire")}</b> : ${esc(item.comment || "-")}</p>
      ${item.done.length ? `<h4>${t("Mesures réalisées")}</h4><ul>${item.done.map((i) => `<li>${esc(t(e.actions[i][1]))}</li>`).join("")}</ul>` : ""}
      <h4>${t("Journal")}</h4><ul>${item.log.map(([time, entry]) => `<li>${esc(time.slice(0, 16).replace("T", " "))} : ${esc(entry.split(" | ").map((part) => t(part)).join(" : "))}</li>`).join("")}</ul></article>`;
  };
  return `<!doctype html><html lang="${LANG}"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src file: http: https:">
<title>${t("Compte rendu de traitement")}</title><style>
* { box-sizing:border-box; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
body { margin:0; background:#eef3f0; color:#12231b; font:14px/1.5 "Segoe UI", system-ui, sans-serif; }
main { max-width:900px; margin:24px auto; background:#fff; border-radius:14px; overflow:hidden; box-shadow:0 8px 30px rgba(0,0,0,.08); }
header { background:#06140e; color:#e6fff2; padding:26px 32px; border-bottom:4px solid #00ff88; }
@page { margin:10mm; }
header img { width:52px; height:52px; border-radius:12px; vertical-align:middle; margin-right:14px; }
header span { font-size:28px; font-weight:800; vertical-align:middle; } header b { color:#00ff88; } header h1 { margin:14px 0 2px; font-size:24px; } header small { color:#8fb8a4; }
section { padding:20px 32px; } h2 { font-size:16px; color:#0b5c3b; margin:0 0 12px; }
.tiles { display:flex; gap:12px; flex-wrap:wrap; }
.tiles div { flex:1; min-width:150px; border:1px solid #dbe5df; border-top:4px solid #06140e; border-radius:10px; padding:10px 14px; }
.tiles div.high { border-top-color:#e0314b; } .tiles div.mid { border-top-color:#e6a700; } .tiles div.low { border-top-color:#5b93b0; }
.tiles strong { display:block; font-size:26px; }
table { width:100%; border-collapse:collapse; } th { text-align:left; font-size:12px; color:#5d7268; border-bottom:2px solid #06140e; padding:6px; }
td { padding:10px 6px; border-bottom:1px solid #e3ebe6; vertical-align:top; overflow-wrap:anywhere; }
small { display:block; color:#5d7268; } td:last-child { white-space:nowrap; }
.score { display:inline-grid; place-items:center; width:36px; height:36px; border-radius:8px; font-weight:700; }
.score.high { background:#fde3e7; color:#b3132c; } .score.mid { background:#fff1c9; color:#7a5600; } .score.low { background:#e1eef4; color:#2c5d75; }
.times { background:#06140e; color:#00ff88; border-radius:999px; padding:1px 8px; font-size:12px; white-space:nowrap; }
article { border:1px solid #dbe5df; border-left:5px solid #5b93b0; border-radius:10px; padding:6px 18px; margin-bottom:14px; overflow-wrap:anywhere; break-inside:avoid; }
article.high { border-left-color:#e0314b; } article.mid { border-left-color:#e6a700; }
h3 { font-size:14px; } h4 { margin:10px 0 4px; font-size:12px; text-transform:uppercase; color:#5d7268; } tr { break-inside:avoid; }
footer { padding:14px 32px; font-size:12px; color:#5d7268; border-top:1px solid #e3ebe6; }
@media print { body { background:#fff; } main { margin:0; box-shadow:none; max-width:none; } }
</style></head><body><main>
<header><img src="${esc(new URL("img/icon.png", location.href).href)}" alt=""><span>CTI <b>Board</b></span><h1>${t("Compte rendu de traitement")}</h1><small>${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC</small></header>
<section class="tiles"><div><strong>${total(events)}</strong>${t("alertes")}</div>
${LEVELS.map(([key, label]) => `<div class="${key}"><strong>${count(key)}</strong>${t(label)}</div>`).join("")}</section>
<section><h2>${t("Toutes les alertes")}</h2><table><tr><th>${t("Score")}</th><th>${t("Alerte")}</th><th>${t("Statut")}</th></tr>${rows}</table></section>
<section><h2>${t("Alertes traitées ou commentées")}</h2>${followed.length ? followed.map(block).join("") : `<p>${t("Aucune alerte n'a encore été traitée.")}</p>`}</section>
<footer>${t("Document produit par CTI Board, lab expérimental. L'outil n'exécute aucune commande.")}</footer>
</main></body></html>`;
}

// Le navigateur fait le PDF : la page du compte rendu est imprimée depuis un cadre invisible.
function printReport() {
  const frame = document.createElement("iframe");
  frame.style.cssText = "position:fixed;width:0;height:0;border:0;";
  frame.srcdoc = report();
  frame.onload = () => {
    const title = document.title;
    document.title = "cti-board-compte-rendu"; // nom proposé pour le fichier PDF
    frame.contentWindow.print();
    document.title = title;
    setTimeout(() => frame.remove(), 60000);
  };
  document.body.appendChild(frame);
}

function detail(e) {
  const who = e.iam_context;
  const purple = e.origin.detail.includes("Kali_PURPLE");
  const source = e.source
    ? `AbuseIPDB, note ${esc(e.source.reliability)}${esc(e.source.credibility)}${e.source.confirmation ? ` · AlienVault OTX : ${e.source.confirmation.pulses} pulses` : ""}`
    : esc(STATUS[e.enrichment_status] || e.enrichment_status);
  return `
    <h2>${esc(e.rule.description)}</h2>
    <small>${t("Règle")} ${esc(e.rule.id)} · ${e.count ? "× " + e.count + " · " : ""}${e.first_seen ? esc(e.first_seen) + " → " : ""}${esc(e.timestamp || t("date non consignée"))} · ${esc(e.origin.repo)} : ${esc(t(e.origin.detail))}</small>
    <div class="cols"><div>
    <h3>${t("Pourquoi ce score")} : ${e.priority.score}</h3>
    ${table(["Raison", "Points"], e.priority.reasons.map(([label, points]) => `<tr><td>${esc(label)}</td><td>${points > 0 ? "+" : ""}${points}</td></tr>`))}
    ${treatment(e)}
    </div><div>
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
    <h3>Renseignement externe</h3>${source}
    </div></div>`;
}

const TABS = {
  ensemble: ["Vue d'ensemble", () => `
    ${tiles([[total(events), "alertes"],
             [events.filter((e) => tone(e.priority.score) === "high" && !closed(e)).length, "à traiter en premier"],
             [events.filter((e) => e.iam_context?.privileged).length, "sur un compte à privilèges"],
             [people.length, "identités suivies"]])}
    <div class="duo">${accuracy()}${priorities()}</div>
    ${timeline()}
    <div class="grid">
      <section class="panel"><h2>À traiter</h2>${events.some((e) => tone(e.priority.score) !== "low" && !closed(e)) ? "" : `<small>${t("Aucune alerte de niveau important à traiter.")}</small>`}<ol class="queue">${ranked().filter((e) => tone(e.priority.score) !== "low" && !closed(e)).map((e) => card(e, events.indexOf(e))).join("")}</ol></section>
      <section class="panel"><h2>Où en sont les attaques</h2>
        ${KILL_CHAIN.map((stage) => {
          const n = events.filter((e) => e.kill_chain === stage).length;
          return `<div class="meter"><span>${stage}</span><i style="width:${(n / events.length) * 100}%"></i><b>${n}</b></div>`;
        }).join("")}
      </section>
    </div>
    ${linked() ? `<section class="panel"><h2>Alertes reliées par la même adresse</h2>${linked()}</section>` : ""}`],
  alertes: ["Alertes", () => `
    <div class="split">
      <section class="panel"><h2>File d'alertes</h2><div class="choice"><button class="btn" type="button" data-mode="cti">CTI Board</button><button class="btn" type="button" data-mode="wazuh">Wazuh seul</button></div>
        <p id="verdict-line" role="status"></p>
        <label class="task"><input id="closed" type="checkbox" ${showClosed ? "checked" : ""}> <span>Afficher les alertes traitées</span></label>
        <ol class="queue" id="queue"></ol>
        <div class="choice"><button class="btn" id="stix" type="button">Exporter en STIX</button><button class="btn" id="report" type="button">Exporter le compte rendu (PDF)</button></div></section>
      <article class="panel" id="detail" aria-live="polite"></article>
    </div>`],
  identites: ["Identités", () => `
    <section class="panel"><h2>Personnes et comptes techniques</h2>
      <p class="found"><span id="found" role="status"></span> <button class="btn" id="clear" type="button">Effacer les filtres</button></p>
      ${peopleTable()}</section>`],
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
        ["Risque MEDIUM, HIGH ou CRITICAL dans Governance", "+3, +5 ou +8"], ["Crédibilité AbuseIPDB 1, 2 ou 3", "+6, +5 ou +3"],
        ["Avis précédent : justifiée ou faux positif", "+2 ou -5"]]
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

// Un filtre sous chaque titre de colonne. Seules les lignes sont redessinées : la saisie garde le curseur.
const distinct = (key) => [...new Set(people.map((p) => p[key] || "-"))].sort();
function peopleTable() {
  const select = (key, label, options) => `<select data-filter="${key}" aria-label="${t(label)}"><option value="">Tout</option>${options
    .map(([value, text]) => `<option value="${esc(value)}">${esc(text)}</option>`).join("")}</select>`;
  const columns = [
    ["Compte", `<input type="search" data-filter="account" placeholder="Nom ou compte" aria-label="${t("Compte")}">`],
    ["Département", select("department", "Département", distinct("department").map((d) => [d, d]))],
    ["Privilèges", select("privileged", "Privilèges", [["oui", "oui"], ["non", "non"]])],
    ["Risque", select("level", "Risque", distinct("level").map((l) => [l, l === "-" ? "non évalué" : l]))],
    ["Alertes", select("alerts", "Alertes", [["avec", "Avec alertes"], ["sans", "Sans alerte"]])],
  ];
  return `<div class="scroll"><table><thead><tr>${columns.map(([label]) => `<th>${label}</th>`).join("")}</tr>
    <tr class="filters">${columns.map(([, control]) => `<th>${control}</th>`).join("")}</tr></thead><tbody id="people"></tbody></table></div>`;
}

function showPeople() {
  const wantedValue = (key) => view.querySelector(`[data-filter="${key}"]`).value;
  const text = wantedValue("account").toLowerCase();
  const [department, privileged, level, alerts] = ["department", "privileged", "level", "alerts"].map(wantedValue);
  const found = people.filter((p) => `${p.login} ${p.name}`.toLowerCase().includes(text)
    && (!department || (p.department || "-") === department)
    && (!privileged || (privileged === "oui") === Boolean(p.privileged))
    && (!level || (p.level || "-") === level)
    && (!alerts || (alerts === "avec") === Boolean(p.alerts)));
  document.getElementById("found").textContent = `${found.length} / ${people.length} ${t("identités affichées")}`;
  const rows = found
    .sort((a, b) => b.alerts - a.alerts || b.governance_score - a.governance_score)
    .map((p) => `<tr><td><b>${esc(p.login)}</b><small>${esc(p.name)}</small></td><td>${esc(p.department)}</td>
      <td>${p.privileged ? "oui" : ""}</td><td>${p.level ? `${esc(p.level)} (${p.governance_score})` : "-"}</td><td>${p.alerts || ""}</td></tr>`);
  document.getElementById("people").innerHTML = rows.join("") || `<tr><td colspan="5">Aucune identité ne correspond.</td></tr>`;
  translate(document.getElementById("people"));
}

let wanted = 0;
function route() {
  const name = TABS[location.hash.slice(2)] ? location.hash.slice(2) : "ensemble";
  document.getElementById("nav").innerHTML = Object.entries(TABS)
    .map(([key, [label]]) => `<a href="#/${key}" ${key === name ? 'aria-current="page"' : ""}>${label}</a>`).join("");
  view.innerHTML = TABS[name][1]();
  if (name === "alertes" && events.length) { showQueue(); select(wanted); }
  if (name === "identites") showPeople();
  translate(document.body);
}

// Le fichier est préparé par src/build_board.py : le navigateur ne fait que l'enregistrer.
function download(name, content) {
  const link = document.createElement("a");
  const text = typeof content === "string" ? content : JSON.stringify(content, null, 1);
  link.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

view.addEventListener("click", (event) => {
  const { id, dataset } = event.target;
  const current = events[wanted];
  if (id === "stix") return download("cti-board-stix.json", window.CTI_STIX);
  if (id === "report") return printReport();
  if (id === "clear") {
    view.querySelectorAll("[data-filter]").forEach((control) => { control.value = ""; });
    return showPeople();
  }
  if (id === "save") {
    // Statut, avis et mesures sont déjà gardés à chaque clic ; le bouton ajoute le commentaire et le confirme.
    const comment = document.getElementById("comment").value;
    if (comment !== caseOf(current).comment || !cases[current.event_id]) record(current, { comment }, "Commentaire");
    document.getElementById("saved").textContent = `${t("Enregistré dans ce navigateur à")} ${new Date().toLocaleTimeString().slice(0, 5)}`;
    return;
  }
  if (dataset.mode) {
    wazuhOnly = dataset.mode === "wazuh";
    showQueue();
    return translate(document.getElementById("queue"));
  }
  if (dataset.copy) return navigator.clipboard.writeText(current.commands[Number(dataset.copy)][1]);
  if (dataset.state) {
    record(current, { state: dataset.state }, `Statut | ${dataset.state}`);
    showQueue();
    return select(wanted);
  }
  if (dataset.verdict) {
    // Un second clic sur le même avis le retire.
    const verdict = caseOf(current).verdict === dataset.verdict ? "" : dataset.verdict;
    record(current, { verdict }, `Avis après traitement | ${verdict || "-"}`);
    if (verdict) learned[keyOf(current)] = verdict;
    else delete learned[keyOf(current)];
    localStorage.setItem("cti-learned", JSON.stringify(learned));
    rescore();
    showQueue();
    return select(wanted);
  }
  const button = event.target.closest("[data-alert]");
  if (!button) return;
  wanted = Number(button.dataset.alert);
  if (document.getElementById("detail")) select(wanted);
  else location.hash = "#/alertes";
});
view.addEventListener("change", (event) => {
  const { id, dataset, checked, value } = event.target;
  const current = events[wanted];
  if (id === "closed") {
    showClosed = checked;
    showQueue();
    return translate(document.getElementById("queue"));
  }
  if (id === "comment") return record(current, { comment: value }, "Commentaire");
  if (dataset.done) {
    const i = Number(dataset.done);
    const done = caseOf(current).done.filter((n) => n !== i).concat(checked ? [i] : []);
    record(current, { done }, `${checked ? "Mesure faite" : "Mesure annulée"} | ${current.actions[i][1]}`);
  }
});
view.addEventListener("input", (event) => {
  if (event.target.dataset.filter) showPeople();
});
// Visite guidée : un onglet, un élément entouré et une phrase. Rien n'est modifié.
const TOUR = [
  ["ensemble", ".tiles", "Les chiffres clés : combien d'alertes, combien à traiter en premier et sur quels comptes."],
  ["ensemble", ".verdicts", "Le score a-t-il vu juste ? Les avis donnés sur les alertes le mesurent, niveau par niveau."],
  ["ensemble", ".share", "La répartition par priorité : rouge d'abord, puis ambre, puis bleu."],
  ["alertes", "#queue", "La file est classée par score. Un clic sur une alerte ouvre sa fiche."],
  ["alertes", "[data-mode=wazuh]", "Ce bouton montre le classement de Wazuh seul, pour voir ce que le contexte change."],
  ["alertes", "#detail table", "Chaque point du score est expliqué."],
  ["alertes", "#detail .choice", "On suit le traitement ici : statut, mesures, commandes à lancer soi-même puis avis."],
  ["identites", ".filters", "Les personnes et les comptes techniques, avec un filtre sur chaque colonne."],
  ["methode", ".panel", "La méthode : le calcul du score et les repères de la Threat Intelligence."],
];
const tour = document.createElement("div");
tour.className = "tour";
tour.hidden = true;
tour.setAttribute("role", "dialog");
document.body.appendChild(tour);
let step = 0;
function endTour() {
  tour.hidden = true;
  document.querySelector(".spot")?.classList.remove("spot");
}
function showStep() {
  const [tab, selector, text] = TOUR[step];
  if (location.hash !== `#/${tab}`) {
    history.replaceState(null, "", `${location.pathname}${location.search}#/${tab}`);
    route();
  }
  document.querySelector(".spot")?.classList.remove("spot");
  const target = view.querySelector(selector);
  target?.classList.add("spot");
  target?.scrollIntoView({ block: "center" });
  tour.innerHTML = `<p>${t(text)}</p><div><small>${step + 1} / ${TOUR.length}</small>
    <button class="btn" type="button" data-tour="end">${t("Quitter")}</button>
    <button class="btn glow" type="button" data-tour="next">${t(step + 1 < TOUR.length ? "Suivant" : "Terminer")}</button></div>`;
  tour.hidden = false;
}
tour.addEventListener("click", (event) => {
  const action = event.target.dataset.tour;
  if (action === "next" && step + 1 < TOUR.length) { step += 1; showStep(); }
  else if (action) endTour();
});
document.getElementById("tour").addEventListener("click", () => { step = 0; showStep(); });
document.addEventListener("keydown", (event) => { if (event.key === "Escape") endTour(); });

// En local, les données sont refaites par src/actualiser.sh : la page les relit au retour sur l'onglet.
const opened = Date.now();
document.addEventListener("visibilitychange", () => {
  if (window.CTI_LOCAL && !document.hidden && Date.now() - opened > 60000 && document.activeElement?.tagName !== "TEXTAREA") location.reload();
});
window.addEventListener("hashchange", route);
route();
