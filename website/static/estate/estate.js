// One finding per app at most. Both snapshots cover every row except Archive in June.
const records = [
  // application, division, area, parent, May open, June status, eligible route, days left
  [
    "International payments",
    "Payments",
    "Cross-border",
    "Gateway",
    1,
    "open",
    "Commercial A",
    21,
  ],
  [
    "FX settlement",
    "Payments",
    "Cross-border",
    "Gateway",
    1,
    "patched",
    "Commercial A",
    0,
  ],
  [
    "Domestic transfers",
    "Payments",
    "Domestic",
    "Gateway",
    1,
    "patched",
    "OSERA",
    0,
  ],
  [
    "Direct debit",
    "Payments",
    "Domestic",
    "Ledger",
    0,
    "open",
    "Commercial B",
    7,
  ],
  ["Card clearing", "Payments", "Domestic", "Gateway", 1, "upgraded", "", 0],
  ["Quotes", "Markets", "Equities", "Ledger", 1, "patched", "Commercial B", 0],
  ["Trading", "Markets", "Equities", "Gateway", 1, "open", "OSERA", -3],
  ["Market data", "Markets", "Rates", "Ledger", 1, "upgraded", "", 0],
  ["Pricing", "Markets", "Rates", "Gateway", 1, "open", "Commercial A", 12],
  ["Archive", "Markets", "Rates", "Ledger", 1, "unknown", "", 0],
];
const apps = records.map(
  ([name, division, area, parent, prior, status, route, days], id) => ({
    name,
    division,
    area,
    parent,
    prior,
    status,
    route,
    days,
    id,
  }),
);
const roles = [
  "Senior Management",
  "Estate Lead",
  "Risk Analyst",
  "Application Owner",
  "Shared Remediation",
];
const titles = [
  "What changed across the estate?",
  "Where should we spend the next sprint?",
  "Where is exposure concentrated?",
  "What can we safely change?",
  "Which fixes reached consumers?",
];
const $ = (id) => document.getElementById(id);
const unique = (values) => [...new Set(values)];
const count = (rows, predicate) => rows.filter(predicate).length;
const open = (a) => a.status === "open";
const known = (a) => a.status !== "unknown";
const fixed = (a) => a.status === "patched" || a.status === "upgraded";
const branch = (a) => a.division + " / " + a.area;
const scopes = [
  "Enterprise",
  ...unique(apps.map((a) => a.division)).flatMap((d) => [
    d,
    ...unique(apps.filter((a) => a.division === d).map(branch)),
  ]),
];
$("scope").innerHTML = scopes.map((s) => `<option>${s}</option>`).join("");
let selected = 0,
  capacity = 20,
  reserved = 10,
  choice = "Bridge",
  stance = "Review support";
const names = ["executive", "estate", "risk", "application", "shared"];
const pkg = (a) => (a.parent === "Gateway" ? "example-core" : "example-codec");
const severity = (a) => (a.parent === "Gateway" ? "Critical" : "High");
const due = (a) =>
  !open(a) ? "—" : a.days < 0 ? `${-a.days}d overdue` : `${a.days}d left`;
const link = (a) => `<button data-app="${a.id}">${a.name} ↗</button>`;
const button = (index, label) =>
  `<button data-page="${index}">${label} →</button>`;
const line = (label, n, total, color = "") =>
  `<div class="line"><span>${label}</span><div class="track"><div class="fill ${color}" style="width:${total ? (100 * n) / total : 0}%"></div></div><b>${n} / ${total}</b></div>`;
const table = (headers, rows) =>
  `<div class="scroll"><table><thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.map((row) => `<tr>${row.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
function movement(rows) {
  const matched = rows.filter(known);
  return {
    before: count(matched, (a) => a.prior),
    added: count(matched, (a) => !a.prior && open(a)),
    after: count(rows, open),
    patched: count(rows, (a) => a.status === "patched"),
    upgraded: count(rows, (a) => a.status === "upgraded"),
    missing: rows.length - matched.length,
  };
}
function suppliers(rows) {
  return (
    ["Commercial A", "Commercial B", "OSERA"]
      .map((route) => {
        const group = rows.filter((a) => a.route === route);
        return line(route, count(group, fixed), group.length, "good");
      })
      .join("") +
    "<small>Observed patch / eligible applications per route. Each baseline has one route in this example. 0 / 0 means no eligible applications.</small>"
  );
}
function executive(rows, m) {
  return `<div class="columns"><section><h2>Exposure movement</h2>
 ${line("May open", m.before, rows.length - m.missing)}
 ${line("New", m.added, rows.length - m.missing, "warn")}
 ${line("Upgrades", m.upgraded, rows.length - m.missing, "good")}
 ${line("Patches", m.patched, rows.length - m.missing, "good")}
 ${line("June open", m.after, rows.length - m.missing)}
 <div class="note">${m.before} + ${m.added} − ${m.upgraded} − ${m.patched} = <b>${m.after} open</b> across matched apps.</div>
 <p>${m.missing} missing scan(s) excluded from both periods. Exposure counts use one advisory per affected application.</p>${button(1, "Inspect portfolios")}</section>
 <section><h2>Supplemental patch adoption</h2>${suppliers(rows)}
 <h3>What still needs investment?</h3><p>${m.patched} patched applications still depend on an older release. ${count(rows, (a) => known(a) && a.parent === "Gateway" && a.status !== "upgraded")} use the old Gateway chain with a maintenance concern. These groups can overlap.</p>
 ${button(4, "Review rollout")} ${button(2, "Review OSS signals")}</section></div>`;
}
function estate(rows) {
  const divisions = unique(rows.map((a) => a.division));
  const groups = unique(
    rows.map((a) => (divisions.length > 1 ? a.division : branch(a))),
  );
  return `<div class="columns"><section><h2>Open findings by organization</h2>${groups
    .map((g) => {
      const r = rows.filter((a) => a.division === g || branch(a) === g);
      return (
        line(g, count(r, open), count(r, known), "warn") +
        `<small>${count(r, (a) => open(a) && severity(a) === "Critical")} critical · ${count(r, (a) => !known(a))} unassessed · ${3 * count(r, open)} estimated bridge days</small>`
      );
    })
    .join("")}<p>Use Organization to narrow the inventory below.</p></section>
 <section><h2>Sprint capacity</h2><label>Team days <input id="capacity" type="number" min="0" max="365" value="${capacity}"></label>
 <label>Business work <input id="reserved" type="number" min="0" max="365" value="${reserved}"></label>
 <div class="note" id="budget" aria-live="polite"></div><small>Allow 3 engineer-days per bridge versus 40 per migration. Check calendar deadlines individually.</small></section></div>
 <section><h2>Application inventory · earliest deadlines first</h2>${table(
   [
     "Application",
     "Area",
     "Dependency path",
     "June",
     "Deadline",
     "Available route",
   ],
   [...rows]
     .sort((a, b) => (open(a) ? a.days : 999) - (open(b) ? b.days : 999))
     .map((a) => [
       link(a),
       a.area,
       a.parent + " → " + pkg(a),
       open(a) ? severity(a) : a.status,
       due(a),
       a.route || "—",
     ]),
 )}</section>`;
}
function risk(rows) {
  const concern = rows.filter(
    (a) => known(a) && a.parent === "Gateway" && a.status !== "upgraded",
  );
  return `<section><h2>Shared dependency paths</h2>
 ${table(
   ["Parent → package", "Severity", "Open / observed", "Action"],
   ["Gateway", "Ledger"].map((parent) => {
     const cluster = rows.filter((a) => known(a) && a.parent === parent);
     const first = cluster.find(open);
     return [
       parent + " → " + pkg({ parent }),
       severity({ parent }),
       count(cluster, open) + " / " + cluster.length,
       first ? link(first) : "No open finding observed",
     ];
   }),
 )}
 <p>Count each application once per path group. Evaluate a shared parent upgrade before asking every owner to change the transitive library.</p>
 ${button(4, "Coordinate shared work")}</section>
 <div class="columns"><section><h2>Urgency under policy A</h2><p>Critical findings have 30 calendar days and high findings have 60 from detection. Escalate overdue work today.</p>
 ${
   rows
     .filter(open)
     .sort((a, b) => a.days - b.days)
     .map((a) => `<p>${link(a)} · ${due(a)}</p>`)
     .join("") || "No open obligations observed."
 }</section>
 <section><h2>OSS project outlook</h2><p><b>example-core</b> · confirmed package match, 20 May. The project scorecard shows one active maintainer, down from four last year. Governance evidence is incomplete. This triggers review. Separately, a maintainer notice confirms the end of 2.x support.</p>
 <p>${concern.length} old-line consumers including ${count(concern, fixed)} already patched. The example-codec mapping is ambiguous and excluded.</p>
 <label>Portfolio response<select id="stance">${["Review support", "Plan exit", "Monitor"].map((s) => `<option ${stance === s ? "selected" : ""}>${s}</option>`).join("")}</select></label>
 <p id="response" class="note" aria-live="polite"></p><a href="/docs/product/upstream">Inspect actual sample matches →</a></section></div>`;
}
function application(rows) {
  const a = rows.find((r) => r.id === selected) || rows[0];
  selected = a.id;
  return `<section><label>Application<select id="app">${rows.map((r) => `<option value="${r.id}" ${r === a ? "selected" : ""}>${r.name}</option>`).join("")}</select></label>
 <h2>${a.name} → ${a.parent} → ${pkg(a)} ${!known(a) ? "unknown" : a.status === "upgraded" ? "3.0" : a.status === "patched" ? "2.4.1 + fix" : "2.4.1"}</h2>
 <p>${branch(a)} · ${!known(a) ? "June scan missing. Recollect inventory before closing." : open(a) ? severity(a) + " · " + due(a) : "Verified resolution via " + (a.route || "upgrade") + "."} May finding: ${a.prior ? "open" : "absent"}.</p>
 <p>${!known(a) ? "Confirm package identity." : a.parent === "Ledger" ? "Unconfirmed project identity. Verify the repository before relying on its scorecard." : a.status === "upgraded" ? "The old-line notice no longer applies." : "2.x has lost upstream maintenance. Analyst response: " + stance + "."}</p></section>
 ${
   open(a)
     ? `<section><h2>Compare options against the deadline</h2>
 ${table(
   ["Option", "Effort", "Elapsed", "Change risk", "Delivery"],
   [
     [
       "Major upgrade",
       "40 days",
       "56 days",
       "High · runtime change",
       a.days >= 56 ? "Fits" : "Late",
     ],
     [
       a.route + " bridge",
       "3 days",
       "7 days",
       "Lower · regression test",
       a.days >= 7 ? "Fits" : "Late",
     ],
   ],
 )}
 <label>Test a plan<select id="plan"><option>Bridge</option><option ${choice === "Major upgrade" ? "selected" : ""}>Major upgrade</option></select></label>
 <div id="verdict" class="note" aria-live="polite"></div>
 <small>The scenario changes no observed totals. Only a later scan can verify closure.</small></section>`
     : a.status === "patched"
       ? "<section><h2>Keep the migration open</h2>Application owner to review replacement or paid maintenance by 30 June. Verify exact release support before renewal.</section>"
       : ""
 }
 ${button(1, "Check capacity")} ${button(4, "Inspect provider adoption")}`;
}
function shared(rows) {
  return `<div class="columns"><section><h2>Adoption by route</h2>${suppliers(rows)}<p>Three example routes provide exact baseline evidence. Commercial entitlements are assumed for assigned teams. Validate each supplier’s release set before rollout.</p></section>
 <section><h2>Remaining work</h2><p>Ask ${count(rows, open)} open consumers to test the applicable route. Follow up separately on ${count(rows, (a) => !known(a))} missing scans.</p>
 <p>${count(rows, (a) => a.status === "patched")} verified bridges still require migration review. No credit for releases that teams have yet to deploy.</p>
 <a href="/docs/product/decision">Try competing supplier claims →</a></section></div>
 <section><h2>Rollout queue</h2>${table(
   ["Consumer", "Parent", "Route", "Next action"],
   rows
     .filter((a) => a.route)
     .map((a) => [
       link(a),
       a.parent,
       a.route,
       open(a) ? "Test · " + due(a) : "Verified · review migration",
     ]),
 )}</section>
 ${button(0, "See realized reduction")}`;
}
function update(rows) {
  if ($("budget")) {
    const available = capacity - reserved;
    $("budget").textContent =
      available < 0
        ? "Business commitments exceed capacity by " +
          -available +
          " days. Renegotiate before scheduling."
        : available +
          " days free. Up to " +
          Math.min(count(rows, open), Math.floor(available / 3)) +
          " of " +
          count(rows, open) +
          " bridges fit the effort budget. Prioritize overdue work and escalate missed windows.";
  }
  if ($("response"))
    $("response").textContent = {
      "Review support":
        "Confirm commercial coverage, response terms and budget by 15 June. Set a fallback migration date.",
      "Plan exit":
        "Ask each owner to test a replacement and agree an exit date. Keep current findings open until verified.",
      Monitor:
        "Record the rationale and recheck maintenance evidence on 15 June. Existing deadlines still apply.",
    }[stance];
  if ($("verdict")) {
    const bridge = choice === "Bridge",
      a = apps[selected];
    $("verdict").textContent =
      (a.days < (bridge ? 7 : 56)
        ? "Misses deadline. Escalate for a mitigation or approved exception. "
        : "Fits the calendar if work starts now. ") +
      (bridge
        ? "Test the patch, verify deployment and review migration by 30 June. Older-line exposure remains."
        : "Reserve regression testing and rescan on the supported line.");
  }
}
const guided = new URLSearchParams(location.search).get("tour") === "1";
const steps = [
  {
    task: "Compare May and June. Five verified fixes and one new finding took us from eight to four. Archive missed its scan.",
    ask: "Would you accept this reduction without seeing which applications were excluded?",
  },
  {
    task: "Set Business work to 18 and leave Team days at 20. Press Tab to see what fits. International payments needs three engineer-days for a temporary patch.",
    ask: "Who can free up the missing day before the deadline?",
    scope: branch(apps[0]),
  },
  {
    task: "Under Portfolio response, try Plan exit. The older release lost support. The evidence about the whole project is less certain.",
    ask: "What would justify paying for maintenance instead of migrating?",
  },
  {
    task: "For International payments, compare Major upgrade and Bridge under Test a plan. The temporary patch fits the 21-day deadline. Check staffing separately.",
    ask: "If you patch now, who owns the later migration?",
    scope: branch(apps[0]),
  },
  {
    task: "Compare eligible applications with verified installations. Commercial A has reached one of three eligible applications.",
    ask: "What evidence would prove the other two deployed the fix?",
  },
];
function currentPage() {
  return Math.max(0, names.indexOf(location.hash.slice(1)));
}
function showStep(page) {
  const panel = $("tour");
  panel.hidden = false;
  panel.innerHTML = `<div class="row"><strong>Step ${page + 1} of ${steps.length} · ${roles[page]}</strong>
    <div>${page ? `<button data-page="${page - 1}">← Back</button>` : ""}
    ${page + 1 < steps.length ? `<button data-page="${page + 1}">Next · ${roles[page + 1]} →</button>` : '<a href="/docs/product/concepts#feedback">Finish and capture feedback →</a>'}</div></div>
    <div id="tourPrompt"></div>`;
}
function updateTourPrompt(page) {
  const step = steps[page];
  const offPath =
    $("scope").value !== (step.scope || "Enterprise") ||
    (page === 3 && selected !== 0);
  $("tourPrompt").innerHTML = offPath
    ? '<p>You’re exploring a different example. <button id="resume">Return to this step</button></p>'
    : `<p>${step.task}</p><b>Discuss</b> · ${step.ask}`;
  if (offPath)
    $("resume").onclick = () => {
      enterPage();
      $("tour").focus();
    };
}
function enterPage(preserveSelection = false) {
  if (guided) {
    const page = currentPage();
    if (!preserveSelection) {
      $("scope").value = steps[page].scope || "Enterprise";
      selected = 0;
    }
    $("tourLink").textContent = "Exit tour";
    $("tourLink").href = location.pathname + (location.hash || "#executive");
    showStep(page);
  }
  render();
}
function render() {
  const scope = $("scope").value;
  const rows = apps.filter(
    (a) =>
      scope === "Enterprise" || scope === a.division || scope === branch(a),
  );
  const m = movement(rows);
  const page = currentPage();
  $("title").textContent = titles[page];
  $("tabs").innerHTML = roles
    .map(
      (role, i) =>
        `<button data-page="${i}" aria-pressed="${i === page}">${role}</button>`,
    )
    .join("");
  $("summary").innerHTML = [
    ["Open findings", m.after, "May · " + m.before + " in matched scope"],
    [
      "Verified fixes",
      m.patched + m.upgraded,
      m.patched + " patches · " + m.upgraded + " upgrades",
    ],
    ["Overdue", count(rows, (a) => open(a) && a.days < 0), "Policy A · June"],
    [
      "Scanned",
      count(rows, known) + " / " + rows.length,
      "Missing scans stay unknown",
    ],
  ]
    .map(
      ([label, value, detail]) =>
        `<article><small>${label}</small><strong>${value}</strong><small>${detail}</small></article>`,
    )
    .join("");
  $("view").innerHTML = [executive, estate, risk, application, shared][page](
    rows,
    m,
  );
  if (guided) updateTourPrompt(page);
  update(rows);
  for (const key of ["capacity", "reserved", "stance", "plan", "app"]) {
    if ($(key))
      $(key).onchange = (e) => {
        const value = e.target.value,
          days = Math.min(365, Math.max(0, Number(value) || 0));
        if (key === "app") {
          selected = Number(value);
          render();
          $("app").focus();
          return;
        }
        if (key === "capacity") capacity = days;
        if (key === "reserved") reserved = days;
        if (key === "stance") stance = value;
        if (key === "plan") choice = value;
        if (e.target.type === "number") e.target.value = days;
        update(rows);
      };
  }
}
$("scope").onchange = render;
$("reset").onclick = () => {
  location.hash = "executive";
  location.reload();
};
let followingApp = false;
document.addEventListener("click", (event) => {
  const { app, page } = event.target.dataset;
  if (app !== undefined) {
    selected = Number(app);
    followingApp = true;
  }
  if (app !== undefined || page !== undefined)
    location.hash = names[app !== undefined ? 3 : Number(page)];
});
window.onhashchange = () => {
  enterPage(followingApp);
  followingApp = false;
  window.scrollTo(0, 0);
  (guided ? $("tour") : document.querySelector("[aria-pressed=true]")).focus({
    preventScroll: true,
  });
};
enterPage();
