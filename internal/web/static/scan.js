import { h, show, when, day, badge, external, notice, table, form, input, select } from "./dom.js";
import { call, get, path } from "./api.js";

const severities = ["critical", "high", "medium", "low", "unknown"];
const counts = (v) => (v ? severities.filter((s) => v[s]).map((s) => [badge(`${v[s]} ${s}`, s), " "]) : "–");
const what = (s) => (s.git ? s.git.url + (s.git.ref ? "@" + s.git.ref : "") : s.image?.ref ?? s.name);

export const scanRow = (project, link) => [["Created", (s) => link(when(s.createdAt), "projects", project, "scans", s.id)], ["Status", (s) => badge(s.status)],
  ["Target", (s) => s.target], ["Scanned", what], ["Vulnerabilities", (s) => counts(s.vulnerabilities)], ["By", (s) => s.createdBy.name]];

let cache = {}; // the last result read: it can be large

async function result(project, id) {
  const key = project + "/" + id;
  if (cache.key !== key) cache = { key, data: await get("projects", project, "scans", id, "reports", "chark-json") };
  return cache.data;
}

export async function scanPage(o) {
  const s = await get("projects", o.project, "scans", o.id);
  const running = s.status === "queued" || s.status === "running";
  const top = [h("div", { class: "heading" }, h("h1", null, s.target), badge(s.status)),
    h("dl", null, h("dt", null, "Scanned"), h("dd", null, what(s)), s.git?.commit && [h("dt", null, "Commit"), h("dd", null, h("code", null, s.git.commit))], s.image?.digest && [h("dt", null, "Digest"), h("dd", null, h("code", null, s.image.digest))],
      h("dt", null, "Asked by"), h("dd", null, s.createdBy.name + ", " + when(s.createdAt)), s.error && [h("dt", null, "Error"), h("dd", null, s.error)],
      s.checkedAt && [h("dt", null, "Vulnerabilities checked"), h("dd", null, when(s.checkedAt))])];
  if (running) {
    const wait = async () => {
      if (!o.alive()) return;
      try {
        const n = await get("projects", o.project, "scans", o.id);
        if (o.alive() && n.status !== s.status) return o.again();
      } catch { /* it tries again */ }
      setTimeout(wait, 2000);
    };
    setTimeout(wait, 1000);
    return [top, h("p", null, s.status === "queued" ? "Waiting for its turn." : "The scan is running."), o.canScan && h("button", {
      onclick: async () => { try { await call("POST", path("projects", o.project, "scans", o.id, "cancel")); await o.again(); } catch (e) { notice(e.message, true); } },
    }, "Cancel")];
  }
  if (s.status !== "succeeded") return top;
  const v = s.vulnerabilities;
  const parts = { vulnerabilities, components, cryptography, quantum, simulate, policy, reports };
  const part = Object.hasOwn(parts, o.part ?? "") ? o.part : "vulnerabilities";
  return [top, v && h("ul", { class: "tiles" }, severities.map((k) => h("li", { class: v[k] > 0 && k }, h("strong", null, v[k]), k)), h("li", { class: v.exploited > 0 && "critical" }, h("strong", null, v.exploited), "exploited")),
    v?.unchecked?.length > 0 && h("p", { class: "bad" }, "No vulnerability data for: " + v.unchecked.join(", ") + ". What is in there is not counted."),
    v?.uncheckedComponents > 0 && h("p", { class: "bad" }, `${v.uncheckedComponents} components were not checked: their exact name or version is not known.`),
    v?.noneChecked && !v.uncheckedComponents && h("p", { class: "bad" }, "No component to compare with the vulnerabilities was found."),
    o.tabs([["vulnerabilities", "Vulnerabilities"], ["components", "Components"], ["cryptography", "Cryptography"], ["quantum", "Post-quantum"], ["simulate", "Upgrades"], ["policy", "Policies"], ["reports", "Reports"]], part, "projects", o.project, "scans", o.id),
    await parts[part](o, s)];
}

const label = (c) => (c ? [c.group, c.name].filter(Boolean).join("/") + " " + (c.version ?? "") : "–");
const kind = (c) => (c.properties?.["chark:test"] ? "test" : "development");
const byID = (r) => new Map(r.components.map((c) => [c.id, c]));

async function vulnerabilities(o, s) {
  if (!s.vulnerabilities) return h("p", null, "This scan did not look for vulnerabilities.");
  const r = await result(o.project, o.id), comps = byID(r);
  const rows = (r.vulnerabilities ?? []).flatMap((v) => v.affects.map((a) => ({ v, a, c: comps.get(a.component) })));
  const dismissed = (x) => ["not_affected", "fixed"].includes(x.a.assessment?.status);
  rows.sort((x, y) => dismissed(x) - dismissed(y) || !!y.v.exploited - !!x.v.exploited || severities.indexOf(x.v.severity) - severities.indexOf(y.v.severity) || (y.v.epss?.score ?? 0) - (x.v.epss?.score ?? 0));
  return table([["Severity", (x) => [badge(x.v.severity), x.v.exploited && [" ", badge("exploited", "critical")]]], ["Vulnerability", (x) => [external(x.v.url, x.v.id), x.v.summary && h("small", null, x.v.summary)]],
    ["Component", (x) => [label(x.c), x.c?.scope === "excluded" && [" ", badge(kind(x.c))]]], ["Fixed in", (x) => x.a.fixed?.join(", ") || "–"],
    ["EPSS", (x) => (x.v.epss ? (x.v.epss.score * 100).toFixed(1) + "%" : "–")], ["Assessment", (x) => (x.a.assessment ? [badge(x.a.assessment.status), x.a.assessment.statement && h("small", null, x.a.assessment.statement)] : "–")]],
  rows, { empty: "No known vulnerabilities.", filter: (x) => [x.v.id, ...(x.v.aliases ?? []), x.v.severity, label(x.c), x.v.summary].join(" ") });
}

async function components(o) {
  const r = await result(o.project, o.id);
  return table([["Component", label], ["Ecosystem", (c) => c.ecosystem ?? c.type], ["Licenses", (c) => c.licenses?.join(", ") || "–"], ["Found in", (c) => [c.locations?.[0], c.locations?.length > 1 && ` and ${c.locations.length - 1} more`]],
    ["", (c) => c.scope === "excluded" && badge(kind(c))]], r.components, { empty: "No components.", filter: (c) => [label(c), c.purl, c.ecosystem, ...(c.licenses ?? [])].join(" ") });
}

async function cryptography(o) {
  const r = await result(o.project, o.id), quantum = new Map((r.pqc?.assets ?? []).map((a) => [a.asset, a]));
  const place = (e) => e.location + (e.line ? ":" + e.line : "");
  return table([["Asset", (a) => a.name], ["Type", (a) => a.assetType], ["Quantum", (a) => (quantum.has(a.id) ? badge(quantum.get(a.id).quantum) : "–")], ["Expires", (a) => day(a.certificate?.notAfter) || "–"],
    ["Found in", (a) => [a.evidence?.slice(0, 3).map((e) => h("div", null, h("code", null, place(e)))), a.evidence?.length > 3 && `and ${a.evidence.length - 3} more`]]],
  r.cryptoAssets ?? [], { empty: "No cryptography found.", filter: (a) => [a.name, a.assetType, quantum.get(a.id)?.quantum, ...(a.evidence ?? []).map(place)].join(" ") });
}

async function quantum(o) {
  const r = await result(o.project, o.id), comps = byID(r), names = new Map((r.cryptoAssets ?? []).map((a) => [a.id, a.name]));
  if (!r.pqc) return h("p", null, "This scan has no plan for post-quantum cryptography.");
  return [h("p", { class: "lead" }, "Profiles: " + r.pqc.profiles.map((p) => p.title).join(", ") + ". Statuses of " + r.pqc.asOf + "."),
    table([["Status", (p) => (p.status ? badge(p.status) : "–")], ["Until", (p) => p.deadline ?? "–"], ["Component", (p) => label(comps.get(p.component))], ["Kind", (p) => p.kind], ["Uses", (p) => p.assets.map((a) => names.get(a) ?? a).join(", ")],
      ["What to do", (p) => [p.action, p.how?.map((x) => h("small", null, x))]],
      ...(!r.pqc.context ? [] : [["Declared", (p) => [p.harmless ? badge("protects nothing", "accepted") : p.actBy && (p.actBy < r.pqc.asOf ? badge("late", "vulnerable") : "by " + p.actBy), p.exposure && h("small", null, p.exposure)]]])], r.pqc.plan ?? [], { empty: "Nothing to migrate." }),
    r.pqc.context && [h("h2", null, "Declared by the project"), table([["Asset", (c) => c.asset], ["Paths", (c) => c.paths.map((p) => h("div", null, h("code", null, p)))], ["What", (c) => c.purpose || [c.lifetime && "secret for " + c.lifetime, c.exposure].filter(Boolean).join(", ")],
      ["Until", (c) => c.expires], ["State", (c) => [badge(c.state, c.state === "applied" ? "accepted" : "warn"), c.places && ` ${c.places} ${c.places === 1 ? 'use' : 'uses'}`]], ["Reason", (c) => c.reason], ["Document", (c) => c.document]], r.pqc.context)]];
}

async function simulate(o) {
  const box = h("div");
  const count = (n) => n || "–";
  const run = async (body) => {
    const r = await call("POST", path("projects", o.project, "scans", o.id, "simulate"), body);
    show(box, r.before && r.after && h("p", { class: "verdict" }, "Vulnerabilities: ", counts(r.before), " → ", severities.some((k) => r.after[k]) ? counts(r.after) : badge("none", "accepted")),
      table([["Component", (u) => u.component], ["Ecosystem", (u) => u.ecosystem], ["From", (u) => u.from], ["To", (u) => [u.to, u.major && [" ", badge("major", "warn")]]],
        ["Resolves", (u) => count(u.resolves)], ["Introduces", (u) => count(u.introduces)], ["Post-quantum steps", (u) => count(u.enables)]], r.upgrades, { empty: "No upgrade to suggest.", filter: (u) => u.component }),
      r.left.length > 0 && [h("h2", null, "Not solved"), table([["Component", (x) => x.component + " " + x.version], ["Vulnerabilities", (x) => x.vulnerabilities.join(", ")], ["Why", (x) => x.reason]], r.left)],
      r.vulnerabilities.length > 0 && [h("h2", null, "Vulnerabilities"), table([["", (v) => badge(v.change)], ["Vulnerability", (v) => v.id], ["Severity", (v) => badge(v.severity)], ["Component", (v) => v.component + " " + v.version]], r.vulnerabilities, { filter: (v) => v.id + " " + v.component })],
      r.pqc.length > 0 && [h("h2", null, "Post-quantum plan"), table([["State", (x) => badge(x.state)], ["Kind", (x) => x.kind], ["Uses", (x) => x.assets.join(", ")], ["Used by", (x) => (x.component ?? "the target") + (x.module ? ", in " + x.module : "")], ["With", (x) => x.with?.join(", ") || "–"]], r.pqc)],
      r.notes?.map((n) => h("p", { class: "lead" }, n)));
  };
  await run({ suggest: ["vulnerabilities", "pqc"] });
  return [h("p", { class: "lead" }, "What would change with other versions. These are the lowest ones known to solve the vulnerabilities, or to have the post-quantum algorithms that the plan needs. Nothing is saved."),
    form([["Try another component", input("component", { required: true })], ["Version", input("version", { required: true })]], "Simulate", (v) => run({ upgrades: [{ component: v.component.trim(), version: v.version.trim() }] })), box];
}

async function policy(o, s) {
  const r = await get("projects", o.project, "scans", o.id, "policy"), box = h("div");
  if (r.policies.length === 0) return h("p", null, "There are no policies, neither of the project nor of the server: nothing says that this scan is acceptable.");
  const accept = (v) => {
    show(box, h("h2", null, "Accept a violation"), h("p", null, v.policy + ": " + v.message),
      form([["Why", input("reason", { required: true, maxlength: 2000 })], ["For how many days, 365 at most", input("days", { type: "number", min: 1, max: 365, value: 30, required: true })], ["Where", select("target", [[s.target, "Only the target " + s.target], ["", "Every target of the project"]])]], "Accept",
        async (f) => {
          const until = new Date();
          until.setDate(until.getDate() + Number(f.days));
          await call("POST", path("projects", o.project, "exceptions"), { policy: v.policy, global: v.global, message: v.message, target: f.target || undefined, reason: f.reason, expiresAt: until.toISOString() });
          await o.again();
        }), h("button", { onclick: () => show(box) }, "Cancel"));
    box.querySelector("input").focus();
  };
  return [h("p", { class: "verdict" }, badge(r.passed ? "accepted" : "denied"), " Policies applied: " + r.policies.join(", ")),
    table([["Level", (v) => badge(v.exception ? "excepted" : v.level)], ["Policy", (v) => v.policy + (v.global ? " (server)" : "")], ["Violation", (v) => [v.message, v.exception && h("small", null, `Accepted by ${v.exception.createdBy ?? "?"} until ${day(v.exception.expiresAt)}: ${v.exception.reason}`)]],
      ["", (v) => !v.exception && (v.global ? o.canAcceptGlobal : o.canAccept || o.canAcceptGlobal) && h("button", { onclick: () => accept(v) }, "Accept…")]], r.violations, { empty: "No violations.", filter: (v) => v.policy + " " + v.message }), box];
}

async function reports(o) {
  const ps = await get("plugins");
  const formats = [...new Set(ps.items.filter((p) => p.active).flatMap((p) => p.formats ?? []))].sort();
  return h("ul", { class: "reports" }, formats.map((f) => h("li", null, h("a", { href: path("projects", o.project, "scans", o.id, "reports", f), download: "" }, f))));
}
