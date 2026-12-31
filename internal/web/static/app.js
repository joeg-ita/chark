import { h, show, when, day, badge, notice, table, form, input, select, confirmButton } from "./dom.js";
import { call, get, all, path, Failure } from "./api.js";
import { scanPage, scanRow } from "./scan.js";
import { loginPage, finishLogin } from "./login.js";

const main = document.getElementById("main");
let me; // who is logged in
let route = 0; // changes at every page: what arrives late for another page is ignored

const globalRoles = ["system-admin", "security-admin", "user-admin", "auditor"];
const projectRoles = ["project-admin", "scanner", "viewer"];

// The server decides who can do what: here the buttons that would be refused are not shown.
const is = (...roles) => roles.some((r) => me.globalRole === r || me.groupRoles?.includes(r));
const roleOn = (slug) => (is("system-admin") ? "project-admin" : me.projects.find((p) => p.project === slug)?.role);

const link = (text, ...parts) => h("a", { href: "#/" + parts.map(encodeURIComponent).join("/") }, text);

function header(section) {
  const box = document.getElementById("header");
  if (!me) return show(box);
  const items = [["projects", "Projects"], ["search", "Search"], ["trust", "Trust"], ["policies", "Policies"],
    is("system-admin", "user-admin", "auditor") && ["users", "Users"], is("system-admin", "user-admin", "auditor") && ["groups", "Groups"],
    is("system-admin", "auditor") && ["audit", "Audit"]].filter(Boolean);
  show(box,
    h("a", { class: "brand", href: "#/projects" }, h("img", { src: "/ui/logo.svg", alt: "" }), "chark"),
    h("nav", { "aria-label": "Sections" }, items.map(([id, name]) => h("a", { href: "#/" + id, "aria-current": id === section ? "page" : undefined }, name))),
    h("div", { class: "who" }, h("a", { href: "#/account" }, me.name), h("button", { class: "quiet", onclick: logout }, "Log out")));
}

async function logout() {
  try { await call("POST", path("auth", "logout")); } catch (e) { if (e.status !== 401) return notice(e.message, true); }
  me = undefined;
  start();
}

const heading = (text, ...more) => h("div", { class: "heading" }, h("h1", null, text), ...more);
const tabs = (names, current, ...base) => h("nav", { class: "tabs", "aria-label": "Parts of the page" },
  names.map(([id, name]) => h("a", { href: "#/" + [...base, id].map(encodeURIComponent).join("/"), "aria-current": id === current ? "page" : undefined }, name)));

// pages is a list that can be long, read a page at a time.
function pages(columns, url, empty) {
  const rows = [], box = h("div");
  const load = async (cursor) => {
    const l = await call("GET", url + (url.includes("?") ? "&" : "?") + "limit=50" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : ""));
    rows.push(...l.items);
    show(box, table(columns, rows, { empty }), l.nextCursor && h("button", { onclick: () => load(l.nextCursor).catch((e) => notice(e.message, true)) }, "Older"));
  };
  return load().then(() => box);
}

const routes = {
  async projects(slug, tab = "targets", id, part) {
    if (slug === undefined) return projectList();
    const project = await get("projects", slug);
    const names = [["targets", "Targets"], ["scans", "Scans"], ["policies", "Policies"], ["exceptions", "Exceptions"]];
    if (roleOn(slug) === "project-admin" || is("auditor")) names.push(["members", "Members"]);
    const top = [h("p", { class: "path" }, link("Projects", "projects"), " / ", id ? link(project.name, "projects", slug) : project.name),
      !id && heading(project.name, project.archivedAt && badge("archived")), !id && tabs(names, tab, "projects", slug)];
    if (tab === "scans" && id) return [top, await scanPage({ project: slug, id, part, tabs, link, alive: alive(), again: render, canAccept: roleOn(slug) === "project-admin", canAcceptGlobal: is("system-admin", "security-admin"), canScan: ["project-admin", "scanner"].includes(roleOn(slug)) })];
    const parts = { targets, scans, policies: policyEditor, exceptions, members };
    if (!Object.hasOwn(parts, tab)) return missing();
    return [top, await parts[tab](slug, !!project.archivedAt)];
  },
  search: searchPage,
  trust: trustPage,
  async policies() {
    return [heading("Policies of the server"), h("p", { class: "lead" }, "Every project must respect them, besides its own."), await policyEditor()];
  },
  users: usersPage,
  groups: async () => [heading("Groups"), h("p", { class: "lead" }, "Administrative roles for the groups of the identity provider or of the directory. Those on a project are in its members."),
    await groupTable(["groups"], globalRoles, is("system-admin"))],
  async audit() {
    return [heading("Audit"), await pages([["Time", (e) => when(e.at)], ["Who", (e) => e.actorName || "–"], ["Action", (e) => e.action],
      ["Object", (e) => e.details?.username ?? e.details?.slug ?? e.details?.name ?? e.details?.policy ?? e.objectId], ["Outcome", (e) => badge(e.outcome)], ["From", (e) => e.remoteAddr]], path("audit"))];
  },
  account: accountPage,
};

const missing = () => [heading("Not found"), h("p", null, "There is no such page. ", link("Go to the projects", "projects"))];

async function projectList() {
  const ps = await all("projects");
  const name = me.projects;
  return [heading("Projects"),
    table([["Name", (p) => link(p.name, "projects", p.slug)], ["Slug", (p) => p.slug], ["Your role", (p) => name.find((x) => x.project === p.slug)?.role ?? "–"],
      ["Created", (p) => day(p.createdAt)], ["", (p) => p.archivedAt && badge("archived")]], ps, { filter: (p) => p.name + " " + p.slug, empty: "You are not a member of any project. Ask an administrator." }),
    is("system-admin") && h("details", null, h("summary", null, "New project"), form([["Slug", input("slug", { required: true, pattern: "[a-z0-9][a-z0-9\\-]*" })], ["Name", input("name", { required: true })], ["Username of its administrator (optional)", input("admin")]], "Create",
      async (v) => { await call("POST", path("projects"), { slug: v.slug, name: v.name, admin: v.admin || undefined }); location.hash = "#/projects/" + encodeURIComponent(v.slug); }))];
}

async function targets(slug, archived) {
  const can = !archived && ["project-admin", "scanner"].includes(roleOn(slug));
  const start = async (body) => {
    const s = await call("POST", path("projects", slug, "scans"), body);
    location.hash = "#/" + ["projects", slug, "scans", s.id].map(encodeURIComponent).join("/");
  };
  return [table([["Target", (t) => [t.name, t.name !== t.slug && h("small", null, t.slug)]], ["Repository", (t) => t.repository?.url ?? "–"],
    ["Last scan", (t) => t.lastScan ? [link(when(t.lastScan.createdAt), "projects", slug, "scans", t.lastScan.id), " ", badge(t.lastScan.status)] : "–"],
    ["", (t) => can && t.repository && h("button", { onclick: () => start({ target: t.slug }).catch((e) => notice(e.message, true)) }, "Scan now")]],
  await all("projects", slug, "targets"), { filter: (t) => t.name + " " + t.slug, empty: "No targets yet: the first scan adds one." }),
  h("p", null, link("Shared keys and certificates", "trust", slug)),
  can && h("details", null, h("summary", null, "New scan"), h("p", null, "Files and directories are sent with the command chark scan."),
    form([["What", select("kind", [["git", "Git repository (https)"], ["image", "Container image"]])], ["Address", input("ref", { required: true, placeholder: "https://github.com/acme/shop or alpine:3.20" })], ["Branch, tag or commit (optional)", input("commit")]], "Scan",
      (v) => start(v.kind === "git" ? { git: { url: v.ref.trim(), ref: v.commit || undefined } } : { image: { ref: v.ref.trim() } })))];
}

const scans = (slug) => pages(scanRow(slug, link), path("projects", slug, "scans"), "No scans yet.");

// policyEditor is for the policies of a project or, without one, of the server.
async function policyEditor(slug, archived) {
  const base = slug ? ["projects", slug, "policies"] : ["policies"];
  const can = slug ? !archived && roleOn(slug) === "project-admin" : is("system-admin", "security-admin");
  const l = await get(...base), box = h("div");
  const edit = (p) => {
    show(box, form([["Name", input("name", { required: true, value: p?.name, readonly: !!p, pattern: "[a-z0-9][a-z0-9\\-]*" })],
      ["Rego", h("textarea", { name: "rego", rows: 18, spellcheck: "false", required: true, value: p?.rego ?? "package chark\n\ndeny contains msg if {\n\tsome v in input.vulnerabilities\n\tv.exploited\n\tmsg := sprintf(\"%s is known to be exploited\", [v.id])\n}\n" })]], "Save",
    async (v) => {
      await call("PUT", path(...base, v.name), { rego: v.rego });
      await render();
      notice(`Policy ${v.name} saved.` + (slug ? "" : " It counts from now for every project."));
    }), h("button", { onclick: () => show(box) }, "Cancel"));
    box.scrollIntoView({ block: "nearest" });
  };
  const view = (p) => show(box, h("h2", null, p.name), h("pre", null, p.rego));
  const mine = (p) => can && (slug ? !p.global : true);
  return [table([["Name", (p) => h("button", { class: "link", onclick: () => (mine(p) ? edit(p) : view(p)) }, p.name)], ["Of", (p) => (p.global ? "the server" : "the project")],
    ["Changed", (p) => when(p.updatedAt)], ["By", (p) => p.createdBy ?? "–"],
    ["", (p) => mine(p) && confirmButton("Remove", async () => { await call("DELETE", path(...base, p.name)); await render(); })]], l.items, { empty: "No policies yet." }),
  can && h("p", null, h("button", { class: "primary", onclick: () => edit() }, "New policy")), box];
}

async function exceptions(slug, archived) {
  const can = !archived && (roleOn(slug) === "project-admin" || is("security-admin"));
  const l = await get("projects", slug, "exceptions");
  return [h("p", { class: "lead" }, "Violations accepted until a day. To add one, open the policies of a scan."),
    table([["Policy", (e) => e.policy + (e.global ? " (server)" : "")], ["Message", (e) => e.message], ["Target", (e) => e.target ?? "all"], ["Reason", (e) => e.reason], ["By", (e) => e.createdBy ?? "–"],
      ["Until", (e) => [day(e.expiresAt), e.expired && [" ", badge("expired")]]],
      ["", (e) => can && confirmButton("Remove", async () => { await call("DELETE", path("projects", slug, "exceptions", e.id)); await render(); })]], l.items, { filter: (e) => e.policy + " " + e.message, empty: "No exceptions." })];
}

async function groupTable(base, roles, can) {
  const l = await get(...base);
  return [table([["Group", (g) => g.group], ["Role", (g) => g.role], ["Users seen", (g) => g.users],
    ["", (g) => can && confirmButton("Remove", async () => { await call("DELETE", path(...base, g.group)); await render(); })]], l.items, { empty: "No group has a role." }),
  can && h("details", null, h("summary", null, "Give a role to a group"), form([["From", select("source", [["ldap", "LDAP directory"], ["oidc", "Identity provider"]])], ["Group", input("name", { required: true })], ["Role", select("role", roles, roles.at(-1))]], "Give",
    async (v) => { await call("PUT", path(...base, v.source + ":" + v.name), { role: v.role }); await render(); }))];
}

async function members(slug, archived) {
  const can = !archived && roleOn(slug) === "project-admin";
  const l = await get("projects", slug, "members");
  return [h("h2", null, "People"), table([["Username", (m) => m.username], ["Role", (m) => m.role],
    ["", (m) => can && confirmButton("Remove", async () => { await call("DELETE", path("projects", slug, "members", m.username)); await render(); })]], l.items, { empty: "Nobody has a role of their own." }),
  can && h("details", null, h("summary", null, "Add somebody or change a role"), form([["Username", input("user", { required: true })], ["Role", select("role", projectRoles, "viewer")]], "Save",
    async (v) => { await call("PUT", path("projects", slug, "members", v.user), { role: v.role }); await render(); })),
  h("h2", null, "Groups"), await groupTable(["projects", slug, "groups"], projectRoles, can)];
}

async function searchPage(kind = "components", ...terms) {
  const box = h("div");
  const [name = "", version = ""] = terms;
  const go = (v) => { location.hash = "#/" + ["search", kind, v.name.trim(), (v.version ?? "").trim()].map(encodeURIComponent).join("/"); };
  if (name) {
    const q = new URLSearchParams(kind === "components" ? { name, ...(version && { version }) } : kind === "vulnerabilities" ? { id: name }
      : /^([0-9a-f]{2}:?){32}$/i.test(name) ? { fingerprint: name } : { name });
    let found;
    const place = [["Project", (m) => link(m.projectName, "projects", m.project)], ["Target", (m) => link(m.targetName, "projects", m.project, "scans", m.scan)],
      ["Component", (m) => m.component + " " + (m.version ?? "")]];
    const columns = kind === "crypto" ? [...place.slice(0, 2), ["Name", (m) => m.name + (m.linked ? " (linked)" : "")], ["Algorithm", (m) => m.algorithm ?? "–"], ["Quantum computers", (m) => badge(m.quantum)],
      ["Used by", (m) => (m.component ? m.component + " " + (m.version ?? "") : "the target")], ["Library", (m) => (m.library ? m.library + " " + (m.libraryVersion ?? "") : "–")]]
      : kind === "components" ? [...place, ["Ecosystem", (m) => m.ecosystem ?? "–"]]
      : [...place, ["Vulnerability", (m) => m.id], ["Severity", (m) => badge(m.severity)], ["Fixed in", (m) => m.fixed?.join(", ") || "–"], ["", (m) => m.assessment && badge(m.assessment)]];
    found = await call("GET", path("search", kind) + "?limit=200&" + q);
    show(box, table(columns, found.items, { empty: "Nothing found." }), found.nextCursor && h("p", null, "Only the first 200 are shown: search for something narrower."),
      h("p", { class: "lead" }, `Looked in the last result of ${found.coverage.targets} targets.`, found.coverage.notIndexed > 0 && ` ${found.coverage.notIndexed} could not be read.`,
        kind === "crypto" && found.coverage.noCryptography > 0 && ` In ${found.coverage.noCryptography} the cryptography was not looked for.`));
  }
  return [heading("Search"), tabs([["components", "Components"], ["vulnerabilities", "Vulnerabilities"], ["crypto", "Cryptography"]], kind, "search"),
    form(kind === "components" ? [["Name, * is a wildcard", input("name", { required: true, value: name })], ["Version (optional), like >=2.0,<2.15", input("version", { value: version })]]
      : kind === "crypto" ? [["Name, like RSA, MD5 or AES-*, or the SHA-256 of a certificate or a public key", input("name", { required: true, value: name })]]
      : [["Name, like CVE-2021-44228", input("name", { required: true, value: name })]], "Search", async (v) => go(v)), box];
}

const actions = { accept: "Trust also the new keys", replace: "Start using the new key and certificate", retire: "Stop trusting the old keys" };

async function trustPage(project = "") {
  const m = await call("GET", path("trust") + (project ? "?project=" + encodeURIComponent(project) : ""));
  const at = (p) => link(p.projectName + " / " + p.targetName, "projects", p.project, "scans", p.scan);
  const places = (l) => (l.length ? h("ul", { class: "plain" }, l.slice(0, 20).map((p) => h("li", null, at(p), p.development && " (dev)")), l.length > 20 && h("li", null, `and ${l.length - 20} more`)) : "–");
  const notes = [[m.coverage.notIndexed, "targets have a last result that could not be read, or not yet."], [m.coverage.noCryptography, "targets were not searched for certificates and keys."],
    [m.scanAgain, "targets must be scanned again: an older version did not say the key of their certificates."], [m.unknownKeys, "private keys could be any: they are encrypted and do not say their public key."],
    [m.unchecked, "certificates have a signer that was not checked: too many have the same names."], [m.more, "more groups are not shown."], [m.hidden, "groups have nothing to coordinate and are not shown: chark trust --all lists them."]].filter(([n]) => n > 0);
  return [heading("Trust"), h("p", { class: "lead" }, "The targets that share a key, the certificates that a key signed, and in which order to replace those that a quantum computer breaks."),
    project && h("p", null, "Only what concerns " + project + ". ", link("Show all", "trust")),
    m.groups.map((g) => {
      const names = new Map(g.keys.map((k) => [k.fingerprint, k.name + " " + k.fingerprint.slice(0, 8)]));
      const signers = (k) => [...new Set((g.links ?? []).filter((l) => l.subject === k.fingerprint).map((l) => names.get(l.issuer) + (l.verified ? "" : " (by name)")))].join(", ") || "–";
      return h("section", null, h("h2", null, g.keys[0].name, " ", g.keys.some((k) => k.shared) && badge("private key in more targets", "vulnerable")),
        table([["Key", (k) => [k.name, h("small", null, k.fingerprint.slice(0, 8))]], ["Algorithm", (k) => k.algorithm ?? "–"], ["Quantum computers", (k) => badge(k.quantum)],
          ["Expires", (k) => day((k.certificates ?? []).map((c) => c.notAfter ?? "").sort().at(-1)) || "–"], ["Signed by", signers],
          ["Private key in", (k) => places(k.holders.filter((x) => x.private))], ["Also in", (k) => places(k.holders.filter((x) => !x.private))]], g.keys),
        g.order && [h("h3", null, "In this order"), h("ol", null, g.order.map((s) => h("li", null, h("strong", null, actions[s.action]), ": ", s.keys.map((k) => names.get(k)).join(", "),
          places(s.places ?? []), s.missing && h("p", null, "Nobody here has the private key of ", s.missing.map((k) => names.get(k)).join(", "), "."))))]);
    }),
    m.groups.length === 0 && h("p", null, "Nothing to coordinate was found."),
    h("p", { class: "lead" }, `Looked in the last result of ${m.coverage.targets} targets.`, !m.everyProject && " Only the projects that you can see: others may have the same keys."),
    notes.length > 0 && h("ul", null, notes.map(([n, text]) => h("li", null, `${n} ${text}`)))];
}

async function usersPage() {
  const users = await all("users"), can = is("system-admin", "user-admin"), roles = is("system-admin");
  const set = async (u, role) => {
    try {
      const p = path("users", u.username, "role");
      await (role ? call("PUT", p, { role }) : call("DELETE", p));
      notice(`${u.username}: ${role || "no administrative role"}.`);
    } catch (e) { notice(e.message, true); }
    await render();
  };
  return [heading("Users"), table([["Username", (u) => u.username], ["Logs in with", (u) => ({ password: "password", oidc: "identity provider", ldap: "directory" }[u.login])],
    ["Administrative role", (u) => (roles ? h("select", { "aria-label": "Role of " + u.username, onchange: (e) => set(u, e.target.value) }, ["", ...globalRoles].map((r) => h("option", { value: r, selected: r === (u.globalRole ?? "") }, r || "none"))) : u.globalRole ?? "–")],
    ["Created", (u) => day(u.createdAt)], ["", (u) => u.disabledAt && badge("disabled")],
    ["", (u) => can && (u.disabledAt ? h("button", { onclick: () => change(u, false) }, "Enable") : confirmButton("Disable", () => change(u, true)))]], users, { filter: (u) => u.username }),
  can && h("details", null, h("summary", null, "New user"), form([["Username", input("username", { required: true })], ["Logs in with", select("login", [["password", "Password"], ["ldap", "Directory"], ["oidc", "Identity provider"]])], ["First password, only if it is here", input("password", { type: "password", autocomplete: "new-password" })]], "Create",
    async (v) => { await call("POST", path("users"), { username: v.username, ...(v.login === "password" ? { password: v.password } : { [v.login]: true }) }); await render(); }))];
  async function change(u, disabled) {
    try { await call("PATCH", path("users", u.username), { disabled }); } catch (e) { notice(e.message, true); }
    await render();
  }
}

async function accountPage() {
  return [heading(me.name), h("dl", null, h("dt", null, "Administrative roles"), h("dd", null, [me.globalRole, ...(me.groupRoles ?? []).map((r) => r + " (by group)")].filter(Boolean).join(", ") || "none"),
    h("dt", null, "Groups"), h("dd", null, me.groups?.join(", ") || "none"), h("dt", null, "Projects"), h("dd", null, me.projects.map((p) => `${p.project} (${p.role})`).join(", ") || "none")),
  h("h2", null, "Change the password"), h("p", { class: "lead" }, "Only if yours is kept by chark. It ends every session of yours."),
  form([["Current password", input("current", { type: "password", required: true, autocomplete: "current-password" })], ["New password", input("next", { type: "password", required: true, minlength: 12, autocomplete: "new-password" })]], "Change",
    async (v) => { await call("PUT", path("auth", "password"), { current: v.current, new: v.next }); me = undefined; await start(); notice("Password changed: log in again."); })];
}

const alive = () => { const now = route; return () => now === route; };

async function render() {
  const mine = ++route, now = () => mine === route;
  const [section, ...rest] = (location.hash.slice(2) || "projects").split("/").map(decode);
  notice("");
  header(section);
  main.setAttribute("aria-busy", "true");
  let content;
  try {
    content = Object.hasOwn(routes, section) ? await routes[section](...rest) : missing();
  } catch (e) {
    if (!now()) return;
    if (e.status === 401) { me = undefined; return start(); }
    if (!(e instanceof Failure)) console.error(e);
    content = [heading("This did not work"), h("p", null, e instanceof Failure ? e.message : "The page has an error."), h("button", { onclick: render }, "Try again")];
  }
  if (!now()) return;
  main.removeAttribute("aria-busy");
  show(main, content);
  document.title = (main.querySelector("h1")?.textContent ?? "chark") + " · chark";
}

const decode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

async function start() {
  try {
    me = await get("me");
  } catch (e) {
    route++;
    header();
    main.removeAttribute("aria-busy");
    document.title = "Log in · chark";
    show(main, await loginPage(e.status === 401 ? undefined : e.message, async () => {
      try { me = await get("me"); } catch (e) {
        throw e.status === 401 ? new Error("The browser did not keep the session: open this page with https.") : e;
      }
      await render();
    }));
    main.querySelector("input")?.focus();
    return;
  }
  await render();
}

window.addEventListener("hashchange", () => { if (me) render().then(() => main.focus({ preventScroll: true })); });
const refused = await finishLogin();
await start();
if (refused) notice(refused, true);
