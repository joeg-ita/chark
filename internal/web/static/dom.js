// Builds the page. Text is always added as text, never as HTML: it comes from the artifacts.

// h makes an element: h("a", {href: "#/x", class: "y", onclick: fn}, "text", child, [children]).
export function h(tag, props, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props ?? {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "value") e.value = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  add(e, children);
  return e;
}

function add(e, children) {
  for (const c of children) {
    if (Array.isArray(c)) add(e, c);
    else if (c !== undefined && c !== null && c !== false) e.append(c);
  }
}

export const show = (e, ...children) => { e.replaceChildren(); add(e, children); };

// external links only to web pages: the address comes from the data.
export function external(url, text) {
  return /^https?:\/\//i.test(url ?? "") ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text) : text;
}

export const when = (t) => (t ? new Date(t).toLocaleString() : "");
export const day = (t) => (t ? new Date(t).toLocaleDateString() : "");
export const badge = (text, kind) => h("span", { class: "badge " + (kind ?? text) }, text);

export function notice(text, bad) {
  const box = document.getElementById("notice");
  show(box, text && h("p", { class: bad ? "bad" : "" }, text, " ", h("button", { class: "quiet", onclick: () => show(box) }, "Close")));
}

// table with columns [title, row => cell]. Long ones are shown a part at a time.
export function table(columns, rows, { empty = "Nothing here yet.", filter } = {}) {
  const step = 200;
  let shown = step, wanted = rows;
  const body = h("tbody"), more = h("p");
  const draw = () => {
    show(body, wanted.slice(0, shown).map((r) => h("tr", null, columns.map(([title, cell]) => h("td", { "data-title": title }, cell(r))))));
    show(more, wanted.length === 0 ? (rows.length ? "Nothing corresponds to the filter." : empty) : wanted.length > shown &&
      [`${shown} of ${wanted.length} shown. `, h("button", { onclick: () => { shown += step; draw(); } }, "Show more")]);
  };
  draw();
  const search = filter && rows.length > 10 && h("p", null, h("label", null, "Filter ", h("input", {
    type: "search", oninput: (e) => {
      const q = e.target.value.toLowerCase();
      wanted = rows.filter((r) => filter(r).toLowerCase().includes(q));
      shown = step;
      draw();
    },
  })));
  return h("div", { class: "table" }, search, h("div", { class: "scroll" }, h("table", null, h("thead", null, h("tr", null, columns.map(([t]) => h("th", { scope: "col" }, t)))), body)), more);
}

// form calls send with the values of the fields, by name. A field is [label, element].
export function form(fields, button, send) {
  const go = h("button", { type: "submit", class: "primary" }, button);
  return h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      const f = e.currentTarget;
      go.disabled = true;
      try {
        await send(Object.fromEntries(new FormData(f)), f);
      } catch (err) {
        notice(err.message, true);
      } finally {
        go.disabled = false;
      }
    },
  }, fields.map(([label, e]) => h("label", null, h("span", null, label), e)), go);
}

export const input = (name, props) => h("input", { name, ...props });
// select takes options that are a value, or [value, text].
export const select = (name, options, chosen) => h("select", { name }, options.map((o) => {
  const [value, text] = Array.isArray(o) ? o : [o, o];
  return h("option", { value, selected: value === chosen }, text);
}));

// confirmButton asks to press twice, for what cannot be undone.
export function confirmButton(text, act) {
  let sure = false;
  const b = h("button", {
    class: "danger", type: "button", onclick: async () => {
      if (!sure) {
        sure = true;
        b.textContent = "Press again to confirm";
        setTimeout(() => { sure = false; b.textContent = text; }, 4000);
        return;
      }
      b.disabled = true;
      try { await act(); } catch (err) { notice(err.message, true); } finally { b.disabled = false; }
    },
  }, text);
  return b;
}
