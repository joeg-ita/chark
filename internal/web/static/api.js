// Calls the API of the same server. The session is in a cookie that these scripts cannot read.

export class Failure extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}

// path joins the parts of a path, that can hold any character.
export const path = (...parts) => "/api/v1/" + parts.map(encodeURIComponent).join("/");

export async function call(method, url, body) {
  let r;
  try {
    r = await fetch(url, {
      method, credentials: "same-origin", redirect: "error",
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Failure(0, "network", "The server does not answer.");
  }
  if (r.ok) return r.status === 204 ? undefined : r.json();
  let p = {};
  try { p = await r.json(); } catch { /* not of this server: a proxy */ }
  throw new Failure(r.status, p.code, sentence(p.detail || p.title || "The server answered " + r.status));
}

const sentence = (s) => s[0].toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : ".");

export const get = (...parts) => call("GET", path(...parts));

// all reads every page of a list that is never long.
export async function all(...parts) {
  const items = [];
  for (let cursor = ""; ;) {
    const l = await call("GET", path(...parts) + "?limit=200" + (cursor && "&cursor=" + encodeURIComponent(cursor)));
    items.push(...l.items);
    if (!l.nextCursor) return items;
    cursor = l.nextCursor;
  }
}
