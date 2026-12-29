import { h, form, input, notice } from "./dom.js";
import { call, get, path } from "./api.js";

const key = "chark-login"; // what is needed when the identity provider sends the browser back

const base64 = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const random = () => base64(crypto.getRandomValues(new Uint8Array(32)));

// provider goes to the page of the identity provider (code with PKCE).
async function provider(info) {
  const login = { state: random(), nonce: random(), verifier: random(), redirectUri: info.webRedirect, hash: location.hash };
  const challenge = base64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(login.verifier))));
  const url = new URL(info.authorizationEndpoint);
  if (!/^https?:$/.test(url.protocol)) throw new Error("The address of the identity provider is not a web page.");
  for (const [k, v] of Object.entries({
    response_type: "code", client_id: info.clientId, scope: info.scopes.join(" "), redirect_uri: info.webRedirect,
    state: login.state, nonce: login.nonce, code_challenge: challenge, code_challenge_method: "S256",
  })) url.searchParams.set(k, v);
  sessionStorage.setItem(key, JSON.stringify(login));
  location.assign(url);
}

// finishLogin gives the server the code of the provider. It returns why it did not work.
export async function finishLogin() {
  if (location.pathname !== "/ui/oidc") return;
  const q = new URLSearchParams(location.search), login = JSON.parse(sessionStorage.getItem(key) ?? "null");
  sessionStorage.removeItem(key);
  history.replaceState(null, "", "/ui/" + (login?.hash ?? ""));
  if (!login || q.get("state") !== login.state) return "This is not the answer to a login of this page: try again.";
  if (!q.get("code")) return "The identity provider refused the login: " + (q.get("error_description") ?? q.get("error") ?? "no reason given");
  try {
    await call("POST", path("auth", "oidc"), { code: q.get("code"), verifier: login.verifier, nonce: login.nonce, redirectUri: login.redirectUri, cookie: true });
  } catch (e) {
    return e.message;
  }
}

export async function loginPage(problem, entered) {
  let info;
  try { info = await get("auth", "oidc"); } catch { /* there is none, or it does not answer */ }
  return h("div", { class: "login" }, h("img", { src: "/ui/logo.svg", alt: "" }), h("h1", null, "Log in to chark"),
    problem && h("p", { class: "bad" }, problem),
    form([["Username", input("username", { required: true, autocomplete: "username", autocapitalize: "none" })], ["Password", input("password", { type: "password", required: true, autocomplete: "current-password" })]], "Log in",
      async (v) => {
        try {
          await call("POST", path("auth", "login"), { username: v.username, password: v.password, cookie: true });
        } catch (e) {
          throw e.code === "unauthenticated" ? new Error("Wrong username or password.") : e;
        }
        await entered();
      }),
    info?.webRedirect && h("button", { onclick: () => provider(info).catch((e) => notice(e.message, true)) }, "Log in with the identity provider"));
}
