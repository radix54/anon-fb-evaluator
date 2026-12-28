// Sign-in with Keycloak: the OIDC authorization code flow with PKCE (RFC 7636,
// S256) for a public client. The tokens stay in this script's memory and are
// never stored. Only the PKCE verifier and the state wait in sessionStorage
// across the redirect, and are removed when the code is used.
"use strict";

// base64url encodes bytes without padding, as PKCE requires.
function base64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// pkceChallenge returns the S256 challenge of a verifier.
const pkceChallenge = async (verifier) =>
  base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));

// OIDC returns the sign-in of one Keycloak client.
const OIDC = (clientId) => {
  const issuer = "https://auth.localhost/realms/apocm";
  const endpoint = (name) => `${issuer}/protocol/openid-connect/${name}`;
  const redirectUri = () => `${location.origin}/`;
  const saved = "oidc-pkce";
  let tokens = null; // Keycloak's answer: access_token, refresh_token, id_token
  let renewal = null; // the renewal under way, shared by every request that waits for it

  // randomString returns n random bytes from the browser's CSPRNG, encoded.
  const randomString = (n) => base64url(crypto.getRandomValues(new Uint8Array(n)));

  // signIn sends the browser to Keycloak's login page.
  async function signIn() {
    const verifier = randomString(32);
    const state = randomString(16);
    sessionStorage.setItem(saved, JSON.stringify({ verifier, state }));
    const params = new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri(),
      scope: "openid",
      state,
      code_challenge: await pkceChallenge(verifier),
      code_challenge_method: "S256",
    });
    location.assign(`${endpoint("auth")}?${params}`);
  }

  // finish redeems the code Keycloak sent back in the URL. It reports false
  // when the page was not opened by a sign-in.
  async function finish() {
    const params = new URLSearchParams(location.search);
    if (!params.has("code") && !params.has("error")) return false;
    const pkce = JSON.parse(sessionStorage.getItem(saved) || "null");
    sessionStorage.removeItem(saved);
    history.replaceState(null, "", location.pathname);
    if (params.has("error")) throw new Error(`The sign-in failed (${params.get("error")}). Sign in again.`);
    if (!pkce || pkce.state !== params.get("state")) throw new Error("The sign-in was not started here. Sign in again.");
    await getTokens({
      grant_type: "authorization_code",
      code: params.get("code"),
      redirect_uri: redirectUri(),
      code_verifier: pkce.verifier,
    });
    return true;
  }

  // getTokens asks the token endpoint for tokens. If Keycloak refuses, the
  // sign-in is over; if it fails, the old tokens stay for another try.
  async function getTokens(grant) {
    const resp = await fetch(endpoint("token"), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: clientId, ...grant }),
      credentials: "omit",
      cache: "no-store",
    });
    if (resp.status === 400 || resp.status === 401) {
      tokens = null;
      throw new Error("Your session ended. Sign in again.");
    }
    if (!resp.ok) throw new Error(`The sign-in server answered ${resp.status}. Try again.`);
    tokens = await resp.json();
  }

  // authed sends a request with the access token. That token lives for five
  // minutes. A 401 means that it expired: authed gets a new one and sends the
  // request again, once.
  async function authed(path, init = {}) {
    const send = () =>
      fetch(path, { ...init, cache: "no-store", headers: { ...init.headers, Authorization: `Bearer ${tokens.access_token}` } });
    const resp = await send();
    if (resp.status !== 401) return resp;
    renewal ??= getTokens({ grant_type: "refresh_token", refresh_token: tokens.refresh_token }).finally(() => {
      renewal = null;
    });
    await renewal;
    return send();
  }

  // signOut ends the Keycloak session and comes back to this page.
  function signOut() {
    const params = new URLSearchParams({ client_id: clientId, post_logout_redirect_uri: redirectUri() });
    if (tokens) params.set("id_token_hint", tokens.id_token);
    location.assign(`${endpoint("logout")}?${params}`);
  }

  return { signIn, finish, authed, signOut, signedIn: () => tokens !== null };
};
