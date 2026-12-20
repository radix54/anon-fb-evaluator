// Sign-in with Keycloak: the OIDC authorization code flow with PKCE (S256)
// for a public client (enrollment step 1). The tokens are kept in memory by
// the caller, never stored. Only the PKCE verifier and the state wait in
// sessionStorage across the redirect, and are removed when the code is used.
"use strict";

const OIDC = (() => {
  const issuer = "https://auth.localhost/realms/apocm";
  const endpoint = (name) => `${issuer}/protocol/openid-connect/${name}`;
  const redirectUri = () => `${location.origin}/`;
  const saved = "oidc-pkce";

  // base64url encodes bytes without padding, as PKCE requires.
  function base64url(bytes) {
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // randomString returns n random bytes from the browser's CSPRNG, encoded.
  const randomString = (n) => base64url(crypto.getRandomValues(new Uint8Array(n)));

  // signIn sends the browser to Keycloak's login page.
  async function signIn(clientId) {
    const verifier = randomString(32);
    const state = randomString(16);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    sessionStorage.setItem(saved, JSON.stringify({ verifier, state }));
    const params = new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri(),
      scope: "openid",
      state,
      code_challenge: base64url(new Uint8Array(digest)),
      code_challenge_method: "S256",
    });
    location.assign(`${endpoint("auth")}?${params}`);
  }

  // finish redeems the code Keycloak sent back in the URL. It returns
  // {access, id}, or null when the page was not opened by a sign-in.
  async function finish(clientId) {
    const params = new URLSearchParams(location.search);
    if (!params.has("code") && !params.has("error")) return null;
    const pkce = JSON.parse(sessionStorage.getItem(saved) || "null");
    sessionStorage.removeItem(saved);
    history.replaceState(null, "", location.pathname);
    if (params.has("error")) throw new Error(`sign-in failed: ${params.get("error")}`);
    if (!pkce || pkce.state !== params.get("state")) throw new Error("sign-in failed: the state does not match, sign in again");
    const resp = await fetch(endpoint("token"), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: params.get("code"),
        redirect_uri: redirectUri(),
        client_id: clientId,
        code_verifier: pkce.verifier,
      }),
      credentials: "omit",
      cache: "no-store",
    });
    if (!resp.ok) throw new Error(`sign-in failed: the token endpoint answered ${resp.status}`);
    const tokens = await resp.json();
    return { access: tokens.access_token, id: tokens.id_token };
  }

  // signOut ends the Keycloak session and comes back to this page.
  function signOut(clientId, idToken) {
    const params = new URLSearchParams({ client_id: clientId, post_logout_redirect_uri: redirectUri() });
    if (idToken) params.set("id_token_hint", idToken);
    location.assign(`${endpoint("logout")}?${params}`);
  }

  return { signIn, finish, signOut };
})();
