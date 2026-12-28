// Tests of web/oidc.js in Node, with no package. page_test.go runs them.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const source = readFileSync(new URL("../web/oidc.js", import.meta.url), "utf8");

// load runs oidc.js with stand-ins for the browser. answers holds, in order, the
// status and the JSON body of every answer; the requests are recorded.
function load({ search = "", stored = null, answers = [] } = {}) {
  const requests = [];
  const storage = new Map(stored ? [["oidc-pkce", JSON.stringify(stored)]] : []);
  const browser = {
    location: { origin: "https://participant.localhost", pathname: "/", search, assign(url) { this.sentTo = url; } },
    history: { replaceState() {} },
    sessionStorage: {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, v),
      removeItem: (k) => storage.delete(k),
    },
    fetch: async (url, init) => {
      requests.push({ url, ...init });
      const [status, body] = answers.shift();
      return { status, ok: status < 300, json: async () => body };
    },
  };
  const { OIDC, pkceChallenge } = new Function(...Object.keys(browser), `${source}; return { OIDC, pkceChallenge };`)(...Object.values(browser));
  return { oidc: OIDC("apocm-test"), pkceChallenge, requests, storage, location: browser.location };
}

const tokens = (n) => ({ access_token: `access-${n}`, refresh_token: `refresh-${n}`, id_token: `id-${n}` });
const signedIn = { search: "?code=the-code&state=s", stored: { verifier: "v", state: "s" } };

test("the PKCE challenge of RFC 7636, Appendix B", async () => {
  const { pkceChallenge } = load();
  assert.equal(await pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
});

test("signIn sends the challenge of the verifier it keeps, and a fresh state", async () => {
  const page = load();
  await page.oidc.signIn();
  const sent = new URL(page.location.sentTo).searchParams;
  const kept = JSON.parse(page.storage.get("oidc-pkce"));
  assert.equal(sent.get("code_challenge"), await page.pkceChallenge(kept.verifier));
  assert.equal(sent.get("code_challenge_method"), "S256");
  assert.equal(sent.get("state"), kept.state);
  assert.ok(kept.verifier.length >= 43 && kept.state.length >= 22);
});

test("finish redeems the code once, and only for the state it sent", async () => {
  const page = load({ ...signedIn, answers: [[200, tokens(1)]] });
  assert.equal(await page.oidc.finish(), true);
  assert.equal(page.oidc.signedIn(), true);
  assert.equal(page.requests[0].body.get("code_verifier"), "v");
  assert.equal(page.storage.size, 0);

  const forged = load({ search: "?code=c&state=other", stored: { verifier: "v", state: "s" } });
  await assert.rejects(forged.oidc.finish(), /not started here/);
  assert.equal(forged.requests.length, 0);

  assert.equal(await load().oidc.finish(), false);
});

test("an expired token is renewed once, also for two requests at a time", async () => {
  const page = load({ ...signedIn, answers: [[200, tokens(1)], [401], [401], [200, tokens(2)], [200, "a"], [200, "b"]] });
  await page.oidc.finish();
  const [a, b] = await Promise.all([page.oidc.authed("/a"), page.oidc.authed("/b", { method: "POST" })]);
  assert.deepEqual([a.status, b.status], [200, 200]);
  const renewals = page.requests.filter((r) => r.url.endsWith("/token") && r.body.get("grant_type") === "refresh_token");
  assert.equal(renewals.length, 1);
  assert.equal(renewals[0].body.get("refresh_token"), "refresh-1");
  const again = page.requests.slice(-2);
  assert.deepEqual(again.map((r) => r.headers.Authorization), ["Bearer access-2", "Bearer access-2"]);
  assert.equal(again[1].method, "POST");
});

test("a session that ended signs out; a failing server does not", async () => {
  const ended = load({ ...signedIn, answers: [[200, tokens(1)], [401], [400, {}]] });
  await ended.oidc.finish();
  await assert.rejects(ended.oidc.authed("/a"), /session ended/);
  assert.equal(ended.oidc.signedIn(), false);

  const failing = load({ ...signedIn, answers: [[200, tokens(1)], [401], [502]] });
  await failing.oidc.finish();
  await assert.rejects(failing.oidc.authed("/a"), /answered 502/);
  assert.equal(failing.oidc.signedIn(), true);
});
