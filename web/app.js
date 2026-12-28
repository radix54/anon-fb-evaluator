// The Evaluator page: sign-in, the list of the Evaluator's rounds, round
// creation with its key file, and the reading of a published round. All
// cryptography runs in the Go WebAssembly module (globalThis.anonfb); this
// file makes the requests and drives the page. Plaintext is only ever put in
// the page with textContent, never sent anywhere, and never stored.
"use strict";

(() => {
  const oidc = OIDC("apocm-evaluator");
  const API = {
    rounds: "/api/rounds/v1/rounds",
    result: (rid) => `/api/rounds/v1/rounds/${encodeURIComponent(rid)}/result`,
  };
  // What round-service's error codes mean to an Evaluator.
  const MESSAGES = {
    round_overlap: "Another round overlaps these times. Only one round can be open at a time.",
    round_too_short: "The round is too short: it must stay open for at least 24 hours, or longer if your administrator set a higher minimum.",
    round_too_long: "The round is too long: it can stay open for at most 90 days. Check the year of both dates.",
    ring_too_small: "Too few Participants are enrolled for a round.",
    ring_too_large: "Too many Participants are enrolled for one round. Ask your administrator to raise the limit.",
    invalid_key: "round-service refused the round key.",
    forbidden: "This round belongs to another Evaluator.",
    not_found: "There is no such round.",
    bad_request: "round-service refused the request as malformed.",
  };
  // What each state means when the round shows no items.
  const STATES = {
    scheduled: "The round has not opened yet.",
    open: "The round is open. Its items can be read after it closes.",
    closing: "The round has closed and is being tallied. Try again in a minute.",
    discarded:
      "Too few Participants were enrolled when it opened, or too few took part, so the round was discarded and its items destroyed. Nothing can be shown.",
    published: "The items were deleted, because the retention period has ended.",
  };
  const $ = (id) => document.getElementById(id);

  let newKey = null; // the round key being created: {keyFile, publicKey, fingerprint}
  let result = null; // {text, round} of the round being read
  let csv = null; // the decrypted round as CSV, until the page leaves it

  // show reveals one section, or none, and sets the status line.
  function show(section, status = "") {
    for (const s of ["signed-out", "rounds", "create", "created", "result"]) $(s).hidden = s !== section;
    $("status").textContent = status;
    $("sign-out").hidden = !oidc.signedIn();
  }

  // loadModule starts the WebAssembly module, which sets globalThis.anonfb.
  async function loadModule() {
    const go = new Go();
    const { instance } = await WebAssembly.instantiateStreaming(fetch("app.wasm"), go.importObject);
    go.run(instance);
  }

  // problem turns a failed answer into a sentence.
  async function problem(resp) {
    let code = "";
    try {
      code = (await resp.json()).code || "";
    } catch {
      // not JSON: the status says enough
    }
    return MESSAGES[code] || `The server answered ${resp.status}${code ? ` (${code})` : ""}.`;
  }

  // check stops on a module failure.
  function check(out) {
    if (out.error) throw new Error(out.error);
    return out;
  }

  // save offers bytes to the browser as a download; nothing leaves the page.
  function save(bytes, name, type) {
    const url = URL.createObjectURL(new Blob([bytes], { type }));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  // forgetKey drops the round key being created and overwrites its file.
  function forgetKey() {
    if (newKey) newKey.keyFile.fill(0);
    newKey = null;
  }

  // forgetResult removes a decrypted round from the page.
  function forgetResult() {
    $("output").replaceChildren();
    $("download-csv").hidden = true;
    csv = null;
    result = null;
  }

  // loadRounds lists the Evaluator's rounds, newest first.
  async function loadRounds() {
    forgetResult();
    show(null, "Fetching your rounds…");
    const resp = await oidc.authed(API.rounds);
    if (resp.status === 403) {
      show(null, "This account is not an Evaluator.");
      return;
    }
    if (!resp.ok) throw new Error(await problem(resp));
    const rounds = await resp.json();
    const rows = rounds.map((r) => {
      const tr = document.createElement("tr");
      for (const text of [when(r.opens_at), when(r.closes_at), r.state, check(anonfb.fingerprint(r.pk_e_hash)).fingerprint]) {
        const td = document.createElement("td");
        td.textContent = text;
        tr.append(td);
      }
      const td = document.createElement("td");
      const view = document.createElement("button");
      view.type = "button";
      view.textContent = "Result";
      view.addEventListener("click", run(() => loadResult(r.rid)));
      td.append(view);
      tr.append(td);
      return tr;
    });
    $("round-list").replaceChildren(...rows);
    $("round-table").hidden = rows.length === 0;
    $("no-rounds").hidden = rows.length !== 0;
    show("rounds");
  }

  // when formats a time from round-service in the browser's time zone.
  const when = (t) => new Date(t).toLocaleString();

  // startCreate shows an empty round form.
  function startCreate() {
    forgetKey();
    $("create-form").reset();
    $("key-step").hidden = true;
    $("make-key").disabled = false;
    $("saved").disabled = true;
    $("create-round").disabled = true;
    show("create");
  }

  // makeKey creates the round key in the module.
  function makeKey() {
    if (!$("opens-at").value || !$("closes-at").value) {
      $("status").textContent = "Set when the round opens and closes first.";
      return;
    }
    newKey = check(anonfb.generateRoundKey());
    $("new-fingerprint").textContent = newKey.fingerprint;
    $("make-key").disabled = true;
    $("key-step").hidden = false;
    $("status").textContent = "";
  }

  // saveKey offers the key file; the round can be created only once the
  // Evaluator confirms it is saved.
  function saveKey() {
    const name = `round-key-${newKey.fingerprint.split(" ").slice(0, 2).join("")}.key`;
    save(newKey.keyFile, name, "application/octet-stream");
    $("saved").disabled = false;
  }

  // create sends the round to round-service, once per click.
  async function create() {
    if (!newKey || !$("saved").checked) return;
    show("create", "Creating the round…");
    $("create-round").disabled = true;
    try {
      await postRound();
    } catch (err) {
      // fetch throws a TypeError when no answer comes back.
      if (err instanceof TypeError) {
        throw new Error("The server could not be reached. The round may exist already: look at your rounds before you try again.");
      }
      if (oidc.signedIn()) throw err;
      forgetKey();
      throw new Error("Your session ended. Sign in again and create the round with a new key: the key file you saved belongs to no round.");
    } finally {
      $("create-round").disabled = false;
    }
  }

  // postRound sends the round and shows what became of it.
  async function postRound() {
    const resp = await oidc.authed(API.rounds, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        opens_at: new Date($("opens-at").value).toISOString(),
        closes_at: new Date($("closes-at").value).toISOString(),
        pk_e: newKey.publicKey,
      }),
    });
    if (resp.status !== 201) {
      // The key stays: the Evaluator can change the times and try again with
      // the file already saved.
      show("create", await problem(resp));
      return;
    }
    const round = await resp.json();
    $("created-rid").textContent = round.rid;
    $("created-fingerprint").textContent = newKey.fingerprint;
    forgetKey();
    show("created");
  }

  // loadResult fetches a round's result and shows what can be read.
  async function loadResult(rid) {
    forgetResult();
    show(null, "Fetching the result…");
    const resp = await oidc.authed(API.result(rid));
    if (!resp.ok) throw new Error(await problem(resp));
    const text = await resp.text();
    const parsed = JSON.parse(text);
    const round = parsed.round;
    result = { text, round };
    $("result-rid").textContent = round.rid;
    $("result-closes").textContent = when(round.closes_at);
    $("result-state").textContent = round.state;
    $("result-fingerprint").textContent = check(anonfb.fingerprint(round.pk_e_hash)).fingerprint;
    const items = parsed.items || [];
    const readable = round.state === "published" && items.length > 0;
    $("notice").textContent = readable
      ? `${items.length} items were published. Choose the round's key file to verify and decrypt them here.`
      : STATES[round.state] || "";
    $("key-file").value = "";
    $("open-key").hidden = !readable;
    show("result");
  }

  // openKey reads the chosen key file, checks it against the round, then
  // verifies, links and decrypts the items.
  async function openKey() {
    const file = $("key-file").files[0];
    if (!file || !result) return;
    const bytes = new Uint8Array(await file.arrayBuffer());
    $("key-file").value = "";
    let out;
    try {
      out = anonfb.openKeyFile(bytes, result.round.pk_e_hash);
    } finally {
      bytes.fill(0);
    }
    check(out);
    $("status").textContent = "Verifying and decrypting…";
    render(check(anonfb.verifyAndDecrypt(result.text)));
  }

  // render shows the decrypted round: one block per author, then the invalid
  // items, or nothing at all below the threshold.
  function render(res) {
    const out = [];
    const note = (text, cls) => {
      const p = document.createElement("p");
      p.textContent = text;
      if (cls) p.className = cls;
      out.push(p);
    };
    if (res.invalid > 0) {
      note(`${res.invalid} items failed verification and are excluded. The server or its database may have been tampered with.`, "warning");
    }
    if (res.hidden) {
      note(`Fewer than ${res.threshold} distinct authors signed valid items, so nothing is shown.`);
    } else {
      note(`${res.items.length} items from ${res.authors} authors. Author numbers follow the shuffled order of the batch and say nothing about who wrote what.`);
      for (let a = 1; a <= res.authors; a++) {
        const h = document.createElement("h3");
        h.textContent = `Author ${a}`;
        out.push(h, ...res.items.filter((it) => it.author === a).map(item));
      }
      const invalid = res.items.filter((it) => it.author === 0);
      if (invalid.length > 0) {
        const h = document.createElement("h3");
        h.textContent = "Invalid items";
        out.push(h, ...invalid.map(item));
      }
      csv = res.csv;
    }
    $("output").replaceChildren(...out);
    $("open-key").hidden = true;
    $("download-csv").hidden = csv === null;
    $("status").textContent = "";
  }

  // item shows one item: its message or its problem, its position and receipt.
  function item(it) {
    const article = document.createElement("article");
    const body = document.createElement(it.problem ? "p" : "pre");
    body.textContent = it.problem || it.message;
    if (it.problem) body.className = "warning";
    const meta = document.createElement("p");
    meta.className = "hint";
    meta.textContent = `Item ${it.position} · receipt ${it.receipt}`;
    article.append(body, meta);
    return article;
  }

  // run calls an action and shows its failure in the status line. After the end
  // of the session it also offers to sign in again.
  const run = (action) => () =>
    Promise.resolve()
      .then(action)
      .catch((err) => {
        if (oidc.signedIn()) $("status").textContent = err.message;
        else show("signed-out", err.message);
        console.error(err);
      });

  async function main() {
    $("sign-in").addEventListener("click", run(oidc.signIn));
    $("sign-out").addEventListener("click", () => {
      forgetKey();
      forgetResult();
      oidc.signOut();
    });
    $("new-round").addEventListener("click", run(startCreate));
    $("make-key").addEventListener("click", run(makeKey));
    $("save-key").addEventListener("click", run(saveKey));
    $("saved").addEventListener("change", () => {
      $("create-round").disabled = !$("saved").checked;
    });
    $("create-form").addEventListener("submit", (event) => {
      event.preventDefault();
      run(create)();
    });
    $("cancel-create").addEventListener("click", run(() => {
      forgetKey();
      return loadRounds();
    }));
    $("created-back").addEventListener("click", run(loadRounds));
    $("result-back").addEventListener("click", run(loadRounds));
    $("key-file").addEventListener("change", run(openKey));
    $("download-csv").addEventListener("click", () => {
      if (csv !== null) save(csv, `round-${result.round.rid}.csv`, "text/csv");
    });
    await loadModule();
    if (!(await oidc.finish())) {
      show("signed-out");
      return;
    }
    await loadRounds();
  }

  run(main)();
})();
