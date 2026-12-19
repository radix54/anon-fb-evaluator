// Loads the Go WebAssembly module, which defines globalThis.anonfb.
// All cryptography happens inside the module; this file only drives the page.
"use strict";

(async () => {
  const status = document.getElementById("status");
  try {
    const go = new Go();
    const { instance } = await WebAssembly.instantiateStreaming(fetch("app.wasm"), go.importObject);
    go.run(instance);
    status.textContent = `Ready (crypto module ${globalThis.anonfb.version}).`;
  } catch (err) {
    status.textContent = "Could not load the crypto module.";
    console.error(err);
  }
})();
