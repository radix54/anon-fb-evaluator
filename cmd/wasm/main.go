//go:build js && wasm

// Command wasm exposes the Evaluator crypto to the page as globalThis.anonfb.
package main

import "syscall/js"

func notImplemented(js.Value, []js.Value) any {
	return map[string]any{"error": "not implemented"}
}

func main() {
	js.Global().Set("anonfb", js.ValueOf(map[string]any{
		"version":          "0.1.0-dev",
		"generateRoundKey": js.FuncOf(notImplemented), // -> pk_E and the key file: the plain 64-byte sk_E seed (D7)
		"openKeyFile":      js.FuncOf(notImplemented), // key file + round's H(pk_E) -> sk_E held in memory, or a mismatch error (D25)
		"verifyAndDecrypt": js.FuncOf(notImplemented), // round result -> verified, grouped, decrypted items
	}))
	select {}
}
