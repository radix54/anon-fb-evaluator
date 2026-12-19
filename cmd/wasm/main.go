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
		"generateRoundKey": js.FuncOf(notImplemented), // -> pk_E and the passphrase-protected key file
		"openKeyFile":      js.FuncOf(notImplemented), // key file + passphrase -> sk_E seed held in memory
		"verifyAndDecrypt": js.FuncOf(notImplemented), // round result -> verified, grouped, decrypted items
	}))
	select {}
}
