//go:build js && wasm

// Command wasm exposes the Evaluator's cryptography to the page as
// globalThis.anonfb. The page makes every request; this module makes the
// round key, opens the key file, and verifies and decrypts a round's result.
// Each function returns a plain object; a failure returns {error: message}.
// The plaintext it returns stays in the page.
package main

import (
	"encoding/base64"
	"errors"
	"strings"
	"syscall/js"

	"github.com/radix54/anon-fb-evaluator/internal/evaluator"
	protocol "github.com/radix54/anon-fb-protocol"
)

var (
	// errNoKey means no key file is open: none was chosen, or the last one
	// already decrypted its round.
	errNoKey = errors.New("evaluator: open the round's key file first")
	// errHash means the page passed something other than an H(pk_E).
	errHash = errors.New("evaluator: expected a round's pk_e_hash in base64")
)

// held is the opened key file, from openKeyFile until its round is
// decrypted. It lives in this module's memory only, never in the page's
// storage.
var held evaluator.Key

func main() {
	js.Global().Set("anonfb", js.ValueOf(map[string]any{
		"generateRoundKey": js.FuncOf(generateRoundKey),
		"fingerprint":      js.FuncOf(fingerprint),
		"openKeyFile":      js.FuncOf(openKeyFile),
		"verifyAndDecrypt": js.FuncOf(verifyAndDecrypt),
	}))
	select {}
}

// generateRoundKey() makes a new round key pair. It returns {keyFile,
// publicKey, fingerprint}: the 64-byte key file as a Uint8Array for the page to
// save, pk_E in base64 for POST /api/rounds/v1/rounds, and the fingerprint to
// show. The module keeps no copy of the key file.
func generateRoundKey(js.Value, []js.Value) any {
	rk, err := evaluator.GenerateRoundKey()
	if err != nil {
		return fail(err)
	}
	file := js.Global().Get("Uint8Array").New(len(rk.KeyFile))
	js.CopyBytesToJS(file, rk.KeyFile)
	clear(rk.KeyFile)
	return map[string]any{
		"keyFile":     file,
		"publicKey":   base64.StdEncoding.EncodeToString(rk.EvaluatorKey),
		"fingerprint": protocol.Fingerprint(rk.Hash),
	}
}

// fingerprint(hash) returns {fingerprint} for a round's pk_e_hash in base64,
// as round-service lists it.
func fingerprint(_ js.Value, args []js.Value) any {
	h, err := hashArg(args, 0)
	if err != nil {
		return fail(err)
	}
	return map[string]any{"fingerprint": protocol.Fingerprint(h)}
}

// openKeyFile(file, hash) checks that the key file, a Uint8Array, belongs to
// the round whose pk_e_hash in base64 is hash, and keeps it in this
// module. A key file held before is erased. It returns
// {fingerprint}.
func openKeyFile(_ js.Value, args []js.Value) any {
	if len(args) < 1 || !args[0].InstanceOf(js.Global().Get("Uint8Array")) {
		return fail(evaluator.ErrKeyFile)
	}
	h, err := hashArg(args, 1)
	if err != nil {
		return fail(err)
	}
	file := make([]byte, args[0].Length())
	js.CopyBytesToGo(file, args[0])
	defer clear(file)
	k, err := evaluator.OpenKeyFile(file, h[:])
	if err != nil {
		return fail(err)
	}
	held.Erase()
	held = k
	return map[string]any{"fingerprint": protocol.Fingerprint(k.Hash)}
}

// verifyAndDecrypt(result) verifies, links and decrypts the body of GET
// /api/rounds/v1/rounds/{rid}/result with the held key file, then erases the
// key. It returns {state, threshold, authors, hidden, invalid, items, csv};
// each item is {position, author, message, receipt, problem}, and csv is the
// export the page offers to save. A failure keeps the key.
func verifyAndDecrypt(_ js.Value, args []js.Value) any {
	if held.Seed == nil {
		return fail(errNoKey)
	}
	if len(args) < 1 || args[0].Type() != js.TypeString {
		return fail(evaluator.ErrResult)
	}
	res, err := evaluator.VerifyAndDecrypt([]byte(args[0].String()), held)
	if err != nil {
		return fail(err)
	}
	held.Erase()
	csv, err := res.CSV()
	if err != nil {
		return fail(err)
	}
	items := make([]any, len(res.Items))
	for i, it := range res.Items {
		items[i] = map[string]any{
			"position": it.Position,
			"author":   it.Author,
			"message":  it.Message,
			"receipt":  it.Receipt,
			"problem":  it.Problem,
		}
	}
	return map[string]any{
		"state":     res.State,
		"threshold": res.Threshold,
		"authors":   res.Authors,
		"hidden":    res.Hidden,
		"invalid":   res.Invalid,
		"items":     items,
		"csv":       string(csv),
	}
}

// hashArg returns argument i, a base64 string, as an H(pk_E).
func hashArg(args []js.Value, i int) ([protocol.HashSize]byte, error) {
	var h [protocol.HashSize]byte
	if i >= len(args) || args[i].Type() != js.TypeString {
		return h, errHash
	}
	b, err := base64.StdEncoding.DecodeString(args[i].String())
	if err != nil || len(b) != len(h) {
		return h, errHash
	}
	copy(h[:], b)
	return h, nil
}

// fail returns err as {error}, a sentence for the page to show: without the
// package name in front, with a capital letter and a full stop.
func fail(err error) map[string]any {
	_, msg, ok := strings.Cut(err.Error(), ": ")
	if !ok || msg == "" {
		msg = err.Error()
	}
	return map[string]any{"error": strings.ToUpper(msg[:1]) + msg[1:] + "."}
}
