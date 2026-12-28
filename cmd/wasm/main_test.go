//go:build js && wasm

package main

import (
	"crypto/mlkem"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"strings"
	"syscall/js"
	"testing"
	"uuid"

	"github.com/radix54/anon-fb-evaluator/internal/evaluator"
	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/kem"
)

// TestRoundKey drives round creation as the page does: make the key, then
// open the saved file against the round's hash.
func TestRoundKey(t *testing.T) {
	out := call(generateRoundKey)
	if out["error"] != nil {
		t.Fatal(out["error"])
	}
	file := out["keyFile"].(js.Value)
	if !file.InstanceOf(js.Global().Get("Uint8Array")) || file.Length() != protocol.KeyFileSize {
		t.Fatalf("keyFile = %v", file)
	}
	seed := make([]byte, file.Length())
	js.CopyBytesToGo(seed, file)
	pk, err := base64.StdEncoding.DecodeString(out["publicKey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// The saved file opens what pk_E seals.
	c0, ct, err := kem.Seal(pk, []byte("feedback"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := kem.Open(seed, c0, ct, nil); err != nil || string(p) != "feedback" {
		t.Fatalf("the key file does not open pk_E's ciphertext: %v", err)
	}
	h := protocol.PKEHash(pk)
	hash := base64.StdEncoding.EncodeToString(h[:])
	if fp := call(fingerprint, hash); fp["fingerprint"] != out["fingerprint"] {
		t.Fatalf("fingerprint = %v, want %v", fp, out["fingerprint"])
	}
	if opened := call(openKeyFile, file, hash); opened["fingerprint"] != out["fingerprint"] {
		t.Fatalf("openKeyFile = %v", opened)
	}
	other := protocol.PKEHash([]byte("another key"))
	if opened := call(openKeyFile, file, base64.StdEncoding.EncodeToString(other[:])); opened["error"] != "This key file belongs to another round." {
		t.Fatalf("openKeyFile for another round = %v", opened)
	}
}

// TestDecryptGoldenVector opens the protocol's golden item through the
// bindings, and checks that the key is gone afterwards.
func TestDecryptGoldenVector(t *testing.T) {
	g, result := golden(t)
	file := js.Global().Get("Uint8Array").New(len(g.seed))
	js.CopyBytesToJS(file, g.seed)
	if out := call(openKeyFile, file, base64.StdEncoding.EncodeToString(g.hash)); out["error"] != nil {
		t.Fatal(out["error"])
	}
	out := call(verifyAndDecrypt, result)
	if out["error"] != nil {
		t.Fatal(out["error"])
	}
	if out["state"] != evaluator.Published || out["authors"] != 1 || out["hidden"] != false || out["invalid"] != 0 {
		t.Fatalf("verifyAndDecrypt = %v", out)
	}
	items := out["items"].([]any)
	item := items[0].(map[string]any)
	if len(items) != 1 || item["message"] != g.message || item["author"] != 1 || item["receipt"] != g.receipt || item["problem"] != "" {
		t.Fatalf("items = %v", items)
	}
	if csv := out["csv"].(string); !strings.Contains(csv, "Author 1,"+g.receipt) {
		t.Fatalf("csv = %q", csv)
	}
	if again := call(verifyAndDecrypt, result); again["error"] != fail(errNoKey)["error"] {
		t.Fatalf("a second decryption without the key file: %v", again)
	}
}

// TestRefusals checks that bad input comes back as {error}, never as a
// panic, and that a refused decryption keeps the key.
func TestRefusals(t *testing.T) {
	g, result := golden(t)
	hash := base64.StdEncoding.EncodeToString(g.hash)
	short := js.Global().Get("Uint8Array").New(protocol.KeyFileSize - 1)
	for _, c := range []struct {
		name string
		f    func(js.Value, []js.Value) any
		args []any
	}{
		{"fingerprint without a hash", fingerprint, nil},
		{"fingerprint of a short hash", fingerprint, []any{"AAAA"}},
		{"openKeyFile with a string", openKeyFile, []any{"key", hash}},
		{"openKeyFile with a short file", openKeyFile, []any{short, hash}},
		{"openKeyFile without a hash", openKeyFile, []any{short}},
		{"verifyAndDecrypt without a key file", verifyAndDecrypt, []any{result}},
	} {
		if out := call(c.f, c.args...); out["error"] == nil {
			t.Errorf("%s: %v, want an error", c.name, out)
		}
	}

	file := js.Global().Get("Uint8Array").New(len(g.seed))
	js.CopyBytesToJS(file, g.seed)
	if out := call(openKeyFile, file, hash); out["error"] != nil {
		t.Fatal(out["error"])
	}
	for _, args := range [][]any{nil, {1}, {"{"}} {
		if out := call(verifyAndDecrypt, args...); out["error"] == nil {
			t.Errorf("verifyAndDecrypt%v: %v, want an error", args, out)
		}
	}
	if out := call(verifyAndDecrypt, result); out["error"] != nil {
		t.Fatalf("a refused decryption lost the key: %v", out["error"])
	}
}

// vector is the golden item, as the tests above use it.
type vector struct {
	seed, hash       []byte
	message, receipt string
}

// golden reads the protocol's golden vector and returns it with the result
// round-service would send for it: one published item, t = 1.
func golden(t *testing.T) (vector, string) {
	t.Helper()
	data, err := os.ReadFile("../../internal/evaluator/testdata/golden-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Seed, RoundID, Message, PKEHash, Envelope, Signature, Receipt string
		Ring                                                          []string
	}
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	seed := unhex(t, g.Seed)
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatal(err)
	}
	ring := make([][]byte, len(g.Ring))
	for i, pk := range g.Ring {
		ring[i] = unhex(t, pk)
	}
	body, err := json.Marshal(protocol.RoundResult{
		Round: protocol.RoundInfo{
			RoundID:          uuid.UUID(unhex(t, g.RoundID)).String(),
			EvaluatorKey:     dk.EncapsulationKey().Bytes(),
			EvaluatorKeyHash: unhex(t, g.PKEHash),
			Ring:             ring,
			State:            evaluator.Published,
		},
		Threshold: 1,
		Items:     []protocol.Item{{Envelope: unhex(t, g.Envelope), Signature: unhex(t, g.Signature), Receipt: unhex(t, g.Receipt)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return vector{seed: seed, hash: unhex(t, g.PKEHash), message: g.Message, receipt: g.Receipt}, string(body)
}

// call invokes a binding as the page would and returns its result object.
func call(f func(js.Value, []js.Value) any, args ...any) map[string]any {
	values := make([]js.Value, len(args))
	for i, a := range args {
		values[i] = js.ValueOf(a)
	}
	return f(js.Undefined(), values).(map[string]any)
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
