package evaluator

import (
	"bytes"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/kem"
	"github.com/radix54/crypto-envelope/pad"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

func TestGenerateRoundKey(t *testing.T) {
	a, err := GenerateRoundKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(a.EvaluatorKey) != protocol.EvaluatorKeySize || len(a.KeyFile) != protocol.KeyFileSize {
		t.Fatalf("sizes = %d, %d", len(a.EvaluatorKey), len(a.KeyFile))
	}
	if a.Hash != protocol.PKEHash(a.EvaluatorKey) {
		t.Fatal("Hash is not H(pk_E)")
	}
	// round-service accepts pk_E, and the key file opens what pk_E sealed.
	if _, err := mlkem.NewEncapsulationKey1024(a.EvaluatorKey); err != nil {
		t.Fatal(err)
	}
	c0, ct, err := kem.Seal(a.EvaluatorKey, []byte("feedback"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := kem.Open(a.KeyFile, c0, ct, []byte("aad")); err != nil || string(p) != "feedback" {
		t.Fatalf("Open = %q, %v", p, err)
	}
	b, err := GenerateRoundKey()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.KeyFile, b.KeyFile) || bytes.Equal(a.EvaluatorKey, b.EvaluatorKey) {
		t.Fatal("two round keys are equal")
	}
}

func TestFingerprint(t *testing.T) {
	g := loadGolden(t)
	var h [protocol.HashSize]byte
	copy(h[:], unhex(t, g.PKEHash))
	// The Participant app's test pins the same string for the same key.
	if got, want := Fingerprint(h), "fcb4 466f 818b bdae c4c7 20cd aa9f 994e"; got != want {
		t.Fatalf("Fingerprint = %q, want %q", got, want)
	}
}

func TestOpenKeyFile(t *testing.T) {
	r := newRound(t, 3)
	file := bytes.Clone(r.key.KeyFile)
	k, err := OpenKeyFile(file, r.key.Hash[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Seed, r.key.KeyFile) || k.Hash != r.key.Hash {
		t.Fatal("the opened key is not the round's")
	}
	file[0] ^= 1
	if !bytes.Equal(k.Seed, r.key.KeyFile) {
		t.Fatal("the seed shares memory with the file")
	}

	other := newRound(t, 3)
	for _, tc := range []struct {
		name       string
		file, want []byte
		err        error
	}{
		{"empty file", nil, r.key.Hash[:], ErrKeyFile},
		{"short file", r.key.KeyFile[:63], r.key.Hash[:], ErrKeyFile},
		{"long file", append(bytes.Clone(r.key.KeyFile), '\n'), r.key.Hash[:], ErrKeyFile},
		{"other round", r.key.KeyFile, other.key.Hash[:], ErrWrongKey},
		{"other key", other.key.KeyFile, r.key.Hash[:], ErrWrongKey},
		{"short hash", r.key.KeyFile, r.key.Hash[:31], ErrWrongKey},
		{"no hash", r.key.KeyFile, nil, ErrWrongKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := OpenKeyFile(tc.file, tc.want)
			if !errors.Is(err, tc.err) || k.Seed != nil {
				t.Fatalf("OpenKeyFile = %v, %v; want %v", k.Seed, err, tc.err)
			}
		})
	}
}

func TestErase(t *testing.T) {
	r := newRound(t, 3)
	k := r.open(t)
	seed := k.Seed
	k.Erase()
	if k.Seed != nil || !bytes.Equal(seed, make([]byte, len(seed))) {
		t.Fatal("the seed was not erased")
	}
	k.Erase() // erasing twice is harmless
}

// TestVerifyAndDecryptGoldenVector opens the protocol's golden item with the
// vector's key file: a known-answer test of the whole Evaluator side.
func TestVerifyAndDecryptGoldenVector(t *testing.T) {
	g := loadGolden(t)
	seed := unhex(t, g.Seed)
	k, err := OpenKeyFile(seed, unhex(t, g.PKEHash))
	if err != nil {
		t.Fatal(err)
	}
	ring := make([][]byte, len(g.Ring))
	for i, pk := range g.Ring {
		ring[i] = unhex(t, pk)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatal(err)
	}
	body := encode(t, protocol.RoundResult{
		Round: protocol.RoundInfo{
			RoundID:          uuid.UUID(unhex(t, g.RoundID)).String(),
			EvaluatorKey:     dk.EncapsulationKey().Bytes(),
			EvaluatorKeyHash: unhex(t, g.PKEHash),
			Ring:             ring,
			State:            Published,
		},
		Threshold: 1,
		Items:     []protocol.Item{{Envelope: unhex(t, g.Envelope), Signature: unhex(t, g.Signature), Receipt: unhex(t, g.Receipt)}},
	})
	res, err := VerifyAndDecrypt(body, k)
	if err != nil {
		t.Fatal(err)
	}
	want := Result{State: Published, Threshold: 1, Authors: 1, Items: []Item{
		{Position: 1, Author: 1, Message: g.Message, Receipt: g.Receipt},
	}}
	if !equal(res, want) {
		t.Fatalf("result = %+v, want %+v", res, want)
	}
}

func TestVerifyAndDecrypt(t *testing.T) {
	r := newRound(t, 5)
	items := []protocol.Item{
		r.submit(t, 2, "The labs were useful."),
		r.submit(t, 0, "Slides came late.\nPlease post them earlier."),
		r.submit(t, 2, "One more thing: the exam was fair."),
		r.submit(t, 4, "=1+1 is not a formula here"),
	}
	k := r.open(t)
	res, err := VerifyAndDecrypt(r.result(t, 3, items...), k)
	if err != nil {
		t.Fatal(err)
	}
	// Authors are numbered by first position: member 2, then 0, then 4.
	want := Result{State: Published, Threshold: 3, Authors: 3, Items: []Item{
		{Position: 1, Author: 1, Message: "The labs were useful.", Receipt: receipt(items[0])},
		{Position: 2, Author: 2, Message: "Slides came late.\nPlease post them earlier.", Receipt: receipt(items[1])},
		{Position: 3, Author: 1, Message: "One more thing: the exam was fair.", Receipt: receipt(items[2])},
		{Position: 4, Author: 3, Message: "=1+1 is not a formula here", Receipt: receipt(items[3])},
	}}
	if !equal(res, want) {
		t.Fatalf("result = %+v, want %+v", res, want)
	}
	if !bytes.Equal(k.Seed, r.key.KeyFile) {
		t.Fatal("VerifyAndDecrypt changed the key")
	}
}

func TestVerifyAndDecryptHidesBelowThreshold(t *testing.T) {
	r := newRound(t, 5)
	two := []protocol.Item{r.submit(t, 0, "first"), r.submit(t, 1, "second"), r.submit(t, 0, "third")}
	tampered := r.submit(t, 3, "a third author, but tampered")
	tampered.Envelope[protocol.EnvelopeSize-1] ^= 1
	k := r.open(t)

	for _, tc := range []struct {
		name  string
		t     int
		items []protocol.Item
		want  Result
	}{
		{"two authors, t = 3", 3, two, Result{State: Published, Threshold: 3, Hidden: true}},
		{"an invalid item adds no author", 3, append(slices.Clone(two), tampered), Result{State: Published, Threshold: 3, Hidden: true, Invalid: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := VerifyAndDecrypt(r.result(t, tc.t, tc.items...), k)
			if err != nil {
				t.Fatal(err)
			}
			if !equal(res, tc.want) {
				t.Fatalf("result = %+v, want %+v", res, tc.want)
			}
		})
	}

	res, err := VerifyAndDecrypt(r.result(t, 2, two...), k)
	if err != nil || res.Hidden || res.Authors != 2 || len(res.Items) != 3 {
		t.Fatalf("with t = 2: %+v, %v", res, err)
	}
}

func TestVerifyAndDecryptInvalidItems(t *testing.T) {
	r := newRound(t, 5)
	other := newRound(t, 5)
	member := 1
	sk := r.sks[member]
	p, err := pad.Pad([]byte("an item that must not be read"))
	if err != nil {
		t.Fatal(err)
	}
	good := func() []byte { return r.envelope(t, r.header(), p) }
	bigger, err := lrs.NewRing(append(keys(r.ring), other.ring.Key(0)), lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		item    func() protocol.Item
		problem string
	}{
		{"short envelope", func() protocol.Item {
			return sign(t, r.ring, sk, member, r.id, good()[:protocol.EnvelopeSize-1])
		}, ProblemEnvelope},
		{"other version", func() protocol.Item {
			c := good()
			c[0] = 2
			return sign(t, r.ring, sk, member, r.id, c)
		}, ProblemEnvelope},
		{"header of another round", func() protocol.Item {
			h := r.header()
			h.RoundID = other.id
			return sign(t, r.ring, sk, member, r.id, r.envelope(t, h, p))
		}, ProblemHeader},
		{"header of another round key", func() protocol.Item {
			h := r.header()
			h.PKEHash = other.key.Hash
			return sign(t, r.ring, sk, member, r.id, other.envelope(t, h, p))
		}, ProblemHeader},
		{"envelope changed after signing", func() protocol.Item {
			it := sign(t, r.ring, sk, member, r.id, good())
			it.Envelope[protocol.HeaderSize] ^= 1
			return it
		}, ProblemSignature},
		{"signature changed", func() protocol.Item {
			it := sign(t, r.ring, sk, member, r.id, good())
			it.Signature[len(it.Signature)-1] ^= 1
			return it
		}, ProblemSignature},
		{"signed in another round's scope", func() protocol.Item {
			return sign(t, r.ring, sk, member, other.id, good())
		}, ProblemSignature},
		{"signed over another ring", func() protocol.Item {
			return sign(t, bigger, sk, bigger.Index(r.ring.Key(member)), r.id, good())
		}, ProblemSignature},
		{"signed by an outsider", func() protocol.Item {
			return sign(t, other.ring, other.sks[0], 0, r.id, good())
		}, ProblemSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := tc.item()
			items := []protocol.Item{r.submit(t, 0, "one"), bad, r.submit(t, 2, "two"), r.submit(t, 3, "three")}
			res, err := VerifyAndDecrypt(r.result(t, 3, items...), r.open(t))
			if err != nil {
				t.Fatal(err)
			}
			want := Result{State: Published, Threshold: 3, Authors: 3, Invalid: 1, Items: []Item{
				{Position: 1, Author: 1, Message: "one", Receipt: receipt(items[0])},
				{Position: 2, Receipt: receipt(bad), Problem: tc.problem},
				{Position: 3, Author: 2, Message: "two", Receipt: receipt(items[2])},
				{Position: 4, Author: 3, Message: "three", Receipt: receipt(items[3])},
			}}
			if !equal(res, want) {
				t.Fatalf("result = %+v, want %+v", res, want)
			}
		})
	}
}

// TestVerifyAndDecryptUnreadableItems covers items that a ring member signed
// correctly but whose content cannot be read: their author still counts.
func TestVerifyAndDecryptUnreadableItems(t *testing.T) {
	r := newRound(t, 5)
	ascii, err := pad.Pad([]byte{0x01})
	if err != nil {
		t.Fatal(err)
	}
	utf8, err := pad.Pad([]byte("caf\u00e9"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		envelop func() []byte
		problem string
	}{
		{"ciphertext that does not open", func() []byte {
			c, err := protocol.BuildEnvelope(r.header(), make([]byte, protocol.KEMCiphertextSize), make([]byte, protocol.CiphertextSize))
			if err != nil {
				t.Fatal(err)
			}
			return c
		}, ProblemDecrypt},
		{"no padding", func() []byte { return r.envelope(t, r.header(), make([]byte, pad.Size)) }, ProblemPadding},
		{"control character", func() []byte { return r.envelope(t, r.header(), ascii) }, ProblemText},
		{"not ASCII", func() []byte { return r.envelope(t, r.header(), utf8) }, ProblemText},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := sign(t, r.ring, r.sks[4], 4, r.id, tc.envelop())
			items := []protocol.Item{r.submit(t, 0, "one"), r.submit(t, 2, "two"), bad}
			res, err := VerifyAndDecrypt(r.result(t, 3, items...), r.open(t))
			if err != nil {
				t.Fatal(err)
			}
			want := Result{State: Published, Threshold: 3, Authors: 3, Items: []Item{
				{Position: 1, Author: 1, Message: "one", Receipt: receipt(items[0])},
				{Position: 2, Author: 2, Message: "two", Receipt: receipt(items[1])},
				{Position: 3, Author: 3, Receipt: receipt(bad), Problem: tc.problem},
			}}
			if !equal(res, want) {
				t.Fatalf("result = %+v, want %+v", res, want)
			}
		})
	}
}

// TestVerifyAndDecryptWithoutItems covers rounds that show no items: not yet
// published, discarded (FR5), or past retention.
func TestVerifyAndDecryptWithoutItems(t *testing.T) {
	r := newRound(t, 5)
	k := r.open(t)
	for _, state := range []string{"scheduled", "open", "closing", "discarded", Published} {
		t.Run(state, func(t *testing.T) {
			var v protocol.RoundResult
			if err := json.Unmarshal(r.result(t, 3), &v); err != nil {
				t.Fatal(err)
			}
			v.Round.State = state
			if state == Published { // as the retention purge leaves it
				v.Round.Ring, v.Round.EvaluatorKey = nil, nil
			}
			res, err := VerifyAndDecrypt(encode(t, v), k)
			if err != nil {
				t.Fatal(err)
			}
			if want := (Result{State: state, Threshold: 3}); !equal(res, want) {
				t.Fatalf("result = %+v, want %+v", res, want)
			}
		})
	}
}

func TestVerifyAndDecryptRefuses(t *testing.T) {
	r := newRound(t, 5)
	k := r.open(t)
	item := r.submit(t, 0, "hello")
	valid := r.result(t, 3, item)
	// edit returns valid with one change made to its decoded form.
	edit := func(change func(*protocol.RoundResult)) []byte {
		var v protocol.RoundResult
		if err := json.Unmarshal(valid, &v); err != nil {
			t.Fatal(err)
		}
		change(&v)
		return encode(t, v)
	}
	other := newRound(t, 5)

	for _, tc := range []struct {
		name string
		body []byte
		key  Key
		err  error
	}{
		{"not JSON", []byte("{"), k, ErrResult},
		{"unknown member", bytes.Replace(valid, []byte(`{"round":`), []byte(`{"extra":1,"round":`), 1), k, ErrResult},
		{"t = 0", edit(func(v *protocol.RoundResult) { v.Threshold = 0 }), k, ErrResult},
		{"bad round id", edit(func(v *protocol.RoundResult) { v.Round.RoundID = "round-1" }), k, ErrResult},
		{"short ring key", edit(func(v *protocol.RoundResult) { v.Round.Ring[0] = v.Round.Ring[0][:31] }), k, ErrResult},
		{"empty ring", edit(func(v *protocol.RoundResult) { v.Round.Ring = nil }), k, ErrResult},
		{"another round's key file", valid, other.open(t), ErrWrongKey},
		{"no key file", valid, Key{}, ErrWrongKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := VerifyAndDecrypt(tc.body, tc.key)
			if !errors.Is(err, tc.err) || !equal(res, Result{}) {
				t.Fatalf("VerifyAndDecrypt = %+v, %v; want %v", res, err, tc.err)
			}
		})
	}
}

func FuzzOpenKeyFile(f *testing.F) {
	rk, err := GenerateRoundKey()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(rk.KeyFile, rk.Hash[:])
	f.Add(rk.KeyFile[:63], rk.Hash[:])
	f.Add(rk.KeyFile, rk.Hash[:31])
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, file, want []byte) {
		k, err := OpenKeyFile(file, want)
		if err != nil {
			if k.Seed != nil {
				t.Fatal("a refused key file returned a seed")
			}
			return
		}
		dk, err := mlkem.NewDecapsulationKey1024(file)
		if err != nil {
			t.Fatalf("accepted a seed mlkem refuses: %v", err)
		}
		h := protocol.PKEHash(dk.EncapsulationKey().Bytes())
		if !bytes.Equal(k.Seed, file) || k.Hash != h || !bytes.Equal(want, h[:]) {
			t.Fatal("accepted a key file for another hash")
		}
	})
}

func FuzzVerifyAndDecrypt(f *testing.F) {
	r := newRound(f, 4)
	k := r.open(f)
	f.Add(r.result(f, 2, r.submit(f, 0, "one"), r.submit(f, 1, "two"), r.submit(f, 0, "three")))
	f.Add(r.result(f, 3, r.submit(f, 3, "alone")))
	f.Add(r.result(f, 3))
	f.Add([]byte(`{"round":{"state":"discarded"},"t":3,"items":[]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		res, err := VerifyAndDecrypt(body, k)
		if err != nil {
			if !equal(res, Result{}) {
				t.Fatal("a refused result returned content")
			}
			return
		}
		if res.Threshold < 1 {
			t.Fatalf("accepted t = %d", res.Threshold)
		}
		if res.Hidden {
			if res.Authors != 0 || res.Items != nil {
				t.Fatalf("a hidden result shows something: %+v", res)
			}
			return
		}
		authors, invalid := 0, 0
		for i, it := range res.Items {
			if it.Position != i+1 || len(it.Receipt) != 2*protocol.HashSize {
				t.Fatalf("item %d: %+v", i, it)
			}
			switch it.Problem {
			case ProblemEnvelope, ProblemHeader, ProblemSignature:
				invalid++
				if it.Author != 0 || it.Message != "" {
					t.Fatalf("invalid item %d has an author or a message: %+v", i, it)
				}
			case ProblemDecrypt, ProblemPadding, ProblemText:
				if it.Author < 1 || it.Message != "" {
					t.Fatalf("unreadable item %d: %+v", i, it)
				}
			case "":
				if it.Author < 1 || protocol.ValidateMessage([]byte(it.Message)) != nil {
					t.Fatalf("item %d: %+v", i, it)
				}
			default:
				t.Fatalf("item %d has an unknown problem %q", i, it.Problem)
			}
			if it.Author > authors+1 {
				t.Fatalf("item %d: author %d before author %d", i, it.Author, authors+1)
			}
			authors = max(authors, it.Author)
		}
		if res.Authors != authors || res.Invalid != invalid || len(res.Items) > 0 && res.Authors < res.Threshold {
			t.Fatalf("counts do not match the items: %+v", res)
		}
	})
}

// round is a test round: a fresh round key, and members whose secret keys
// are kept in ring order.
type round struct {
	id   uuid.UUID
	key  RoundKey
	ring lrs.Ring
	sks  [][]byte
}

// newRound makes a round of n members.
func newRound(t testing.TB, n int) *round {
	t.Helper()
	rk, err := GenerateRoundKey()
	if err != nil {
		t.Fatal(err)
	}
	pks := make([][]byte, n)
	sks := make(map[string][]byte, n)
	for i := range pks {
		pk, sk, err := lsag.Scheme{}.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		pks[i], sks[string(pk)] = pk, sk
	}
	ring, err := lrs.NewRing(pks, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	r := &round{id: uuid.NewV4(), key: rk, ring: ring, sks: make([][]byte, n)}
	for i := range r.sks {
		r.sks[i] = sks[string(ring.Key(i))]
	}
	return r
}

// header returns the header every item of the round carries.
func (r *round) header() protocol.Header {
	return protocol.Header{Version: protocol.Version, Suite: protocol.SuiteV1, RoundID: r.id, PKEHash: r.key.Hash}
}

// envelope seals the padded block p to the round key under header h.
func (r *round) envelope(t testing.TB, h protocol.Header, p []byte) []byte {
	t.Helper()
	hdr, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	c0, ct, err := kem.Seal(r.key.EvaluatorKey, p, hdr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := protocol.BuildEnvelope(h, c0, ct)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// submit returns the item member i's app sends for message m.
func (r *round) submit(t testing.TB, i int, m string) protocol.Item {
	t.Helper()
	p, err := pad.Pad([]byte(m))
	if err != nil {
		t.Fatal(err)
	}
	return sign(t, r.ring, r.sks[i], i, r.id, r.envelope(t, r.header(), p))
}

// open opens the round's key file.
func (r *round) open(t testing.TB) Key {
	t.Helper()
	k, err := OpenKeyFile(r.key.KeyFile, r.key.Hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// result returns the body of GET /api/rounds/v1/rounds/{rid}/result for a
// published round with threshold tt and these items.
func (r *round) result(t testing.TB, tt int, items ...protocol.Item) []byte {
	t.Helper()
	opens := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	return encode(t, protocol.RoundResult{
		Round: protocol.RoundInfo{
			RoundID:          r.id.String(),
			OpensAt:          opens,
			ClosesAt:         opens.Add(24 * time.Hour),
			EvaluatorKey:     r.key.EvaluatorKey,
			EvaluatorKeyHash: r.key.Hash[:],
			Ring:             keys(r.ring),
			State:            Published,
		},
		Threshold: tt,
		Items:     items,
	})
}

// sign signs c as member i of ring, in the link scope of rid.
func sign(t testing.TB, ring lrs.Ring, sk []byte, i int, rid uuid.UUID, c []byte) protocol.Item {
	t.Helper()
	sigma, err := lsag.Scheme{}.Sign(protocol.SignedMessage(c), ring, lrs.Scope(protocol.TagLink, rid[:]), i, sk)
	if err != nil {
		t.Fatal(err)
	}
	d := protocol.Receipt(c, sigma)
	return protocol.Item{Envelope: c, Signature: sigma, Receipt: d[:]}
}

// keys returns the ring's public keys in ring order.
func keys(ring lrs.Ring) [][]byte {
	pks := make([][]byte, ring.Len())
	for i := range pks {
		pks[i] = ring.Key(i)
	}
	return pks
}

// receipt returns an item's receipt in hex, as Item shows it.
func receipt(it protocol.Item) string {
	d := protocol.Receipt(it.Envelope, it.Signature)
	return hex.EncodeToString(d[:])
}

// equal compares two results field by field.
func equal(a, b Result) bool {
	return a.State == b.State && a.Threshold == b.Threshold && a.Authors == b.Authors &&
		a.Hidden == b.Hidden && a.Invalid == b.Invalid && slices.Equal(a.Items, b.Items) &&
		(a.Items == nil) == (b.Items == nil)
}

func encode(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// golden holds the fields of testdata/golden-v1.json that these tests use,
// a copy of anon-fb-protocol's vector.
type golden struct {
	Seed, RoundID, Message string
	Ring                   []string
	PKEHash                string
	Envelope, Signature    string
	Receipt                string
}

func loadGolden(t *testing.T) golden {
	t.Helper()
	data, err := os.ReadFile("testdata/golden-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v golden
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
