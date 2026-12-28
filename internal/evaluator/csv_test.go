package evaluator

import (
	"bytes"
	"encoding/csv"
	"slices"
	"testing"
)

func TestCSV(t *testing.T) {
	res := Result{State: Published, Threshold: 3, Authors: 2, Invalid: 1, Items: []Item{
		{Position: 1, Author: 1, Message: "Clear slides, \"good\" pace.", Receipt: "aa"},
		{Position: 2, Receipt: "bb", Problem: ProblemSignature},
		{Position: 3, Author: 2, Message: "=HYPERLINK(\"x\")\nsecond line", Receipt: "cc"},
		{Position: 4, Author: 1, Receipt: "dd", Problem: ProblemPadding},
	}}
	out, err := res.CSV()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"position", "author", "receipt", "message", "problem"},
		{"1", "Author 1", "aa", "Clear slides, \"good\" pace.", ""},
		{"2", "", "bb", "", ProblemSignature},
		{"3", "Author 2", "cc", "'=HYPERLINK(\"x\")\nsecond line", ""},
		{"4", "Author 1", "dd", "", ProblemPadding},
	}
	if !slices.EqualFunc(rows, want, slices.Equal) {
		t.Fatalf("rows = %q, want %q", rows, want)
	}

	hidden, err := Result{State: Published, Threshold: 3, Hidden: true}.CSV()
	if err != nil {
		t.Fatal(err)
	}
	if string(hidden) != "position,author,receipt,message,problem\n" {
		t.Fatalf("hidden CSV = %q", hidden)
	}
}

func TestCell(t *testing.T) {
	for in, want := range map[string]string{
		"":          "",
		"=1+1":      "'=1+1",
		"+1":        "'+1",
		"-1":        "'-1",
		"@SUM(A1)":  "'@SUM(A1)",
		"a=b":       "a=b",
		" =1":       " '=1",
		"a - b":     "a - b",
		"plain":     "plain",
		"'=quoted'": "'=quoted'",
		// With ; as the separator, each of these used to start a formula.
		"ok;=1+1;":     "ok;'=1+1;",
		"x\n=1+1;":     "x\n'=1+1;",
		"x;\"=1+1;":    "x;\"'=1+1;",
		"a, +1;  @b;-": "a, '+1;  '@b;'-",
	} {
		if got := cell(in); got != want {
			t.Errorf("cell(%q) = %q, want %q", in, got, want)
		}
	}
}
