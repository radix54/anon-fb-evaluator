package evaluator

import (
	"bytes"
	"encoding/csv"
	"regexp"
	"strconv"
)

// CSV returns the shown items as CSV, made in the browser:
// a header row, then one row per item with its position, author, receipt,
// message and problem. A hidden result has the header row only.
func (r Result) CSV() ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.Write([]string{"position", "author", "receipt", "message", "problem"}); err != nil {
		return nil, err
	}
	for _, it := range r.Items {
		author := ""
		if it.Author > 0 {
			author = "Author " + strconv.Itoa(it.Author)
		}
		row := []string{strconv.Itoa(it.Position), author, it.Receipt, cell(it.Message), it.Problem}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// formulaStart finds =, +, - or @ wherever a spreadsheet may see the start of a
// cell: at the start of the message, but also after a semicolon, comma, quote
// or line break, since a spreadsheet set to another separator splits the
// message there. Messages hold no tab or carriage return, the other two
// characters that can start a formula.
var formulaStart = regexp.MustCompile(`(^|[;,"\n])( *)([=+@-])`)

// cell keeps a spreadsheet from running part of a message as a formula (CSV
// injection), by an apostrophe in front.
func cell(s string) string {
	return formulaStart.ReplaceAllString(s, "${1}${2}'${3}")
}
