package evaluator

import (
	"bytes"
	"encoding/csv"
	"strconv"
	"strings"
)

// CSV returns the shown items as CSV, made in the browser (Evaluator step 7):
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

// cell keeps a spreadsheet from running a message as a formula (CSV
// injection): a message that starts with =, +, - or @ gets a leading
// apostrophe. Messages hold no tab or carriage return, the other two
// characters that can start a formula.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		return "'" + s
	}
	return s
}
