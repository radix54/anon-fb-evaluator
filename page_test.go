package anonfbevaluator

import (
	"os/exec"
	"testing"
)

// TestSignIn runs the tests of the page's sign-in script, web/oidc.js, with
// the test runner of Node.js. It needs no packages.
func TestSignIn(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed")
	}
	if out, err := exec.Command(node, "--test", "test/oidc.test.mjs").CombinedOutput(); err != nil { //nolint:gosec // a fixed script of this module
		t.Fatalf("%v\n%s", err, out)
	}
}
