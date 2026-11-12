//go:build zkvm

package log

import "testing"

// skipWithoutVmodule is for the tests of Vmodule's pattern matching, which
// the zkvm build turns off.
func skipWithoutVmodule(t *testing.T) {
	t.Skip("Vmodule patterns match nothing under the zkvm tag")
}
