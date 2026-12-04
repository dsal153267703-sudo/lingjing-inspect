package main

import "testing"

func TestRejectsUnsupportedActionsBeforeContactingService(t *testing.T) {
	for _, args := range [][]string{nil, {"quit"}, {"exit", "--unsupported"}, {"exit", "--offline", "extra"}} {
		if err := run(args); err == nil {
			t.Errorf("accepted unsupported arguments %v", args)
		}
	}
}
