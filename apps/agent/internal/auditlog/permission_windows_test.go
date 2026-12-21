//go:build windows

package auditlog

import (
	"strings"
	"testing"
)

func TestGuardAndRestrictedAgentAuditACLsAreDifferent(t *testing.T) {
	guard := privateAuditSDDL("S-1-5-18", true, false)
	agent := privateAuditSDDL("S-1-5-18", true, true)
	if strings.Contains(guard, ";;;RC)") || !strings.Contains(guard, ";;;BA)") || !strings.Contains(agent, ";;;RC)") || !strings.Contains(agent, ";;;BA)") {
		t.Fatalf("Guard/Agent WAL ACLs were not separated: guard=%q agent=%q", guard, agent)
	}
	if !strings.Contains(guard, "D:P") || !strings.Contains(agent, "D:P") {
		t.Fatal("audit ACL inheritance was not disabled")
	}
}
