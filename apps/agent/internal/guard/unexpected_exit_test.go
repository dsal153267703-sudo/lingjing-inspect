package guard

import (
	"testing"

	"sentinel-inspect/agent/internal/bootid"
)

func TestUnexpectedChildExitBindsGuardWALToKernelBootAndManagerGeneration(t *testing.T) {
	s, _ := fixture(t)
	s.Config.BootID = "agent-controlled-fallback-boot"
	const generation = "0123456789abcdef0123456789abcdef"
	if err := s.persistSessionNonce(generation); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		reason string
		kind   string
	}{
		{reason: "signal_killed", kind: "guard_detected_kill"},
		{reason: "offline_watchdog_restart", kind: "abnormal_offline"},
	} {
		event, err := s.recordUnexpectedChildExit(tc.reason, 1234)
		if err != nil {
			t.Fatal(err)
		}
		if event.EventType != tc.kind || event.Detail["source"] != "guard" || event.Detail["guardSessionNonce"] != generation {
			t.Fatalf("unbound signed %s event: %+v", tc.kind, event)
		}
		wantBoot, bootErr := bootid.Current()
		if bootErr != nil {
			wantBoot = "" // Failed OS boot query must not fall back to Agent-owned config.
		}
		if event.Detail["bootId"] != wantBoot || event.Detail["bootId"] == s.Config.BootID {
			t.Fatalf("%s was not bound to the real OS boot: got %v, expected %q (OS error %v)", tc.kind, event.Detail["bootId"], wantBoot, bootErr)
		}
	}
	verified, err := s.Audit.Events()
	if err != nil || len(verified) != 2 || verified[0].Signature == "" || verified[1].Signature == "" {
		t.Fatalf("unexpected Guard WAL chain: count=%d err=%v", len(verified), err)
	}
}

func TestUnexpectedChildExitWithoutIndependentGenerationCannotInventOne(t *testing.T) {
	s, _ := fixture(t)
	s.Config.BootID = "agent-controlled-fallback-boot"
	event, err := s.recordUnexpectedChildExit("signal_killed", 1234)
	if err != nil {
		t.Fatal(err)
	}
	if event.EventType != "guard_detected_kill" || event.Detail["source"] != "guard" || event.Signature == "" {
		t.Fatalf("unverified kill was not durably audited: %+v", event)
	}
	if _, present := event.Detail["guardSessionNonce"]; present {
		t.Fatal("cold-boot Guard invented a manager session generation")
	}
	if event.Detail["bootId"] == s.Config.BootID {
		t.Fatal("Guard used Agent-owned enrollment boot ID as OS proof")
	}
}
