package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"testing"

	"sentinel-inspect/agent/internal/joboutbox"
	"sentinel-inspect/agent/internal/protocol"
)

func TestRejectedManagerACKRetainsEvidenceAndRaisesOperatorAlert(t *testing.T) {
	box, err := joboutbox.Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := box.Put("rejected-ack-job", "probe", true, []byte("read-only evidence"), "")
	if err != nil {
		t.Fatal(err)
	}
	var alert bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&alert)
	defer log.SetOutput(oldWriter)
	a := &agent{outbox: box}
	if _, err := a.handle(context.Background(), protocol.JobAck{
		T: "job_ack", ReqID: entry.ReqID, SHA256: entry.SHA256, Status: "rejected",
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := box.Get(entry.ReqID); err != nil || !ok {
		t.Fatal("rejected ACK removed durable evidence")
	}
	if !strings.Contains(alert.String(), "OPERATOR ACTION REQUIRED") || !strings.Contains(alert.String(), entry.ReqID) || !strings.Contains(alert.String(), "without deleting local evidence") {
		t.Fatalf("rejected ACK did not provide actionable alert: %q", alert.String())
	}
}

func TestOversizeSBOMIsDurablyReportedAsFailure(t *testing.T) {
	if frames, err := (&agent{}).persistSBOMResult("no-outbox", make([]byte, protocol.MaxStreamBytes+1)); err == nil || len(frames) != 0 {
		t.Fatalf("reported an oversize failure without durable storage: frames=%v err=%v", frames, err)
	}
	dir := filepath.Join(t.TempDir(), "outbox")
	box, err := joboutbox.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{outbox: box}
	frames, err := a.persistSBOMResult("oversize-sbom", make([]byte, protocol.MaxStreamBytes+1))
	if err != nil || len(frames) != 1 {
		t.Fatalf("oversize result did not produce one durable failure: frames=%v err=%v", frames, err)
	}
	failure, ok := frames[0].(protocol.Result)
	if !ok || failure.OK || failure.JobKind != "sbom" || !strings.Contains(failure.Error, "32 MiB") {
		t.Fatalf("invalid oversize failure frame: %#v", frames[0])
	}
	reopened, err := joboutbox.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok, err := reopened.Get("oversize-sbom")
	if err != nil || !ok || entry.OK || entry.Error != failure.Error {
		t.Fatalf("oversize failure did not survive restart: %+v, %v", entry, err)
	}
	replay, err := framesFromOutboxEntry(entry)
	if err != nil || len(replay) != 1 {
		t.Fatalf("oversize failure could not replay after restart: frames=%v err=%v", replay, err)
	}
	replayedFailure, ok := replay[0].(protocol.Result)
	if !ok || replayedFailure != failure {
		t.Fatalf("replayed failure changed after restart: %#v", replay[0])
	}
	if _, err := protocol.EncodeUp(replayedFailure); err != nil {
		t.Fatalf("replayed failure is not a valid upstream frame: %v", err)
	}
	if accepted, err := reopened.AckWithError(entry.ReqID, "", "rejected"); accepted || err == nil {
		t.Fatal("manager rejection removed oversize evidence")
	}
	if _, stillPending, err := reopened.Get(entry.ReqID); err != nil || !stillPending {
		t.Fatal("oversize evidence disappeared after rejected ACK")
	}
	if _, err := streamFrames("must-not-send", make([]byte, protocol.MaxStreamBytes+1), true); err == nil {
		t.Fatal("oversize stream produced an unpersisted frame")
	}
}

func TestAgentDoesNotReportResultWhenDurableOutboxIsFull(t *testing.T) {
	box, err := joboutbox.Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < joboutbox.MaxEntries; i++ {
		if _, err := box.Put(fmt.Sprintf("pending-%d", i), "probe", true, []byte(`{"fixture":true}`), ""); err != nil {
			t.Fatal(err)
		}
	}
	a := &agent{outbox: box}
	frames, err := a.handle(context.Background(), protocol.ReadOnlyProbe{
		T: "readonly_probe", ReqID: "blocked-new-job", ProbeKey: "invalid_probe",
		Params: map[string]any{}, TimeoutMS: 1000,
	})
	if err == nil || len(frames) != 0 {
		t.Fatalf("reported an unpersisted result: frames=%v err=%v", frames, err)
	}
	pending, err := box.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(pending); got != joboutbox.MaxEntries {
		t.Fatalf("unacknowledged results changed: %d", got)
	}
}
