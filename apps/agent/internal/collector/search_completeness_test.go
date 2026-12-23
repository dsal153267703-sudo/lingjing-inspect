package collector

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestCollectInventoryScopesReportsEveryOutcomeAndDiscardsPartialFailure(t *testing.T) {
	scopes := []string{"ok", "failed", "last"}
	called := make([]string, 0, len(scopes))
	matches, results, complete := collectInventoryScopes(context.Background(), scopes,
		func(_ context.Context, scope string) ([]Component, error) {
			called = append(called, scope)
			switch scope {
			case "failed":
				return []Component{{Name: "unverified"}}, errors.New("source failed after partial read")
			default:
				return []Component{{Name: scope, Version: "1.0"}}, nil
			}
		})
	if complete || len(results) != 3 || len(called) != 3 || len(matches) != 2 {
		t.Fatalf("failed scope was hidden or partial data accepted: complete=%v results=%+v matches=%+v called=%v", complete, results, matches, called)
	}
	if results[0].Status != "completed" || results[0].ComponentCount != 1 ||
		results[1].Status != "failed" || results[1].ComponentCount != 0 ||
		results[2].Status != "completed" || results[2].ComponentCount != 1 {
		t.Fatalf("wrong per-scope evidence: %+v", results)
	}
	for _, match := range matches {
		if match.Name == "unverified" {
			t.Fatal("partial failure polluted trusted matches")
		}
	}
}

func TestCollectInventoryScopesReportsTimeoutForAllUnvisitedScopes(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	called := false
	matches, results, complete := collectInventoryScopes(ctx, []string{"one", "two"},
		func(context.Context, string) ([]Component, error) {
			called = true
			return nil, nil
		})
	if called || complete || len(matches) != 0 || len(results) != 2 ||
		results[0].Status != "timed_out" || results[1].Status != "timed_out" {
		t.Fatalf("timeout became a clean empty search: called=%v complete=%v results=%+v", called, complete, results)
	}
}

func TestCollectInventoryScopesRejectsSuccessAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	matches, results, complete := collectInventoryScopes(ctx, []string{"one", "two"},
		func(context.Context, string) ([]Component, error) {
			cancel()
			return []Component{{Name: "partial"}}, nil
		})
	if complete || len(matches) != 0 || len(results) != 2 ||
		results[0].Status != "cancelled" || results[1].Status != "cancelled" {
		t.Fatalf("cancelled snapshot treated as complete: complete=%v results=%+v matches=%+v", complete, results, matches)
	}
}

func TestCollectWindowsKBMarksUnsupportedFailureAndTimeout(t *testing.T) {
	called := false
	query := func(context.Context) ([]string, error) {
		called = true
		return []string{"KB5034441"}, nil
	}
	if matches, status := collectWindowsKB(context.Background(), true, "linux", query); status != "unsupported" || len(matches) != 0 || called {
		t.Fatalf("non-Windows KB request was considered verified: status=%s matches=%+v called=%v", status, matches, called)
	}
	if matches, status := collectWindowsKB(context.Background(), false, "windows", query); status != "not_requested" || len(matches) != 0 || called {
		t.Fatalf("unsolicited KB query: status=%s matches=%+v called=%v", status, matches, called)
	}
	if matches, status := collectWindowsKB(context.Background(), true, "windows", query); status != "completed" || len(matches) != 1 || !called {
		t.Fatalf("valid Windows KB read was not recorded: status=%s matches=%+v", status, matches)
	}
	if matches, status := collectWindowsKB(context.Background(), true, "windows", func(context.Context) ([]string, error) {
		return []string{"KB5034441"}, errors.New("registry unavailable")
	}); status != "failed" || len(matches) != 0 {
		t.Fatalf("failed KB query became completed: status=%s matches=%+v", status, matches)
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if matches, status := collectWindowsKB(ctx, true, "windows", query); status != "timed_out" || len(matches) != 0 {
		t.Fatalf("timed-out KB query became completed: status=%s matches=%+v", status, matches)
	}
}

func TestSearchInventoryCancelledContextCannotClaimCompleteOrClear(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	raw, err := SearchInventory(ctx, "sample-product", false)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		CollectionComplete bool                   `json:"collectionComplete"`
		ScopeResults       []inventoryScopeResult `json:"scopeResults"`
		LiveProcessStatus  string                 `json:"liveProcessStatus"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.CollectionComplete || result.LiveProcessStatus != "timed_out" || len(result.ScopeResults) != 7 {
		t.Fatalf("timed-out search falsely claimed complete: %+v", result)
	}
	for _, scope := range result.ScopeResults {
		if scope.Status != "timed_out" {
			t.Fatalf("unvisited scope %s had status %s", scope.Scope, scope.Status)
		}
	}
}
