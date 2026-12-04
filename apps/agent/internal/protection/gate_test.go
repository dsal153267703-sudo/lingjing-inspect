package protection

import "testing"

func TestStopClassification(t *testing.T) {
	for _, tc := range []struct {
		shutdown, authorized bool
		want                 StopKind
	}{
		{false, false, UnexpectedStop}, {false, true, AuthorizedStop}, {true, false, HostShutdown}, {true, true, HostShutdown},
	} {
		if got := ClassifyStop(tc.shutdown, tc.authorized); got != tc.want {
			t.Fatalf("shutdown=%t authorized=%t got=%s", tc.shutdown, tc.authorized, got)
		}
	}
}
