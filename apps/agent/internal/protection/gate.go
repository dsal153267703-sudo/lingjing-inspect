package protection

// StopKind is deliberately an observation, not an assertion that all
// administrators can be prevented from stopping an operating-system process.
type StopKind string

const (
	UnexpectedStop StopKind = "abnormal_exit_attempt"
	HostShutdown   StopKind = "host_shutdown"
	AuthorizedStop StopKind = "exit_authorized"
)

func ClassifyStop(hostIsShuttingDown, validPermit bool) StopKind {
	if hostIsShuttingDown {
		return HostShutdown
	}
	if validPermit {
		return AuthorizedStop
	}
	return UnexpectedStop
}
