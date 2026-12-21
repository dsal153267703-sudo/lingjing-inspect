//go:build windows

package protection

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/windows/svc"
)

func Monitor(ctx context.Context, authorized func() bool, audit func(StopKind, string)) <-chan struct{} {
	done := make(chan struct{})
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	var once sync.Once
	go func() {
		defer signal.Stop(signals)
		for {
			select {
			case <-ctx.Done():
				once.Do(func() { close(done) })
				return
			case sig := <-signals:
				if IsHostShuttingDown() {
					audit(HostShutdown, "Windows host shutdown")
					once.Do(func() { close(done) })
					return
				}
				if authorized != nil && authorized() {
					audit(AuthorizedStop, sig.String())
					once.Do(func() { close(done) })
					return
				}
				audit(UnexpectedStop, sig.String())
			}
		}
	}()
	return done
}

// RunService is the SCM entrypoint. An unauthorized Stop is observed and
// rejected; PreShutdown is identified separately to avoid a false alert.
func RunService(name string, run func(context.Context) error, authorized func() bool, audit func(StopKind, string)) error {
	return svc.Run(name, &serviceHandler{run: run, authorized: authorized, audit: audit})
}

type serviceHandler struct {
	run        func(context.Context) error
	authorized func() bool
	audit      func(StopKind, string)
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- h.run(ctx) }()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown}
	status <- running
	for {
		select {
		case err := <-ended:
			status <- svc.Status{State: svc.StopPending}
			if h.authorized != nil && h.authorized() {
				return false, 0
			}
			if IsHostShuttingDown() {
				return false, 0
			}
			if err != nil {
				return true, 1
			}
			return true, 1
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				status <- running
			case svc.PreShutdown, svc.Shutdown:
				h.audit(HostShutdown, "Windows SCM shutdown")
				cancel()
				<-ended
				status <- svc.Status{State: svc.StopPending}
				return false, 0
			case svc.Stop:
				if h.authorized != nil && h.authorized() {
					h.audit(AuthorizedStop, "Windows SCM stop")
					cancel()
					<-ended
					status <- svc.Status{State: svc.StopPending}
					return false, 0
				}
				h.audit(UnexpectedStop, "Windows SCM stop")
				status <- running
			}
		}
	}
}
