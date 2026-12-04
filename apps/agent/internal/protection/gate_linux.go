//go:build linux

package protection

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/godbus/dbus/v5"
)

// Monitor listens to ordinary service-stop signals and logind's real shutdown
// signal. It never attempts to intercept SIGKILL, which is not interceptable.
// Unauthorized ordinary signals are audited; authorized stop and OS shutdown
// release the running agent.
func Monitor(ctx context.Context, authorized func() bool, audit func(StopKind, string)) <-chan struct{} {
	done := make(chan struct{})
	signals := make(chan os.Signal, 8)
	shutdown := make(chan struct{}, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	var once sync.Once
	go observeLogind(ctx, shutdown)
	go func() {
		defer signal.Stop(signals)
		for {
			select {
			case <-ctx.Done():
				once.Do(func() { close(done) })
				return
			case <-shutdown:
				audit(HostShutdown, "systemd-logind PrepareForShutdown")
				once.Do(func() { close(done) })
				return
			case sig := <-signals:
				// A systemd stop signal can race the logind DBus notification.
				// Verify the host state before recording an abnormal exit.
				if IsHostShuttingDown() {
					audit(HostShutdown, "systemd host shutdown")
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

func observeLogind(ctx context.Context, shutdown chan<- struct{}) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return
	}
	defer conn.Close()
	signals := make(chan *dbus.Signal, 2)
	conn.Signal(signals)
	defer conn.RemoveSignal(signals)
	options := []dbus.MatchOption{
		dbus.WithMatchInterface("org.freedesktop.login1.Manager"),
		dbus.WithMatchMember("PrepareForShutdown"),
		dbus.WithMatchObjectPath(dbus.ObjectPath("/org/freedesktop/login1")),
	}
	if err := conn.AddMatchSignalContext(ctx, options...); err != nil {
		return
	}
	defer conn.RemoveMatchSignal(options...)
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-signals:
			if !ok {
				return
			}
			if isShutdownSignal(event) {
				select {
				case shutdown <- struct{}{}:
				default:
				}
				return
			}
		}
	}
}

func isShutdownSignal(event *dbus.Signal) bool {
	if event == nil || event.Name != "org.freedesktop.login1.Manager.PrepareForShutdown" ||
		event.Path != dbus.ObjectPath("/org/freedesktop/login1") || len(event.Body) != 1 {
		return false
	}
	active, ok := event.Body[0].(bool)
	return ok && active
}
