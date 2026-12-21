//go:build linux

package protection

import (
	"context"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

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
				// Give only SIGTERM (the service-manager stop signal) a bounded
				// window to observe genuine host shutdown. Other signals retain
				// the immediate unauthorized-stop path.
				observedShutdown := func() bool {
					select {
					case <-shutdown:
						return true
					default:
						return false
					}
				}
				shuttingDown := observedShutdown() || IsHostShuttingDown()
				if !shuttingDown && sig == syscall.SIGTERM {
					shuttingDown = WaitForHostShutdown(ctx, observedShutdown, 900*time.Millisecond)
				}
				if shuttingDown {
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
		// The interface and path are not identities: another system-bus client
		// can emit a signal with the same public headers. Ask the bus to match
		// the owner of logind's well-known name as an initial filter.
		dbus.WithMatchSender("org.freedesktop.login1"),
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
			if event == nil || event.Name != "org.freedesktop.login1.Manager.PrepareForShutdown" ||
				event.Path != dbus.ObjectPath("/org/freedesktop/login1") {
				continue
			}
			// A signal addressed directly to this connection can bypass a bus
			// match rule. Verify the bus-assigned unique sender against logind's
			// current owner before accepting shutdown as trusted OS state.
			owner := currentLogindOwner(ctx, conn.BusObject())
			if isShutdownSignal(event, owner) {
				select {
				case shutdown <- struct{}{}:
				default:
				}
				return
			}
		}
	}
}

func currentLogindOwner(ctx context.Context, bus dbus.BusObject) string {
	lookupCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	var owner string
	if err := bus.CallWithContext(lookupCtx, "org.freedesktop.DBus.GetNameOwner", 0, "org.freedesktop.login1").Store(&owner); err != nil {
		return ""
	}
	if !strings.HasPrefix(owner, ":") {
		return ""
	}
	return owner
}

func isShutdownSignal(event *dbus.Signal, logindOwner string) bool {
	if event == nil || event.Name != "org.freedesktop.login1.Manager.PrepareForShutdown" ||
		event.Path != dbus.ObjectPath("/org/freedesktop/login1") || len(event.Body) != 1 ||
		logindOwner == "" || event.Sender != logindOwner {
		return false
	}
	active, ok := event.Body[0].(bool)
	return ok && active
}
