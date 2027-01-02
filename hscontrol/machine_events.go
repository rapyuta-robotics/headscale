package hscontrol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/juanfont/headscale/gen/go/headscale/v1"
)

const (
	// How many events wait for a client. Beyond that, the oldest are dropped.
	machineEventsLimit = 10_000
	// machineEventsInterval is the time between two signs of life in a stream.
	machineEventsInterval = 15 * time.Second
	// A client has to call with a deadline of at most this time. Then it has to
	// authenticate again, and one that has stopped reading loses its place.
	machineEventsMaxStream = time.Hour
	// So many events are sent before a stream looks for something else to do.
	machineEventsPortion = 100
	// A machine chooses its name, so the event gets only so many bytes of it.
	machineEventsName = 255
	// How long a graceful stop waits for the rest.
	machineEventsStop = 2 * time.Second
)

var errMachineEventsEnded = status.Error(codes.Unavailable, "server is stopping")

// machineEventList has the events that were not sent yet. It is only in memory: a
// change never waits for it, and what is in it is gone when the server ends. One
// client at a time gets the events, each of them once.
//
// It belongs to one process. Two servers on one database have two lists.
type machineEventList struct {
	process string
	started time.Time
	// reader is full while a client gets the events, and clients while another one
	// waits for that, too.
	reader, clients chan struct{}
	wake            chan struct{}

	done     chan struct{}
	doneOnce sync.Once

	// expiries are the machines that had not expired when the expiry worker last
	// looked. Only the worker uses it. It has one entry for each machine that will
	// expire, and while the worker looks, there are two of these maps.
	expiries map[uint64]time.Time

	mu      sync.Mutex
	waiting []*v1.MachineEvent
	// sending is one more event, which is on its way. It may come back, so its place
	// stays reserved.
	sending *v1.MachineEvent
	// changing is the number of changes under way. ended says that a client was told
	// that nothing comes any more, so there are no changes after that.
	changing int
	ended    bool
	// sequence is the number of the newest event, sent the one of the last event
	// that was given to a connection.
	sequence, sent, dropped uint64
	statuses                uint64
}

func newMachineEventList() *machineEventList {
	// This can't fail: without random numbers, the program ends.
	id := make([]byte, 16)
	_, _ = rand.Read(id)

	return &machineEventList{
		process: hex.EncodeToString(id), started: time.Now(),
		reader: make(chan struct{}, 1), clients: make(chan struct{}, 2), //nolint:gomnd // See clients.
		wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
}

// close lets the streams send the rest and end.
func (l *machineEventList) close() {
	if l != nil {
		l.doneOnce.Do(func() { close(l.done) })
	}
}

// logRest says what was not sent when the server stops.
func (l *machineEventList) logRest() {
	if l == nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if lost := len(l.waiting); lost > 0 {
		log.Warn().Int("events", lost).Msg("Machine events were not sent before the stop")
	}
}

// add describes a change that is done, or returns nil if there was none. It never
// waits for a client, and a panic in the description only costs the event.
func (l *machineEventList) add(describe func() *v1.MachineEvent) {
	defer func() {
		if reason := recover(); reason != nil {
			log.Error().Interface("reason", reason).Msg("Describing a machine event panicked")

			l.mu.Lock()
			defer l.mu.Unlock()

			l.sequence++
			l.drop()
		}
	}()

	event := describe()
	if event == nil {
		return
	}

	if event.Time == nil {
		event.Time = timestamppb.Now()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	// Only the expiry worker still comes here then, and not with a change.
	if l.ended {
		return
	}

	l.sequence++
	event.Sequence = l.sequence
	l.waiting = append(l.waiting, event)
	machineEvents.WithLabelValues(event.GetType().String()).Inc()

	room := machineEventsLimit
	if l.sending != nil {
		room--
	}

	if len(l.waiting) > room {
		l.pop()
		l.drop()
	}

	l.wakeUp()
}

func (l *machineEventList) wakeUp() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// drop and pop need the lock.
func (l *machineEventList) drop() {
	l.dropped++
	machineEventsDropped.Inc()
}

func (l *machineEventList) pop() *v1.MachineEvent {
	event := l.waiting[0]
	l.waiting[0] = nil
	l.waiting = l.waiting[1:]

	return event
}

func (l *machineEventList) take() *v1.MachineEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.waiting) == 0 {
		return nil
	}

	l.sending = l.pop()

	return l.sending
}

// taken says if an event was given to the connection. If not, it waits again.
func (l *machineEventList) taken(event *v1.MachineEvent, sent bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.sending = nil

	if sent {
		l.sent = event.GetSequence()
	} else {
		l.waiting = slices.Insert(l.waiting, 0, event)
	}
}

// status returns nil after the end, because the last status has to stay the last.
// With last, it is the end, if that is certain.
func (l *machineEventList) status(active, last bool) *v1.WatchMachineEventsResponse {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.ended {
		return nil
	}

	l.statuses++
	l.ended = last && len(l.waiting) == 0 && l.sending == nil && l.changing == 0

	now := &v1.MachineEventStatus{
		ProcessId: l.process, StartedAt: timestamppb.New(l.started), Number: l.statuses, Active: active,
		Sent: l.sent, Dropped: l.dropped, Ended: l.ended,
	}

	// The first one is not always the oldest: an expiry has the time of the expiry.
	for _, event := range append([]*v1.MachineEvent{l.sending}, l.waiting...) {
		if event != nil && (now.Oldest == nil || event.Time.AsTime().Before(now.Oldest.AsTime())) {
			now.Oldest = event.Time
		}
	}

	return &v1.WatchMachineEventsResponse{Content: &v1.WatchMachineEventsResponse_Status{Status: now}}
}

// WatchMachineEvents sends every event once, to one client at a time.
func (api headscaleV1APIServer) WatchMachineEvents(
	_ *v1.WatchMachineEventsRequest,
	stream v1.HeadscaleService_WatchMachineEventsServer,
) error {
	if api.h.machineEvents == nil {
		return status.Error(codes.FailedPrecondition, "machine events are not enabled")
	}

	// gRPC ends even a Send that hangs when this time is over.
	if end, ok := stream.Context().Deadline(); !ok || time.Until(end) > machineEventsMaxStream {
		return status.Errorf(codes.InvalidArgument, "the call needs a deadline of at most %s", machineEventsMaxStream)
	}

	return api.h.machineEvents.watch(stream.Context(), stream.Send)
}

func (l *machineEventList) watch(
	ctx context.Context,
	send func(*v1.WatchMachineEventsResponse) error,
) error {
	select {
	case l.clients <- struct{}{}:
		defer func() { <-l.clients }()
	default:
		return status.Error(codes.ResourceExhausted, "another client gets the events and one waits")
	}

	ticker := time.NewTicker(machineEventsInterval)
	defer ticker.Stop()

	// A clean end before the deadline, because that would lose what is on its way.
	var end <-chan time.Time
	if deadline, ok := ctx.Deadline(); ok {
		end = time.After(time.Until(deadline) * 9 / 10) //nolint:gomnd // Leaves some time.
	}

	report := func(active, last bool) error {
		if now := l.status(active, last); now != nil {
			return send(now)
		}

		return errMachineEventsEnded
	}

	// While another client gets the events, this one waits for its place.
	place, wake := l.reader, (chan struct{})(nil)
	active := func() bool { return place == nil }

	if err := report(false, false); err != nil {
		return err
	}

	for {
		select {
		case place <- struct{}{}:
			defer func() { <-l.reader }()

			place, wake = nil, l.wake

			if err := report(true, false); err != nil {
				return err
			}
		case <-wake:
		case <-ticker.C:
			if err := report(active(), false); err != nil {
				return err
			}
		case <-ctx.Done():
			return status.FromContextError(ctx.Err()).Err()
		case <-end:
			return status.Error(codes.Unavailable, "the deadline is near, connect again")
		case <-l.done:
			if !active() {
				return errMachineEventsEnded
			}

			for more := true; more; {
				var err error
				if more, err = l.sendWaiting(ctx, send); err != nil {
					return err
				}
			}

			return report(true, true)
		}

		if active() {
			more, err := l.sendWaiting(ctx, send)
			if err != nil {
				return err
			}

			if more {
				l.wakeUp()
			}
		}
	}
}

// sendWaiting gives a portion of the events to the connection, and says if there
// may be more. That doesn't mean
// that the client has them: if the connection breaks, the numbers show what is
// missing.
func (l *machineEventList) sendWaiting(
	ctx context.Context,
	send func(*v1.WatchMachineEventsResponse) error,
) (bool, error) {
	for range machineEventsPortion {
		if ctx.Err() != nil {
			return false, status.FromContextError(ctx.Err()).Err()
		}

		event := l.take()
		if event == nil {
			return false, nil
		}

		err := send(&v1.WatchMachineEventsResponse{Content: &v1.WatchMachineEventsResponse_Event{Event: event}})
		l.taken(event, err == nil)

		if err != nil {
			return false, err
		}
	}

	return true, nil
}

// begin and finish are around a change. It is refused after the end, because
// nobody would hear of it.
func (l *machineEventList) begin() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.ended {
		return errMachineEventsEnded
	}

	l.changing++

	return nil
}

func (l *machineEventList) finish() {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.changing--
}

// recordMachineEvents makes a change and describes it afterwards. The change does
// nothing more than without the list.
func (h *Headscale) recordMachineEvents(change func() error, describe ...func() *v1.MachineEvent) error {
	if h.machineEvents == nil {
		return change()
	}

	if err := h.machineEvents.begin(); err != nil {
		return err
	}
	defer h.machineEvents.finish()

	if err := change(); err != nil {
		return err
	}

	for _, d := range describe {
		h.machineEvents.add(d)
	}

	return nil
}

// saveMachine saves machine. describe makes its event, after that.
func (h *Headscale) saveMachine(machine *Machine, describe func() *v1.MachineEvent) error {
	return h.recordMachineEvents(func() error { return h.db.Save(machine).Error }, describe)
}

// removeMachine deletes machine, with an event if it was still there.
func (h *Headscale) removeMachine(machine *Machine, why v1.MachineEventType) error {
	var removed int64

	return h.recordMachineEvents(func() error {
		result := h.db.Unscoped().Delete(machine)
		removed = result.RowsAffected

		return result.Error
	}, func() *v1.MachineEvent {
		if removed == 0 {
			return nil
		}

		event := newMachineEvent(why, machine)
		event.Expired = machine.isExpired()

		return event
	})
}

// saveRoute saves a route of machine, with its event.
func (h *Headscale) saveRoute(route *Route, machine *Machine, what v1.MachineEventType) error {
	return h.recordMachineEvents(
		func() error { return h.db.Save(route).Error },
		func() *v1.MachineEvent { return newRouteEvent(what, route, machine) },
	)
}

func (h *Headscale) deleteRoutes(routes ...Route) error {
	describe := make([]func() *v1.MachineEvent, len(routes))
	for i := range routes {
		describe[i] = func() *v1.MachineEvent {
			return newRouteEvent(v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_DELETED, &routes[i], &routes[i].Machine)
		}
	}

	return h.recordMachineEvents(func() error { return h.db.Unscoped().Delete(&routes).Error }, describe...)
}

// noticeExpiry reports a machine whose time has passed since the worker looked the
// last time. Someone who logs out or is expired by request gets another time, so
// that is not reported again. next is for the next look. What expires while the
// server is down is not reported.
func (l *machineEventList) noticeExpiry(machine *Machine, next map[uint64]time.Time) {
	if l == nil || machine.Expiry == nil || machine.Expiry.IsZero() {
		return
	}

	if !machine.isExpired() {
		next[machine.ID] = *machine.Expiry

		return
	}

	if before, known := l.expiries[machine.ID]; known && before.Equal(*machine.Expiry) {
		delete(l.expiries, machine.ID)
		l.add(func() *v1.MachineEvent {
			event := newMachineEvent(v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED, machine)
			event.Time = event.Expiry

			return event
		})
	}
}

// newMachineEvent takes only what machine has in memory: nothing is looked up.
func newMachineEvent(what v1.MachineEventType, machine *Machine) *v1.MachineEvent {
	event := &v1.MachineEvent{
		Type:             what,
		MachineId:        machine.ID,
		MachineCreatedAt: toTimestamp(&machine.CreatedAt),
		Hostname:         strings.ToValidUTF8(machine.Hostname[:min(len(machine.Hostname), machineEventsName)], ""),
		GivenName:        machine.GivenName,
		User:             machine.User.Name,
		IpAddresses:      machine.IPAddresses.ToStringSlice(),
		Expiry:           toTimestamp(machine.Expiry),
		RegisterMethod:   machine.RegisterMethod,
		ForcedTags:       slices.Clone(machine.ForcedTags),
	}

	if machine.AuthKeyID != 0 {
		event.AuthKey = &v1.MachineEventKey{Id: uint64(machine.AuthKeyID)}
	}

	if key := machine.AuthKey; key != nil && key.ID == uint64(machine.AuthKeyID) {
		event.AuthKey = newMachineEventKey(key)
	}

	return event
}

func newMachineEventKey(key *PreAuthKey) *v1.MachineEventKey {
	return &v1.MachineEventKey{
		Id: key.ID, Reusable: key.Reusable, Ephemeral: key.Ephemeral, CreatedAt: toTimestamp(key.CreatedAt),
	}
}

// authorizedBy is who or what let a machine in, and from where.
type authorizedBy struct {
	method string
	user   string
	// key is nil if this time no pre-auth key was used.
	key    *PreAuthKey
	client clientAddress
}

func newAuthorizedEvent(what v1.MachineEventType, machine *Machine, by authorizedBy) *v1.MachineEvent {
	event := newMachineEvent(what, machine)
	event.RegisterMethod, event.User, event.AuthKey = by.method, by.user, nil

	if by.key != nil {
		event.AuthKey = newMachineEventKey(by.key)
	}

	return by.client.addTo(event)
}

func newRouteEvent(what v1.MachineEventType, route *Route, machine *Machine) *v1.MachineEvent {
	event := newMachineEvent(what, machine)
	event.Route = netip.Prefix(route.Prefix).String()
	event.RouteEnabled = route.Enabled &&
		what != v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_DELETED

	return event
}

func toTimestamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil || t.IsZero() {
		return nil
	}

	return timestamppb.New(*t)
}
