package hscontrol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	v1 "github.com/juanfont/headscale/gen/go/headscale/v1"
)

const (
	machineEventLogRow = 1

	// Changes whose events are not stored yet. If there are more, their events
	// are dropped and counted. This limits neither the number of events nor their
	// size: one change can remove many routes.
	machineEventsQueue = 1000
	machineEventsBatch = 50
	// The log has its own few connections, so it can't use up the others.
	machineEventsConnections = 3
	machineEventsTimeout     = 5 * time.Second
	machineEventsOpenTimeout = time.Minute
	machineEventsRetry       = time.Second
	// After this time, events that can't be stored are given up and counted.
	machineEventsGiveUp = 30 * time.Second
	// How long a graceful stop waits for the rest.
	machineEventsStop = 2 * time.Second

	machineEventsPage = 200
	// machineEventsInterval is the time between two signs of life in a stream,
	// and between two rounds of maintenance.
	machineEventsInterval = 15 * time.Second
	machineEventsCleanup  = time.Hour
	// Removed in one transaction.
	machineEventsCleanupPage = 5000
	// After this time a client has to connect and authenticate again.
	machineEventsMaxStream = time.Hour

	// If nobody kept the log for longer than this, it may have a gap.
	machineEventsSilence = time.Minute

	// An expiry that the expiry worker did not handle is recorded afterwards,
	// if it is not older than this.
	machineEventsExpiryWindow = time.Hour
	machineEventsExpiryGrace  = 10 * time.Second
)

var errMachineEventsPanic = errors.New("the log of machine events panicked")

// MachineEventLog is the one row that describes the log.
type MachineEventLog struct {
	ID    uint   `gorm:"primaryKey;autoIncrement:false"`
	LogID string `gorm:"not null"`
	// Newest is counted here and not by a sequence of the database. Whoever
	// counts holds the row until the commit, so the numbers become visible in
	// their order. Otherwise a reader could see event 8 and go on from
	// there before event 7 is committed.
	Newest  uint64 `gorm:"not null"`
	Removed uint64 `gorm:"not null"`
	AliveAt time.Time
}

// MachineEventWriter is a server that writes to the log. It removes its row when
// it stops and everything is stored. A row that is left behind means that events
// after CompleteUntil may be missing. A server that ends before it wrote its first
// row leaves no trace.
type MachineEventWriter struct {
	ID            string `gorm:"primaryKey"`
	AliveAt       time.Time
	CompleteUntil time.Time
}

// MachineEvent is a row of the append-only log of what happened to machines. It
// has no foreign keys, because it outlives the machine, and never a key.
//
// ID is the order in which the events were stored. That is mostly, but not
// always, the order in which they happened: see OccurredAt.
type MachineEvent struct {
	ID         uint64    `gorm:"primaryKey;autoIncrement:false"`
	CreatedAt  time.Time `gorm:"index"`
	OccurredAt *time.Time
	// Key is the same if an event is stored again. It has nothing to do with a
	// pre-auth key. Events from an older version have none.
	Key  *string `gorm:"uniqueIndex"`
	Type int32

	MachineID        uint64 `gorm:"index"`
	MachineCreatedAt *time.Time
	Hostname         string
	GivenName        string
	UserID           uint
	UserName         string
	PreviousUser     string
	IPAddresses      MachineAddresses
	Expired          bool
	Expiry           *time.Time
	RegisterMethod   string
	ForcedTags       StringList

	AuthKeyID        uint64
	AuthKeyReusable  bool
	AuthKeyEphemeral bool
	// Empty if the key was gone before the event was stored.
	AuthKeyCreatedAt *time.Time

	Route        string
	RouteEnabled bool

	Missing      uint64
	MissingSince *time.Time

	// Only if a connection of the machine caused the event.
	ClientAddress       string
	ClientAddressSource int32

	// began is when the change began. It is not stored.
	began time.Time
}

// machineChange is a change that is done, and when it began.
type machineChange struct {
	began  time.Time
	events []MachineEvent
}

// machineEventLog takes the events of a change without waiting. One goroutine
// stores them. Subscribers read them from the database, so one that is slow or
// dead holds nothing up.
type machineEventLog struct {
	config      MachineEventsConfig
	subscribers chan struct{}

	// writer is the ID of this process in the log.
	writer string
	// db is nil until the log is ready.
	db    atomic.Pointer[gorm.DB]
	queue chan machineChange
	// open is the number of changes whose events are not stored yet, including
	// those that are only just happening.
	open atomic.Int64

	done     chan struct{}
	doneOnce sync.Once
	stop     chan struct{}
	stopOnce sync.Once
	stopped  chan struct{}

	mu   sync.Mutex
	wake chan struct{}
	// The events that were dropped and are not in the log yet.
	missing      uint64
	missingSince time.Time
	// Everything that this process did before is stored.
	completeUntil time.Time
}

func newMachineEventLog(config MachineEventsConfig) *machineEventLog {
	return &machineEventLog{
		config:      config,
		subscribers: make(chan struct{}, max(config.MaxSubscribers, 1)),
		writer:      randomID(),
		queue:       make(chan machineChange, machineEventsQueue),
		done:        make(chan struct{}),
		stop:        make(chan struct{}),
		stopped:     make(chan struct{}),
		wake:        make(chan struct{}),

		completeUntil: time.Now().UTC(),
	}
}

// randomID can't fail: without random numbers, the program ends.
func randomID() string {
	id := make([]byte, 16)
	_, _ = rand.Read(id)

	return hex.EncodeToString(id)
}

// close ends all streams. Without it, a graceful stop would wait for them.
func (l *machineEventLog) close() {
	if l != nil {
		l.doneOnce.Do(func() { close(l.done) })
	}
}

// finish stores what is left, but only for a moment. Call it when nothing changes
// any more and before the database is closed.
func (l *machineEventLog) finish() {
	if l == nil {
		return
	}

	l.stopOnce.Do(func() { close(l.stop) })

	select {
	case <-l.stopped:
	case <-time.After(machineEventsStop + machineEventsStop/2):
		log.Error().Msg("Machine events were not stored in time")
	}
}

// offer describes a change and hands that over. It never waits, and a panic in the
// description doesn't get further than this.
func (l *machineEventLog) offer(began time.Time, describe func() []*MachineEvent) {
	// If even the number is not known, it is at least one.
	lost := 1

	defer func() {
		if reason := recover(); reason != nil {
			log.Error().Interface("reason", reason).Msg("Describing machine events panicked")
		}

		if lost >= 0 {
			l.lose(lost, began)
			l.open.Add(-1)
		}
	}()

	events, now := describe(), time.Now().UTC()
	values := make([]MachineEvent, len(events))

	for i, event := range events {
		event.OccurredAt, event.began = &now, began
		key := event.key()
		event.Key = &key
		event.IPAddresses, event.ForcedTags = slices.Clone(event.IPAddresses), slices.Clone(event.ForcedTags)
		values[i] = *event
	}

	if lost = len(values); lost == 0 {
		return
	}

	select {
	case l.queue <- machineChange{began, values}:
		// Whoever stores them counts from here.
		lost = -1
	default:
	}
}

// lose counts events that will not be stored, of a change that began at a time.
func (l *machineEventLog) lose(events int, began time.Time) {
	if events == 0 {
		return
	}

	machineEventsFailed.Add(float64(events))

	l.mu.Lock()
	defer l.mu.Unlock()

	l.miss(uint64(events), began)
}

// miss needs the lock.
func (l *machineEventLog) miss(events uint64, since time.Time) {
	if l.missing == 0 || since.Before(l.missingSince) {
		l.missingSince = since
	}

	l.missing += events
}

// takeMissing returns the event for what was lost, or nil.
func (l *machineEventLog) takeMissing() *MachineEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.missing == 0 {
		return nil
	}

	event := missingEvent(l.missing, l.missingSince, time.Now())
	l.missing = 0

	return event
}

func (l *machineEventLog) notify() {
	l.mu.Lock()
	defer l.mu.Unlock()

	close(l.wake)
	l.wake = make(chan struct{})
}

func (l *machineEventLog) next() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.wake
}

// initMachineEvents makes the tables. An older version ignores them.
func (h *Headscale) initMachineEvents(db *gorm.DB) error {
	if err := db.AutoMigrate(&MachineEventLog{}, &MachineEvent{}, &MachineEventWriter{}); err != nil {
		return err
	}

	created := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&MachineEventLog{
		ID: machineEventLogRow, LogID: randomID(), AliveAt: time.Now().UTC(),
	})
	if created.Error != nil {
		return created.Error
	}

	// Nobody kept the log for a while. An older version may have been running:
	// nobody can tell, so the log says it.
	return db.Transaction(func(tx *gorm.DB) error {
		state, err := machineEventState(tx)
		if err != nil {
			return err
		}

		if now := time.Now(); now.Sub(state.AliveAt) > machineEventsSilence {
			if _, err := h.appendMachineEvents(tx, missingEvent(0, state.AliveAt, now)); err != nil {
				return err
			}
		}

		return h.signOfLife(tx)
	})
}

// signOfLife notes that this server keeps the log, and up to when everything is
// stored.
func (h *Headscale) signOfLife(tx *gorm.DB) error {
	l := h.machineEvents
	// Taken first: a change that begins after this is later than now.
	now := time.Now().UTC()

	l.mu.Lock()
	if l.open.Load() == 0 && l.missing == 0 {
		l.completeUntil = now
	}

	writer := &MachineEventWriter{ID: l.writer, AliveAt: now, CompleteUntil: l.completeUntil}
	l.mu.Unlock()

	if err := tx.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"alive_at", "complete_until"}),
	}).Create(writer).Error; err != nil {
		return err
	}

	return tx.Model(&MachineEventLog{}).Where("id = ?", machineEventLogRow).Update("alive_at", now).Error
}

func machineEventState(tx *gorm.DB) (*MachineEventLog, error) {
	var state MachineEventLog

	return &state, tx.First(&state, machineEventLogRow).Error
}

// missingEvent says that events between two times are missing, or may be if
// missing is 0.
func missingEvent(missing uint64, since, until time.Time) *MachineEvent {
	key := randomID()
	since, until = since.UTC(), until.UTC()

	return &MachineEvent{
		Type: int32(v1.MachineEventType_MACHINE_EVENT_TYPE_EVENTS_MISSING), Key: &key,
		Missing: missing, MissingSince: &since, OccurredAt: &until,
	}
}

// key names an event. The end of a machine's authorization is the same event for
// everyone who notices it, so its name comes from the machine and the expiry. The
// database has microseconds.
func (event *MachineEvent) key() string {
	switch event.eventType() {
	case v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED,
		v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED_BY_REQUEST,
		v1.MachineEventType_MACHINE_EVENT_TYPE_LOGGED_OUT:
		if event.Expiry != nil {
			return fmt.Sprintf("end-%d-%d", event.MachineID, event.Expiry.UnixMicro())
		}
	}

	return randomID()
}

func newMachineEvent(what v1.MachineEventType, machine *Machine) *MachineEvent {
	event := &MachineEvent{
		Type:           int32(what),
		MachineID:      machine.ID,
		Hostname:       machine.Hostname,
		GivenName:      machine.GivenName,
		UserID:         machine.UserID,
		UserName:       machine.User.Name,
		IPAddresses:    machine.IPAddresses,
		RegisterMethod: machine.RegisterMethod,
		ForcedTags:     machine.ForcedTags,
		AuthKeyID:      uint64(machine.AuthKeyID),
	}

	if !machine.CreatedAt.IsZero() {
		created := machine.CreatedAt
		event.MachineCreatedAt = &created
	}

	if key := machine.AuthKey; key != nil && key.ID == event.AuthKeyID {
		event.setAuthKey(key)
	}

	if machine.Expiry != nil && !machine.Expiry.IsZero() {
		expiry := *machine.Expiry
		event.Expiry = &expiry
	}

	return event
}

// newAuthorizedEvent has a pre-auth key only if this authorization used one. key
// is its ID from before machine was saved: saving puts the first key of the
// machine back.
func newAuthorizedEvent(
	what v1.MachineEventType,
	machine *Machine,
	registerMethod string,
	key uint,
) *MachineEvent {
	event := newMachineEvent(what, machine)
	event.RegisterMethod = registerMethod

	if registerMethod != RegisterMethodAuthKey {
		key = 0
	}

	if event.AuthKeyID != uint64(key) {
		event.AuthKeyID = uint64(key)
		event.AuthKeyReusable, event.AuthKeyEphemeral, event.AuthKeyCreatedAt = false, false, nil
	}

	return event
}

func (event *MachineEvent) from(client clientAddress) *MachineEvent {
	if client.address.IsValid() {
		event.ClientAddress, event.ClientAddressSource = client.address.String(), int32(client.source)
	}

	return event
}

// saveMachine saves machine. describe makes its event, after that.
func (h *Headscale) saveMachine(machine *Machine, describe func() *MachineEvent) error {
	return h.recordMachineEvents(
		func() error { return h.db.Save(machine).Error },
		func() []*MachineEvent { return []*MachineEvent{describe()} },
	)
}

// removeMachine deletes machine, with an event if it was still there.
func (h *Headscale) removeMachine(machine *Machine, why v1.MachineEventType) error {
	var removed int64

	return h.recordMachineEvents(func() error {
		result := h.db.Unscoped().Delete(machine)
		removed = result.RowsAffected

		return result.Error
	}, func() []*MachineEvent {
		if removed == 0 {
			return nil
		}

		event := newMachineEvent(why, machine)
		event.Expired = machine.isExpired()

		return []*MachineEvent{event}
	})
}

// saveRoute saves a route of machine, with its event.
func (h *Headscale) saveRoute(route *Route, machine *Machine, what v1.MachineEventType) error {
	return h.recordMachineEvents(
		func() error { return h.db.Save(route).Error },
		func() []*MachineEvent { return []*MachineEvent{newRouteEvent(what, route, machine)} },
	)
}

func (h *Headscale) deleteRoutes(routes ...Route) error {
	return h.recordMachineEvents(
		func() error { return h.db.Unscoped().Delete(&routes).Error },
		func() []*MachineEvent {
			events := make([]*MachineEvent, len(routes))
			for i := range routes {
				events[i] = newRouteEvent(
					v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_DELETED, &routes[i], &routes[i].Machine,
				)
			}

			return events
		},
	)
}

func newRouteEvent(what v1.MachineEventType, route *Route, machine *Machine) *MachineEvent {
	event := newMachineEvent(what, machine)
	event.Route = netip.Prefix(route.Prefix).String()
	event.RouteEnabled = route.Enabled &&
		what != v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_DELETED

	return event
}

// recordMachineEvents makes a change and hands over its events after the commit. A
// log must never keep a machine out or hold it up: the change does nothing more
// than without the log, and its events are stored in the background.
//
// So a crash between the two loses events. The log then says that some may be
// missing, see MachineEventWriter. It doesn't promise to be complete.
func (h *Headscale) recordMachineEvents(change func() error, describe func() []*MachineEvent) error {
	l := h.machineEvents
	if l == nil {
		return change()
	}

	began, changed := time.Now().UTC(), false

	l.open.Add(1)

	defer func() {
		if !changed {
			l.open.Add(-1)
		}
	}()

	if err := change(); err != nil {
		return err
	}

	changed = true

	l.offer(began, describe)

	return nil
}

// keepMachineEvents stores the events and looks after the log until finish is
// called.
func (h *Headscale) keepMachineEvents() {
	l := h.machineEvents
	defer close(l.stopped)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		select {
		case <-l.stop:
			time.AfterFunc(machineEventsStop, cancel)
		case <-ctx.Done():
		}
	}()

	for l.try(ctx, machineEventsOpenTimeout, "Failed to open the log of machine events", h.openMachineEvents) != nil {
		if !l.pause(machineEventsRetry) {
			return
		}
	}

	defer func() {
		if db, err := l.db.Load().DB(); err == nil && h.dbType == Postgres {
			db.Close()
		}
	}()

	ticker := time.NewTicker(machineEventsInterval)
	defer ticker.Stop()

	var cleaned time.Time

	h.maintainMachineEvents(ctx, &cleaned)

	for {
		select {
		case events := <-l.queue:
			h.storeMachineEvents(ctx, events)
		case <-ticker.C:
			h.maintainMachineEvents(ctx, &cleaned)
		case <-l.stop:
			h.storeTheRest(ctx)

			return
		}
	}
}

// openMachineEvents gives the log its own connections. SQLite has only one for
// everything.
func (h *Headscale) openMachineEvents(ctx context.Context) error {
	db := h.db

	if h.dbType == Postgres {
		var err error
		if db, err = h.openDB(ctx); err != nil {
			return err
		}

		pool, err := db.DB()
		if err != nil {
			return err
		}

		pool.SetMaxOpenConns(machineEventsConnections)
		pool.SetMaxIdleConns(machineEventsConnections)

		defer func() {
			if h.machineEvents.db.Load() == nil {
				pool.Close()
			}
		}()
	}

	if err := h.initMachineEvents(db.WithContext(ctx)); err != nil {
		return err
	}

	h.machineEvents.db.Store(db)

	return nil
}

// try runs work with a limit of time. Even a panic doesn't get further than this.
func (l *machineEventLog) try(
	ctx context.Context,
	limit time.Duration,
	problem string,
	work func(ctx context.Context) error,
) (err error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	defer func() {
		if reason := recover(); reason != nil {
			err = fmt.Errorf("%w: %v", errMachineEventsPanic, reason)
		}

		if err != nil {
			log.Error().Err(err).Msg(problem)
		}
	}()

	return work(ctx)
}

// pause returns false if the log is stopping.
func (l *machineEventLog) pause(d time.Duration) bool {
	select {
	case <-l.stop:
		return false
	case <-time.After(d):
		return true
	}
}

// storeMachineEvents stores the events of a change, and of others that wait. It
// tries again for a while.
func (h *Headscale) storeMachineEvents(ctx context.Context, first machineChange) {
	l := h.machineEvents
	changes, began := int64(1), first.began

	var events []*MachineEvent

	add := func(change machineChange) {
		if change.began.Before(began) {
			began = change.began
		}

		for i := range change.events {
			events = append(events, &change.events[i])
		}
	}
	add(first)

	for more := true; more && changes < machineEventsBatch; {
		select {
		case change := <-l.queue:
			add(change)

			changes++
		default:
			more = false
		}
	}

	defer func() { l.open.Add(-changes) }()

	start := time.Now()

	for h.appendAndNotify(ctx, events...) != nil {
		if time.Since(start) >= machineEventsGiveUp || !l.pause(machineEventsRetry) {
			l.lose(len(events), began)

			return
		}
	}
}

func (h *Headscale) appendAndNotify(ctx context.Context, events ...*MachineEvent) error {
	l := h.machineEvents

	return l.try(ctx, machineEventsTimeout, "Failed to store machine events", func(ctx context.Context) error {
		var stored []*MachineEvent

		if err := l.db.Load().WithContext(ctx).Transaction(func(tx *gorm.DB) (err error) {
			stored, err = h.appendMachineEvents(tx, events...)

			return err
		}); err != nil {
			return err
		}

		for _, event := range stored {
			machineEventsStored.WithLabelValues(event.eventType().String()).Inc()
		}

		if len(stored) > 0 {
			l.notify()
		}

		return nil
	})
}

// appendMachineEvents returns the events that were not in the log already.
func (h *Headscale) appendMachineEvents(tx *gorm.DB, events ...*MachineEvent) ([]*MachineEvent, error) {
	for _, event := range events {
		if err := event.complete(tx); err != nil {
			return nil, err
		}
	}

	locked := tx
	if h.dbType == Postgres {
		locked = tx.Clauses(clause.Locking{Strength: "UPDATE"})
	}

	// Nobody else counts until the commit.
	state, err := machineEventState(locked)
	if err != nil {
		return nil, err
	}

	var stored []*MachineEvent

	for _, event := range events {
		event.ID, event.CreatedAt = state.Newest+1, time.Now().UTC()

		created := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "key"}}, DoNothing: true,
		}).Create(event)
		if created.Error != nil {
			return nil, created.Error
		}

		if created.RowsAffected > 0 {
			state.Newest++

			stored = append(stored, event)
		}
	}

	return stored, tx.Model(&MachineEventLog{}).Where("id = ?", machineEventLogRow).
		Update("newest", state.Newest).Error
}

// storeTheRest is the end of a graceful stop.
func (h *Headscale) storeTheRest(ctx context.Context) {
	l := h.machineEvents

	for more := true; more; {
		select {
		case events := <-l.queue:
			h.storeMachineEvents(ctx, events)
		default:
			more = false
		}
	}

	if h.recordMissingMachineEvents(ctx) != nil || l.open.Load() != 0 {
		return
	}

	_ = l.try(ctx, machineEventsTimeout, "Failed to sign off from the log of machine events", func(ctx context.Context) error {
		return l.db.Load().WithContext(ctx).Delete(&MachineEventWriter{ID: l.writer}).Error
	})
}

// complete adds what the machine itself doesn't have. What is gone by now, or may
// have been different when the event happened, stays unknown.
func (event *MachineEvent) complete(tx *gorm.DB) error {
	if event.UserName == "" && event.UserID != 0 {
		var user User
		if err := tx.Select("id", "name", "updated_at").Limit(1).Find(&user, event.UserID).Error; err != nil {
			return err
		}

		// A user can be renamed at any time after the change, also before the
		// event has its time.
		if !user.UpdatedAt.After(event.began) {
			event.UserName = user.Name
		}
	}

	if event.AuthKeyID == 0 || event.AuthKeyCreatedAt != nil {
		return nil
	}

	// The key itself is not read.
	var key PreAuthKey
	if err := tx.Select("id", "reusable", "ephemeral", "created_at").
		Limit(1).Find(&key, event.AuthKeyID).Error; err != nil {
		return err
	}

	event.setAuthKey(&key)

	return nil
}

func (event *MachineEvent) setAuthKey(key *PreAuthKey) {
	event.AuthKeyReusable, event.AuthKeyEphemeral = key.Reusable, key.Ephemeral

	if key.CreatedAt != nil {
		created := *key.CreatedAt
		event.AuthKeyCreatedAt = &created
	}
}

func (event *MachineEvent) eventType() v1.MachineEventType {
	return v1.MachineEventType(event.Type)
}

func (event *MachineEvent) toProto() *v1.MachineEvent {
	occurred := event.OccurredAt
	if occurred == nil {
		occurred = &event.CreatedAt
	}

	protoEvent := &v1.MachineEvent{
		Sequence:         event.ID,
		Time:             timestamppb.New(*occurred),
		Type:             event.eventType(),
		MachineId:        event.MachineID,
		MachineCreatedAt: toTimestamp(event.MachineCreatedAt),
		Hostname:         event.Hostname,
		GivenName:        event.GivenName,
		User:             event.UserName,
		PreviousUser:     event.PreviousUser,
		IpAddresses:      event.IPAddresses.ToStringSlice(),
		Expired:          event.Expired,
		Expiry:           toTimestamp(event.Expiry),
		RegisterMethod:   event.RegisterMethod,
		ForcedTags:       event.ForcedTags,
		Route:            event.Route,
		RouteEnabled:     event.RouteEnabled,
		Missing:          event.Missing,
		MissingSince:     toTimestamp(event.MissingSince),

		ClientAddress:       event.ClientAddress,
		ClientAddressSource: v1.MachineEventAddressSource(event.ClientAddressSource),
	}

	if event.AuthKeyID != 0 {
		protoEvent.AuthKey = &v1.MachineEventKey{
			Id:        event.AuthKeyID,
			Reusable:  event.AuthKeyReusable,
			Ephemeral: event.AuthKeyEphemeral,
			CreatedAt: toTimestamp(event.AuthKeyCreatedAt),
		}
	}

	return protoEvent
}

func toTimestamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}

	return timestamppb.New(*t)
}

// WatchMachineEvents sends the events after a sequence, and then every new one.
func (api headscaleV1APIServer) WatchMachineEvents(
	request *v1.WatchMachineEventsRequest,
	stream v1.HeadscaleService_WatchMachineEventsServer,
) error {
	return api.h.watchMachineEvents(stream.Context(), request, stream.Send)
}

func (h *Headscale) watchMachineEvents(
	ctx context.Context,
	request *v1.WatchMachineEventsRequest,
	send func(*v1.WatchMachineEventsResponse) error,
) error {
	events := h.machineEvents
	if events == nil {
		return status.Error(codes.FailedPrecondition, "machine events are not enabled")
	}

	if events.db.Load() == nil {
		return status.Error(codes.Unavailable, "the log of machine events is not ready yet")
	}

	select {
	case events.subscribers <- struct{}{}:
		defer func() { <-events.subscribers }()
	default:
		return status.Error(codes.ResourceExhausted, "too many subscribers")
	}

	machineEventsSubscribers.Inc()
	defer machineEventsSubscribers.Dec()

	position, err := h.machineEventPosition(ctx)
	if err != nil {
		return err
	}

	if known := request.GetLogId(); known != "" && known != position.GetLogId() {
		return status.Error(codes.OutOfRange, "this is another log")
	}

	after := request.GetAfterSequence()
	if request.GetFromNow() {
		after = position.GetNewestSequence()
	}

	if after > position.GetNewestSequence() {
		return status.Error(codes.OutOfRange, "after_sequence is higher than the newest event")
	}

	if err := send(positionResponse(position)); err != nil {
		return err
	}

	ticker := time.NewTicker(machineEventsInterval)
	defer ticker.Stop()

	end := time.NewTimer(machineEventsMaxStream)
	defer end.Stop()

	for {
		// Taken before reading, so an event in between is not missed.
		wake := events.next()

		if after, err = h.sendMachineEvents(ctx, after, send); err != nil {
			return err
		}

		select {
		case <-ctx.Done():
			return status.FromContextError(ctx.Err()).Err()
		case <-events.done:
			return status.Error(codes.Unavailable, "server is stopping")
		case <-end.C:
			return status.Error(codes.Unavailable, "stream is too old, connect again")
		case <-wake:
		case <-ticker.C:
			// Another process may have written events, so they are read again, too.
			if position, err = h.machineEventPosition(ctx); err != nil {
				return err
			}

			if err := send(positionResponse(position)); err != nil {
				return err
			}
		}
	}
}

// sendMachineEvents sends everything after a sequence and returns the last one.
func (h *Headscale) sendMachineEvents(
	ctx context.Context,
	after uint64,
	send func(*v1.WatchMachineEventsResponse) error,
) (uint64, error) {
	for {
		select {
		case <-h.machineEvents.done:
			return after, nil
		default:
		}

		var page []MachineEvent
		if err := h.machineEvents.db.Load().WithContext(ctx).Where("id > ?", after).Order("id").
			Limit(machineEventsPage).Find(&page).Error; err != nil {
			return after, machineEventReadError(err)
		}

		for i := range page {
			if err := send(&v1.WatchMachineEventsResponse{
				Content: &v1.WatchMachineEventsResponse_Event{Event: page[i].toProto()},
			}); err != nil {
				return after, err
			}

			after = page[i].ID
		}

		if len(page) < machineEventsPage {
			return after, nil
		}
	}
}

func positionResponse(position *v1.MachineEventPosition) *v1.WatchMachineEventsResponse {
	return &v1.WatchMachineEventsResponse{
		Content: &v1.WatchMachineEventsResponse_Position{Position: position},
	}
}

func (h *Headscale) machineEventPosition(ctx context.Context) (*v1.MachineEventPosition, error) {
	state, err := machineEventState(h.machineEvents.db.Load().WithContext(ctx))
	if err != nil {
		return nil, machineEventReadError(err)
	}

	return &v1.MachineEventPosition{
		NewestSequence: state.Newest, RemovedSequence: state.Removed, LogId: state.LogID,
	}, nil
}

// machineEventReadError keeps the details of the database out of the answer.
func machineEventReadError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}

	log.Error().Err(err).Msg("Failed to read machine events")

	return status.Error(codes.Unavailable, "machine events can't be read")
}

// maintainMachineEvents runs from time to time. If a part fails, the next round
// does it.
func (h *Headscale) maintainMachineEvents(ctx context.Context, cleaned *time.Time) {
	l := h.machineEvents

	if h.recordMissingMachineEvents(ctx) != nil {
		return
	}

	_ = l.try(ctx, machineEventsTimeout, "Failed to note that the log of machine events is kept", h.signOfLifeAndDeath)

	_ = l.try(ctx, machineEventsTimeout, "Failed to look for expired machines without an event", func(ctx context.Context) error {
		return h.recordOverlookedExpiries(ctx, time.Now())
	})

	if time.Since(*cleaned) >= machineEventsCleanup {
		_ = l.try(ctx, machineEventsTimeout, "Failed to clean up machine events", func(ctx context.Context) error {
			more, err := h.cleanUpMachineEvents(ctx, time.Now())
			if err == nil && !more {
				*cleaned = time.Now()
			}

			return err
		})
	}
}

// recordMissingMachineEvents tells the subscribers how many events were lost, as
// soon as storing works again.
func (h *Headscale) recordMissingMachineEvents(ctx context.Context) error {
	event := h.machineEvents.takeMissing()
	if event == nil {
		return nil
	}

	err := h.appendAndNotify(ctx, event)
	if err != nil {
		h.machineEvents.mu.Lock()
		defer h.machineEvents.mu.Unlock()

		h.machineEvents.miss(event.Missing, *event.MissingSince)
	}

	return err
}

// signOfLifeAndDeath also reports servers that ended without storing everything.
func (h *Headscale) signOfLifeAndDeath(ctx context.Context) error {
	reported := false

	err := h.machineEvents.db.Load().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := h.signOfLife(tx); err != nil {
			return err
		}

		var gone []MachineEventWriter
		if err := tx.Clauses(clause.Returning{}).
			Where("alive_at < ?", time.Now().UTC().Add(-machineEventsSilence)).Delete(&gone).Error; err != nil {
			return err
		}

		for _, writer := range gone {
			reported = true

			// Nobody knows how long it worked without a sign of life, or if it
			// still does.
			if _, err := h.appendMachineEvents(tx,
				missingEvent(0, writer.CompleteUntil, time.Now())); err != nil {
				return err
			}
		}

		return nil
	})
	if err == nil && reported {
		h.machineEvents.notify()
	}

	return err
}

// recordOverlookedExpiries adds the event of machines whose expiry the expiry
// worker did not handle. It skips a machine if its user had another change in
// the meantime, or if headscale did not run at that time.
func (h *Headscale) recordOverlookedExpiries(ctx context.Context, now time.Time) error {
	now = now.UTC()
	db := h.machineEvents.db.Load().WithContext(ctx)

	var machines []Machine
	if err := db.
		Where("expiry > ? AND expiry < ?",
			now.Add(-machineEventsExpiryWindow), now.Add(-machineEventsExpiryGrace)).
		Find(&machines).Error; err != nil {
		return err
	}

	for start := 0; start < len(machines); start += machineEventsBatch {
		events := make(map[string]*MachineEvent)

		for i := start; i < min(start+machineEventsBatch, len(machines)); i++ {
			event := newMachineEvent(v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED, &machines[i])
			key := event.key()
			event.Key, event.OccurredAt, event.began = &key, event.Expiry, *event.Expiry
			events[key] = event
		}

		var known []string
		if err := db.Model(&MachineEvent{}).Where("key IN ?", slices.Collect(maps.Keys(events))).
			Pluck("key", &known).Error; err != nil {
			return err
		}

		for _, key := range known {
			delete(events, key)
		}

		if len(events) == 0 {
			continue
		}

		if err := h.appendAndNotify(ctx, slices.Collect(maps.Values(events))...); err != nil {
			return err
		}
	}

	return nil
}

// cleanUpMachineEvents removes old events and notes how far. It returns true if
// there are more.
func (h *Headscale) cleanUpMachineEvents(ctx context.Context, now time.Time) (bool, error) {
	if h.machineEvents.config.Retention <= 0 {
		return false, nil
	}

	cutoff, more := now.UTC().Add(-h.machineEvents.config.Retention), false

	err := h.machineEvents.db.Load().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		state, err := machineEventState(tx)
		if err != nil {
			return err
		}

		var last uint64
		if err := tx.Model(&MachineEvent{}).Where("created_at < ?", cutoff).
			Select("COALESCE(MAX(id), 0)").Scan(&last).Error; err != nil || last <= state.Removed {
			return err
		}

		if end := state.Removed + machineEventsCleanupPage; last > end {
			last, more = end, true
		}

		if err := tx.Where("id <= ?", last).Delete(&MachineEvent{}).Error; err != nil {
			return err
		}

		return tx.Model(&MachineEventLog{}).Where("id = ? AND removed < ?", machineEventLogRow, last).
			Update("removed", last).Error
	})

	return more, err
}
