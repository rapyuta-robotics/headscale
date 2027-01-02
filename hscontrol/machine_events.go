package hscontrol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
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

	// machineEventsLockTimeout limits how long a change waits for its turn.
	machineEventsLockTimeout = "2s"

	machineEventsPage = 200
	// machineEventsInterval is the time between two signs of life in a stream,
	// and between two rounds of maintenance.
	machineEventsInterval = 15 * time.Second
	machineEventsCleanup  = time.Hour
	// After this time a client has to connect and authenticate again.
	machineEventsMaxStream = time.Hour

	// If nobody kept the log for longer than this, it may have a gap.
	machineEventsSilence = time.Minute

	// An expiry that the expiry worker did not handle is recorded afterwards,
	// if it is not older than this.
	machineEventsExpiryWindow = time.Hour
	machineEventsExpiryGrace  = 10 * time.Second
)

var errMachineEventLogGone = errors.New("the log of machine events has no state")

// MachineEventLog is the one row that describes the log.
type MachineEventLog struct {
	ID    uint   `gorm:"primaryKey;autoIncrement:false"`
	LogID string `gorm:"not null"`
	// Newest is counted here and not by a sequence of the database. Whoever
	// counts holds the row until the commit, so the order of the events is the
	// order of the commits. Otherwise a reader could see event 8 and go on from
	// there before event 7 is committed.
	Newest  uint64 `gorm:"not null"`
	Removed uint64 `gorm:"not null"`
	AliveAt time.Time
}

// MachineEventGap stands for events that could not be stored. It is written in
// the transaction of their change, so a restart doesn't forget it, and becomes
// an entry of the log soon after.
type MachineEventGap struct {
	ID        uint64 `gorm:"primaryKey"`
	CreatedAt time.Time
	Missing   uint64
}

// MachineEvent is a row of the append-only log of what happened to machines. It
// has no foreign keys, because it outlives the machine, and never a key.
type MachineEvent struct {
	ID        uint64    `gorm:"primaryKey;autoIncrement:false"`
	CreatedAt time.Time `gorm:"index"`
	Type      int32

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
	AuthKeyCreatedAt *time.Time
	AuthKeyMachines  uint32

	Route        string
	RouteEnabled bool

	Missing uint64

	// Only if a connection of the machine caused the event.
	ClientAddress       string
	ClientAddressSource int32
}

// machineEventLog wakes the subscribers. missing counts the events for which not
// even a gap could be stored.
// The events themselves are only in the database, so a subscriber that is slow
// or dead holds nothing up.
type machineEventLog struct {
	config      MachineEventsConfig
	subscribers chan struct{}
	missing     atomic.Uint64

	done     chan struct{}
	doneOnce sync.Once

	mu   sync.Mutex
	wake chan struct{}
}

func newMachineEventLog(config MachineEventsConfig) *machineEventLog {
	return &machineEventLog{
		config:      config,
		subscribers: make(chan struct{}, max(config.MaxSubscribers, 1)),
		done:        make(chan struct{}),
		wake:        make(chan struct{}),
	}
}

// close ends all streams. Without it, a graceful stop would wait for them.
func (l *machineEventLog) close() {
	if l != nil {
		l.doneOnce.Do(func() { close(l.done) })
	}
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
func (h *Headscale) initMachineEvents() error {
	if err := h.db.AutoMigrate(&MachineEventLog{}, &MachineEvent{}, &MachineEventGap{}); err != nil {
		return err
	}

	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}

	created := h.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&MachineEventLog{
		ID: machineEventLogRow, LogID: hex.EncodeToString(id), AliveAt: time.Now().UTC(),
	})
	if created.Error != nil || created.RowsAffected > 0 {
		return created.Error
	}

	return h.recordSilence()
}

// recordSilence notes a gap in the log if nobody kept it for a while. An older
// version may have been running: nobody can tell, so the log says it. If that
// was shorter than machineEventsSilence, it is not noticed.
func (h *Headscale) recordSilence() error {
	return h.db.Transaction(func(tx *gorm.DB) error {
		state, err := machineEventState(tx)
		if err != nil {
			return err
		}

		if time.Since(state.AliveAt) > machineEventsSilence {
			if err := h.appendMachineEvents(tx, []*MachineEvent{missingEvent(0)}); err != nil {
				return err
			}
		}

		return signOfLife(tx)
	})
}

func signOfLife(tx *gorm.DB) error {
	return tx.Model(&MachineEventLog{}).Where("id = ?", machineEventLogRow).
		Update("alive_at", time.Now().UTC()).Error
}

func machineEventState(tx *gorm.DB) (*MachineEventLog, error) {
	var state MachineEventLog

	return &state, tx.First(&state, machineEventLogRow).Error
}

func missingEvent(missing uint64) *MachineEvent {
	return &MachineEvent{
		Type:    int32(v1.MachineEventType_MACHINE_EVENT_TYPE_EVENTS_MISSING),
		Missing: missing,
	}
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

	if machine.Expiry != nil && !machine.Expiry.IsZero() {
		expiry := *machine.Expiry
		event.Expiry = &expiry
	}

	return event
}

// newAuthorizedEvent has a pre-auth key only if this authorization used one. A
// machine keeps the ID of its first key when it is authorized another way.
func newAuthorizedEvent(
	what v1.MachineEventType,
	machine *Machine,
	registerMethod string,
) *MachineEvent {
	event := newMachineEvent(what, machine)
	event.RegisterMethod = registerMethod

	if registerMethod != RegisterMethodAuthKey {
		event.AuthKeyID = 0
	}

	return event
}

func (event *MachineEvent) from(client clientAddress) *MachineEvent {
	if client.address.IsValid() {
		event.ClientAddress, event.ClientAddressSource = client.address.String(), int32(client.source)
	}

	return event
}

// saveMachine saves machine together with its event.
func (h *Headscale) saveMachine(machine *Machine, event *MachineEvent) error {
	return h.recordMachineEvents(func(tx *gorm.DB) ([]*MachineEvent, error) {
		if err := tx.Save(machine).Error; err != nil {
			return nil, err
		}

		// A new machine has these only now.
		event.MachineID = machine.ID
		if event.MachineCreatedAt == nil {
			created := machine.CreatedAt
			event.MachineCreatedAt = &created
		}

		return []*MachineEvent{event}, nil
	})
}

// removeMachine deletes machine together with its event.
func (h *Headscale) removeMachine(machine *Machine, why v1.MachineEventType) error {
	return h.recordMachineEvents(func(tx *gorm.DB) ([]*MachineEvent, error) {
		result := tx.Unscoped().Delete(machine)
		if result.Error != nil || result.RowsAffected == 0 {
			return nil, result.Error
		}

		event := newMachineEvent(why, machine)
		event.Expired = machine.isExpired()

		return []*MachineEvent{event}, nil
	})
}

// saveRoute saves a route of machine together with its event.
func (h *Headscale) saveRoute(route *Route, machine *Machine, what v1.MachineEventType) error {
	return h.recordMachineEvents(func(tx *gorm.DB) ([]*MachineEvent, error) {
		if err := tx.Save(route).Error; err != nil {
			return nil, err
		}

		return []*MachineEvent{newRouteEvent(what, route, machine)}, nil
	})
}

func (h *Headscale) deleteRoutes(routes ...Route) error {
	return h.recordMachineEvents(func(tx *gorm.DB) ([]*MachineEvent, error) {
		if err := tx.Unscoped().Delete(&routes).Error; err != nil {
			return nil, err
		}

		events := make([]*MachineEvent, len(routes))
		for i := range routes {
			events[i] = newRouteEvent(
				v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_DELETED, &routes[i], &routes[i].Machine,
			)
		}

		return events, nil
	})
}

func newRouteEvent(what v1.MachineEventType, route *Route, machine *Machine) *MachineEvent {
	event := newMachineEvent(what, machine)
	event.Route = netip.Prefix(route.Prefix).String()
	event.RouteEnabled = route.Enabled &&
		what != v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_DELETED

	return event
}

// recordMachineEvents runs change and stores its events in one transaction.
// change must only use the database that it gets.
//
// It fails open: if the events can't be stored, the change still counts, because
// a log must never keep a machine out. What is missing is stored as a gap in the
// same transaction. If that fails as well, it is only counted in memory, and a
// crash before the next round of maintenance forgets it.
func (h *Headscale) recordMachineEvents(
	change func(tx *gorm.DB) ([]*MachineEvent, error),
) error {
	if h.machineEvents == nil {
		_, err := change(h.db)

		return err
	}

	var (
		events     []*MachineEvent
		failed     error
		gapMissing bool
	)

	err := h.db.Transaction(func(tx *gorm.DB) error {
		var err error
		if events, err = change(tx); err != nil || len(events) == 0 {
			return err
		}

		// The inner transaction is a savepoint: undoing it keeps the change.
		failed = tx.Transaction(func(tx *gorm.DB) error {
			return h.appendMachineEvents(tx, events)
		})
		if failed != nil {
			gapMissing = tx.Transaction(func(tx *gorm.DB) error {
				return tx.Create(&MachineEventGap{Missing: uint64(len(events))}).Error
			}) != nil
		}

		return nil
	})
	if err != nil || len(events) == 0 {
		return err
	}

	if failed != nil {
		if gapMissing {
			h.machineEvents.missing.Add(uint64(len(events)))
		}

		machineEventsFailed.Add(float64(len(events)))
		log.Error().Err(failed).Int("events", len(events)).Msg("Failed to store machine events")

		return nil
	}

	for _, event := range events {
		// An expiry that was known already has no number.
		if event.ID == 0 {
			continue
		}

		machineEventsStored.WithLabelValues(event.eventType().String()).Inc()
	}

	h.machineEvents.notify()

	return nil
}

func (h *Headscale) appendMachineEvents(tx *gorm.DB, events []*MachineEvent) error {
	for _, event := range events {
		if err := event.complete(tx); err != nil {
			return err
		}
	}

	if h.dbType == Postgres {
		if err := tx.Exec("SET LOCAL lock_timeout = '" + machineEventsLockTimeout + "'").Error; err != nil {
			return err
		}
	}

	events, err := h.withoutKnownExpiries(tx, events)
	if err != nil || len(events) == 0 {
		return err
	}

	// The row stays locked until the commit, so this has to be the last thing
	// that can wait.
	var state []MachineEventLog

	counted := tx.Model(&state).Clauses(clause.Returning{}).Where("id = ?", machineEventLogRow).
		Update("newest", gorm.Expr("newest + ?", len(events)))
	if counted.Error != nil {
		return counted.Error
	}

	if len(state) != 1 {
		return errMachineEventLogGone
	}

	now := time.Now().UTC()
	for i, event := range events {
		event.ID, event.CreatedAt = state[0].Newest-uint64(len(events)-1-i), now
	}

	return tx.Create(&events).Error
}

// withoutKnownExpiries leaves out expiries that are in the log already. During a
// rolling update, two servers look for expired machines, and each of them finds
// the same ones. The lock makes the second one wait and see the first one's
// event.
func (h *Headscale) withoutKnownExpiries(tx *gorm.DB, events []*MachineEvent) ([]*MachineEvent, error) {
	expired := v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED
	if !slices.ContainsFunc(events, func(e *MachineEvent) bool { return e.eventType() == expired }) {
		return events, nil
	}

	if h.dbType == Postgres {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&MachineEventLog{}, machineEventLogRow).Error; err != nil {
			return nil, err
		}
	}

	var unknown []*MachineEvent

	for _, event := range events {
		if event.eventType() == expired {
			known, err := machineHasEnded(tx, event.MachineID)
			if err != nil {
				return nil, err
			}

			if known {
				continue
			}
		}

		unknown = append(unknown, event)
	}

	return unknown, nil
}

// machineHasEnded says if the log has an expiry or a logout of the machine, and
// no authorization after it.
func machineHasEnded(tx *gorm.DB, machineID uint64) (bool, error) {
	ends := []int32{
		int32(v1.MachineEventType_MACHINE_EVENT_TYPE_LOGGED_OUT),
		int32(v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED),
		int32(v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED_BY_REQUEST),
	}

	var last []MachineEvent

	err := tx.Select("id", "type").
		Where("machine_id = ? AND type IN ?", machineID, append([]int32{
			int32(v1.MachineEventType_MACHINE_EVENT_TYPE_REGISTERED),
			int32(v1.MachineEventType_MACHINE_EVENT_TYPE_REAUTHORIZED),
		}, ends...)).
		Order("id DESC").Limit(1).Find(&last).Error

	return len(last) > 0 && slices.Contains(ends, last[0].Type), err
}

// complete adds what the machine itself doesn't have.
func (event *MachineEvent) complete(tx *gorm.DB) error {
	if event.UserName == "" && event.UserID != 0 {
		var user User
		if err := tx.Select("id", "name").Limit(1).Find(&user, event.UserID).Error; err != nil {
			return err
		}

		event.UserName = user.Name
	}

	if event.AuthKeyID == 0 {
		return nil
	}

	// The key itself is not read.
	var key PreAuthKey
	if err := tx.Select("id", "reusable", "ephemeral", "created_at").
		Limit(1).Find(&key, event.AuthKeyID).Error; err != nil {
		return err
	}

	event.AuthKeyReusable, event.AuthKeyEphemeral = key.Reusable, key.Ephemeral
	event.AuthKeyCreatedAt = key.CreatedAt

	var others int64
	if err := tx.Model(&Machine{}).
		Where("auth_key_id = ? AND id <> ?", event.AuthKeyID, event.MachineID).
		Count(&others).Error; err != nil {
		return err
	}

	event.AuthKeyMachines = uint32(others) + 1

	return nil
}

func (event *MachineEvent) eventType() v1.MachineEventType {
	return v1.MachineEventType(event.Type)
}

func (event *MachineEvent) toProto() *v1.MachineEvent {
	protoEvent := &v1.MachineEvent{
		Sequence:         event.ID,
		Time:             timestamppb.New(event.CreatedAt),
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

		ClientAddress:       event.ClientAddress,
		ClientAddressSource: v1.MachineEventAddressSource(event.ClientAddressSource),
	}

	if event.AuthKeyID != 0 {
		protoEvent.AuthKey = &v1.MachineEventKey{
			Id:        event.AuthKeyID,
			Reusable:  event.AuthKeyReusable,
			Ephemeral: event.AuthKeyEphemeral,
			CreatedAt: toTimestamp(event.AuthKeyCreatedAt),
			Machines:  event.AuthKeyMachines,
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
		if err := h.db.WithContext(ctx).Where("id > ?", after).Order("id").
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
	state, err := machineEventState(h.db.WithContext(ctx))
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

// maintainMachineEvents runs until the log is closed.
func (h *Headscale) maintainMachineEvents() {
	ticker := time.NewTicker(machineEventsInterval)
	defer ticker.Stop()

	var cleaned time.Time

	for {
		h.recordMissingMachineEvents()

		if err := h.recordOverlookedExpiries(time.Now()); err != nil {
			log.Error().Err(err).Msg("Failed to look for expired machines without an event")
		}

		if err := signOfLife(h.db); err != nil {
			log.Error().Err(err).Msg("Failed to note that the log of machine events is kept")
		}

		if time.Since(cleaned) >= machineEventsCleanup {
			if err := h.cleanUpMachineEvents(time.Now()); err != nil {
				log.Error().Err(err).Msg("Failed to clean up machine events")
			} else {
				cleaned = time.Now()
			}
		}

		select {
		case <-h.machineEvents.done:
			return
		case <-ticker.C:
		}
	}
}

// recordMissingMachineEvents tells the subscribers how many events could not be
// stored, as soon as storing works again.
func (h *Headscale) recordMissingMachineEvents() {
	inMemory := h.machineEvents.missing.Swap(0)
	missing := inMemory

	err := h.db.Transaction(func(tx *gorm.DB) error {
		var gaps []MachineEventGap
		if err := tx.Clauses(clause.Returning{}).Where("id > 0").Delete(&gaps).Error; err != nil {
			return err
		}

		for i := range gaps {
			missing += gaps[i].Missing
		}

		if missing == 0 {
			return nil
		}

		return h.appendMachineEvents(tx, []*MachineEvent{missingEvent(missing)})
	})
	if err != nil {
		h.machineEvents.missing.Add(inMemory)
		log.Error().Err(err).Uint64("missing", missing).Msg("Machine events still can't be stored")

		return
	}

	if missing > 0 {
		h.machineEvents.notify()
	}
}

// recordOverlookedExpiries adds the event of machines whose expiry the expiry
// worker did not handle. It skips a machine if its user had another change in
// the meantime, or if headscale did not run at that time.
func (h *Headscale) recordOverlookedExpiries(now time.Time) error {
	now = now.UTC()

	var events []*MachineEvent

	err := h.db.Transaction(func(tx *gorm.DB) error {
		var machines []Machine
		if err := tx.Preload("User").
			Where("expiry > ? AND expiry < ?",
				now.Add(-machineEventsExpiryWindow), now.Add(-machineEventsExpiryGrace)).
			Find(&machines).Error; err != nil {
			return err
		}

		for i := range machines {
			// Only to leave the lock alone. It is checked again with the lock.
			known, err := machineHasEnded(tx, machines[i].ID)
			if err != nil {
				return err
			}

			if !known {
				events = append(events,
					newMachineEvent(v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED, &machines[i]))
			}
		}

		if len(events) == 0 {
			return nil
		}

		return h.appendMachineEvents(tx, events)
	})
	if err == nil && len(events) > 0 {
		h.machineEvents.notify()
	}

	return err
}

// cleanUpMachineEvents removes old events and notes how far.
func (h *Headscale) cleanUpMachineEvents(now time.Time) error {
	if h.machineEvents.config.Retention <= 0 {
		return nil
	}

	cutoff := now.UTC().Add(-h.machineEvents.config.Retention)

	return h.db.Transaction(func(tx *gorm.DB) error {
		var last uint64
		if err := tx.Model(&MachineEvent{}).Where("created_at < ?", cutoff).
			Select("COALESCE(MAX(id), 0)").Scan(&last).Error; err != nil || last == 0 {
			return err
		}

		if err := tx.Where("id <= ?", last).Delete(&MachineEvent{}).Error; err != nil {
			return err
		}

		return tx.Model(&MachineEventLog{}).Where("id = ? AND removed < ?", machineEventLogRow, last).
			Update("removed", last).Error
	})
}
