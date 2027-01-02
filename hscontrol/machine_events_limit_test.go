package hscontrol

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	v1 "github.com/juanfont/headscale/gen/go/headscale/v1"
)

// quick is far below every limit of time that the log has.
const quick = 500 * time.Millisecond

func postgresApp(t *testing.T) (*Headscale, *PreAuthKey) {
	t.Helper()

	if os.Getenv("HEADSCALE_TEST_POSTGRES") == "" {
		t.Skip("needs PostgreSQL")
	}

	app := eventsApp(t, true)
	user(t, app, "one")

	return app, preAuthKey(t, app, "one", true, false)
}

// hold locks something until the returned function is called.
func hold(t *testing.T, app *Headscale, lock string) func() {
	t.Helper()

	tx := app.db.Begin()
	require.NoError(t, tx.Error)
	require.NoError(t, tx.Exec(lock).Error)

	var once sync.Once
	release := func() { once.Do(func() { tx.Rollback() }) }
	t.Cleanup(release)

	return release
}

const lockLog = "LOCK TABLE machine_event_logs, machine_events, machine_event_writers IN ACCESS EXCLUSIVE MODE"

// enterAll lets machines in at the same moment and returns the times, sorted.
func enterAll(t *testing.T, app *Headscale, name string, machines int, key *PreAuthKey) []time.Duration {
	t.Helper()

	times, start := make([]time.Duration, machines), make(chan struct{})

	var group sync.WaitGroup
	for i := range times {
		group.Add(1)

		go func() {
			defer group.Done()

			machine := &Machine{
				MachineKey: fmt.Sprintf("%s-%d", name, i), GivenName: fmt.Sprintf("%s-%d", name, i),
				Hostname: name, UserID: key.UserID, AuthKeyID: uint(key.ID),
			}

			<-start

			begin := time.Now()
			assert.NoError(t, app.saveMachine(machine, func() *MachineEvent { return newMachineEvent(registered, machine) }))
			times[i] = time.Since(begin)
		}()
	}

	close(start)
	group.Wait()
	slices.Sort(times)

	return times
}

// Nobody can write to the log, and its queue is full. Machines still come and go.
func TestHeldLogHoldsNoMachineUp(t *testing.T) {
	app, key := postgresApp(t)
	release := hold(t, app, lockLog)

	for len(app.machineEvents.queue) < machineEventsQueue {
		assert.NoError(t, app.recordMachineEvents(func() error { return nil }, func() []*MachineEvent {
			return []*MachineEvent{{MachineID: 1 << 40}}
		}))
	}

	times := enterAll(t, app, "held", 200, key)
	assert.Less(t, times[199], 2*quick)

	start := time.Now()
	machine := join(t, app, "box", key)
	require.NoError(t, app.ExpireMachine(machine))
	require.NoError(t, app.DeleteMachine(machine))
	assert.Less(t, time.Since(start), 2*quick)

	app.machineEvents.mu.Lock()
	missed := app.machineEvents.missing
	app.machineEvents.mu.Unlock()
	assert.GreaterOrEqual(t, missed, uint64(200))

	release()
	stored(t, app)
	require.NoError(t, app.recordMissingMachineEvents(context.Background()))

	events := stored(t, app)
	last := events[len(events)-1]
	assert.Equal(t, missing, last.eventType())
	assert.GreaterOrEqual(t, last.Missing, missed)
	assert.NotNil(t, last.MissingSince)
}

func TestSlowLookupHoldsNoMachineUp(t *testing.T) {
	app, key := postgresApp(t)
	require.NoError(t, app.db.Exec(`ALTER TABLE pre_auth_keys RENAME TO keys_away;
		CREATE VIEW pre_auth_keys AS SELECT k.* FROM keys_away k, LATERAL (SELECT pg_sleep(1 + k.id * 0)) s`).Error)

	assert.Less(t, enterAll(t, app, "slow", 1, key)[0], quick)
	require.Len(t, stored(t, app), 1, "it is only late")
	assert.NotNil(t, stored(t, app)[0].AuthKeyCreatedAt)
}

// The connection of the log breaks the first time. The event is stored once.
func TestLostConnectionIsTriedAgain(t *testing.T) {
	app, key := postgresApp(t)
	require.NoError(t, app.db.Exec(`CREATE SEQUENCE tries;
		CREATE FUNCTION hang_up() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF nextval('tries') = 1 THEN PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(1); END IF;
			RETURN NEW; END $$;
		CREATE TRIGGER hang_up BEFORE INSERT ON machine_events FOR EACH ROW EXECUTE FUNCTION hang_up()`).Error)

	assert.Less(t, enterAll(t, app, "broken", 1, key)[0], quick)
	assert.Equal(t, []v1.MachineEventType{registered}, types(stored(t, app)))
}

// Nobody knows if the commit arrived, so the same events are stored again.
func TestSameEventIsStoredOnce(t *testing.T) {
	app := eventsApp(t, true)
	event := missingEvent(1, time.Now(), time.Now())

	require.NoError(t, app.appendAndNotify(context.Background(), event))
	require.NoError(t, app.appendAndNotify(context.Background(), event, missingEvent(2, time.Now(), time.Now())))

	events := stored(t, app)
	require.Len(t, events, 2)
	assert.EqualValues(t, 1, events[0].ID)
	assert.EqualValues(t, 2, events[1].ID)
}

// A server that is slow to hand over an event stores it after later ones. The
// time still says what happened first, and nothing is lost or made up.
func TestLateEventOfARemovedMachine(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", false, true)

	var machine *Machine

	committed, goOn, finished := make(chan struct{}), make(chan struct{}), make(chan error)

	go func() {
		finished <- app.recordMachineEvents(func() error {
			machine = &Machine{MachineKey: "a", Hostname: "a", GivenName: "a", UserID: key.UserID, AuthKeyID: uint(key.ID)}

			return app.db.Save(machine).Error
		}, func() []*MachineEvent {
			event := newMachineEvent(registered, machine)

			close(committed)
			<-goOn

			return []*MachineEvent{event}
		})
	}()

	<-committed
	require.NoError(t, app.removeMachine(machine, removed))
	require.NoError(t, app.DestroyPreAuthKey(*key))

	require.NoError(t, app.signOfLife(app.db))

	var writer MachineEventWriter
	require.NoError(t, app.db.First(&writer).Error)
	assert.True(t, writer.CompleteUntil.Before(writer.AliveAt), "a change is not handed over yet")

	// Another server took this one for dead. It comes back with the same time.
	require.NoError(t, app.db.Delete(&writer).Error)
	require.NoError(t, app.signOfLife(app.db))

	var again MachineEventWriter
	require.NoError(t, app.db.First(&again).Error)
	assert.True(t, writer.CompleteUntil.Equal(again.CompleteUntil))

	close(goOn)
	require.NoError(t, <-finished)

	events := stored(t, app)
	require.Equal(t, []v1.MachineEventType{removed, registered}, types(events))
	assert.Equal(t, machine.ID, events[1].MachineID)
	assert.Equal(t, key.ID, events[1].AuthKeyID)
	assert.Nil(t, events[1].AuthKeyCreatedAt, "the key is gone, so nothing is said about it")
}

// A crash between the commit and the log can't be seen, but that it is possible
// is in the log. That also works for one of several servers, and only once.
func TestCrashIsReported(t *testing.T) {
	app := eventsApp(t, true)
	stored(t, app)

	// It could not reach the log any more, but went on for a while. The last
	// change was 25 seconds after the last sign of life.
	crashed := MachineEventWriter{
		ID: "crashed", AliveAt: time.Now().UTC().Add(-machineEventsSilence - time.Second),
		CompleteUntil: time.Now().UTC().Add(-machineEventsSilence - 2*time.Second),
	}
	lost := crashed.AliveAt.Add(25 * time.Second)

	require.NoError(t, app.db.Create(&crashed).Error)
	require.NoError(t, app.signOfLifeAndDeath(context.Background()))
	require.NoError(t, app.signOfLifeAndDeath(context.Background()))

	events := stored(t, app)
	require.Equal(t, []v1.MachineEventType{missing}, types(events))
	assert.Zero(t, events[0].Missing)
	assert.WithinDuration(t, crashed.CompleteUntil, events[0].toProto().GetMissingSince().AsTime(), time.Millisecond)
	assert.WithinDuration(t, time.Now(), events[0].toProto().GetTime().AsTime(), 10*time.Second)
	assert.True(t, events[0].MissingSince.Before(lost) && events[0].OccurredAt.After(lost))

	var writers []MachineEventWriter
	require.NoError(t, app.db.Find(&writers).Error)
	require.Len(t, writers, 1)
	assert.Equal(t, app.machineEvents.writer, writers[0].ID)
}

func TestGracefulStopStoresTheRest(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)
	enterAll(t, app, "last", 100, key)
	app.machineEvents.finish()

	assert.Len(t, stored(t, app), 100)

	var writers int64
	require.NoError(t, app.db.Model(&MachineEventWriter{}).Count(&writers).Error)
	assert.Zero(t, writers, "everything is stored, so there is nothing to report")
}

func TestStopDoesNotWaitForAHeldLog(t *testing.T) {
	app, key := postgresApp(t)
	release := hold(t, app, lockLog)
	before := time.Now()
	enterAll(t, app, "last", 10, key)

	start := time.Now()
	app.machineEvents.finish()
	assert.Less(t, time.Since(start), 2*machineEventsStop)
	release()

	assert.EqualValues(t, 10, app.machineEvents.missing)
	assert.WithinRange(t, app.machineEvents.missingSince, before, start, "from the first change, not from giving up")

	var writers int64
	require.NoError(t, app.db.Model(&MachineEventWriter{}).Count(&writers).Error)
	assert.EqualValues(t, 1, writers, "the next server reports it")
}

// The server starts and lets machines in while the log can't be opened.
func TestStartDoesNotWaitForTheLog(t *testing.T) {
	app, key := postgresApp(t)
	app.machineEvents.finish()
	release := hold(t, app, lockLog)

	app.machineEvents = newMachineEventLog(app.cfg.MachineEvents)
	go app.keepMachineEvents()

	assert.Less(t, enterAll(t, app, "early", 1, key)[0], quick)
	assert.Error(t, app.watchMachineEvents(context.Background(), &v1.WatchMachineEventsRequest{}, nil))
	release()
	assert.Equal(t, []v1.MachineEventType{registered}, types(stored(t, app)))
}

func TestPanicStaysInTheLog(t *testing.T) {
	app := eventsApp(t, true)

	user(t, app, "one")

	machine := &Machine{MachineKey: "a", Hostname: "a", GivenName: "a", UserID: 1}
	require.NoError(t, app.saveMachine(machine, func() *MachineEvent { panic("no") }))
	assert.NotZero(t, machine.ID)
	require.ErrorIs(t, app.machineEvents.try(context.Background(), time.Second, "",
		func(context.Context) error { panic("no") }), errMachineEventsPanic)
	stored(t, app)
	require.NoError(t, app.recordMissingMachineEvents(context.Background()))
	assert.EqualValues(t, 1, stored(t, app)[0].Missing)
}

func TestManyMachinesAtOnceLoseNothing(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	enterAll(t, app, "normal", 500, preAuthKey(t, app, "one", true, false))
	assert.Len(t, stored(t, app), 500)
	assert.Zero(t, app.machineEvents.missing)
}

func TestOldEventsAreRemovedInPages(t *testing.T) {
	app := eventsApp(t, true)
	stored(t, app)

	old := make([]*MachineEvent, machineEventsCleanupPage+1)
	for i := range old {
		old[i] = &MachineEvent{ID: uint64(i + 1), CreatedAt: time.Now().UTC().Add(-2 * time.Hour)}
	}

	require.NoError(t, app.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.CreateInBatches(old, 500).Error; err != nil {
			return err
		}

		return tx.Model(&MachineEventLog{}).Where("id = 1").Update("newest", len(old)).Error
	}))

	for _, want := range []bool{true, false} {
		more, err := app.cleanUpMachineEvents(context.Background(), time.Now())
		require.NoError(t, err)
		assert.Equal(t, want, more)
	}

	assert.Empty(t, stored(t, app))
}

// What the default retention means for a client that comes back late.
func TestClientLearnsThatEventsWereRemoved(t *testing.T) {
	app := eventsApp(t, true)
	stored(t, app)

	app.machineEvents.config.Retention = 7 * 24 * time.Hour

	for i, days := range []float64{9, 8, 7.01, 6.99, 1, 0} {
		age := time.Duration(days * 24 * float64(time.Hour))
		require.NoError(t, app.db.Create(&MachineEvent{
			ID: uint64(i + 1), Type: int32(registered), MachineID: uint64(i + 1), CreatedAt: time.Now().UTC().Add(-age),
		}).Error)
	}

	require.NoError(t, app.db.Model(&MachineEventLog{}).Where("id = 1").Update("newest", 6).Error)

	// The worker does it by itself, here in its first round.
	app.maintainMachineEvents(context.Background(), new(time.Time))

	conn, ctx := eventsServer(t, app)
	client := v1.NewHeadscaleServiceClient(conn)

	for after, missed := range map[uint64]bool{1: true, 3: false} {
		stream, err := client.WatchMachineEvents(ctx, &v1.WatchMachineEventsRequest{AfterSequence: after})
		require.NoError(t, err)

		first, err := stream.Recv()
		require.NoError(t, err)
		assert.EqualValues(t, 3, first.GetPosition().GetRemovedSequence())
		assert.Equal(t, missed, first.GetPosition().GetRemovedSequence() > after)

		for want := uint64(4); want <= 6; want++ {
			event, err := stream.Recv()
			require.NoError(t, err)
			assert.Equal(t, want, event.GetEvent().GetSequence())
		}
	}
}

// Each attempt to open the log has its own pool. It has to be gone afterwards.
func TestFailedOpeningLeavesNothingBehind(t *testing.T) {
	app, _ := postgresApp(t)
	app.machineEvents.finish()

	direct := app.dbString

	// It takes the connection and never answers.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { silent.Close() })

	app.machineEvents = newMachineEventLog(app.cfg.MachineEvents)
	attempt := func(limit time.Duration) error {
		return app.machineEvents.try(context.Background(), limit, "", app.openMachineEvents)
	}
	goroutines := runtime.NumGoroutine()

	app.dbString = "host=127.0.0.1 port=1 dbname=x user=x sslmode=disable"
	for range 50 {
		require.Error(t, attempt(time.Second))
	}

	_, port, err := net.SplitHostPort(silent.Addr().String())
	require.NoError(t, err)

	app.dbString = "host=127.0.0.1 port=" + port + " dbname=x user=x sslmode=disable"
	start := time.Now()

	for range 10 {
		require.Error(t, attempt(50*time.Millisecond))
	}

	assert.Less(t, time.Since(start), 5*time.Second, "the attempt ends with its limit")
	assert.Eventually(t, func() bool { return runtime.NumGoroutine() <= goroutines+2 }, 10*time.Second, 10*time.Millisecond)

	app.dbString = direct
	go app.keepMachineEvents()

	assert.Empty(t, stored(t, app))
	require.Eventually(t, func() bool { return app.machineEvents.db.Load() != nil }, time.Minute, time.Millisecond)
}

// The name of the user is read later. It must not be one from later.
func TestRenamedUserIsUnknown(t *testing.T) {
	app, key := postgresApp(t)
	enterAll(t, app, "before", 1, key)
	require.Equal(t, "one", stored(t, app)[0].UserName)

	release := hold(t, app, lockLog)
	// The worker has to wait before it reads the name.
	enterAll(t, app, "blocks", 1, key)
	require.Eventually(t, func() bool { return len(app.machineEvents.queue) == 0 }, time.Minute, time.Millisecond)
	enterAll(t, app, "renamed", 1, key)
	require.NoError(t, app.RenameUser("one", "two"))
	release()
	enterAll(t, app, "after", 1, key)

	names := make(map[string]string)
	for _, event := range stored(t, app) {
		names[event.Hostname] = event.UserName
	}

	assert.Empty(t, names["renamed"])
	assert.Equal(t, "two", names["after"])

	// The change is done, but nobody described it yet.
	machine := &Machine{MachineKey: "p", Hostname: "pause", GivenName: "pause", UserID: 1}
	require.NoError(t, app.saveMachine(machine, func() *MachineEvent {
		require.NoError(t, app.RenameUser("two", "three"))

		return newMachineEvent(registered, machine)
	}))

	// It expired before the last change of its user, and nobody noticed.
	expiry := time.Now().Add(-machineEventsExpiryGrace - time.Minute)
	require.NoError(t, app.db.Save(&Machine{
		MachineKey: "e", Hostname: "expired", GivenName: "expired", UserID: 1, Expiry: &expiry,
	}).Error)
	require.NoError(t, app.recordOverlookedExpiries(context.Background(), time.Now()))

	for _, event := range stored(t, app) {
		if event.Hostname == "pause" || event.Hostname == "expired" {
			names[event.Hostname] = "user:" + event.UserName
		}
	}

	assert.Equal(t, "user:", names["pause"])
	assert.Equal(t, "user:", names["expired"])
}
