package hscontrol

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/reflection/grpc_reflection_v1alpha"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"tailscale.com/tailcfg"

	v1 "github.com/juanfont/headscale/gen/go/headscale/v1"
)

const (
	registered   = v1.MachineEventType_MACHINE_EVENT_TYPE_REGISTERED
	reauthorized = v1.MachineEventType_MACHINE_EVENT_TYPE_REAUTHORIZED
	loggedOut    = v1.MachineEventType_MACHINE_EVENT_TYPE_LOGGED_OUT
	expired      = v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED
	byRequest    = v1.MachineEventType_MACHINE_EVENT_TYPE_EXPIRED_BY_REQUEST
	deleted      = v1.MachineEventType_MACHINE_EVENT_TYPE_DELETED
	removed      = v1.MachineEventType_MACHINE_EVENT_TYPE_EPHEMERAL_REMOVED
	moved        = v1.MachineEventType_MACHINE_EVENT_TYPE_MOVED
	missing      = v1.MachineEventType_MACHINE_EVENT_TYPE_EVENTS_MISSING
)

// eventsApp returns a server with the log of events. It uses the Postgres in
// HEADSCALE_TEST_POSTGRES, if there is one: "host=... dbname=... user=...".
// The database has to be empty and is emptied again.
func eventsApp(t *testing.T, enabled bool) *Headscale {
	t.Helper()

	config := &Config{
		IPPrefixes:                     []netip.Prefix{netip.MustParsePrefix("10.27.0.0/16")},
		EphemeralNodeInactivityTimeout: time.Minute,
		MachineEvents: MachineEventsConfig{
			Enabled: enabled, Retention: time.Hour, MaxSubscribers: 2,
		},
	}
	app := &Headscale{cfg: config, dbType: Sqlite, dbString: t.TempDir() + "/test.db"}

	if postgres := os.Getenv("HEADSCALE_TEST_POSTGRES"); postgres != "" {
		app.dbType, app.dbString = Postgres, postgres
	}

	require.NoError(t, app.initDB())

	if enabled {
		app.machineEvents = newMachineEventLog(config.MachineEvents)
	}

	t.Cleanup(func() {
		app.machineEvents.close()

		if app.dbType == Postgres {
			assert.NoError(t, app.db.Exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public").Error)
		}

		if db, err := app.db.DB(); err == nil {
			db.Close()
		}
	})

	return app
}

func join(t *testing.T, app *Headscale, name string, key *PreAuthKey) *Machine {
	t.Helper()

	machine, err := app.RegisterMachine(Machine{
		MachineKey: "mkey-" + name, NodeKey: "nkey-" + name, Hostname: name, GivenName: name,
		UserID: key.UserID, RegisterMethod: RegisterMethodAuthKey, AuthKeyID: uint(key.ID),
	})
	require.NoError(t, err)

	stored, err := app.GetMachineByID(machine.ID)
	require.NoError(t, err)

	return stored
}

func stored(t *testing.T, app *Headscale) []MachineEvent {
	t.Helper()

	var events []MachineEvent
	require.NoError(t, app.db.Order("id").Find(&events).Error)

	return events
}

func types(events []MachineEvent) []v1.MachineEventType {
	found := make([]v1.MachineEventType, len(events))
	for i := range events {
		found[i] = events[i].eventType()
	}

	return found
}

func user(t *testing.T, app *Headscale, name string) *User {
	t.Helper()

	created, err := app.CreateUser(name)
	require.NoError(t, err)

	return created
}

func preAuthKey(t *testing.T, app *Headscale, user string, reusable, ephemeral bool) *PreAuthKey {
	t.Helper()

	key, err := app.CreatePreAuthKey(user, reusable, ephemeral, nil, nil)
	require.NoError(t, err)

	return key
}

func TestMachineEventsOfALifetime(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	user(t, app, "two")

	first, second := preAuthKey(t, app, "one", true, false), preAuthKey(t, app, "one", false, false)

	join(t, app, "other", first)
	machine := join(t, app, "box", first)

	machine.AuthKeyID = uint(second.ID)
	require.NoError(t, app.RefreshMachine(machine, time.Time{}, RegisterMethodAuthKey))
	require.NoError(t, app.RefreshMachine(machine, time.Time{}, RegisterMethodOIDC))
	require.NoError(t, app.SetMachineUser(machine, "two"))
	require.NoError(t, app.ExpireMachine(machine))
	require.NoError(t, app.DeleteMachine(machine))
	// It is already gone: nothing happens, so there is no event.
	require.NoError(t, app.DeleteMachine(machine))

	events := stored(t, app)
	require.Equal(t, []v1.MachineEventType{
		registered, registered, reauthorized, reauthorized, moved, byRequest, deleted,
	}, types(events))

	box := events[1].toProto()
	assert.Equal(t, machine.ID, box.GetMachineId())
	assert.Equal(t, "box", box.GetHostname())
	assert.Equal(t, "one", box.GetUser())
	assert.Len(t, box.GetIpAddresses(), 1)
	assert.NotNil(t, box.GetMachineCreatedAt())
	assert.Nil(t, box.GetExpiry())
	assert.Equal(t, first.ID, box.GetAuthKey().GetId())
	assert.True(t, box.GetAuthKey().GetReusable())
	assert.NotNil(t, box.GetAuthKey().GetCreatedAt())
	assert.EqualValues(t, 2, box.GetAuthKey().GetMachines())

	assert.Equal(t, second.ID, events[2].AuthKeyID, "the key that was used now")
	assert.Zero(t, events[3].AuthKeyID, "no key was used")
	assert.Equal(t, RegisterMethodOIDC, events[3].RegisterMethod)
	assert.Equal(t, "one", events[4].PreviousUser)
	assert.Equal(t, "two", events[4].UserName)
	assert.NotNil(t, events[5].Expiry)
	assert.True(t, events[6].Expired)

	for i := range events {
		raw, err := protojson.Marshal(events[i].toProto())
		require.NoError(t, err)

		for _, secret := range []string{first.Key, second.Key, "mkey-", "nkey-"} {
			assert.NotContains(t, string(raw), secret)
		}
	}
}

func TestMachineEventsOfEphemeralMachines(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", false, true)

	gone, active := join(t, app, "gone", key), join(t, app, "active", key)
	long, now := time.Now().Add(-time.Hour), time.Now()
	gone.LastSeen, active.LastSeen = &long, &now
	require.NoError(t, app.TouchMachine(gone))
	require.NoError(t, app.TouchMachine(active))

	app.expireEphemeralNodesWorker()

	require.NoError(t, app.expireMachine(active, loggedOut, clientAddress{}))
	require.NoError(t, app.HardDeleteMachine(active))

	events := stored(t, app)
	require.Equal(t, []v1.MachineEventType{registered, registered, removed, loggedOut, removed}, types(events))
	assert.Equal(t, gone.ID, events[2].MachineID)
	assert.False(t, events[2].Expired)
	assert.True(t, events[2].AuthKeyEphemeral)
	assert.True(t, events[4].Expired)
}

func TestMachineEventsOfAnExpiry(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	machine := join(t, app, "box", preAuthKey(t, app, "one", true, false))

	now := time.Now().UTC()
	past := now.Add(-time.Minute)
	require.NoError(t, app.db.Model(machine).Update("expiry", past).Error)

	require.NoError(t, app.recordOverlookedExpiries(now))
	require.NoError(t, app.recordOverlookedExpiries(now))
	assert.Equal(t, []v1.MachineEventType{registered, expired}, types(stored(t, app)))

	// One that the API has expired is known already.
	require.NoError(t, app.ExpireMachine(machine))
	require.NoError(t, app.recordOverlookedExpiries(now.Add(time.Minute)))
	assert.Equal(t, []v1.MachineEventType{registered, expired, byRequest}, types(stored(t, app)))
}

func TestMachineEventsOfRoutes(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	machine := join(t, app, "router", preAuthKey(t, app, "one", true, false))
	start := len(stored(t, app))

	advertise := func(prefixes ...string) {
		machine.HostInfo.RoutableIPs = nil
		for _, prefix := range prefixes {
			machine.HostInfo.RoutableIPs = append(machine.HostInfo.RoutableIPs, netip.MustParsePrefix(prefix))
		}

		require.NoError(t, app.processMachineRoutes(machine))
	}

	advertise("10.0.0.0/24")
	advertise("10.0.0.0/24")

	routes, err := app.GetMachineRoutes(machine)
	require.NoError(t, err)
	require.Len(t, routes, 1)

	id := uint64(routes[0].ID)
	require.NoError(t, app.EnableRoute(id))
	require.NoError(t, app.EnableRoute(id))
	require.NoError(t, app.DisableRoute(id))
	require.NoError(t, app.DisableRoute(id))
	advertise()
	advertise("10.0.0.0/24")
	require.NoError(t, app.DeleteRoute(id))

	events := stored(t, app)[start:]
	require.Equal(t, []v1.MachineEventType{
		v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_ADVERTISED,
		v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_ENABLED,
		v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_DISABLED,
		v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_WITHDRAWN,
		v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_ADVERTISED,
		v1.MachineEventType_MACHINE_EVENT_TYPE_ROUTE_DELETED,
	}, types(events))

	for i := range events {
		assert.Equal(t, "10.0.0.0/24", events[i].Route)
		assert.Equal(t, i == 1, events[i].RouteEnabled)
		assert.Equal(t, "one", events[i].UserName)
		assert.Equal(t, machine.ID, events[i].MachineID)
	}
}

// A problem with the log must never keep a machine out, and the subscribers
// have to learn that something is missing, also after a crash.
func TestMachineJoinsWithoutItsEvent(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)
	rename := func(from, to string) {
		require.NoError(t, app.db.Exec("ALTER TABLE "+from+" RENAME TO "+to).Error)
	}

	rename("machine_events", "away")
	assert.NotZero(t, join(t, app, "first", key).ID)
	assert.NotZero(t, join(t, app, "second", key).ID)
	app.recordMissingMachineEvents()
	assert.Zero(t, app.machineEvents.missing.Load(), "it is in the database")

	// Not even the gap can be stored.
	rename("machine_event_gaps", "gaps_away")
	assert.NotZero(t, join(t, app, "third", key).ID)
	assert.EqualValues(t, 1, app.machineEvents.missing.Load())
	rename("gaps_away", "machine_event_gaps")

	app.recordMissingMachineEvents()
	assert.EqualValues(t, 1, app.machineEvents.missing.Load())
	rename("away", "machine_events")

	// A crash forgets what is in memory, but not the gap.
	app.machineEvents = newMachineEventLog(app.cfg.MachineEvents)
	app.recordMissingMachineEvents()
	app.recordMissingMachineEvents()
	join(t, app, "fourth", key)

	events := stored(t, app)
	require.Equal(t, []v1.MachineEventType{missing, registered}, types(events))
	assert.EqualValues(t, 2, events[0].Missing)
}

func TestMachineEventsAreOff(t *testing.T) {
	app := eventsApp(t, false)
	user(t, app, "one")
	machine := join(t, app, "box", preAuthKey(t, app, "one", true, false))
	require.NoError(t, app.ExpireMachine(machine))
	require.NoError(t, app.DeleteMachine(machine))

	assert.False(t, app.db.Migrator().HasTable(&MachineEvent{}))

	err := app.watchMachineEvents(context.Background(), &v1.WatchMachineEventsRequest{}, nil)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestMachineEventsAreCleanedUp(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)

	for i := range 3 {
		join(t, app, fmt.Sprintf("box-%d", i), key)
	}

	before := stored(t, app)
	require.NoError(t, app.cleanUpMachineEvents(time.Now()))
	assert.Len(t, stored(t, app), 3)

	// A number is never used twice, even if nothing is left.
	require.NoError(t, app.cleanUpMachineEvents(time.Now().Add(2*time.Hour)))
	require.NoError(t, app.cleanUpMachineEvents(time.Now().Add(2*time.Hour)))

	assert.Empty(t, stored(t, app))

	position, err := app.machineEventPosition(context.Background())
	require.NoError(t, err)
	assert.Equal(t, before[2].ID, position.GetRemovedSequence())
	assert.Equal(t, before[2].ID, position.GetNewestSequence())

	join(t, app, "next", key)
	assert.Equal(t, before[2].ID+1, stored(t, app)[0].ID)
}

// eventsServer serves app with the login check of the remote API.
func eventsServer(t *testing.T, app *Headscale) (*grpc.ClientConn, context.Context) {
	t.Helper()

	server := grpc.NewServer(
		grpc.UnaryInterceptor(app.grpcAuthenticationInterceptor),
		grpc.StreamInterceptor(app.grpcStreamAuthenticationInterceptor),
	)
	v1.RegisterHeadscaleServiceServer(server, newHeadscaleV1APIServer(app))
	reflection.Register(server)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go server.Serve(listener) //nolint:errcheck // Ends with the test.

	conn, err := grpc.Dial(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)

	expiration := time.Now().Add(time.Hour)
	key, _, err := app.CreateAPIKey(&expiration)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)

	t.Cleanup(func() {
		app.machineEvents.close()
		stopGRPC(server)
		cancel()
		conn.Close()
	})

	return conn, metadata.AppendToOutgoingContext(ctx, "authorization", AuthPrefix+key)
}

func TestStreamsNeedAnAPIKey(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	join(t, app, "box", preAuthKey(t, app, "one", true, false))

	conn, valid := eventsServer(t, app)
	client := v1.NewHeadscaleServiceClient(conn)

	for name, header := range map[string][]string{
		"none": nil, "empty": {"authorization", ""}, "no prefix": {"authorization", "abcdefg.hijk"},
		"wrong": {"authorization", AuthPrefix + "abcdefg.hijk"}, "broken": {"authorization", AuthPrefix + "x"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ctx = metadata.AppendToOutgoingContext(ctx, header...)

		stream, err := client.WatchMachineEvents(ctx, &v1.WatchMachineEventsRequest{})
		require.NoError(t, err)

		answer, err := stream.Recv()
		assert.Nil(t, answer, name)
		assert.Contains(t, []codes.Code{codes.Unauthenticated, codes.Internal}, status.Code(err), name)

		_, err = client.ListUsers(ctx, &v1.ListUsersRequest{})
		assert.Contains(t, []codes.Code{codes.Unauthenticated, codes.Internal}, status.Code(err), name)

		info, err := grpc_reflection_v1alpha.NewServerReflectionClient(conn).ServerReflectionInfo(ctx)
		require.NoError(t, err)
		_, err = info.Recv()
		assert.Contains(t, []codes.Code{codes.Unauthenticated, codes.Internal}, status.Code(err), name)

		cancel()
	}

	stream, err := client.WatchMachineEvents(valid, &v1.WatchMachineEventsRequest{})
	require.NoError(t, err)
	answer, err := stream.Recv()
	require.NoError(t, err)
	assert.EqualValues(t, 1, answer.GetPosition().GetNewestSequence())
}

func TestWatchMachineEvents(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)

	backlog := make([]*MachineEvent, machineEventsPage+5)
	for i := range backlog {
		backlog[i] = &MachineEvent{MachineID: uint64(i + 1)}
	}

	require.NoError(t, app.appendMachineEvents(app.db, backlog))

	conn, ctx := eventsServer(t, app)
	client := v1.NewHeadscaleServiceClient(conn)

	watch := func(request *v1.WatchMachineEventsRequest) v1.HeadscaleService_WatchMachineEventsClient {
		stream, err := client.WatchMachineEvents(ctx, request)
		require.NoError(t, err)

		return stream
	}
	next := func(stream v1.HeadscaleService_WatchMachineEventsClient) *v1.WatchMachineEventsResponse {
		answer, err := stream.Recv()
		require.NoError(t, err)

		return answer
	}

	all, fresh := watch(&v1.WatchMachineEventsRequest{AfterSequence: 3}), watch(&v1.WatchMachineEventsRequest{FromNow: true})
	newest := uint64(machineEventsPage + 5)
	assert.Equal(t, newest, next(all).GetPosition().GetNewestSequence())
	assert.Equal(t, newest, next(fresh).GetPosition().GetNewestSequence())

	for i := uint64(4); i <= newest; i++ {
		require.Equal(t, i, next(all).GetEvent().GetSequence())
	}

	_, err := watch(&v1.WatchMachineEventsRequest{}).Recv()
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))

	started := time.Now()
	join(t, app, "box", key)

	for _, stream := range []v1.HeadscaleService_WatchMachineEventsClient{all, fresh} {
		event := next(stream).GetEvent()
		assert.Equal(t, registered, event.GetType())
		assert.Equal(t, "box", event.GetHostname())
	}

	assert.Less(t, time.Since(started), 5*time.Second)

	app.machineEvents.close()

	for _, stream := range []v1.HeadscaleService_WatchMachineEventsClient{all, fresh} {
		_, err := stream.Recv()
		assert.Equal(t, codes.Unavailable, status.Code(err))
	}

	position, err := app.machineEventPosition(ctx)
	require.NoError(t, err)

	for _, request := range []*v1.WatchMachineEventsRequest{
		{AfterSequence: position.GetNewestSequence() + 1}, {AfterSequence: 1, LogId: "another"},
	} {
		_, err = watch(request).Recv()
		assert.Equal(t, codes.OutOfRange, status.Code(err))
	}

	assert.Len(t, position.GetLogId(), 32)
	answer, err := watch(&v1.WatchMachineEventsRequest{AfterSequence: 1, LogId: position.GetLogId()}).Recv()
	require.NoError(t, err)
	assert.Equal(t, position.GetLogId(), answer.GetPosition().GetLogId())
}

// A subscriber that doesn't read must not hold up anything.
func TestDeadSubscriberBlocksNobody(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)

	ctx, cancel := context.WithCancel(context.Background())
	stuck := make(chan error, 1)

	go func() {
		stuck <- app.watchMachineEvents(ctx, &v1.WatchMachineEventsRequest{},
			func(*v1.WatchMachineEventsResponse) error {
				<-ctx.Done()

				return ctx.Err()
			})
	}()

	started := time.Now()
	for i := range 20 {
		join(t, app, fmt.Sprintf("box-%d", i), key)
	}

	assert.Less(t, time.Since(started), 10*time.Second)
	cancel()
	require.Error(t, <-stuck)
}

// The order of the sequence has to be the order of the commits. Otherwise a
// reader goes past an event that is committed a moment later.
func TestNoEventIsSkippedWhenManyJoinAtOnce(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)

	const workers, each = 8, 25

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	seen, last := make(map[uint64]bool), uint64(0)
	complete := make(chan struct{})

	go func() {
		_ = app.watchMachineEvents(ctx, &v1.WatchMachineEventsRequest{},
			func(answer *v1.WatchMachineEventsResponse) error {
				if event := answer.GetEvent(); event != nil {
					assert.Equal(t, last+1, event.GetSequence())
					seen[event.GetMachineId()], last = true, event.GetSequence()
				}

				if len(seen) == workers*each {
					close(complete)

					return context.Canceled
				}

				return nil
			})
	}()

	var wg sync.WaitGroup
	for worker := range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for i := range each {
				machine := &Machine{
					MachineKey: fmt.Sprintf("m-%d-%d", worker, i), Hostname: "box", UserID: key.UserID,
					GivenName: fmt.Sprintf("box-%d-%d", worker, i), AuthKeyID: uint(key.ID),
				}
				assert.NoError(t, app.saveMachine(machine, newMachineEvent(registered, machine)))
			}
		}()
	}

	wg.Wait()

	select {
	case <-complete:
	case <-ctx.Done():
		t.Fatal("events were skipped")
	}

	assert.Zero(t, app.machineEvents.missing.Load())
}

// After a while without the log, nobody knows what happened. The log has to say
// so.
func TestLogSaysThatItWasNotKept(t *testing.T) {
	app := eventsApp(t, true)
	before, err := app.machineEventPosition(context.Background())
	require.NoError(t, err)

	// A normal restart.
	require.NoError(t, app.initMachineEvents())
	assert.Empty(t, stored(t, app))

	require.NoError(t, app.db.Model(&MachineEventLog{}).Where("id = 1").
		Update("alive_at", time.Now().UTC().Add(-2*machineEventsSilence)).Error)
	require.NoError(t, app.initMachineEvents())
	require.NoError(t, app.initMachineEvents())

	events := stored(t, app)
	require.Equal(t, []v1.MachineEventType{missing}, types(events))
	assert.Zero(t, events[0].Missing)

	after, err := app.machineEventPosition(context.Background())
	require.NoError(t, err)
	assert.Equal(t, before.GetLogId(), after.GetLogId())
}

const (
	writerEnv  = "HEADSCALE_TEST_WRITER"
	perProcess = 100

	expiredMachines = 30
)

// During a rolling update, two servers write to the same log.
func TestTwoProcessesWriteOneLog(t *testing.T) {
	if name := os.Getenv(writerEnv); name != "" {
		writeMachines(t, name)

		return
	}

	if os.Getenv("HEADSCALE_TEST_POSTGRES") == "" {
		t.Skip("needs PostgreSQL")
	}

	app := eventsApp(t, true)
	user(t, app, "one")
	preAuthKey(t, app, "one", true, false)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	ready := make(chan struct{})

	var writers sync.WaitGroup
	for _, name := range []string{"a", "b"} {
		writers.Add(1)

		go func() {
			defer writers.Done()

			<-ready

			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$") //nolint:gosec // This test itself.
			command.Env = append(os.Environ(), writerEnv+"="+name)
			output, err := command.CombinedOutput()
			assert.NoError(t, err, string(output))
		}()
	}

	// These have expired. Each process finds all of them.
	past := time.Now().UTC().Add(-time.Minute)
	for i := range expiredMachines {
		machine := join(t, app, fmt.Sprintf("old-%d", i), &PreAuthKey{ID: 1, UserID: 1})
		require.NoError(t, app.db.Model(machine).Update("expiry", past).Error)
	}

	close(ready)

	// Read all the time, so that an event would be skipped if the numbers were
	// not in the order of the commits.
	go func() {
		for ctx.Err() == nil {
			app.machineEvents.notify()
			time.Sleep(time.Millisecond)
		}
	}()

	const all = 2*perProcess + 2*expiredMachines

	var last uint64

	ends := make(map[uint64]int)

	err := app.watchMachineEvents(ctx, &v1.WatchMachineEventsRequest{},
		func(answer *v1.WatchMachineEventsResponse) error {
			if event := answer.GetEvent(); event != nil {
				assert.Equal(t, last+1, event.GetSequence())

				if event.GetType() == expired {
					ends[event.GetMachineId()]++
				}

				if last = event.GetSequence(); last == all {
					return context.Canceled
				}
			}

			return nil
		})
	require.ErrorIs(t, err, context.Canceled)
	writers.Wait()
	assert.Len(t, stored(t, app), all)
	assert.Len(t, ends, expiredMachines)

	for _, times := range ends {
		assert.Equal(t, 1, times)
	}
}

func writeMachines(t *testing.T, name string) {
	t.Helper()

	app := &Headscale{
		cfg: &Config{MachineEvents: MachineEventsConfig{Enabled: true}}, dbType: Postgres,
		dbString: os.Getenv("HEADSCALE_TEST_POSTGRES"),
	}
	require.NoError(t, app.initDB())
	app.machineEvents = newMachineEventLog(app.cfg.MachineEvents)

	for i := range perProcess {
		if i%5 == 0 {
			require.NoError(t, app.recordOverlookedExpiries(time.Now()))
		}

		id := fmt.Sprintf("%s-%d", name, i)
		machine := &Machine{MachineKey: id, Hostname: id, GivenName: id, UserID: 1, AuthKeyID: 1}
		require.NoError(t, app.saveMachine(machine, newMachineEvent(registered, machine)))
	}
}

func TestRegisterWithAnotherKeyIsReported(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	first, second := preAuthKey(t, app, "one", true, false), preAuthKey(t, app, "one", true, false)

	machine := join(t, app, "box", first)
	machine.AuthKeyID = uint(second.ID)
	require.NoError(t, app.RefreshMachine(machine, tailcfg.RegisterRequest{}.Expiry, RegisterMethodAuthKey))

	events := stored(t, app)
	assert.Equal(t, second.ID, events[len(events)-1].AuthKeyID)
	assert.False(t, strings.Contains(events[0].Hostname, first.Key))
}
