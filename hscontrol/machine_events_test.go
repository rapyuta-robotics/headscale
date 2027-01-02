package hscontrol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/puzpuzpuz/xsync/v2"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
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
	"google.golang.org/protobuf/types/known/timestamppb"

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
)

// eventsApp returns a server with the list of events. It uses the Postgres in
// HEADSCALE_TEST_POSTGRES, if there is one: "host=... dbname=... user=...".
// The database has to be empty and is emptied again.
func eventsApp(t *testing.T, enabled bool) *Headscale {
	t.Helper()

	config := &Config{
		IPPrefixes:                     []netip.Prefix{netip.MustParsePrefix("10.27.0.0/16")},
		EphemeralNodeInactivityTimeout: time.Minute,
		MachineEvents:                  MachineEventsConfig{Enabled: enabled},
	}
	app := &Headscale{cfg: config, dbType: Sqlite, dbString: t.TempDir() + "/test.db"}

	if postgres := os.Getenv("HEADSCALE_TEST_POSTGRES"); postgres != "" {
		app.dbType, app.dbString = Postgres, postgres
	}

	require.NoError(t, app.initDB())

	if enabled {
		app.machineEvents = newMachineEventList()
	}

	t.Cleanup(func() {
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

	machine, err := app.registerMachine(Machine{
		MachineKey: "mkey-" + name, NodeKey: "nkey-" + name, Hostname: name, GivenName: name,
		UserID: key.UserID, RegisterMethod: RegisterMethodAuthKey, AuthKeyID: uint(key.ID),
	}, withKey(key))
	require.NoError(t, err)

	stored, err := app.GetMachineByID(machine.ID)
	require.NoError(t, err)

	return stored
}

func withKey(key *PreAuthKey) authorizedBy {
	return authorizedBy{method: RegisterMethodAuthKey, user: key.User.Name, key: key}
}

// waiting returns the events that nobody got yet.
func waiting(app *Headscale) []*v1.MachineEvent {
	app.machineEvents.mu.Lock()
	defer app.machineEvents.mu.Unlock()

	return slices.Clone(app.machineEvents.waiting)
}

func types(events []*v1.MachineEvent) []v1.MachineEventType {
	found := make([]v1.MachineEventType, len(events))
	for i, event := range events {
		found[i] = event.GetType()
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

	// GORM puts the first key back when it saves the machine.
	machine.AuthKeyID = uint(second.ID)
	require.NoError(t, app.refreshMachine(machine, time.Time{}, withKey(second)))
	require.NoError(t, app.RefreshMachine(machine, time.Time{}, RegisterMethodOIDC))
	require.NoError(t, app.SetMachineUser(machine, "two"))
	require.NoError(t, app.ExpireMachine(machine))
	require.NoError(t, app.DeleteMachine(machine))
	// It is already gone: nothing happens, so there is no event.
	require.NoError(t, app.DeleteMachine(machine))

	events := waiting(app)
	require.Equal(t, []v1.MachineEventType{
		registered, registered, reauthorized, reauthorized, moved, byRequest, deleted,
	}, types(events))

	box := events[1]
	assert.Equal(t, machine.ID, box.GetMachineId())
	assert.Equal(t, "box", box.GetHostname())
	assert.Equal(t, "one", box.GetUser())
	assert.Len(t, box.GetIpAddresses(), 1)
	assert.NotNil(t, box.GetMachineCreatedAt())
	assert.Nil(t, box.GetExpiry())
	assert.Equal(t, first.ID, box.GetAuthKey().GetId())
	assert.True(t, box.GetAuthKey().GetReusable())
	assert.NotNil(t, box.GetAuthKey().GetCreatedAt())

	assert.Equal(t, second.ID, events[2].GetAuthKey().GetId(), "the key that was used now")
	assert.False(t, events[2].GetAuthKey().GetReusable())
	assert.Nil(t, events[3].GetAuthKey(), "no key was used")
	assert.Equal(t, RegisterMethodOIDC, events[3].RegisterMethod)
	assert.Equal(t, "one", events[4].PreviousUser)
	assert.Equal(t, "two", events[4].User)
	assert.NotNil(t, events[5].Expiry)
	assert.True(t, events[6].Expired)

	for i := range events {
		raw, err := protojson.Marshal(events[i])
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

	events := waiting(app)
	require.Equal(t, []v1.MachineEventType{registered, registered, removed, loggedOut, removed}, types(events))
	assert.Equal(t, gone.ID, events[2].MachineId)
	assert.False(t, events[2].Expired)
	assert.True(t, events[2].GetAuthKey().GetEphemeral())
	assert.True(t, events[4].Expired)
}

// Only the passing of the time is an expiry, and only if this server was there.
func TestMachineEventsOfAnExpiry(t *testing.T) {
	app := eventsApp(t, true)
	app.lastStateChange = xsync.NewMapOf[time.Time]()
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)

	soon := time.Now().UTC().Add(time.Second).Truncate(time.Microsecond)
	later := soon.Add(time.Hour)
	set := func(name string, expiry time.Time) *Machine {
		machine := join(t, app, name, key)
		require.NoError(t, app.db.Model(machine).Update("expiry", expiry).Error)

		return machine
	}

	set("before", soon.Add(-time.Minute))
	set("a", soon)
	set("b", soon)

	gone, asked, again := set("gone", later), set("asked", later), set("again", soon)

	app.expireExpiredMachinesWorker()
	require.NoError(t, app.expireMachine(gone, loggedOut, clientAddress{}))
	require.NoError(t, app.ExpireMachine(asked))
	require.NoError(t, app.refreshMachine(again, later, withKey(key)))

	start := len(waiting(app))

	time.Sleep(time.Until(soon) + 10*time.Millisecond)

	for range 3 {
		app.expireExpiredMachinesWorker()
	}

	events := waiting(app)[start:]
	require.Equal(t, []v1.MachineEventType{expired, expired}, types(events))
	assert.ElementsMatch(t, []string{"a", "b"}, []string{events[0].GetHostname(), events[1].GetHostname()})
	assert.Equal(t, "one", events[0].GetUser())
	assert.True(t, soon.Equal(events[0].GetTime().AsTime()))

	// It logs in again, and that ends, too.
	back, err := app.GetMachine("one", "a")
	require.NoError(t, err)

	soon = time.Now().UTC().Add(time.Second).Truncate(time.Microsecond)
	require.NoError(t, app.refreshMachine(back, soon, withKey(key)))
	app.expireExpiredMachinesWorker()
	time.Sleep(time.Until(soon) + 10*time.Millisecond)
	app.expireExpiredMachinesWorker()
	app.expireExpiredMachinesWorker()
	assert.Equal(t, []v1.MachineEventType{expired, expired, reauthorized, expired}, types(waiting(app)[start:]))

	// After a start, nothing old is reported.
	app.machineEvents = newMachineEventList()
	app.expireExpiredMachinesWorker()
	app.expireExpiredMachinesWorker()
	assert.Empty(t, waiting(app))
}

func TestMachineEventsOfRoutes(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	machine := join(t, app, "router", preAuthKey(t, app, "one", true, false))
	start := len(waiting(app))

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

	events := waiting(app)[start:]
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
		assert.Equal(t, "one", events[i].User)
		assert.Equal(t, machine.ID, events[i].MachineId)
	}
}

func TestMachineEventsAreOff(t *testing.T) {
	app := eventsApp(t, false)
	user(t, app, "one")
	machine := join(t, app, "box", preAuthKey(t, app, "one", true, false))
	require.NoError(t, app.ExpireMachine(machine))
	require.NoError(t, app.DeleteMachine(machine))

	err := newHeadscaleV1APIServer(app).WatchMachineEvents(nil, nil)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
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
	assert.NotEmpty(t, answer.GetStatus().GetProcessId())
}

// follower is a client with a real connection.
type follower struct {
	t      *testing.T
	stream v1.HeadscaleService_WatchMachineEventsClient
	cancel context.CancelFunc
}

func follow(t *testing.T, conn *grpc.ClientConn, ctx context.Context) *follower { //nolint:revive // t first.
	t.Helper()

	ctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)

	stream, err := v1.NewHeadscaleServiceClient(conn).WatchMachineEvents(ctx, &v1.WatchMachineEventsRequest{})
	require.NoError(t, err)

	return &follower{t, stream, cancel}
}

func (f *follower) next() *v1.WatchMachineEventsResponse {
	f.t.Helper()

	answer, err := f.stream.Recv()
	require.NoError(f.t, err)

	return answer
}

// place waits until the client gets the events.
func (f *follower) place() *v1.MachineEventStatus {
	f.t.Helper()

	for {
		if now := f.next().GetStatus(); now.GetActive() {
			return now
		}
	}
}

func TestWatchMachineEvents(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)
	conn, ctx := eventsServer(t, app)

	// Nobody is connected.
	join(t, app, "a", key)
	join(t, app, "b", key)

	first := follow(t, conn, ctx)
	began := first.place()
	assert.Len(t, began.GetProcessId(), 32)
	assert.Zero(t, began.GetSent())
	assert.NotNil(t, began.GetOldest())
	assert.Equal(t, "a", first.next().GetEvent().GetHostname())
	assert.EqualValues(t, 2, first.next().GetEvent().GetSequence())

	started := time.Now()
	join(t, app, "c", key)
	assert.Equal(t, "c", first.next().GetEvent().GetHostname())
	assert.Less(t, time.Since(started), 5*time.Second)

	// Another one waits until the first is gone. Nothing comes twice.
	second := follow(t, conn, ctx)
	assert.False(t, second.next().GetStatus().GetActive())
	join(t, app, "d", key)
	assert.Equal(t, "d", first.next().GetEvent().GetHostname())
	first.cancel()

	after := second.place()
	assert.Equal(t, began.GetProcessId(), after.GetProcessId())
	assert.Greater(t, after.GetNumber(), began.GetNumber())
	assert.EqualValues(t, 4, after.GetSent())
	assert.Nil(t, after.GetOldest())
	join(t, app, "e", key)
	assert.EqualValues(t, 5, second.next().GetEvent().GetSequence())

	// A stop sends the rest.
	for i := range 50 {
		join(t, app, fmt.Sprintf("rest-%d", i), key)
	}

	app.machineEvents.close()

	for i := range 50 {
		assert.Equal(t, fmt.Sprintf("rest-%d", i), second.next().GetEvent().GetHostname())
	}

	_, err := second.stream.Recv()
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestStopWithoutAClient(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")
	join(t, app, "a", preAuthKey(t, app, "one", true, false))

	started := time.Now()

	app.machineEvents.close()
	app.machineEvents.logUnsent()
	assert.Less(t, time.Since(started), time.Second)
	assert.Len(t, waiting(app), 1)
}

// What the connection did not take stays at its place.
func TestBrokenConnectionKeepsTheEvent(t *testing.T) {
	l := newMachineEventList()
	event := func(name string) { l.add(func() *v1.MachineEvent { return &v1.MachineEvent{Hostname: name} }) }
	event("a")
	event("b")
	event("c")

	broken := errors.New("broken")

	var got []string

	collect := func(limit int) func(*v1.WatchMachineEventsResponse) error {
		return func(answer *v1.WatchMachineEventsResponse) error {
			if answer.GetEvent() != nil {
				if len(got) == limit {
					return broken
				}

				got = append(got, answer.GetEvent().GetHostname())
			}

			return nil
		}
	}

	require.ErrorIs(t, l.watch(context.Background(), collect(1)), broken)
	assert.EqualValues(t, 1, l.status(false).GetStatus().GetSent())

	l.close()
	// The place is free, but a closed list may end the stream before that.
	for len(got) < 3 {
		_ = l.watch(context.Background(), collect(9))
	}

	assert.Equal(t, []string{"a", "b", "c"}, got)
	assert.Empty(t, l.reader)
}

func TestFullListDropsTheOldest(t *testing.T) {
	l := newMachineEventList()
	for range machineEventsLimit + 3 {
		l.add(func() *v1.MachineEvent { return new(v1.MachineEvent) })
	}

	assert.Len(t, l.waiting, machineEventsLimit)
	assert.EqualValues(t, 4, l.waiting[0].GetSequence(), "the numbers of the lost ones are left out")
	assert.EqualValues(t, 3, l.status(false).GetStatus().GetDropped())
}

func TestPanicInADescriptionCostsOnlyTheEvent(t *testing.T) {
	app := eventsApp(t, true)
	user(t, app, "one")

	machine := &Machine{MachineKey: "a", Hostname: "a", GivenName: "a", UserID: 1}
	require.NoError(t, app.saveMachine(machine, func() *v1.MachineEvent { panic("no") }))
	assert.NotZero(t, machine.ID)
	assert.Empty(t, waiting(app))

	now := app.machineEvents.status(false).GetStatus()
	assert.EqualValues(t, 1, now.GetDropped())

	app.machineEvents.add(func() *v1.MachineEvent { return new(v1.MachineEvent) })
	assert.EqualValues(t, 2, waiting(app)[0].GetSequence())
}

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
			assert.NoError(t, app.saveMachine(machine, func() *v1.MachineEvent {
				return newAuthorizedEvent(registered, machine, withKey(key))
			}))
			times[i] = time.Since(begin)
		}()
	}

	close(start)
	group.Wait()
	slices.Sort(times)

	return times
}

// A client that takes nothing holds nobody up, and no event is lost or comes twice.
func TestManyMachinesAtOnce(t *testing.T) {
	const machines = 200

	app := eventsApp(t, true)
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)

	stuck, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)

	join(t, app, "first", key)

	go func() {
		ended <- app.machineEvents.watch(stuck, func(answer *v1.WatchMachineEventsResponse) error {
			if answer.GetEvent() == nil {
				return nil
			}

			<-stuck.Done()

			return stuck.Err()
		})
	}()

	require.Eventually(t, func() bool { return len(waiting(app)) == 0 }, time.Minute, time.Millisecond)
	assert.Less(t, enterAll(t, app, "box", machines, key)[machines-1], 5*time.Second)
	cancel()
	require.Error(t, <-ended)

	conn, ctx := eventsServer(t, app)
	client := follow(t, conn, ctx)
	client.place()

	seen := make(map[uint64]bool)
	for i := range machines + 1 {
		event := client.next().GetEvent()
		assert.EqualValues(t, i+1, event.GetSequence())
		seen[event.GetMachineId()] = true
	}

	assert.Len(t, seen, machines+1)
}

// anEvent is as large as a real one.
func anEvent() *v1.MachineEvent {
	now := time.Now()

	return newAuthorizedEvent(registered, &Machine{
		ID: 1, MachineKey: "a", Hostname: "robot-0123456789", GivenName: "robot-0123456789-abcdefgh", CreatedAt: now,
		IPAddresses: MachineAddresses{netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")},
		Expiry:      &now,
	}, authorizedBy{
		method: RegisterMethodAuthKey, user: "network-0123456789abcdef0123456789abcdef",
		key:    &PreAuthKey{ID: 1, CreatedAt: &now},
		client: clientAddress{netip.MustParseAddr("192.0.2.1"), v1.MachineEventAddressSource_MACHINE_EVENT_ADDRESS_SOURCE_PROXY},
	})
}

// The list gets full while an event is on its way, and then that one comes back.
func TestEventComesBackToAFullList(t *testing.T) {
	l := newMachineEventList()
	l.add(anEvent)

	event := l.take()

	for range machineEventsLimit + 5 {
		l.add(anEvent)
	}

	l.taken(event, false)
	assert.Len(t, l.waiting, machineEventsLimit)
	assert.EqualValues(t, 1, l.waiting[0].GetSequence())

	now := l.status(false).GetStatus()
	assert.EqualValues(t, 6, now.GetDropped())
	assert.EqualValues(t, machineEventsLimit, l.sequence-now.GetDropped(), "nothing is lost without a count")
}

// A client that is connected, but doesn't read, loses its place at its deadline or
// when it gives up. The list stays within its limit all the time.
func TestClientThatDoesNotRead(t *testing.T) {
	app := eventsApp(t, true)
	conn, ctx := eventsServer(t, app)
	l := app.machineEvents

	for range machineEventsLimit {
		l.add(anEvent)
	}

	for round := range 4 {
		limited, cancel := context.WithTimeout(ctx, time.Second)
		_, err := v1.NewHeadscaleServiceClient(conn).WatchMachineEvents(limited, &v1.WatchMachineEventsRequest{})
		require.NoError(t, err)
		require.Eventually(t, func() bool { return len(l.reader) == 1 }, time.Second, time.Millisecond)

		for range 2000 {
			l.add(anEvent)
		}

		if round%2 == 1 {
			cancel()
		}

		require.Eventually(t, func() bool { return len(l.reader)+len(l.clients) == 0 }, 5*time.Second, time.Millisecond)
		cancel()
		assert.LessOrEqual(t, len(waiting(app)), machineEventsLimit)
	}

	// The next one gets all the rest, in order and with nothing twice.
	client := follow(t, conn, ctx)
	last := client.place().GetSent()
	assert.Less(t, last, uint64(machineEventsLimit), "a client that doesn't read takes only what fits into the connection")

	for last < l.sequence {
		next := client.next().GetEvent().GetSequence()
		assert.Greater(t, next, last)
		last = next
	}

	assert.Empty(t, waiting(app))
}

func TestClientsAreLimited(t *testing.T) {
	app := eventsApp(t, true)
	conn, ctx := eventsServer(t, app)

	first := follow(t, conn, ctx)
	first.place()

	second := follow(t, conn, ctx)
	second.next()

	third := follow(t, conn, ctx)
	_, err := third.stream.Recv()
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))

	first.cancel()
	second.place()

	// One without a deadline, like an older client, takes nothing away.
	for _, much := range []time.Duration{0, 2 * machineEventsMaxStream} {
		long, cancel := context.WithoutCancel(ctx), func() {}
		if much > 0 {
			long, cancel = context.WithTimeout(long, much)
		}

		_, err = follow(t, conn, long).stream.Recv()
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		cancel()
	}
}

// Although there is always another event, the signs of life come, and it ends.
func TestSteadyLoad(t *testing.T) {
	l := newMachineEventList()

	ctx, cancel := context.WithTimeout(context.Background(), machineEventsInterval+5*time.Second)
	defer cancel()

	statuses := 0
	err := l.watch(ctx, func(answer *v1.WatchMachineEventsResponse) error {
		if answer.GetStatus() != nil {
			statuses++
		}

		l.add(func() *v1.MachineEvent { return new(v1.MachineEvent) })

		return nil
	})
	assert.Equal(t, codes.Unavailable, status.Code(err), "before the deadline")
	assert.Equal(t, 3, statuses)
	assert.Empty(t, l.reader)
}

// A change that is under way when the server stops is made as always. Its event is
// counted as lost, and nobody was told that there is nothing more.
func TestStopDuringAChange(t *testing.T) {
	app := eventsApp(t, true)
	conn, ctx := eventsServer(t, app)
	client := follow(t, conn, ctx)
	client.place()
	user(t, app, "one")
	key := preAuthKey(t, app, "one", true, false)

	begun, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)

	go func() {
		done <- app.recordMachineEvents(func() error {
			close(begun)
			<-release

			return nil
		}, anEvent)
	}()

	<-begun
	app.machineEvents.close()

	_, err := client.stream.Recv()
	assert.Equal(t, codes.Unavailable, status.Code(err), "no clean end")

	close(release)
	require.NoError(t, <-done)

	// Also one that begins after that.
	join(t, app, "late", key)
	assert.Len(t, waiting(app), 2, "both are counted at the end")
}

// stuckLog is a log that takes nothing until it is released.
type stuckLog struct{ writing, release chan struct{} }

func (s *stuckLog) Write(p []byte) (int, error) {
	s.writing <- struct{}{}
	<-s.release

	return len(p), nil
}

// A change never waits for the log.
func TestStuckLog(t *testing.T) {
	stuck := &stuckLog{make(chan struct{}, 9), make(chan struct{})}
	before := log.Logger
	log.Logger = zerolog.New(stuck)

	l, done := newMachineEventList(), make(chan struct{})

	go func() {
		l.add(func() *v1.MachineEvent { panic("made up") })
		l.add(anEvent)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("an event waits for the log of a panic")
	}

	<-stuck.writing

	ended := make(chan struct{})

	go func() {
		l.logUnsent()
		close(ended)
	}()

	<-stuck.writing

	free := l.mu.TryLock()
	assert.True(t, free, "the list is locked while the log is written")

	if free {
		l.mu.Unlock()
	}

	close(stuck.release)
	<-ended
	<-done
	time.Sleep(50 * time.Millisecond)

	log.Logger = before

	assert.EqualValues(t, 1, l.dropped)
}

func TestOldestEvent(t *testing.T) {
	l, now := newMachineEventList(), time.Now()
	add := func(ago time.Duration) {
		l.add(func() *v1.MachineEvent { return &v1.MachineEvent{Time: timestamppb.New(now.Add(-ago))} })
	}
	oldest := func() time.Duration {
		return now.Sub(l.status(false).GetStatus().GetOldest().AsTime()).Round(time.Millisecond)
	}

	add(time.Second)

	// It is on its way and nothing else waits.
	l.take()
	assert.Equal(t, time.Second, oldest())

	// An expiry is older than what was there before.
	add(0)
	add(time.Minute)
	assert.Equal(t, time.Minute, oldest())

	// It stays the limit until nothing is left: that is never too late.
	l.taken(nil, true)
	l.take()
	l.taken(nil, true)
	assert.Equal(t, time.Minute, oldest())

	l.take()
	assert.Equal(t, time.Minute, oldest())
	l.taken(nil, true)
	assert.Nil(t, l.status(false).GetStatus().GetOldest())
}

// What happened before the time of a status is in the numbers of that status.
func TestStatusHasItsOwnTime(t *testing.T) {
	l := newMachineEventList()

	l.mu.Lock()

	got := make(chan time.Time)

	go func() { got <- l.status(false).GetStatus().GetTime().AsTime() }()

	time.Sleep(50 * time.Millisecond)

	free := time.Now()

	l.mu.Unlock()
	assert.False(t, (<-got).Before(free), "taken before it had the numbers")
}

func TestLongName(t *testing.T) {
	event := newMachineEvent(registered, &Machine{Hostname: strings.Repeat("ä", 1<<20)})
	assert.Equal(t, strings.Repeat("ä", 127), event.GetHostname(), "still valid")
}
