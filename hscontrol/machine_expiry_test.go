package hscontrol

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/puzpuzpuz/xsync/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"tailscale.com/tailcfg"
)

func (m *noiseMachine) ask(t *testing.T, conn *http2.ClientConn, authKey string) tailcfg.RegisterResponse {
	t.Helper()

	request := tailcfg.RegisterRequest{NodeKey: m.node.Public(), Hostinfo: &tailcfg.Hostinfo{Hostname: m.name}}
	request.Auth.AuthKey = authKey
	body, err := json.Marshal(request)
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodPost, "http://headscale/machine/register", bytes.NewReader(body))
	require.NoError(t, err)
	response, err := conn.RoundTrip(req)
	require.NoError(t, err)

	defer response.Body.Close()

	var answer tailcfg.RegisterResponse
	require.NoError(t, json.NewDecoder(response.Body).Decode(&answer))

	return answer
}

// The worker that notices an expiry leaves its time alone. The machine is out
// all the same, and can log in again.
func TestExpiredMachineKeepsItsExpiry(t *testing.T) {
	n := newNoiseNet(t)
	owner := user(t, n.app, "lab")
	key := preAuthKey(t, n.app, "lab", true, false)
	m := newNoiseMachine("one")
	conn := n.connect(t, m, "192.0.2.1")

	require.True(t, m.ask(t, conn, key.Key).MachineAuthorized)

	expiry := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	machine, err := n.app.GetMachine("lab", "one")
	require.NoError(t, err)
	require.NoError(t, n.app.db.Model(machine).Update("expiry", expiry).Error)
	// The worker looks only at what has expired since the last change.
	n.app.lastStateChange = xsync.NewMapOf[time.Time]()
	n.app.lastStateChange.Store(owner.Name, expiry.Add(-time.Minute))

	for range 2 {
		n.app.expireExpiredMachinesWorker()

		machine, err = n.app.GetMachine("lab", "one")
		require.NoError(t, err)
		assert.True(t, machine.isExpired())
		assert.True(t, machine.Expiry.Equal(expiry), "%s is not %s", machine.Expiry, expiry)
		assert.True(t, n.app.getLastStateChange(*owner).After(expiry), "the others are told")

		node, err := n.app.toNode(*machine, "", nil)
		require.NoError(t, err)
		assert.False(t, node.MachineAuthorized)
		assert.True(t, node.KeyExpiry.Equal(expiry))
		assert.True(t, machine.toProto().GetExpiry().AsTime().Equal(expiry))
	}

	// Without a key it is not let in, but sent to the login page.
	answer := m.ask(t, conn, "")
	assert.False(t, answer.MachineAuthorized)
	assert.NotEmpty(t, answer.AuthURL)

	assert.True(t, m.ask(t, conn, key.Key).MachineAuthorized)
	again, err := n.app.GetMachine("lab", "one")
	require.NoError(t, err)
	assert.False(t, again.isExpired())
	assert.Equal(t, machine.ID, again.ID)

	// On request, it is over now.
	require.NoError(t, n.app.ExpireMachine(again))
	assert.WithinDuration(t, time.Now(), *again.Expiry, time.Minute/2)
	assert.True(t, again.isExpired())
}
