package handshake

import (
	"context"
	"crypto/tls"
	"testing"

	"github.com/apernet/quic-go/internal/testdata"

	"github.com/stretchr/testify/require"
)

// runTLSQUICHandshake pumps handshake data between the two sides until both
// are idle or one fails.
func runTLSQUICHandshake(t *testing.T, client, server tlsQUICConn) error {
	t.Helper()
	require.NoError(t, client.Start(context.Background()))
	require.NoError(t, server.Start(context.Background()))
	sides := []tlsQUICConn{client, server}
	for cur, idle := 0, 0; idle < 2; {
		ev := sides[cur].NextEvent()
		if ev.Kind == tls.QUICNoEvent {
			idle++
			cur = 1 - cur
			continue
		}
		idle = 0
		if ev.Kind == tls.QUICWriteData {
			if err := sides[1-cur].HandleData(ev.Level, ev.Data); err != nil {
				return err
			}
		}
	}
	return nil
}

// The Chrome-parroting uTLS client and the uTLS JLS server authenticate each
// other.
func TestJLSChromeParrotClientAndServer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
		authed   bool
	}{
		{"right password", "password", true},
		{"wrong password", "wrong", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := newUTLSQUICClient(
				&tls.Config{ServerName: "localhost", NextProtos: []string{"h3"}, RootCAs: testdata.GetRootCA()},
				&JLSUser{Username: "user", Password: tc.password},
			)
			require.NoError(t, err)
			client.SetTransportParameters(nil)
			serverTLS := testdata.GetTLSConfig()
			serverTLS.NextProtos = []string{"h3"}
			server, err := newUTLSQUICServer(serverTLS, &JLSServerConfig{
				Users: []JLSUser{{Username: "user", Password: "password"}},
			}, nil, nil)
			require.NoError(t, err)
			server.SetTransportParameters(nil)

			err = runTLSQUICHandshake(t, client, server)
			if tc.authed {
				require.NoError(t, err)
				require.Equal(t, JLSState{Status: JLSAuthenticated, User: "user"}, server.jlsState())
				require.Equal(t, JLSAuthenticated, client.jlsState().Status)
			} else {
				// The server refuses; over QUIC the client is then forwarded to
				// the camouflage upstream.
				require.ErrorIs(t, err, ErrJLSAuthFailed)
				require.NotEqual(t, JLSAuthenticated, server.jlsState().Status)
			}
		})
	}
}
