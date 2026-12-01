package handshake

// JLS BEGIN: ShadowQUIC JLS server support.
//
// crypto/tls cannot authenticate a JLS ClientHello or produce a JLS
// ServerHello, so a server configured with JLS runs its handshake on uTLS
// (whose fork carries the JLS hooks) instead. The public API keeps using
// crypto/tls: the JLS-specific settings travel in JLSServerConfig, and the
// result is reported through ConnectionState.JLS.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"

	utls "github.com/refraction-networking/utls"
)

// ErrJLSAuthFailed is returned by the TLS stack when JLS authentication fails.
var ErrJLSAuthFailed = utls.ErrJLSAuthFailed

// JLSUser is a ShadowQUIC user. Username is rustls-jls's user_iv and Password
// its user_pwd.
type JLSUser struct {
	Username string
	Password string
}

// JLSServerConfig enables JLS authentication on a server handshake.
type JLSServerConfig struct {
	Users []JLSUser
	// ServerName, when set, must equal the SNI sent by the client.
	ServerName string
	// SessionTicketKey encrypts session tickets. A uTLS config is built per
	// connection, so the key must be shared explicitly for resumption (and
	// therefore 0-RTT) to work across connections.
	SessionTicketKey [32]byte
}

// JLSStatus reports the JLS authentication result of a connection.
type JLSStatus uint8

const (
	JLSDisabled JLSStatus = iota
	JLSUnauthenticated
	JLSAuthenticated
)

// JLSState is the JLS authentication state of a connection.
type JLSState struct {
	Status JLSStatus
	// User is the authenticated username, set when Status is JLSAuthenticated.
	User string
}

// jlsStater is implemented by TLS connections that can report JLS state.
type jlsStater interface {
	jlsState() JLSState
}

// utlsQUICServerConn adapts uTLS's QUICConn (server side) to tlsQUICConn.
type utlsQUICServerConn struct {
	conn *utls.QUICConn

	// pendingResume holds the session from the last QUICResumeSession event.
	// cryptoSetup decides whether to accept 0-RTT by writing EarlyData on the
	// converted crypto/tls copy; that decision is copied back before uTLS
	// resumes, which happens no earlier than the next call into this adapter.
	pendingResume *pendingResumeSession
}

type pendingResumeSession struct {
	utls *utls.SessionState
	std  *tls.SessionState
}

var (
	_ tlsQUICConn = (*utlsQUICServerConn)(nil)
	_ jlsStater   = (*utlsQUICServerConn)(nil)
)

func newUTLSQUICServer(tlsConf *tls.Config, jls *JLSServerConfig, localAddr, remoteAddr net.Addr) (*utlsQUICServerConn, error) {
	uConf, err := utlsServerConfigFromStd(tlsConf, jls)
	if err != nil {
		return nil, err
	}
	qc := utls.QUICServer(&utls.QUICConfig{
		TLSConfig:           uConf,
		EnableSessionEvents: true,
		ClientHelloInfoConn: &conn{localAddr: localAddr, remoteAddr: remoteAddr},
	})
	return &utlsQUICServerConn{conn: qc}, nil
}

// utlsServerConfigFromStd converts a crypto/tls server config into the uTLS
// equivalent. Fields that cannot be carried across are a hard error rather
// than a silent omission.
func utlsServerConfigFromStd(c *tls.Config, jls *JLSServerConfig) (*utls.Config, error) {
	if c == nil {
		return nil, errors.New("quic: JLS server requires a tls.Config")
	}
	if c.GetConfigForClient != nil || c.GetCertificate != nil || c.VerifyConnection != nil ||
		c.ClientAuth != tls.NoClientCert || c.VerifyPeerCertificate != nil {
		return nil, errors.New("quic: JLS server supports only static certificates without client authentication")
	}
	if len(c.Certificates) == 0 {
		return nil, errors.New("quic: JLS server requires a certificate")
	}
	// An empty user list is allowed: every client then fails authentication
	// and is handled as camouflage traffic.

	certs := make([]utls.Certificate, len(c.Certificates))
	for i, cert := range c.Certificates {
		certs[i] = utls.Certificate{
			Certificate:                 cert.Certificate,
			PrivateKey:                  cert.PrivateKey,
			OCSPStaple:                  cert.OCSPStaple,
			SignedCertificateTimestamps: cert.SignedCertificateTimestamps,
			Leaf:                        cert.Leaf,
		}
	}
	users := make([]utls.JLSUser, len(jls.Users))
	for i, u := range jls.Users {
		users[i] = utls.JLSUser{Username: u.Username, Password: u.Password}
	}
	uConf := &utls.Config{
		Rand:                   c.Rand,
		Time:                   c.Time,
		Certificates:           certs,
		NextProtos:             c.NextProtos,
		KeyLogWriter:           c.KeyLogWriter,
		SessionTicketsDisabled: c.SessionTicketsDisabled,
		// TLS 1.3 only, which QUIC and JLS both require.
		MinVersion: utls.VersionTLS13,
		MaxVersion: utls.VersionTLS13,
		JLSConfig: &utls.JLSConfig{
			Enable:     true,
			Users:      users,
			ServerName: jls.ServerName,
		},
	}
	if !c.SessionTicketsDisabled {
		uConf.SetSessionTicketKeys([][32]byte{jls.SessionTicketKey})
	}
	return uConf, nil
}

func (c *utlsQUICServerConn) Start(ctx context.Context) error { return c.conn.Start(ctx) }
func (c *utlsQUICServerConn) Close() error                    { return c.conn.Close() }

func (c *utlsQUICServerConn) commitResumeDecision() {
	if p := c.pendingResume; p != nil {
		p.utls.EarlyData = p.std.EarlyData
		c.pendingResume = nil
	}
}

func (c *utlsQUICServerConn) HandleData(level tls.QUICEncryptionLevel, data []byte) error {
	c.commitResumeDecision()
	return c.conn.HandleData(utlsEncryptionLevel(level), data)
}

func (c *utlsQUICServerConn) SetTransportParameters(params []byte) {
	c.conn.SetTransportParameters(params)
}

func (c *utlsQUICServerConn) NextEvent() tls.QUICEvent {
	c.commitResumeDecision()
	ev := c.conn.NextEvent()
	switch ev.Kind {
	case utls.QUICResumeSession:
		// Only the exported fields cryptoSetup reads on the server are carried.
		std := &tls.SessionState{Extra: ev.SessionState.Extra, EarlyData: ev.SessionState.EarlyData}
		c.pendingResume = &pendingResumeSession{utls: ev.SessionState, std: std}
		return tls.QUICEvent{Kind: tls.QUICResumeSession, SessionState: std}
	case utls.QUICErrorEvent:
		return newQUICErrorEvent(ev.Err)
	}
	return convertUTLSEvent(ev)
}

func (c *utlsQUICServerConn) SendSessionTicket(opts tls.QUICSessionTicketOptions) error {
	return c.conn.SendSessionTicket(utls.QUICSessionTicketOptions{EarlyData: opts.EarlyData, Extra: opts.Extra})
}

func (c *utlsQUICServerConn) StoreSession(*tls.SessionState) error {
	return errors.New("quic: StoreSession is client-only")
}

func (c *utlsQUICServerConn) ConnectionState() tls.ConnectionState {
	return convertUTLSConnectionState(c.conn.ConnectionState())
}

func (c *utlsQUICServerConn) jlsState() JLSState {
	s := c.conn.ConnectionState().JLS
	return JLSState{Status: JLSStatus(s.Status), User: s.User}
}

// convertUTLSEvent translates the event kinds that carry no uTLS-specific
// payload.
func convertUTLSEvent(ev utls.QUICEvent) tls.QUICEvent {
	out := tls.QUICEvent{
		Level: stdEncryptionLevel(ev.Level),
		Data:  ev.Data,
		Suite: ev.Suite,
	}
	switch ev.Kind {
	case utls.QUICNoEvent:
		out.Kind = tls.QUICNoEvent
	case utls.QUICSetReadSecret:
		out.Kind = tls.QUICSetReadSecret
	case utls.QUICSetWriteSecret:
		out.Kind = tls.QUICSetWriteSecret
	case utls.QUICWriteData:
		out.Kind = tls.QUICWriteData
	case utls.QUICTransportParameters:
		out.Kind = tls.QUICTransportParameters
	case utls.QUICTransportParametersRequired:
		out.Kind = tls.QUICTransportParametersRequired
	case utls.QUICRejectedEarlyData:
		out.Kind = tls.QUICRejectedEarlyData
	case utls.QUICHandshakeDone:
		out.Kind = tls.QUICHandshakeDone
	default:
		panic(fmt.Sprintf("handshake BUG: unexpected uTLS QUIC event kind %d", ev.Kind))
	}
	return out
}

func convertUTLSConnectionState(s utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:                     s.Version,
		HandshakeComplete:           s.HandshakeComplete,
		DidResume:                   s.DidResume,
		CipherSuite:                 s.CipherSuite,
		NegotiatedProtocol:          s.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  true,
		ServerName:                  s.ServerName,
		PeerCertificates:            s.PeerCertificates,
		VerifiedChains:              s.VerifiedChains,
		SignedCertificateTimestamps: s.SignedCertificateTimestamps,
		OCSPResponse:                s.OCSPResponse,
	}
}

// JLS END

// JLS BEGIN: a TLS connection whose configuration could not be built. The
// error surfaces when the handshake starts, closing the connection.
type failedTLSConn struct{ err error }

var _ tlsQUICConn = failedTLSConn{}

func (c failedTLSConn) Start(context.Context) error                      { return c.err }
func (c failedTLSConn) NextEvent() tls.QUICEvent                         { return tls.QUICEvent{Kind: tls.QUICNoEvent} }
func (c failedTLSConn) HandleData(tls.QUICEncryptionLevel, []byte) error { return c.err }
func (c failedTLSConn) SetTransportParameters([]byte)                    {}
func (c failedTLSConn) SendSessionTicket(tls.QUICSessionTicketOptions) error {
	return c.err
}
func (c failedTLSConn) StoreSession(*tls.SessionState) error { return c.err }
func (c failedTLSConn) ConnectionState() tls.ConnectionState { return tls.ConnectionState{} }
func (c failedTLSConn) Close() error                         { return nil }

// JLS END
