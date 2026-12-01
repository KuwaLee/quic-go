//go:build go1.25 && !go1.26

package handshake

import "crypto/tls"

const quicErrorEvent tls.QUICEventKind = -1

func extractQUICEventError(tls.QUICEvent) error {
	return nil
}

// JLS BEGIN: crypto/tls before Go 1.26 has no error event; uTLS (which the JLS
// server path needs) requires Go 1.27, so this is never reached in practice.
func newQUICErrorEvent(error) tls.QUICEvent {
	return tls.QUICEvent{Kind: tls.QUICNoEvent}
}

// JLS END
