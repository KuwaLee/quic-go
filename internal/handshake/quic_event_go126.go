//go:build go1.26

package handshake

import "crypto/tls"

const quicErrorEvent tls.QUICEventKind = tls.QUICErrorEvent

func extractQUICEventError(ev tls.QUICEvent) error {
	return ev.Err
}

// JLS BEGIN: carry uTLS error events across to crypto/tls event types.
func newQUICErrorEvent(err error) tls.QUICEvent {
	return tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: err}
}

// JLS END
