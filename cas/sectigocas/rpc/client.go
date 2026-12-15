// Package rpc provides the clients for calling the services of the PKI
// portal using Connect (https://connectrpc.com).
package rpc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/getsentry/sentry-go"
	"github.com/smallstep/certificates/monitoring"
)

// BaseURL turns the address of a service into the base URL required by the
// Connect transport. Plain "host:port" addresses, as they were used for the
// former gRPC clients, are still accepted and are reached using plaintext.
func BaseURL(host string) string {
	if strings.Contains(host, "://") {
		return strings.TrimSuffix(host, "/")
	}
	return "http://" + host
}

// NewClient returns the client for calling the service running at host. It
// is passed to the constructors of the generated service clients.
//
// The services of the portal are called without TLS (the encryption is up to
// the service mesh), so HTTP/2 without TLS (h2c) is used. The gRPC protocol
// is used on the wire, which keeps the calls compatible with the path based
// policies of the service mesh and with backends that are not yet served by
// Connect.
func NewClient(host string, interceptors ...connect.ClientInterceptor) *connect.Client {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	httpClient := &http.Client{Transport: &http.Transport{Protocols: protocols}}
	transport := connecthttp.NewTransport(httpClient, BaseURL(host), connecthttp.WithGRPC())
	return connect.NewClient(transport, interceptors...)
}

// SentryInterceptor returns an interceptor that records every call as a
// Sentry span, propagates the trace to the called service and reports failed
// calls.
func SentryInterceptor() connect.ClientInterceptor {
	return func(next connect.ClientFunc) connect.ClientFunc {
		return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
			hub := sentry.GetHubFromContext(ctx)
			if hub == nil {
				hub = sentry.CurrentHub().Clone()
				ctx = sentry.SetHubOnContext(ctx, hub)
			}

			options := []sentry.SpanOption{sentry.WithTransactionName(spec.Procedure), sentry.WithDescription(spec.Procedure)}
			options = append(options, monitoring.GetSpanOptions(ctx)...)
			span := sentry.StartSpan(ctx, "grpc.client", options...)
			span.SetData("grpc.request.method", spec.Procedure)

			// The headers are sent with the first message, so they can still
			// be modified here.
			if info, ok := connect.CallInfoForClientContext(ctx); ok {
				info.RequestHeader().Set(sentry.SentryTraceHeader, span.ToSentryTrace())
				info.RequestHeader().Set(sentry.SentryBaggageHeader, span.ToBaggage())
			}
			done := func(err error) {
				if err != nil {
					hub.CaptureException(err)
				}
				span.Finish()
			}

			stream, err := next(span.Context(), spec) //nolint:contextcheck // the context of the sentry span is derived from the given context
			if err != nil {
				done(err)
				return nil, err
			}
			return &clientStream{ClientStream: stream, done: done}, nil
		}
	}
}

// clientStream reports the end of a call. A call ends as soon as Receive
// fails (which includes the regular end of the response stream) or the stream
// is closed, whatever happens first.
type clientStream struct {
	connect.ClientStream
	once sync.Once
	done func(error)
}

func (s *clientStream) Receive(msg any) error {
	err := s.ClientStream.Receive(msg)
	if err != nil {
		s.once.Do(func() {
			if errors.Is(err, io.EOF) {
				s.done(nil)
				return
			}
			s.done(err)
		})
	}
	return err
}

func (s *clientStream) Close() error {
	err := s.ClientStream.Close()
	s.once.Do(func() { s.done(err) })
	return err
}
