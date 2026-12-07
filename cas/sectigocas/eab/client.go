package eab

import (
	"context"

	"errors"

	"github.com/hm-edu/portal-apis/portalapisconnect"
	"github.com/smallstep/certificates/cas/sectigocas/rpc"
)

type eabKey struct{}

// NewContext adds the given eab client  to the context.
func NewContext(ctx context.Context, a portalapisconnect.EABServiceClient) context.Context {
	return context.WithValue(ctx, eabKey{}, a)
}

// FromContext returns the eab client from the given context.
func FromContext(ctx context.Context) (a portalapisconnect.EABServiceClient, ok bool) {
	a, ok = ctx.Value(eabKey{}).(portalapisconnect.EABServiceClient)
	return
}

// MustFromContext returns the eab client from the given context. It will
// panic if no eab client is not in the context.
func MustFromContext(ctx context.Context) portalapisconnect.EABServiceClient {
	if a, ok := FromContext(ctx); !ok {
		panic("eab client is not in the context")
	} else {
		return a
	}
}

// Connect returns the client for the EAB service running at host.
func Connect(host string) (portalapisconnect.EABServiceClient, error) {
	if host == "" {
		return nil, errors.New("no host of the eab service provided")
	}
	return portalapisconnect.NewEABServiceClient(rpc.NewClient(host)), nil
}
