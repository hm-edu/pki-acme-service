package sectigocas

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	pb "github.com/hm-edu/portal-apis"
	"github.com/hm-edu/portal-apis/portalapisconnect"
	"github.com/smallstep/certificates/cas/apiv1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

// sslServer is a PKI backend issuing a self-signed certificate for every
// request.
type sslServer struct {
	portalapisconnect.UnimplementedSSLServiceHandler

	mu sync.Mutex
	// issueFailures is the number of issue calls failing as unavailable,
	// pending the number of collect calls reporting a pending certificate.
	issueFailures int
	pending       int
	collectErr    error
	synchronous   bool

	requests []*pb.IssueSslRequest
	collects int
	revoked  []string
	traces   []string
	certs    map[string]string
}

func (s *sslServer) IssueCertificate(ctx context.Context, req *pb.IssueSslRequest) (*pb.IssueSslResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if info, ok := connect.CallInfoForServerContext(ctx); ok {
		s.traces = append(s.traces, info.RequestHeader().Get("Sentry-Trace"))
	}
	if s.issueFailures > 0 {
		s.issueFailures--
		return nil, connect.NewError(connect.CodeUnavailable, "try again")
	}
	s.requests = append(s.requests, req)
	block, _ := pem.Decode([]byte(req.GetCsr()))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid csr").WithCause(err)
	}
	cert := selfSigned(csr.DNSNames)
	if s.synchronous {
		return &pb.IssueSslResponse{Certificate: cert}, nil
	}
	if s.certs == nil {
		s.certs = map[string]string{}
	}
	s.certs["tx-1"] = cert
	return &pb.IssueSslResponse{TransactionId: "tx-1"}, nil
}

func (s *sslServer) CollectCertificate(_ context.Context, req *pb.CollectSslRequest) (*pb.IssueSslResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.collects++
	if s.collectErr != nil {
		return nil, s.collectErr
	}
	if s.pending > 0 {
		s.pending--
		if s.pending%2 == 0 {
			return nil, connect.NewError(connect.CodeUnavailable, "ca is busy")
		}
		return &pb.IssueSslResponse{}, nil
	}
	cert, ok := s.certs[req.GetTransactionId()]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "unknown transaction")
	}
	return &pb.IssueSslResponse{Certificate: cert}, nil
}

func (s *sslServer) RevokeCertificate(_ context.Context, req *pb.RevokeSslRequest) (*emptypb.Empty, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = append(s.revoked, req.GetSerial()+": "+req.GetReason())
	return &emptypb.Empty{}, nil
}

func selfSigned(names []string) string {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// newCAS starts the given backend the way the services of the portal are
// served (HTTP/2 without TLS) and returns a CAS using it.
func newCAS(t *testing.T, backend *sslServer) *SectigoCAS {
	t.Helper()
	services := connect.NewServer()
	portalapisconnect.RegisterSSLServiceHandler(services, backend)
	mux := http.NewServeMux()
	connecthttp.Mount(mux, services)

	srv := httptest.NewUnstartedServer(mux)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = protocols
	srv.Start()
	t.Cleanup(srv.Close)

	// The backend is configured as plain "host:port", like the former gRPC
	// target.
	config, err := json.Marshal(Options{PKIBackend: srv.Listener.Addr().String()})
	require.NoError(t, err)
	cas, err := New(t.Context(), apiv1.Options{Config: config})
	require.NoError(t, err)
	return cas
}

func newCSR(t *testing.T, names ...string) *x509.CertificateRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	return csr
}

func fastPolling(t *testing.T) {
	t.Helper()
	backoff, interval := issueRetryBackoff, collectInterval
	issueRetryBackoff, collectInterval = time.Millisecond, time.Millisecond
	t.Cleanup(func() { issueRetryBackoff, collectInterval = backoff, interval })
}

func TestCreateCertificate(t *testing.T) {
	fastPolling(t)

	t.Run("polls until the certificate is issued", func(t *testing.T) {
		backend := &sslServer{issueFailures: 2, pending: 4}
		cas := newCAS(t, backend)

		resp, err := cas.CreateCertificate(t.Context(), &apiv1.CreateCertificateRequest{CSR: newCSR(t, "a.example.edu", "b.example.edu")})
		require.NoError(t, err)
		assert.Equal(t, []string{"a.example.edu", "b.example.edu"}, resp.Certificate.DNSNames)
		assert.Empty(t, resp.CertificateChain)

		require.Len(t, backend.requests, 1, "failed attempts must not request further certificates")
		req := backend.requests[0]
		assert.Equal(t, []string{"a.example.edu", "b.example.edu"}, req.GetSubjectAlternativeNames())
		assert.Equal(t, "ACME", req.GetSource())
		assert.Equal(t, "Internal", req.GetIssuer())
		assert.False(t, req.GetWaitForIssue())
		assert.Equal(t, 5, backend.collects)
		for _, trace := range backend.traces {
			assert.NotEmpty(t, trace, "the sentry trace must be propagated")
		}
	})

	t.Run("accepts a certificate issued right away", func(t *testing.T) {
		backend := &sslServer{synchronous: true}
		resp, err := newCAS(t, backend).RenewCertificate(t.Context(), &apiv1.RenewCertificateRequest{CSR: newCSR(t, "a.example.edu")})
		require.NoError(t, err)
		assert.Equal(t, []string{"a.example.edu"}, resp.Certificate.DNSNames)
		assert.Zero(t, backend.collects)
	})

	t.Run("gives up after too many unavailable backends", func(t *testing.T) {
		backend := &sslServer{issueFailures: issueAttempts}
		_, err := newCAS(t, backend).CreateCertificate(t.Context(), &apiv1.CreateCertificateRequest{CSR: newCSR(t, "a.example.edu")})
		assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
		assert.Empty(t, backend.requests)
	})

	t.Run("stops polling on permanent errors", func(t *testing.T) {
		backend := &sslServer{collectErr: connect.NewError(connect.CodeInternal, "ca refused the request")}
		_, err := newCAS(t, backend).CreateCertificate(t.Context(), &apiv1.CreateCertificateRequest{CSR: newCSR(t, "a.example.edu")})
		assert.Equal(t, connect.CodeInternal, connect.CodeOf(err))
		assert.Equal(t, 1, backend.collects)
	})
}

func TestRevokeCertificate(t *testing.T) {
	backend := &sslServer{}
	_, err := newCAS(t, backend).RevokeCertificate(t.Context(), &apiv1.RevokeCertificateRequest{SerialNumber: "42", Reason: "superseded"})
	require.NoError(t, err)
	assert.Equal(t, []string{"42: superseded"}, backend.revoked)
}

func TestNewRequiresBackend(t *testing.T) {
	_, err := New(t.Context(), apiv1.Options{Config: []byte(`{}`)})
	assert.Error(t, err)
}
