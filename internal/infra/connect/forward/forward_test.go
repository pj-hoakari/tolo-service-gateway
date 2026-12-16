package forward_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/connect/v2/connectproto"

	greetv1 "github.com/pj-hoakari/tolo-service-gateway/gen/greet/v1"
	"github.com/pj-hoakari/tolo-service-gateway/gen/greet/v1/greetv1connect"
	"github.com/pj-hoakari/tolo-service-gateway/internal/audit"
	"github.com/pj-hoakari/tolo-service-gateway/internal/infra/connect/forward"
)

type pingFunc func(context.Context, *greetv1.PingRequest) (*greetv1.PingResponse, error)

type stubGreetService struct {
	greetv1connect.UnimplementedGreetServiceHandler
	ping pingFunc
}

func (s stubGreetService) Ping(ctx context.Context, req *greetv1.PingRequest) (*greetv1.PingResponse, error) {
	return s.ping(ctx, req)
}

func pong() *greetv1.PingResponse {
	return &greetv1.PingResponse{Message: "pong"}
}

func serveGreet(t *testing.T, handler greetv1connect.GreetServiceHandler, interceptors ...connectrpc.ServerInterceptor) *httptest.Server {
	t.Helper()

	server := connectrpc.NewServer(interceptors...)
	greetv1connect.RegisterGreetServiceHandler(server, handler)

	mux := http.NewServeMux()
	connecthttp.Mount(mux, server)

	httpServer := httptest.NewServer(mux)
	t.Cleanup(httpServer.Close)

	return httpServer
}

func startUpstream(t *testing.T, ping pingFunc) (greetv1connect.GreetServiceClient, *httptest.Server) {
	t.Helper()

	server := serveGreet(t, stubGreetService{
		UnimplementedGreetServiceHandler: greetv1connect.UnimplementedGreetServiceHandler{},
		ping:                             ping,
	})

	client := greetv1connect.NewGreetServiceClient(connectrpc.NewClient(connecthttp.NewTransport(forward.NewHTTPClient(http.DefaultTransport), server.URL)))

	return client, server
}

func callPing(ctx context.Context, client greetv1connect.GreetServiceClient, req *greetv1.PingRequest) (*greetv1.PingResponse, error) {
	return forward.Unary(ctx, req, client.Ping)
}

type forwardingGreetService struct {
	greetv1connect.UnimplementedGreetServiceHandler
	upstream greetv1connect.GreetServiceClient
}

func (s forwardingGreetService) Ping(ctx context.Context, req *greetv1.PingRequest) (*greetv1.PingResponse, error) {
	return forward.Unary(ctx, req, s.upstream.Ping)
}

func startForwarder(t *testing.T, upstream greetv1connect.GreetServiceClient) greetv1connect.GreetServiceClient {
	t.Helper()

	server := serveGreet(t, forwardingGreetService{
		UnimplementedGreetServiceHandler: greetv1connect.UnimplementedGreetServiceHandler{},
		upstream:                         upstream,
	})

	return greetv1connect.NewGreetServiceClient(connectrpc.NewClient(connecthttp.NewTransport(server.Client(), server.URL)))
}

func requestHeaderOf(ctx context.Context) http.Header {
	header := make(http.Header)

	info, _ := connectrpc.CallInfoForServerContext(ctx)
	for key, values := range info.RequestHeader().All() {
		header[http.CanonicalHeaderKey(key)] = slices.Clone(values)
	}

	return header
}

func TestUnaryReturnsTheUpstreamMessageWithoutItsMetadata(t *testing.T) {
	t.Parallel()

	upstream, _ := startUpstream(t, func(ctx context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
		info, _ := connectrpc.CallInfoForServerContext(ctx)
		info.ResponseHeader().Set("X-Upstream-Header", "leaked")
		info.ResponseTrailer().Set("X-Upstream-Trailer", "leaked")

		return pong(), nil
	})

	ctx, info := connectrpc.NewClientContext(t.Context())

	res, err := startForwarder(t, upstream).Ping(ctx, &greetv1.PingRequest{})
	if err != nil {
		t.Fatalf("Ping() error = %v, want nil", err)
	}

	if got, want := res.GetMessage(), "pong"; got != want {
		t.Errorf("message = %q, want %q", got, want)
	}

	if info.ResponseHeader().Has("X-Upstream-Header") {
		t.Errorf("response headers = %v, want no upstream header", info.ResponseHeader())
	}

	if info.ResponseTrailer().Has("X-Upstream-Trailer") {
		t.Errorf("response trailers = %v, want no upstream trailer", info.ResponseTrailer())
	}
}

func TestUnaryDoesNotForwardTheRequestHeaders(t *testing.T) {
	t.Parallel()

	seen := make(chan http.Header, 1)

	upstream, _ := startUpstream(t, func(ctx context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
		seen <- requestHeaderOf(ctx)

		return pong(), nil
	})

	ctx, info := connectrpc.NewClientContext(t.Context())
	info.RequestHeader().Set("Authorization", "Bearer outside")
	info.RequestHeader().Set("X-Request-Id", "outside")

	if _, err := startForwarder(t, upstream).Ping(ctx, &greetv1.PingRequest{}); err != nil {
		t.Fatalf("Ping() error = %v, want nil", err)
	}

	header := <-seen

	for _, name := range []string{"Authorization", "X-Request-Id"} {
		if _, forwarded := header[http.CanonicalHeaderKey(name)]; forwarded {
			t.Errorf("the upstream saw %s, want it withheld", name)
		}
	}
}

func TestUnaryTranslatesUpstreamErrors(t *testing.T) {
	t.Parallel()

	detail, err := connectproto.NewErrorDetail(&greetv1.PingResponse{Message: "detail"})
	if err != nil {
		t.Fatalf("NewErrorDetail() error = %v, want nil", err)
	}

	tests := map[string]struct {
		upstream    *connectrpc.Error
		wantCode    connectrpc.Code
		wantMessage string
		wantDetails int
	}{
		"an invalid argument keeps its code, message and details": {
			upstream:    connectrpc.NewError(connectrpc.CodeInvalidArgument, "name is required"),
			wantCode:    connectrpc.CodeInvalidArgument,
			wantMessage: "name is required",
			wantDetails: 1,
		},
		"a permission denial keeps its code and message": {
			upstream:    connectrpc.NewError(connectrpc.CodePermissionDenied, "no scope"),
			wantCode:    connectrpc.CodePermissionDenied,
			wantMessage: "no scope",
			wantDetails: 0,
		},
		"an internal failure loses its message": {
			upstream:    connectrpc.NewError(connectrpc.CodeInternal, "the store rejected the query"), //nolint:forbidigo // the upstream code under test, not an internal error built here
			wantCode:    connectrpc.CodeInternal,                                                      //nolint:forbidigo // the expected code of the translation
			wantMessage: "internal error",
			wantDetails: 0,
		},
		"an unknown failure loses its message": {
			upstream:    connectrpc.NewError(connectrpc.CodeUnknown, "panic in the store"),
			wantCode:    connectrpc.CodeInternal, //nolint:forbidigo // the expected code of the translation
			wantMessage: "internal error",
			wantDetails: 0,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			upstream := test.upstream

			if test.wantDetails > 0 {
				upstream = upstream.WithDetail(detail)
			}

			client, _ := startUpstream(t, func(_ context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
				return nil, upstream
			})

			_, err := callPing(t.Context(), client, &greetv1.PingRequest{})

			got := connectError(t, err)

			if got.Code() != test.wantCode {
				t.Errorf("code = %v, want %v", got.Code(), test.wantCode)
			}

			if got.Message() != test.wantMessage {
				t.Errorf("message = %q, want %q", got.Message(), test.wantMessage)
			}

			if len(got.Details()) != test.wantDetails {
				t.Errorf("details = %d, want %d", len(got.Details()), test.wantDetails)
			}
		})
	}
}

func TestUnaryAnswersAnUnreachableUpstreamWithUnavailable(t *testing.T) {
	t.Parallel()

	client, server := startUpstream(t, func(_ context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
		return pong(), nil
	})
	server.Close()

	_, err := callPing(t.Context(), client, &greetv1.PingRequest{})

	got := connectError(t, err)

	if got.Code() != connectrpc.CodeUnavailable {
		t.Errorf("code = %v, want %v", got.Code(), connectrpc.CodeUnavailable)
	}

	if got.Message() != "upstream unavailable" {
		t.Errorf("message = %q, want %q", got.Message(), "upstream unavailable")
	}

	host := strings.TrimPrefix(server.URL, "http://")
	if strings.Contains(got.Error(), host) {
		t.Errorf("error = %q, want it not to name %q", got.Error(), host)
	}
}

func TestUnaryReportsACancelledCallAsCancelled(t *testing.T) {
	t.Parallel()

	released := make(chan struct{})

	client, _ := startUpstream(t, func(ctx context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
		<-released

		return pong(), ctx.Err()
	})

	ctx, cancel := context.WithCancel(t.Context())

	go func() {
		cancel()
		close(released)
	}()

	_, err := callPing(ctx, client, &greetv1.PingRequest{})

	got := connectError(t, err)

	if got.Code() != connectrpc.CodeCanceled {
		t.Errorf("code = %v, want %v", got.Code(), connectrpc.CodeCanceled)
	}
}

func TestUnaryAppliesADeadlineOnlyWhenTheCallerHasNone(t *testing.T) {
	t.Parallel()

	const callerTimeout = 2 * time.Second

	tests := map[string]struct {
		timeout     time.Duration
		wantAtMost  time.Duration
		wantAtLeast time.Duration
	}{
		"a caller without a deadline gets the default one": {
			timeout:     0,
			wantAtMost:  30 * time.Second,
			wantAtLeast: 25 * time.Second,
		},
		"a caller with a deadline keeps it": {
			timeout:     callerTimeout,
			wantAtMost:  callerTimeout,
			wantAtLeast: 0,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			remaining := make(chan time.Duration, 1)

			client, _ := startUpstream(t, func(ctx context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
				deadline, ok := ctx.Deadline()
				if !ok {
					remaining <- 0

					return pong(), nil
				}

				remaining <- time.Until(deadline)

				return pong(), nil
			})

			ctx := t.Context()

			if test.timeout > 0 {
				withTimeout, cancel := context.WithTimeout(ctx, test.timeout)
				defer cancel()

				ctx = withTimeout
			}

			if _, err := callPing(ctx, client, &greetv1.PingRequest{}); err != nil {
				t.Fatalf("Unary() error = %v, want nil", err)
			}

			got := <-remaining

			if got > test.wantAtMost {
				t.Errorf("the upstream deadline leaves %v, want at most %v", got, test.wantAtMost)
			}

			if got <= test.wantAtLeast {
				t.Errorf("the upstream deadline leaves %v, want more than %v", got, test.wantAtLeast)
			}
		})
	}
}

func failureReasonOf(t *testing.T, ctx context.Context, client greetv1connect.GreetServiceClient) string {
	t.Helper()

	record := &audit.Record{}

	_, err := callPing(audit.NewContext(ctx, record), client, &greetv1.PingRequest{})
	if err == nil {
		t.Fatal("Unary() error = nil, want an error")
	}

	return record.FailureReason
}

func TestUnaryNamesTheFailureReasonInTheAuditRecord(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		upstream *connectrpc.Error
		want     string
	}{
		"an internal failure": {
			upstream: connectrpc.NewError(connectrpc.CodeInternal, "the store rejected the query"), //nolint:forbidigo // the upstream code under test, not an internal error built here
			want:     "upstream_internal",
		},
		"an unknown failure": {
			upstream: connectrpc.NewError(connectrpc.CodeUnknown, "panic in the store"),
			want:     "upstream_internal",
		},
		"an invalid argument": {
			upstream: connectrpc.NewError(connectrpc.CodeInvalidArgument, "name is required"),
			want:     "upstream_refused",
		},
		"a missing resource": {
			upstream: connectrpc.NewError(connectrpc.CodeNotFound, "tenant not found"),
			want:     "upstream_refused",
		},
		"a denied permission": {
			upstream: connectrpc.NewError(connectrpc.CodePermissionDenied, "current permission denied"),
			want:     "upstream_refused",
		},
		"a failed precondition": {
			upstream: connectrpc.NewError(connectrpc.CodeFailedPrecondition, "tenant is archived"),
			want:     "upstream_refused",
		},
		"an already existing resource": {
			upstream: connectrpc.NewError(connectrpc.CodeAlreadyExists, "member already exists"),
			want:     "upstream_refused",
		},
		"an unavailable upstream dependency": {
			upstream: connectrpc.NewError(connectrpc.CodeUnavailable, "the store is down"),
			want:     "upstream_error",
		},
		"an exhausted upstream": {
			upstream: connectrpc.NewError(connectrpc.CodeResourceExhausted, "too many requests"),
			want:     "upstream_error",
		},
		"a procedure the upstream lacks": {
			upstream: connectrpc.NewError(connectrpc.CodeUnimplemented, "unknown procedure"),
			want:     "upstream_error",
		},
		"a cancelled upstream": {
			upstream: connectrpc.NewError(connectrpc.CodeCanceled, "the caller went away"),
			want:     "canceled",
		},
		"an upstream past its deadline": {
			upstream: connectrpc.NewError(connectrpc.CodeDeadlineExceeded, "too slow"),
			want:     "deadline_exceeded",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client, _ := startUpstream(t, func(_ context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
				return nil, test.upstream
			})

			if got := failureReasonOf(t, t.Context(), client); got != test.want {
				t.Errorf("failure reason = %q, want %q", got, test.want)
			}
		})
	}
}

func TestUnaryNamesAnUnreachableUpstreamInTheAuditRecord(t *testing.T) {
	t.Parallel()

	client, server := startUpstream(t, func(_ context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
		return pong(), nil
	})
	server.Close()

	if got, want := failureReasonOf(t, t.Context(), client), "upstream_unreachable"; got != want {
		t.Errorf("failure reason = %q, want %q", got, want)
	}
}

func TestUnaryLeavesTheAuditRecordAloneWhenThereIsNone(t *testing.T) {
	t.Parallel()

	client, server := startUpstream(t, func(_ context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
		return pong(), nil
	})
	server.Close()

	if _, err := callPing(t.Context(), client, &greetv1.PingRequest{}); err == nil {
		t.Fatal("Unary() error = nil, want an error")
	}
}

func startAuthorizingUpstream(t *testing.T, ping pingFunc) greetv1connect.GreetServiceClient {
	t.Helper()

	server := serveGreet(t, stubGreetService{
		UnimplementedGreetServiceHandler: greetv1connect.UnimplementedGreetServiceHandler{},
		ping:                             ping,
	})

	return greetv1connect.NewGreetServiceClient(connectrpc.NewClient(
		connecthttp.NewTransport(forward.NewHTTPClient(http.DefaultTransport), server.URL),
		forward.AuthorizationInterceptor(),
	))
}

func TestAuthorizationInterceptorCarriesTheInternalTokenOnly(t *testing.T) {
	t.Parallel()

	const internalToken = "internal-token-a"

	tests := map[string]struct {
		ctx  func(context.Context) context.Context
		want string
	}{
		"a call carrying an internal token": {
			ctx: func(ctx context.Context) context.Context {
				return forward.ContextWithInternalToken(ctx, internalToken)
			},
			want: "Bearer " + internalToken,
		},
		"an anonymous call": {
			ctx:  func(ctx context.Context) context.Context { return ctx },
			want: "",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			seen := make(chan http.Header, 1)

			upstream := startAuthorizingUpstream(t, func(ctx context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
				seen <- requestHeaderOf(ctx)

				return pong(), nil
			})

			forwarder := serveGreet(t, forwardingGreetService{
				UnimplementedGreetServiceHandler: greetv1connect.UnimplementedGreetServiceHandler{},
				upstream:                         upstream,
			}, func(next connectrpc.ServerFunc) connectrpc.ServerFunc {
				return func(ctx context.Context, spec connectrpc.Spec, stream connectrpc.ServerStream) error {
					return next(test.ctx(ctx), spec, stream)
				}
			})

			ctx, info := connectrpc.NewClientContext(t.Context())
			info.RequestHeader().Set("Authorization", "Bearer external-token-a")

			client := greetv1connect.NewGreetServiceClient(connectrpc.NewClient(connecthttp.NewTransport(forwarder.Client(), forwarder.URL)))

			if _, err := client.Ping(ctx, &greetv1.PingRequest{}); err != nil {
				t.Fatalf("Ping() error = %v, want nil", err)
			}

			if got := (<-seen).Get("Authorization"); got != test.want {
				t.Errorf("upstream Authorization = %q, want %q", got, test.want)
			}
		})
	}
}

func TestUnaryTreatsAnUpstreamRejectionOfTheInternalTokenAsInternal(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		ctx        func(context.Context) context.Context
		wantCode   connectrpc.Code
		wantReason string
	}{
		"a call carrying an internal token": {
			ctx: func(ctx context.Context) context.Context {
				return forward.ContextWithInternalToken(ctx, "internal-token-a")
			},
			wantCode:   connectrpc.CodeInternal, //nolint:forbidigo // the expected code of the translation
			wantReason: "upstream_rejected_internal_token",
		},
		"an anonymous call": {
			ctx:        func(ctx context.Context) context.Context { return ctx },
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: "upstream_refused",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := startAuthorizingUpstream(t, func(_ context.Context, _ *greetv1.PingRequest) (*greetv1.PingResponse, error) {
				return nil, connectrpc.NewError(connectrpc.CodeUnauthenticated, "the internal JWT was rejected")
			})

			record := &audit.Record{}

			_, err := callPing(audit.NewContext(test.ctx(t.Context()), record), client, &greetv1.PingRequest{})

			if got := connectError(t, err).Code(); got != test.wantCode {
				t.Errorf("code = %v, want %v", got, test.wantCode)
			}

			if record.FailureReason != test.wantReason {
				t.Errorf("failure reason = %q, want %q", record.FailureReason, test.wantReason)
			}
		})
	}
}

func connectError(t *testing.T, err error) *connectrpc.Error {
	t.Helper()

	if err == nil {
		t.Fatal("Unary() error = nil, want an error")
	}

	var got *connectrpc.Error
	if !errors.As(err, &got) {
		t.Fatalf("Unary() error = %v, want a *connectrpc.Error", err)
	}

	return got
}

func TestUnaryAnswersAStatusOnlyResponseWithUnavailable(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusServiceUnavailable, http.StatusNotFound, http.StatusForbidden} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(status)
		}))
		t.Cleanup(server.Close)

		client := greetv1connect.NewGreetServiceClient(connectrpc.NewClient(connecthttp.NewTransport(forward.NewHTTPClient(http.DefaultTransport), server.URL)))

		record := &audit.Record{}
		_, err := callPing(audit.NewContext(t.Context(), record), client, &greetv1.PingRequest{})

		got := connectError(t, err)
		if got.Code() != connectrpc.CodeUnavailable || got.Message() != "upstream unavailable" {
			t.Errorf("status %d: error = %v %q, want unavailable %q", status, got.Code(), got.Message(), "upstream unavailable")
		}

		if record.FailureReason != "upstream_unreachable" {
			t.Errorf("status %d: failure reason = %q, want %q", status, record.FailureReason, "upstream_unreachable")
		}
	}
}
