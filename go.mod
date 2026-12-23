module github.com/pj-hoakari/tolo-service-gateway

go 1.27.5

tool (
	connectrpc.com/connect/v2/cmd/protoc-gen-connect-go
	github.com/pj-hoakari/internal-jwt-handling/cmd/jwtgen
	github.com/pj-hoakari/protoc-gen-authz-go/cmd/protoc-gen-authz-go
	go.uber.org/mock/mockgen
	google.golang.org/protobuf/cmd/protoc-gen-go
)

require (
	connectrpc.com/connect/v2 v2.2.0
	connectrpc.com/otelconnect v0.12.1
	github.com/go-logr/logr v1.4.4
	github.com/golang-jwt/jwt/v5 v5.4.0
	github.com/pj-hoakari/internal-jwt-handling v0.5.1
	github.com/pj-hoakari/protoc-gen-authz-go v0.4.2
	github.com/pj-hoakari/tolo-graph-authoring v0.10.0
	github.com/pj-hoakari/tolo-guest v0.3.0
	github.com/pj-hoakari/tolo-kernel-proto v0.5.0
	github.com/pj-hoakari/tolo-notification v0.1.0
	github.com/pj-hoakari/tolo-observation v0.18.0
	github.com/pj-hoakari/tolo-operation v0.5.0
	github.com/pj-hoakari/tolo-realtime v0.2.4
	github.com/pj-hoakari/tolo-tenant-management v0.12.1
	go.opentelemetry.io/otel v1.48.0
	go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp v1.48.0
	go.opentelemetry.io/otel/sdk v1.48.0
	go.opentelemetry.io/otel/trace v1.48.0
	golang.org/x/sync v0.25.0
	google.golang.org/protobuf v1.36.12
)

require (
	connectrpc.com/connect v1.21.0 // indirect
	github.com/cenkalti/backoff/v7 v7.0.3 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/coder/websocket v1.8.15 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/grpc-ecosystem/grpc-gateway/v2 v2.34.0 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel/exporters/otlp/otlptrace v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/proto/otlp v1.11.0 // indirect
	go.uber.org/mock v0.6.0 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20261202194610-22e8acf14972 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261202194610-22e8acf14972 // indirect
	google.golang.org/grpc v1.85.0 // indirect
)
