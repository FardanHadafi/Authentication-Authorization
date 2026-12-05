package shared

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	TraceIDKey contextKey = "trace_id"
	SpanIDKey  contextKey = "span_id"
)

// TracerConfig holds production-configurable OpenTelemetry tracing settings.
type TracerConfig struct {
	ServiceName string
	Environment string
	Endpoint    string
	UseTLS      bool
	SampleRatio float64
}

// InitTracerWithConfig initializes an OpenTelemetry TracerProvider using configurable environment, TLS, and ratio sampling.
func InitTracerWithConfig(ctx context.Context, cfg TracerConfig) (*sdktrace.TracerProvider, func(context.Context) error, error) {
	if cfg.Environment == "" {
		cfg.Environment = "development"
	}
	if cfg.SampleRatio < 0 || cfg.SampleRatio > 1 {
		cfg.SampleRatio = 1.0
	}

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceNameKey.String(cfg.ServiceName),
			attribute.String("deployment.environment", cfg.Environment),
		),
		resource.WithFromEnv(),
		resource.WithTelemetrySDK(),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create resource: %w", err)
	}

	sampler := sdktrace.ParentBased(sdktrace.TraceIDRatioBased(cfg.SampleRatio))

	// Graceful fallback when tracing endpoint is disabled
	if cfg.Endpoint == "" || cfg.Endpoint == "disabled" {
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithResource(res),
			sdktrace.WithSampler(sampler),
		)
		otel.SetTracerProvider(tp)
		return tp, tp.Shutdown, nil
	}

	opts := []otlptracegrpc.Option{
		otlptracegrpc.WithEndpoint(cfg.Endpoint),
	}
	if cfg.UseTLS {
		creds := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
		opts = append(opts, otlptracegrpc.WithDialOption(grpc.WithTransportCredentials(creds)))
	} else {
		opts = append(opts,
			otlptracegrpc.WithInsecure(),
			otlptracegrpc.WithDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
		)
	}

	exporter, err := otlptracegrpc.New(ctx, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create OTLP trace exporter: %w", err)
	}

	bsp := sdktrace.NewBatchSpanProcessor(exporter)
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sampler),
		sdktrace.WithSpanProcessor(bsp),
		sdktrace.WithResource(res),
	)

	otel.SetTracerProvider(tp)

	return tp, tp.Shutdown, nil
}

// InitTracer keeps backward compatibility for simple local/test initialization.
func InitTracer(ctx context.Context, serviceName, tempoEndpoint string) (*sdktrace.TracerProvider, func(context.Context) error, error) {
	return InitTracerWithConfig(ctx, TracerConfig{
		ServiceName: serviceName,
		Environment: "development",
		Endpoint:    tempoEndpoint,
		UseTLS:      false,
		SampleRatio: 1.0,
	})
}

// TracingMiddleware membuat span OpenTelemetry untuk setiap request HTTP yang masuk.
// Query string (seperti ?token=...) sengaja TIDAK dicatat agar token rahasia tidak bocor ke Tempo.
func TracingMiddleware(serviceName string) Middleware {
	tracer := otel.GetTracerProvider().Tracer(serviceName)
	propagator := otel.GetTextMapPropagator()

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/metrics" || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				next.ServeHTTP(w, r)
				return
			}

			ctx := propagator.Extract(r.Context(), propagation.HeaderCarrier(r.Header))

			initialPath := r.URL.Path
			if r.Pattern != "" {
				initialPath = r.Pattern
			}

			spanName := fmt.Sprintf("%s %s", r.Method, initialPath)
			ctx, span := tracer.Start(ctx, spanName, trace.WithSpanKind(trace.SpanKindServer))
			defer span.End()

			reqID := GetRequestID(ctx)
			if reqID == "" {
				reqID = GetRequestID(r.Context())
			}

			// Do NOT record r.URL.RequestURI() to prevent leaking sensitive query params (?token=...)
			attrs := []attribute.KeyValue{
				attribute.String("http.method", r.Method),
				attribute.String("url.path", r.URL.Path),
				attribute.String("http.user_agent", r.UserAgent()),
				attribute.String("client.ip", GetClientIP(r)),
			}
			if reqID != "" {
				attrs = append(attrs, attribute.String("app.request_id", reqID))
			}
			span.SetAttributes(attrs...)

			if spanCtx := span.SpanContext(); spanCtx.IsValid() {
				traceID := spanCtx.TraceID().String()
				spanID := spanCtx.SpanID().String()

				w.Header().Set("X-Trace-ID", traceID)

				ctx = context.WithValue(ctx, TraceIDKey, traceID)
				ctx = context.WithValue(ctx, SpanIDKey, spanID)
			}

			wrapped := newResponseWriter(w)
			req := r.WithContext(ctx)

			next.ServeHTTP(wrapped, req)

			// Update span name & http.route after ServeMux resolves r.Pattern
			if req.Pattern != "" {
				span.SetName(fmt.Sprintf("%s %s", req.Method, req.Pattern))
				span.SetAttributes(attribute.String("http.route", req.Pattern))
			} else if r.Pattern != "" {
				span.SetName(fmt.Sprintf("%s %s", r.Method, r.Pattern))
				span.SetAttributes(attribute.String("http.route", r.Pattern))
			}

			span.SetAttributes(attribute.Int("http.status_code", wrapped.statusCode))
			if wrapped.statusCode >= 500 {
				span.SetStatus(codes.Error, fmt.Sprintf("HTTP %d error", wrapped.statusCode))
			} else {
				span.SetStatus(codes.Ok, "OK")
			}
		})
	}
}
