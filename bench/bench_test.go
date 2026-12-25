package bench

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/Jrgil20/rift/internal/client"
	"github.com/Jrgil20/rift/internal/mux"
	"github.com/Jrgil20/rift/internal/pki"
	"github.com/Jrgil20/rift/internal/server"
)

const (
	tcpThroughputChunkSize = 1 << 20 // 1 MiB
	tcpLatencyMsgSize      = 64
	httpPostPayloadSize    = 256
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

type tcpBackend struct {
	ln   net.Listener
	wg   sync.WaitGroup
	addr string
}

func startTCPBackend(b *testing.B, handler func(net.Conn)) *tcpBackend {
	b.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen tcp backend: %v", err)
	}

	tb := &tcpBackend{
		ln:   ln,
		addr: ln.Addr().String(),
	}

	tb.wg.Add(1)
	go func() {
		defer tb.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			tb.wg.Add(1)
			go func(c net.Conn) {
				defer tb.wg.Done()
				defer func() { _ = c.Close() }()
				handler(c)
			}(conn)
		}
	}()

	return tb
}

func (tb *tcpBackend) close() {
	_ = tb.ln.Close()
	tb.wg.Wait()
}

func handleTCPSinkAck(conn net.Conn) {
	scratch := make([]byte, 64*1024)
	var ack [1]byte
	ack[0] = 1
	for {
		if err := readExactN(conn, scratch, tcpThroughputChunkSize); err != nil {
			return
		}
		if err := writeAll(conn, ack[:]); err != nil {
			return
		}
	}
}

func handleTCPEcho(conn net.Conn) {
	buf := make([]byte, tcpLatencyMsgSize)
	for {
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		if err := writeAll(conn, buf); err != nil {
			return
		}
	}
}

func readExactN(r io.Reader, scratch []byte, total int) error {
	remaining := total
	for remaining > 0 {
		chunk := len(scratch)
		if remaining < chunk {
			chunk = remaining
		}
		n, err := r.Read(scratch[:chunk])
		remaining -= n
		if err != nil {
			return err
		}
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

type tunnelHarness struct {
	srv      *server.Server
	cli      *client.Client
	cancel   context.CancelFunc
	cliDone  chan error
	endpoint string
}

func startRiftTunnel(b *testing.B, mode, localAddr, subdomain string) *tunnelHarness {
	b.Helper()

	bundle, err := pki.NewEphemeralBundle("bench-client")
	if err != nil {
		b.Fatalf("NewEphemeralBundle: %v", err)
	}
	srvTLS, err := pki.ServerTLSConfig(bundle.CAPEM, bundle.Server.CertPEM, bundle.Server.KeyPEM)
	if err != nil {
		b.Fatalf("ServerTLSConfig: %v", err)
	}
	pair := bundle.Clients["bench-client"]
	cliTLS, err := pki.ClientTLSConfig(bundle.CAPEM, pair.CertPEM, pair.KeyPEM, "localhost")
	if err != nil {
		b.Fatalf("ClientTLSConfig: %v", err)
	}

	srvCfg := server.Config{
		ControlAddr: "127.0.0.1:0",
		BaseDomain:  "localhost",
		TCPBindHost: "127.0.0.1",
		TLSConfig:   srvTLS,
		MuxOptions:  mux.DefaultOptions(),
	}
	if mode == "http" {
		srvCfg.HTTPAddr = "127.0.0.1:0"
	}

	srv, err := server.New(srvCfg)
	if err != nil {
		b.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		b.Fatalf("server.Start: %v", err)
	}

	onlineCh := make(chan string, 1)
	var onlineOnce sync.Once

	cli, err := client.New(client.Config{
		ServerAddr: srv.ControlAddr(),
		LocalAddr:  localAddr,
		Mode:       mode,
		Subdomain:  subdomain,
		RemotePort: 0,
		TLSConfig:  cliTLS,
		MuxOptions: mux.DefaultOptions(),
		OnStatus: func(ev client.StatusEvent) {
			if ev.Status == client.StatusOnline || ev.Status == client.StatusTakeover {
				onlineOnce.Do(func() {
					onlineCh <- ev.AssignedEndpoint
				})
			}
		},
	})
	if err != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
		b.Fatalf("client.New: %v", err)
	}

	cliCtx, cliCancel := context.WithCancel(context.Background())
	cliDone := make(chan error, 1)
	go func() {
		cliDone <- cli.Run(cliCtx)
	}()

	var assigned string
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case assigned = <-onlineCh:
	case runErr := <-cliDone:
		cliCancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
		b.Fatalf("client exited before online: %v", runErr)
	case <-timer.C:
		cliCancel()
		<-cliDone
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
		b.Fatalf("timed out waiting for tunnel online")
	}

	return &tunnelHarness{
		srv:      srv,
		cli:      cli,
		cancel:   cliCancel,
		cliDone:  cliDone,
		endpoint: assigned,
	}
}

func (h *tunnelHarness) close(b *testing.B) {
	b.Helper()

	h.cancel()
	if err := <-h.cliDone; err != nil {
		b.Errorf("client.Run shutdown error: %v", err)
	}
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	if err := h.srv.Shutdown(shutCtx); err != nil {
		b.Errorf("server.Shutdown error: %v", err)
	}
}

func percentileMS(sorted []time.Duration, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p/100.0*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return float64(sorted[idx]) / float64(time.Millisecond)
}

func reportLatencyMetrics(b *testing.B, samples []time.Duration) {
	b.Helper()
	slices.Sort(samples)
	b.ReportMetric(percentileMS(samples, 50), "p50_ms")
	b.ReportMetric(percentileMS(samples, 95), "p95_ms")
	b.ReportMetric(percentileMS(samples, 99), "p99_ms")
}

func reportHTTPMetrics(b *testing.B, samples []time.Duration) {
	b.Helper()
	if elapsed := b.Elapsed().Seconds(); elapsed > 0 {
		b.ReportMetric(float64(b.N)/elapsed, "req/s")
	}
	reportLatencyMetrics(b, samples)
}

func BenchmarkDirectTCP_Throughput(b *testing.B) {
	backend := startTCPBackend(b, handleTCPSinkAck)
	defer backend.close()

	conn, err := net.DialTimeout("tcp", backend.addr, 5*time.Second)
	if err != nil {
		b.Fatalf("dial direct tcp: %v", err)
	}

	payload := bytes.Repeat([]byte{0x5a}, tcpThroughputChunkSize)
	var ack [1]byte

	if err := writeAll(conn, payload); err != nil {
		_ = conn.Close()
		b.Fatalf("warmup write: %v", err)
	}
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		_ = conn.Close()
		b.Fatalf("warmup ack: %v", err)
	}

	b.SetBytes(tcpThroughputChunkSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := writeAll(conn, payload); err != nil {
			b.Fatalf("write payload: %v", err)
		}
		if _, err := io.ReadFull(conn, ack[:]); err != nil {
			b.Fatalf("read ack: %v", err)
		}
	}
	b.StopTimer()

	_ = conn.Close()
}

func BenchmarkRiftL4_Throughput(b *testing.B) {
	backend := startTCPBackend(b, handleTCPSinkAck)
	defer backend.close()

	h := startRiftTunnel(b, "tcp", backend.addr, "")
	defer h.close(b)

	conn, err := net.DialTimeout("tcp", h.endpoint, 5*time.Second)
	if err != nil {
		b.Fatalf("dial rift l4 tcp: %v", err)
	}

	payload := bytes.Repeat([]byte{0x5a}, tcpThroughputChunkSize)
	var ack [1]byte

	if err := writeAll(conn, payload); err != nil {
		_ = conn.Close()
		b.Fatalf("warmup write: %v", err)
	}
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		_ = conn.Close()
		b.Fatalf("warmup ack: %v", err)
	}

	b.SetBytes(tcpThroughputChunkSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := writeAll(conn, payload); err != nil {
			b.Fatalf("write payload: %v", err)
		}
		if _, err := io.ReadFull(conn, ack[:]); err != nil {
			b.Fatalf("read ack: %v", err)
		}
	}
	b.StopTimer()

	_ = conn.Close()
}

func BenchmarkDirectTCP_Latency(b *testing.B) {
	backend := startTCPBackend(b, handleTCPEcho)
	defer backend.close()

	conn, err := net.DialTimeout("tcp", backend.addr, 5*time.Second)
	if err != nil {
		b.Fatalf("dial direct tcp: %v", err)
	}

	reqBuf := bytes.Repeat([]byte("P"), tcpLatencyMsgSize)
	respBuf := make([]byte, tcpLatencyMsgSize)

	if err := writeAll(conn, reqBuf); err != nil {
		_ = conn.Close()
		b.Fatalf("warmup write: %v", err)
	}
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		_ = conn.Close()
		b.Fatalf("warmup read: %v", err)
	}

	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		if err := writeAll(conn, reqBuf); err != nil {
			b.Fatalf("write ping: %v", err)
		}
		if _, err := io.ReadFull(conn, respBuf); err != nil {
			b.Fatalf("read pong: %v", err)
		}
		samples = append(samples, time.Since(start))
	}
	b.StopTimer()

	reportLatencyMetrics(b, samples)
	_ = conn.Close()
}

func BenchmarkRiftL4_Latency(b *testing.B) {
	backend := startTCPBackend(b, handleTCPEcho)
	defer backend.close()

	h := startRiftTunnel(b, "tcp", backend.addr, "")
	defer h.close(b)

	conn, err := net.DialTimeout("tcp", h.endpoint, 5*time.Second)
	if err != nil {
		b.Fatalf("dial rift l4 tcp: %v", err)
	}

	reqBuf := bytes.Repeat([]byte("P"), tcpLatencyMsgSize)
	respBuf := make([]byte, tcpLatencyMsgSize)

	if err := writeAll(conn, reqBuf); err != nil {
		_ = conn.Close()
		b.Fatalf("warmup write: %v", err)
	}
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		_ = conn.Close()
		b.Fatalf("warmup read: %v", err)
	}

	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		if err := writeAll(conn, reqBuf); err != nil {
			b.Fatalf("write ping: %v", err)
		}
		if _, err := io.ReadFull(conn, respBuf); err != nil {
			b.Fatalf("read pong: %v", err)
		}
		samples = append(samples, time.Since(start))
	}
	b.StopTimer()

	reportLatencyMetrics(b, samples)
	_ = conn.Close()
}

type httpBackend struct {
	srv  *http.Server
	addr string
	wg   sync.WaitGroup
}

func startHTTPBackend(b *testing.B) *httpBackend {
	b.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen http backend: %v", err)
	}

	muxRouter := http.NewServeMux()
	muxRouter.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "pong")
	})
	muxRouter.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})

	srv := &http.Server{
		Handler:           muxRouter,
		ReadHeaderTimeout: 5 * time.Second,
	}

	hb := &httpBackend{
		srv:  srv,
		addr: ln.Addr().String(),
	}
	hb.wg.Add(1)
	go func() {
		defer hb.wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			b.Errorf("http backend Serve: %v", err)
		}
	}()

	return hb
}

func (hb *httpBackend) close() {
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = hb.srv.Shutdown(shutCtx)
	hb.wg.Wait()
}

func newBenchHTTPClient() (*http.Client, *http.Transport) {
	tr := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}, tr
}

func runHTTPBenchSuite(b *testing.B, httpClient *http.Client, baseURL, hostHeader string) {
	b.Helper()

	b.Run("GET", func(b *testing.B) {
		doGet := func() error {
			req, err := http.NewRequest(http.MethodGet, baseURL+"/ping", nil)
			if err != nil {
				return err
			}
			if hostHeader != "" {
				req.Host = hostHeader
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(io.Discard, resp.Body)
			closeErr := resp.Body.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if resp.StatusCode != http.StatusOK {
				return errors.New("unexpected status code")
			}
			return nil
		}

		if err := doGet(); err != nil {
			b.Fatalf("warmup GET: %v", err)
		}

		samples := make([]time.Duration, 0, b.N)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			if err := doGet(); err != nil {
				b.Fatalf("GET request: %v", err)
			}
			samples = append(samples, time.Since(start))
		}
		b.StopTimer()

		reportHTTPMetrics(b, samples)
	})

	b.Run("POST", func(b *testing.B) {
		payload := bytes.Repeat([]byte("R"), httpPostPayloadSize)
		var bodyReader bytes.Reader

		doPost := func() error {
			bodyReader.Reset(payload)
			req, err := http.NewRequest(http.MethodPost, baseURL+"/echo", &bodyReader)
			if err != nil {
				return err
			}
			req.ContentLength = int64(len(payload))
			if hostHeader != "" {
				req.Host = hostHeader
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(io.Discard, resp.Body)
			closeErr := resp.Body.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if resp.StatusCode != http.StatusOK {
				return errors.New("unexpected status code")
			}
			return nil
		}

		if err := doPost(); err != nil {
			b.Fatalf("warmup POST: %v", err)
		}

		samples := make([]time.Duration, 0, b.N)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			if err := doPost(); err != nil {
				b.Fatalf("POST request: %v", err)
			}
			samples = append(samples, time.Since(start))
		}
		b.StopTimer()

		reportHTTPMetrics(b, samples)
	})
}

func BenchmarkDirectHTTP(b *testing.B) {
	backend := startHTTPBackend(b)
	defer backend.close()

	httpClient, tr := newBenchHTTPClient()
	defer tr.CloseIdleConnections()

	runHTTPBenchSuite(b, httpClient, "http://"+backend.addr, "")
}

func BenchmarkRiftL7_HTTP(b *testing.B) {
	backend := startHTTPBackend(b)
	defer backend.close()

	h := startRiftTunnel(b, "http", backend.addr, "bench")
	defer h.close(b)

	httpClient, tr := newBenchHTTPClient()
	defer tr.CloseIdleConnections()

	runHTTPBenchSuite(b, httpClient, "http://"+h.srv.HTTPAddr(), "bench.localhost")
}
