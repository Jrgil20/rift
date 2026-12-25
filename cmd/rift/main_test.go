package main

import (
	"bytes"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestParseFlagsWithPositional(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantPos   []string
		wantSrv   string
		wantSub   string
		wantHead  bool
		wantErr   bool
		wantIsHlp bool
	}{
		{
			name:     "positional before flags",
			args:     []string{"127.0.0.1:3000", "--server", "127.0.0.1:4443", "--subdomain", "app", "--headless"},
			wantPos:  []string{"127.0.0.1:3000"},
			wantSrv:  "127.0.0.1:4443",
			wantSub:  "app",
			wantHead: true,
		},
		{
			name:     "positional after flags",
			args:     []string{"--server", "127.0.0.1:4443", "--subdomain", "app", "--headless", "127.0.0.1:3000"},
			wantPos:  []string{"127.0.0.1:3000"},
			wantSrv:  "127.0.0.1:4443",
			wantSub:  "app",
			wantHead: true,
		},
		{
			name:     "positional between flags",
			args:     []string{"--server=127.0.0.1:4443", "127.0.0.1:3000", "--subdomain", "api"},
			wantPos:  []string{"127.0.0.1:3000"},
			wantSrv:  "127.0.0.1:4443",
			wantSub:  "api",
			wantHead: false,
		},
		{
			name:     "double dash stops flag parsing",
			args:     []string{"--server", "127.0.0.1:4443", "--", "127.0.0.1:3000"},
			wantPos:  []string{"127.0.0.1:3000"},
			wantSrv:  "127.0.0.1:4443",
			wantHead: false,
		},
		{
			name:      "help after positional",
			args:      []string{"127.0.0.1:3000", "--help"},
			wantErr:   true,
			wantIsHlp: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srv, sub string
			var headless bool
			fs := newFlagSet("test")
			fs.StringVar(&srv, "server", "", "")
			fs.StringVar(&sub, "subdomain", "", "")
			fs.BoolVar(&headless, "headless", false, "")

			pos, err := parseFlagsWithPositional(fs, tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if tc.wantIsHlp && err != flag.ErrHelp {
					t.Fatalf("expected flag.ErrHelp, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !slices.Equal(pos, tc.wantPos) {
				t.Fatalf("positionals = %v, want %v", pos, tc.wantPos)
			}
			if srv != tc.wantSrv || sub != tc.wantSub || headless != tc.wantHead {
				t.Fatalf("got server=%q sub=%q headless=%v, want server=%q sub=%q headless=%v",
					srv, sub, headless, tc.wantSrv, tc.wantSub, tc.wantHead)
			}
		})
	}
}

func TestCLIUsageAndExitCodes(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "no args", args: nil, wantCode: 2},
		{name: "root help", args: []string{"--help"}, wantCode: 0},
		{name: "unknown cmd", args: []string{"bogus"}, wantCode: 2},
		{name: "pki no subcmd", args: []string{"pki"}, wantCode: 2},
		{name: "pki help", args: []string{"pki", "--help"}, wantCode: 0},
		{name: "pki init missing out", args: []string{"pki", "init"}, wantCode: 2},
		{name: "pki issue invalid type", args: []string{"pki", "issue", "--ca", "/tmp", "--cn", "a", "--type", "bad"}, wantCode: 2},
		{name: "serve missing tls", args: []string{"serve"}, wantCode: 2},
		{name: "http missing positional", args: []string{"http", "--server", "127.0.0.1:4443", "--subdomain", "app", "--ca", "a", "--cert", "b", "--key", "c"}, wantCode: 2},
		{name: "tcp invalid port", args: []string{"tcp", "127.0.0.1:3000", "--server", "127.0.0.1:4443", "--remote-port", "70000", "--ca", "a", "--cert", "b", "--key", "c"}, wantCode: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run(tc.args, &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("run(%v) = %d, want %d (stdout=%q stderr=%q)", tc.args, code, tc.wantCode, out.String(), errBuf.String())
			}
		})
	}
}

func TestHelpers(t *testing.T) {
	if got := serverNameFromAddr("127.0.0.1:4443"); got != "127.0.0.1" {
		t.Fatalf("serverNameFromAddr(127.0.0.1:4443) = %q", got)
	}
	if got := serverNameFromAddr(":4443"); got != "localhost" {
		t.Fatalf("serverNameFromAddr(:4443) = %q", got)
	}
	if got := serverNameFromAddr("[::1]:4443"); got != "::1" {
		t.Fatalf("serverNameFromAddr([::1]:4443) = %q", got)
	}
	if got := parseSANs(" localhost , 127.0.0.1 , "); !slices.Equal(got, []string{"localhost", "127.0.0.1"}) {
		t.Fatalf("parseSANs = %v", got)
	}
}

// TestCLIEndToEndSignalShutdown implements Gate F6b:
// builds the static CGO_ENABLED=0 binary, runs pki init/issue, starts real `rift serve`
// and `rift http --headless` processes, verifies live HTTP forwarding with Host: app.localhost,
// and asserts clean exit code 0 on SIGTERM and SIGINT without hanging or orphan processes.
func TestCLIEndToEndSignalShutdown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("relies on POSIX SIGINT/SIGTERM delivery via os.Process.Signal, which Windows does not support")
	}

	binPath := filepath.Join(t.TempDir(), "rift")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build static rift binary: %v\n%s", err, string(out))
	}

	pkiDir := filepath.Join(t.TempDir(), "pki")
	runMustSucceed(t, binPath, "pki", "init", "--out", pkiDir)
	runMustSucceed(t, binPath, "pki", "issue", "--ca", pkiDir, "--cn", "rift-server", "--type", "server", "--sans", "localhost,127.0.0.1")
	runMustSucceed(t, binPath, "pki", "issue", "--ca", pkiDir, "--cn", "client-1", "--type", "client")

	caCert := filepath.Join(pkiDir, "ca.crt")
	srvCert := filepath.Join(pkiDir, "rift-server.crt")
	srvKey := filepath.Join(pkiDir, "rift-server.key")
	cliCert := filepath.Join(pkiDir, "client-1.crt")
	cliKey := filepath.Join(pkiDir, "client-1.key")

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend-Path", r.URL.RequestURI())
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "hello-from-rift-backend")
	}))
	defer backend.Close()
	localAddr := strings.TrimPrefix(backend.URL, "http://")

	signals := []struct {
		name           string
		sig            syscall.Signal
		positionalLast bool
	}{
		{name: "SIGTERM_positional_before_flags", sig: syscall.SIGTERM, positionalLast: false},
		{name: "SIGINT_positional_after_flags", sig: syscall.SIGINT, positionalLast: true},
	}

	for _, tc := range signals {
		t.Run(tc.name, func(t *testing.T) {
			controlAddr := freeTCPAddr(t)
			httpAddr := freeTCPAddr(t)

			serveOut := &syncBuffer{}
			serveCmd := exec.Command(
				binPath, "serve",
				"--control-addr", controlAddr,
				"--http-addr", httpAddr,
				"--base-domain", "localhost",
				"--ca", caCert,
				"--cert", srvCert,
				"--key", srvKey,
			)
			serveCmd.Stdout = serveOut
			serveCmd.Stderr = serveOut
			if err := serveCmd.Start(); err != nil {
				t.Fatalf("start rift serve: %v", err)
			}
			serveDone := make(chan struct{})
			var serveWaitErr error
			go func() {
				serveWaitErr = serveCmd.Wait()
				close(serveDone)
			}()
			t.Cleanup(func() {
				select {
				case <-serveDone:
				default:
					if serveCmd.Process != nil {
						_ = serveCmd.Process.Kill()
					}
					<-serveDone
				}
			})

			waitForTCPOrExit(t, controlAddr, serveDone, &serveWaitErr, serveOut, "rift serve control")
			waitForTCPOrExit(t, httpAddr, serveDone, &serveWaitErr, serveOut, "rift serve http")

			var clientArgs []string
			if tc.positionalLast {
				clientArgs = []string{
					"http",
					"--server", controlAddr,
					"--subdomain", "app",
					"--ca", caCert,
					"--cert", cliCert,
					"--key", cliKey,
					"--headless",
					localAddr,
				}
			} else {
				clientArgs = []string{
					"http",
					localAddr,
					"--server", controlAddr,
					"--subdomain", "app",
					"--ca", caCert,
					"--cert", cliCert,
					"--key", cliKey,
					"--headless",
				}
			}

			clientOut := &syncBuffer{}
			clientCmd := exec.Command(binPath, clientArgs...)
			clientCmd.Stdout = clientOut
			clientCmd.Stderr = clientOut
			if err := clientCmd.Start(); err != nil {
				t.Fatalf("start rift http: %v", err)
			}
			clientDone := make(chan struct{})
			var clientWaitErr error
			go func() {
				clientWaitErr = clientCmd.Wait()
				close(clientDone)
			}()
			t.Cleanup(func() {
				select {
				case <-clientDone:
				default:
					if clientCmd.Process != nil {
						_ = clientCmd.Process.Kill()
					}
					<-clientDone
				}
			})

			// Poll HTTP endpoint until the tunnel is registered and returns 200 OK.
			httpClient := &http.Client{Timeout: 2 * time.Second}
			deadline := time.Now().Add(5 * time.Second)
			var passed bool
			var lastDetail string
			for time.Now().Before(deadline) {
				select {
				case <-clientDone:
					t.Fatalf("rift http exited prematurely: %v\nlogs:\n%s", clientWaitErr, clientOut.String())
				case <-serveDone:
					t.Fatalf("rift serve exited prematurely: %v\nlogs:\n%s", serveWaitErr, serveOut.String())
				default:
				}

				req, err := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/ping?ok=1", nil)
				if err != nil {
					t.Fatalf("NewRequest: %v", err)
				}
				req.Host = "app.localhost"

				resp, err := httpClient.Do(req)
				if err != nil {
					lastDetail = err.Error()
					time.Sleep(25 * time.Millisecond)
					continue
				}
				bodyBytes, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if readErr != nil {
					lastDetail = readErr.Error()
					time.Sleep(25 * time.Millisecond)
					continue
				}
				if resp.StatusCode == http.StatusOK && string(bodyBytes) == "hello-from-rift-backend" {
					if gotPath := resp.Header.Get("X-Backend-Path"); gotPath != "/ping?ok=1" {
						t.Fatalf("X-Backend-Path = %q, want %q", gotPath, "/ping?ok=1")
					}
					passed = true
					break
				}
				lastDetail = resp.Status + ": " + string(bodyBytes)
				time.Sleep(25 * time.Millisecond)
			}
			if !passed {
				t.Fatalf("HTTP tunnel did not become ready before deadline (last=%s)\nserve logs:\n%s\nclient logs:\n%s",
					lastDetail, serveOut.String(), clientOut.String())
			}

			// Send signal to client and assert clean exit code 0.
			if err := clientCmd.Process.Signal(tc.sig); err != nil {
				t.Fatalf("signal rift http (%v): %v", tc.sig, err)
			}
			waitCleanExit(t, "rift http", clientDone, &clientWaitErr, clientCmd, clientOut)

			// Send signal to server and assert clean exit code 0.
			if err := serveCmd.Process.Signal(tc.sig); err != nil {
				t.Fatalf("signal rift serve (%v): %v", tc.sig, err)
			}
			waitCleanExit(t, "rift serve", serveDone, &serveWaitErr, serveCmd, serveOut)
		})
	}
}

func runMustSucceed(t *testing.T, bin string, args ...string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", bin, args, err, string(out))
	}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForTCPOrExit(t *testing.T, addr string, exited <-chan struct{}, waitErr *error, logs *syncBuffer, label string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			t.Fatalf("%s exited early (%v)\nlogs:\n%s", label, *waitErr, logs.String())
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s at %s\nlogs:\n%s", label, addr, logs.String())
}

func waitCleanExit(t *testing.T, label string, done <-chan struct{}, waitErr *error, cmd *exec.Cmd, logs *syncBuffer) {
	t.Helper()
	select {
	case <-done:
		if *waitErr != nil {
			t.Fatalf("%s exited with error: %v (code=%d)\nlogs:\n%s",
				label, *waitErr, cmd.ProcessState.ExitCode(), logs.String())
		}
		if code := cmd.ProcessState.ExitCode(); code != 0 {
			t.Fatalf("%s exit code = %d, want 0\nlogs:\n%s", label, code, logs.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not exit within 5s after signal\nlogs:\n%s", label, logs.String())
	}
}
