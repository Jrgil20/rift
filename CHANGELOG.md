# Changelog

Todos los cambios notables de **rift** se documentan en este archivo.
El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y las fechas usan `YYYY-MM-DD`.

## [Unreleased]

### Added

- **Documentación fundacional:** `SPEC.md`, `PLAN.md`, `AGENTS.md`, `docs/adr/0001`–`0006`, `docs/PLAN_REVIEW.md` y `.agents/skills.json`.
- **Fase 0 — Bootstrap y `FaultConn`:** `go.mod`, `Makefile`, `.golangci.yml`, `.gitignore`, `.github/workflows/ci.yml` e `internal/faultnet` (latencia/jitter, blackhole con cancelación por deadline, RST abrupto y token bucket en stdlib, con `goleak`).
- **Fase 1 — PKI Ed25519 y mTLS 1.3:** `internal/pki` (CA 5 años, emisión server/client 1 año con SANs, bundle efímero en memoria, `tls.Config` con TLS 1.3 y `RequireAndVerifyClientCert`, extracción estricta de CN).
- **Fase 2 — Protocolo, ACL y Registro:** `internal/protocol` (framing TLV `0x01` ≤ 64 KB + JSON), `internal/acl` (YAML por CN con wildcards, rangos de puertos TCP y `max_tunnels`) e `internal/registry` (UUIDv4 en stdlib, takeover atómico por CN con cleanup `WaitGroup` y `goleak`).
- **Fase 3 — Núcleo L4 sobre `yamux` y reconexión:** `internal/mux`, `internal/proxy` (puente L4 con propagación de half-close), `internal/server` (listeners TCP dinámicos y reutilización en takeover), `internal/client` (backoff exponencial + jitter) y suite E2E `e2e/l4_e2e_test.go`.
- **Fase 4 — Plano L7 HTTP/1.1 + WebSocket:** enrutamiento por subdominio `Host` (`*.localhost`), `httputil.ReverseProxy` con `FlushInterval: -1`, `ReadHeaderTimeout` anti-slowloris, `502 Bad Gateway` JSON para subdominios inexistentes y suite E2E `e2e/l7_e2e_test.go` (multi-subdominio + WebSocket 100 frames).
- **Fase 5 — Inspector L7 y modo `--headless`:** `internal/inspector` (ring buffer 500×64 KB, truncado transparente, bypass WS/SSE, canal acotado no bloqueante con `dropped_events`, Replay contra target local), tap L7 en `internal/client` y endpoints `/metrics` y `/debug/pprof/`.
- **Fase 6 — TUI Bubble Tea e integración CLI:** `internal/tui` (cabecera de estado/métricas p50/p95/dropped, tabla navegable, panel detalle, Replay `r`, limpiar `c`, salida `q`/`Ctrl+C`) y `cmd/rift` (`pki init`, `pki issue`, `serve`, `http`, `tcp` con manejo limpio de `SIGINT`/`SIGTERM` verificado en test de proceso real).
- **Fase 7 — Benchmarks, `tc netem` y README técnico:** `bench/bench_test.go`, `scripts/netem_stress.sh` y tabla de benchmarks + guía de demo local en `README.md`.
