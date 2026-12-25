# rift

Túnel inverso L4/L7 multiplexado en Go empaquetado en un único binario estático (`CGO_ENABLED=0`), con mTLS 1.3 basado en PKI local Ed25519, ACL opcional por CN, takeover atómico de sesiones e inspector L7 con Replay y TUI en vivo.

## Stack

- **Lenguaje:** Go `1.26` (binario único estático con `CGO_ENABLED=0`, sin libc/glibc).
- **Transporte y seguridad:** Biblioteca estándar (`net`, `net/http`, `crypto/tls`, `crypto/x509`, `crypto/ed25519`) + `github.com/hashicorp/yamux`.
- **Interfaz y configuración:** `charm.land/bubbletea/v2`, `charm.land/lipgloss/v2`, `gopkg.in/yaml.v3`.
- **Pruebas:** `go test -race`, `go.uber.org/goleak`, simulador `FaultConn` en memoria (`internal/faultnet`) y script opcional `scripts/netem_stress.sh` (`tc netem`).

## Arquitectura

Un cliente (`rift tcp` o `rift http`) establece un único socket TCP + TLS 1.3 mutuo contra `rift serve` e inicializa una sesión `yamux`. El **Stream 1** transporta el protocolo de control (framing binario TLV `0x01` ≤ 64 KB + JSON para registro, ACL, takeover atómico por CN, `Ping`/`Pong` y `ShutdownNotice`), mientras los streams adicionales despachan tráfico L4 (TCP crudo con propagación de half-close) o L7 (HTTP/1.1 y WebSocket enrutados por `Host` `*.localhost`). En el cliente, un inspector L7 desacoplado captura hasta 64 KB por cuerpo en un ring buffer de 500 entradas para TUI o Replay sin bloquear el plano de datos (canal acotado con `dropped_events`).

```mermaid
flowchart LR
    EXT["Cliente Público\n(HTTP/WS o TCP)"] --> SRV["rift serve\n(Control mTLS + L7 HTTP + L4 TCP)"]
    SRV <-->|"TCP + TLS 1.3 (mTLS)\n+ yamux (Stream 1: Control, N: Datos)"| CLI["rift http / rift tcp\n(TUI o --headless)"]
    CLI -->|"io.Copy / HTTP"| LOC["Servicio Local\n(NAT/CGNAT)"]
    CLI -.->|"chan Entry (1024)\nno bloqueante"| INSP["Inspector L7\n(Ring Buffer 500 x 64 KB)"]
    INSP -.->|"Replay (timeout 30s)"| LOC
```

Decisiones arquitectónicas congeladas en [`docs/adr/`](docs/adr/) ([ADR-0001](docs/adr/0001-transporte-tls13-yamux.md) a [ADR-0006](docs/adr/0006-harness-faultconn-y-netem.md)) y especificación completa en [`SPEC.md`](SPEC.md).

## Setup y Demo Local

Requisitos: Go `1.26+` y `golangci-lint` (opcional para `make lint`).

1. Compilar el binario estático:

```bash
make build
# Genera bin/rift (ELF estático, CGO_ENABLED=0)
```

2. Generar la PKI local (CA raíz + certificados servidor y cliente):

```bash
./bin/rift pki init --out ./pki-demo
./bin/rift pki issue --ca ./pki-demo --cn rift-server --type server --sans localhost,127.0.0.1
./bin/rift pki issue --ca ./pki-demo --cn dev-client --type client
```

3. Arrancar el servidor de borde (`rift serve`):

```bash
./bin/rift serve \
  --control-addr 127.0.0.1:4443 \
  --http-addr 127.0.0.1:8080 \
  --base-domain localhost \
  --ca ./pki-demo/ca.crt \
  --cert ./pki-demo/rift-server.crt \
  --key ./pki-demo/rift-server.key
```

4. En otra terminal, exponer un servicio HTTP local (por ejemplo en `127.0.0.1:3000`):

```bash
./bin/rift http 127.0.0.1:3000 \
  --server 127.0.0.1:4443 \
  --subdomain app \
  --ca ./pki-demo/ca.crt \
  --cert ./pki-demo/dev-client.crt \
  --key ./pki-demo/dev-client.key
```

Usa `--headless` para desactivar la TUI en contenedores o CI (emite logs JSON por `stdout`).

5. Probar el túnel con `curl`:

```bash
curl -H "Host: app.localhost" http://127.0.0.1:8080/
```

En la TUI puedes navegar con `j`/`k`, abrir detalle con `Enter`, reenviar una petición con `r` (Replay), limpiar con `c` y salir con `q` o `Ctrl+C`.

## Benchmarks (Loopback Linux x86_64, Go 1.24.3)

Ejecutados con `go test -bench=. -benchmem -benchtime=200ms -run='^$' ./bench/...` (reproducible vía `make bench`):

| Benchmark | Rendimiento | p50 | p95 | p99 | B/op | allocs/op |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `DirectTCP_Throughput` (1 MiB) | `3461.57 MB/s` | — | — | — | `0` | `0` |
| `RiftL4_Throughput` (1 MiB) | `219.25 MB/s` | — | — | — | `14486` | `141` |
| `DirectTCP_Latency` (64 B) | — | `0.017 ms` | `0.044 ms` | `0.091 ms` | `0` | `0` |
| `RiftL4_Latency` (64 B) | — | `0.239 ms` | `0.489 ms` | `0.647 ms` | `241` | `6` |
| `DirectHTTP/GET` | `5677 req/s` | `0.157 ms` | `0.350 ms` | `0.541 ms` | `6833` | `77` |
| `RiftL7_HTTP/GET` | `1816 req/s` | `0.512 ms` | `1.006 ms` | `1.475 ms` | `47310` | `176` |
| `DirectHTTP/POST` | `5433 req/s` | `0.152 ms` | `0.401 ms` | `0.869 ms` | `7952` | `91` |
| `RiftL7_HTTP/POST` | `1413 req/s` | `0.674 ms` | `1.161 ms` | `1.666 ms` | `49513` | `204` |

- **Overhead L4 p95 medido:** `+0.45 ms` (requisito `SPEC.md` §8.2: `< 5.0 ms`).
- **Trade-offs principales:** mTLS 1.3 + multiplexación `yamux` en un único socket TCP evita abrir múltiples conexiones y atraviesa firewalls corporativos a cambio del costo de cifrado y framing por stream; el inspector L7 acota RAM (500 × 64 KB) y descarta eventos bajo saturación (`dropped_events`) para no bloquear el plano de datos.

## Comandos

| Comando | Qué hace |
| :--- | :--- |
| `make gate0` | Ejecuta `fmt`, `vet`, `lint`, `race` y `build` estático |
| `make race` | Ejecuta todos los tests (unitarios + E2E + `goleak`) con `-race` |
| `make bench` | Ejecuta benchmarks reproducibles directo vs túnel L4/L7 con `-benchmem` |
| `make build` | Compila binario estático `bin/rift` (`CGO_ENABLED=0`) |
| `scripts/netem_stress.sh --dry-run` | Valida el harness opcional de latencia/pérdida real con `tc netem` en Linux |

## Estructura del repo

```text
rift/
├── cmd/rift/        # CLI (pki, serve, http, tcp), TUI y test de ciclo de vida SIGINT/SIGTERM
├── internal/
│   ├── pki/         # CA/certificados Ed25519, bundle efímero y tls.Config mTLS 1.3
│   ├── acl/         # Parser YAML de ACL por CN, wildcards y rangos TCP
│   ├── protocol/    # Framing binario TLV (0x01, <= 64 KB) y mensajes JSON
│   ├── registry/    # Registro concurrente con UUIDv4 y takeover atómico por CN
│   ├── mux/         # Configuración y wrappers de ciclo de vida yamux
│   ├── proxy/       # Puente L4 con half-close y ReverseProxy L7 (HTTP/WS/SSE)
│   ├── server/      # Listeners mTLS/HTTP/TCP, takeover de listeners, /metrics y /pprof
│   ├── client/      # Reconexión exponencial + jitter, despacho L4 y tap L7
│   ├── inspector/   # Ring buffer 500x64 KB, bypass WS/SSE, canal no bloqueante y Replay
│   ├── tui/         # Interfaz Bubble Tea + Lipgloss navegable sin bloquear datos
│   └── faultnet/    # FaultConn (latencia/jitter, blackhole, RST, token bucket stdlib)
├── e2e/             # Suite E2E completa (Gates F3, F4 y F5 con FaultConn y goleak)
├── bench/           # Benchmarks reproducibles directo vs L4/L7 (-benchmem)
├── scripts/         # Script opcional netem_stress.sh (tc netem Linux)
├── docs/            # ADRs (0001–0006) y dossier de revisión
├── SPEC.md          # Especificación SDD completa
├── PLAN.md          # Roadmap atómico Fases 0–7 y puertas de validación
└── AGENTS.md        # Reglas operativas para agentes de código
```

## Licencia

MIT — ver [`LICENSE`](LICENSE).
