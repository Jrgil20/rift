# PLAN DE EJECUCIÓN: rift — Fases Atómicas y Puertas de Validación para Agentes

- **Proyecto:** `github.com/Jrgil20/rift`
- **Spec de referencia:** [`SPEC.md`](SPEC.md)
- **Fecha:** 2026-12-25 (fuente base: Diciembre 2026)
- **Principio rector:** Verificación determinista automatizada en cada fase (ninguna fase se aprueba por inspección visual).
- **Fuente de origen:** `02_PLAN_Fases_Atomicas_y_Validacion_Agentes_rift` (Google Drive)

---

## Sección 1: Reglas Duras para Agentes de Código

1. **Dependencias estrictamente acotadas:** Priorizar biblioteca estándar de Go (`net`, `net/http`, `crypto/tls`, `crypto/x509`, `crypto/ed25519`, `context`, `sync`, `log/slog`, `flag`, `testing`). Dependencias externas permitidas únicamente:
   - `github.com/hashicorp/yamux`
   - `github.com/charmbracelet/bubbletea`
   - `github.com/charmbracelet/lipgloss`
   - `gopkg.in/yaml.v3`
   - `go.uber.org/goleak` (solo en tests)

   Cualquier otra librería requiere aprobación explícita (ver [discrepancia sobre `rate.Limiter` en `SPEC.md` §9](SPEC.md#9-discrepancias-y-puntos-por-confirmar)).
2. **Disciplina de concurrencia:** Prohibido lanzar goroutines huérfanas; toda goroutine debe recibir `context.Context` o canal de cierre explícito y finalizar antes de retornar de los métodos `Close`/`Shutdown`.
3. **Manejo de errores:** Prohibido usar `panic` fuera de errores irrecuperables de inicialización; prohibido ignorar errores de `Close` en rutas de escritura; usar errores centinela o tipados con `fmt.Errorf("%w", err)`.
4. **Pruebas deterministas:** Prohibido depender de `time.Sleep` largos o frágiles para sincronizar tests; usar canales, sincronización explícita, timeouts cortos inyectables (ej. keepalive de 100 ms–150 ms en tests) o polling acotado con deadline.
5. **Aislamiento del plano de datos:** La TUI y el inspector nunca pueden bloquear lecturas/escrituras del túnel; toda telemetría debe pasar por canales acotados no bloqueantes con contador de descartes.
6. **Commits atómicos:** Un commit o PR limpio por fase completada, solo después de pasar 100% la Puerta de Validación de esa fase.

---

## Sección 2: Puerta de Calidad Base (Gate 0 — Obligatoria en Todas las Fases)

Comandos que deben ejecutarse y pasar con código de salida `0` al cerrar cada fase:

```bash
# Formato
test -z "$(gofmt -l .)"

# Análisis estático
go vet ./...

# Linter (con errcheck, govet, staticcheck, ineffassign, bodyclose, gosec básico)
golangci-lint run ./...

# Tests + Race Detector
go test -race -count=1 -timeout 60s ./...

# Compilación estática
CGO_ENABLED=0 go build -o bin/rift ./cmd/rift
```

Además:

- **Detección de fugas:** `TestMain` con `goleak.VerifyTestMain(m)` en todos los paquetes con concurrencia (`faultnet`, `registry`, `mux`, `proxy`, `server`, `client`, `inspector`).

---

## Sección 3: Roadmap de Fases Atómicas (Fases 0 a 7)

### Tabla Resumen de Fases

| Fase | Entregable Principal | Paquetes Afectados | Validación Clave Adicional a Gate 0 |
| :--- | :--- | :--- | :--- |
| Fase 0 | Bootstrap, CI, Makefile y `FaultConn` | repo raíz, `internal/faultnet` | Tests de latencia, blackhole y RST en `FaultConn` |
| Fase 1 | PKI Ed25519 y Handshake mTLS 1.3 | `internal/pki`, `cmd/rift` (`pki`) | Matriz de rechazo mTLS (sin cert, CA ajena, expirado) |
| Fase 2 | Protocolo Control, ACL CN y Takeover | `internal/protocol`, `internal/acl`, `internal/registry` | Fuzz/oversize framing, matriz ACL, 50 goroutines en takeover |
| Fase 3 | Núcleo L4 TCP sobre `yamux` + Reconexión | `internal/mux`, `internal/proxy`, `internal/server`, `internal/client` | E2E con `FaultConn`: corte RST, half-open y SHA-256 10 MB |
| Fase 4 | Plano L7 HTTP/1.1 + WebSocket + Host | `internal/proxy`, `internal/server` | E2E multi-subdominio, WebSocket 100 msgs, anti-slowloris |
| Fase 5 | Inspector 64 KB + Replay + Headless | `internal/inspector`, `internal/client`, `internal/server` | Truncado 200 KB → 64 KB, bypass WS/SSE, saturación sin bloqueo |
| Fase 6 | TUI Bubble Tea e Integración CLI | `internal/tui`, `cmd/rift` | Tests de máquina de estados Bubble Tea + SIGINT/SIGTERM limpio |
| Fase 7 | Benchmarks, `tc netem` y README técnico | `bench/`, `scripts/`, `README.md` | Benchmarks reproducibles (`-benchmem`) y reporte final |

---

### Detalle Operativo por Fase

#### Fase 0 — Bootstrap del Repositorio, CI y Harness `FaultConn`

- **Alcance:** Inicializar `go.mod` (`github.com/Jrgil20/rift`), crear `Makefile` con targets `lint`, `test`, `race`, `build` y `bench`, archivo `.golangci.yml`, `.gitignore`, workflow `.github/workflows/ci.yml` y el paquete `internal/faultnet` implementando `FaultConn` (latencia/jitter, blackhole silencioso, corte RST abrupto y throttling).
- **Puerta de Validación (Gate F0):** Gate 0 completo + tests en `internal/faultnet` que verifiquen:
  - (a) retardo medible dentro del rango esperado,
  - (b) bloqueo en modo blackhole que se desbloquea al cancelar deadline,
  - (c) error inmediato en modo RST concurrente sin race conditions ni goroutines fugadas.

#### Fase 1 — PKI Local Ed25519 y Handshake mTLS 1.3

- **Alcance:** Implementar `internal/pki` (generación CA, emisión servidor/cliente con Ed25519 y SANs, bundle efímero en memoria para tests, constructores `tls.Config` con `MinVersion` TLS 1.3 y `RequireAndVerifyClientCert`) y subcomandos CLI `rift pki init` y `rift pki issue`.
- **Puerta de Validación (Gate F1):** Gate 0 completo + pruebas de conexión TCP+TLS real validando:
  - (a) handshake exitoso con cert emitido por la CA y extracción exacta del CN,
  - (b) rechazo obligatorio sin certificado cliente,
  - (c) rechazo obligatorio con cert firmado por otra CA,
  - (d) rechazo obligatorio con cert expirado,
  - (e) verificación de negociación TLS 1.3.

#### Fase 2 — Protocolo de Control, ACL por CN y Registro con Takeover Atómico

- **Alcance:** Implementar framing binario (versión `0x01`, tipo, longitud Big-Endian máx. 64 KB + JSON) en `internal/protocol`; carga y evaluación de YAML ACL por CN (subdominios con wildcard, rangos de puertos TCP y política deny-by-default cuando existe archivo) en `internal/acl`; y registro concurrente de sesiones con takeover atómico por mismo CN en `internal/registry`.
- **Puerta de Validación (Gate F2):** Gate 0 completo +
  - (a) table-driven tests rechazando tramas con versión inválida, JSON corrupto o longitud mayor a 64 KB sin asignar memoria excesiva,
  - (b) matriz de permisos ACL cubriendo permitido, denegado, comodines y modo sin ACL,
  - (c) test de estrés con 50 goroutines registrando y ejecutando takeovers concurrentes verificando que el cleanup tardío de una sesión vieja nunca borra la sesión nueva y que el CN ajeno siempre recibe `ERR_RESOURCE_IN_USE`.

#### Fase 3 — Núcleo L4 (TCP) sobre `yamux` + Reconexión Automática

- **Alcance:** Implementar `internal/mux`, puente L4 con half-close en `internal/proxy`, servidor de control + listeners TCP en `internal/server` y cliente TCP con reconexión exponencial + jitter en `internal/client`. Exponer subcomandos básicos `rift serve` y `rift tcp` en modo `--headless`.
- **Puerta de Validación (Gate F3):** Gate 0 completo + tests de integración E2E con `FaultConn`:
  1. Transferencia bidireccional de 10 MB a través de **5 conexiones concurrentes** verificando hash SHA-256 idéntico *(nota: `SPEC.md` §8.2 exige ≥ 10 streams; ver [`SPEC.md` §9](SPEC.md#9-discrepancias-y-puntos-por-confirmar))*.
  2. Inyección de corte TCP abrupto (RST): el cliente reconecta automáticamente y reanuda tráfico en menos de 2 segundos.
  3. Inyección de blackhole (half-open TCP) con keepalive corto (`150ms`; *nota: `SPEC.md` §5.1 indica `100ms`*): el cliente detecta caída, reconecta y el servidor ejecuta takeover por mismo CN devolviendo el mismo puerto sin errores ni fugas en `goleak`.

#### Fase 4 — Plano L7 (HTTP/1.1 + WebSocket) y Ruteo por Subdominio

- **Alcance:** Agregar listener HTTP público en `internal/server` con `ReadHeaderTimeout=5s`, extracción de subdominio desde `Host` (`*.localhost`), y `ReverseProxy` con `Transport` respaldado por streams `yamux` en `internal/proxy`. Habilitar subcomando `rift http --headless`.
- **Puerta de Validación (Gate F4):** Gate 0 completo + tests E2E con `httptest`:
  1. Dos clientes simultáneos exponiendo subdominios distintos (`app1.localhost` y `app2.localhost`) atendiendo 100 requests concurrentes cada uno sin cruce de respuestas.
  2. Preservación de headers, query params, métodos `GET`/`POST`/`PUT` y códigos de estado.
  3. Subdominio inexistente retorna `404`/`502` controlado *(nota: `SPEC.md` §5.3 fija `502 Bad Gateway` en JSON)*.
  4. Túnel WebSocket real enviando y recibiendo 100 frames bidireccionales sin pérdida.
  5. Test anti-slowloris: conexión TCP que envía headers incompletos es cerrada por el servidor al vencer `ReadHeaderTimeout`.

#### Fase 5 — Inspector L7 (Captura 64 KB + Replay) y Modo Headless Completo

- **Alcance:** Implementar `internal/inspector` (ring buffer concurrente de 500 entradas, captura truncada a 64 KB con flags `req_truncated`/`resp_truncated`, bypass automático para WebSocket y `text/event-stream`, canal acotado no bloqueante con `dropped_events`), función de Replay hacia el target local en `internal/client`, y soporte completo de `--headless` con `slog` JSON + endpoint opcional `/metrics` (Prometheus texto plano sin dependencias pesadas) y `/debug/pprof`.
- **Puerta de Validación (Gate F5):** Gate 0 completo + tests dedicados:
  1. Payload HTTP de 200 KB: el cliente final recibe los 200 KB intactos (SHA-256 exacto), mientras el inspector guarda exactamente 64 KB y marca `truncated=true`.
  2. Tráfico SSE (`text/event-stream`) y WebSocket: se registra la entrada de metadatos pero el body no se bufferiza ni retiene el stream.
  3. Replay: ejecutar Replay de un `POST` capturado golpea nuevamente el servidor local mock y añade una entrada nueva con `replayed=true`.
  4. Saturación de telemetría: con consumidor pausado y 2.000 requests seguidos, el túnel no se bloquea y `dropped_events > 0`.

#### Fase 6 — TUI en Vivo (Bubble Tea) e Integración CLI Final

- **Alcance:** Implementar `internal/tui` con Bubble Tea + Lipgloss (cabecera de estado/takeover/reconexiones/p50/p95/dropped, tabla navegable de requests, panel detalle headers/body 64 KB, tecla `r` para Replay, `c` para limpiar, `q`/`Ctrl+C` para salida limpia) y pulir flags, textos de ayuda y códigos de salida en `cmd/rift`.
- **Puerta de Validación (Gate F6):** Gate 0 completo +
  - (a) tests unitarios del modelo Bubble Tea alimentando mensajes sintéticos (`tea.Msg`) para verificar navegación, actualización de p50/p95, truncamiento visual y disparo de Replay sin requerir TTY,
  - (b) test de proceso real con `os/exec` ejecutando el binario compilado (`serve` + `http --headless`) y enviando `SIGINT`/`SIGTERM` verificando salida limpia con código `0` y cero procesos huérfanos.

#### Fase 7 — Benchmarks Reproducibles, Script `tc netem` y Documentación de Portafolio

- **Alcance:** Crear suite de benchmarks en `bench/` (comparativa directo vs túnel L4 y L7 en loopback: throughput MB/s, requests/s, latencia p50/p95/p99 y `allocs/op` con `-benchmem`), script opcional `scripts/netem_stress.sh` para pruebas con pérdida/latencia real en Linux, y actualizar `README.md` técnico con diagrama de arquitectura, trade-offs, instrucciones rápidas de demo local y tabla de benchmarks.
- **Puerta de Validación (Gate F7):** Gate 0 completo + ejecución limpia de `make bench` generando resultados reproducibles y verificación de que el binario estático final arranca y ejecuta el flujo completo `pki` → `serve` → `http` → `curl` → `replay`.

---

## Sección 4: Prompt Maestro de Arranque para Agentes (Copiar y Pegar por Fase)

```text
Lee SPEC.md y PLAN.md en la raíz del repositorio. Implementa exclusivamente la Fase [N] respetando las Reglas Duras de la Sección 1 y los contratos exactos de la SPEC. No modifiques alcance de fases futuras. Antes de terminar, ejecuta todas las comprobaciones de Gate 0 y Gate F[N] (gofmt, go vet, golangci-lint, go test -race -count=1 ./..., goleak y build CGO_ENABLED=0). Si algo falla, corrígelo y vuelve a ejecutar hasta lograr 0 errores. Al concluir, entrega únicamente: archivos creados/modificados, salida resumida de cada comando de validación y cualquier desviación técnica detectada.
```
