# Dossier de Revisión de Planes (Pre-Fase 0) — rift

- **Fecha:** 2026-12-25
- **Estado:** Cerrado — Fases 0–7 implementadas, auditoría adversarial aplicada y decisiones registradas en [`SPEC.md` §9](../SPEC.md#9-decisiones-cerradas-y-endurecimiento-aplicado)
- **Alcance revisado:** [`SPEC.md`](../SPEC.md), [`PLAN.md`](../PLAN.md), [`AGENTS.md`](../AGENTS.md), [`docs/adr/`](adr/README.md) (ADR-0001 a ADR-0006) y [`.agents/skills.json`](../.agents/skills.json)

Este documento concentra todo lo necesario para revisar y aprobar la arquitectura, los contratos y el plan de ejecución **antes** de escribir la primera línea de código de la Fase 0.

---

## 1. Orden recomendado de lectura

1. [`README.md`](../README.md) — Visión general, stack, diagrama y comandos previstos.
2. [`SPEC.md`](../SPEC.md) — Especificación SDD completa (arquitectura, PKI/mTLS, protocolo, L4/L7, inspector, CLI, `FaultConn` y NFRs).
3. [`docs/adr/README.md`](adr/README.md) — Las 6 decisiones arquitectónicas congeladas y sus trade-offs.
4. [`PLAN.md`](../PLAN.md) — Reglas duras, Gate 0, roadmap atómico Fases 0–7 y prompt maestro por fase.
5. [`AGENTS.md`](../AGENTS.md) — Contrato operativo que aplicarán los agentes de código.
6. [`.agents/skills.json`](../.agents/skills.json) — 18 skills activos de `dev-ai-toolkit` para `rift`.

---

## 2. Decisiones bloqueantes por confirmar (`SPEC.md` §9)

Ninguna de estas diferencias entre las dos fuentes de Drive se resolvió en silencio. Marcar cada decisión antes de abrir la fase afectada:

| # | Fase | Tema | `SPEC.md` (fuente 01) | `PLAN.md` (fuente 02) | Decisión |
| :--- | :--- | :--- | :--- | :--- | :--- |
| D1 | Fase 0 | Token bucket en `FaultConn` | Usa `rateLimiter *rate.Limiter` (`golang.org/x/time/rate`) | §1 no autoriza `golang.org/x/time/rate` | [ ] Stdlib propia · [ ] Aprobar `golang.org/x/time/rate` |
| D2 | Fase 0 | Versión mínima de Go en `go.mod` | No fijada (entorno actual: `go1.24.3`) | No fijada | [ ] `go 1.24` · [ ] Otra: `____` |
| D3 | Fase 2 | Catálogo completo de `error_code` en `RegisterResp` | Solo define `ERR_UNAUTHORIZED` y `ERR_RESOURCE_IN_USE` | No enumera códigos adicionales | [ ] Congelar lista (p. ej. `ERR_INVALID_REQUEST`, `ERR_MAX_TUNNELS`, `ERR_VERSION_MISMATCH`) |
| D4 | Fase 2 | Generación de `session_id` (UUIDv4) | Referenciado en §4.3 | Sin librería externa UUID autorizada | [ ] Implementar con `crypto/rand` en stdlib |
| D5 | Fase 3 | Concurrencia en integridad L4 | ≥ 10 streams concurrentes de ≥ 10 MB (§8.2) | 5 conexiones concurrentes de 10 MB (Gate F3) | [ ] ≥ 10 streams · [ ] 5 conexiones |
| D6 | Fase 3 | `KeepAliveInterval` en tests | `100ms` (§5.1) | `150ms` (Gate F3) | [ ] `100ms` · [ ] `150ms` |
| D7 | Fase 4 | HTTP status para subdominio inexistente | `502 Bad Gateway` en JSON (§5.3) | `404/502` controlado (Gate F4) | [ ] `502 Bad Gateway` · [ ] `404 Not Found` |
| D8 | Fases 3–6 | Flags CLI y defaults | `--pprof` sin dirección explícita; `--metrics-addr` ausente en `tcp`; default de `--base-domain` no fijado | Igual | [ ] Definir flags y defaults exactos |

---

## 3. Hallazgos técnicos y de seguridad para revisar antes de implementar

Observaciones detectadas al auditar la coherencia entre `SPEC.md` y `PLAN.md` (no cambian el alcance acordado, pero conviene fijar el criterio antes de codificar):

### Seguridad, PKI y ACL (Fases 1–2)
- [ ] **Permisos de claves privadas:** Definir permisos explícitos al escribir `ca.key` y claves emitidas (`0600`) y directorios (`0700`) en `rift pki init` / `issue`.
- [ ] **Validación de `subdomain`:** Definir regex/reglas estrictas (DNS label válido, longitud, minúsculas, rechazo de vacíos/puntos/wildcards desde el cliente) para evitar colisiones o bypass de ACL.
- [ ] **Interacción `max_tunnels` + takeover:** Confirmar que un takeover sobre un recurso ya poseído por el mismo CN **no** sea rechazado cuando el CN ya está en `max_tunnels`.
- [ ] **Rechazo de `CN` vacío / caracteres de control:** Confirmar sanitización/validación del `CommonName` antes de usarlo en logs y comparaciones ACL.

### Protocolo de control y ciclo de vida (Fases 2–3)
- [ ] **Revisión de `client_version`:** Confirmar si `rift serve` valida compatibilidad de `client_version` o la registra solo como metadato informativo.
- [ ] **Timeout de `Ping`/`Pong` de aplicación:** `SPEC.md` §4.2 define los mensajes pero no el intervalo ni el umbral de timeout (ni cómo se coordina con el keepalive de `yamux`).
- [ ] **Comportamiento tras `ShutdownNotice`:** Fijar tiempo máximo de drenado antes de cerrar streams activos.

### Plano de datos L4 y L7 (Fases 3–4)
- [ ] **Puerto L4 y takeover:** Confirmar si `remote_port: 0` (puerto efímero) conserva el puerto en un takeover o asigna uno nuevo; Gate F3 espera que el servidor devuelva el mismo puerto.
- [ ] **Cabeceras de proxy en L7:** Definir preservación o sobrescritura de `Host`, `X-Forwarded-For` y `X-Forwarded-Proto` en `httputil.ReverseProxy`.
- [ ] **Streaming SSE en `ReverseProxy`:** Verificar uso de `FlushInterval: -1` (o equivalente) en `httputil.ReverseProxy` para que `text/event-stream` entregue eventos en tiempo real sin buffering (requerido por Gate F5).
- [ ] **`Host` inválido o sin subdominio:** Confirmar respuesta esperada cuando llega una petición con IP literal o el `base-domain` raíz sin subdominio.

### Inspector, TUI y observabilidad (Fases 5–6)
- [ ] **Percentiles `p50`/`p95` vs `p99`:** `SPEC.md` §6.4 menciona `p50`/`p95` en la cabecera TUI; `PLAN.md` Fase 7 incluye `p99` en benchmarks. Confirmar si `p99` se calcula solo en `bench/` o también en TUI/métricas.
- [ ] **Redacción de cabeceras sensibles:** Definir si `Authorization`, `Cookie` y `Set-Cookie` se redactan en logs JSON (`--headless`) y/o en el ring buffer del inspector.
- [ ] **Seguridad de Replay:** Confirmar que el Replay construye la URL destino siempre contra el `local-addr` configurado (ignorando `Host`/esquema arbitrario del registro capturado).
- [ ] **`--pprof` seguro por defecto:** Confirmar que, si se habilita `--pprof`, escuche solo en loopback (`127.0.0.1`) salvo indicación explícita.

### Verificación y operación (Fases 0–7)
- [ ] **Contrato de oráculo (`adversarial-verification`):** Decidir si antes de las Fases 1–4 se congelan hashes con `oracle-lock.sh` para `SPEC.md` y tests de contrato, y si se usa agente falsificador en contexto limpio en fases críticas (mTLS, ACL, takeover).
- [ ] **Política de `.agents/skills.json` en Git:** Decidir si se versiona en `rift` (apunta a `~/Jrgil20/dev-ai-toolkit/...`) o si se ignora en `.gitignore` cuando se cree en Fase 0.
- [ ] **Paquetes con `goleak`:** Confirmar si `internal/tui` (además de los 7 paquetes ya listados en Gate 0) llevará `TestMain` con `goleak.VerifyTestMain(m)`.

---

## 4. Trazabilidad Fase → Paquetes → ADRs → NFRs → Skills del toolkit

| Fase | Paquetes principales | ADRs | NFR / Gate clave | Skills de `dev-ai-toolkit` aplicables |
| :--- | :--- | :--- | :--- | :--- |
| **0** | raíz, `internal/faultnet` | [ADR-0006](adr/0006-harness-faultconn-y-netem.md) | Gate 0, latencia/blackhole/RST, `goleak` | `test-driven-development`, `test-strategy`, `anti-slop-pipeline`, `commit-and-pr` |
| **1** | `internal/pki`, `cmd/rift` (`pki`) | [ADR-0003](adr/0003-mtls-pki-ed25519-acl-cn.md) | TLS 1.3 + `RequireAndVerifyClientCert`, matriz de rechazo | `test-driven-development`, `security-audit`, `adversarial-verification` |
| **2** | `internal/protocol`, `internal/acl`, `internal/registry` | [ADR-0003](adr/0003-mtls-pki-ed25519-acl-cn.md), [ADR-0004](adr/0004-takeover-atomico-por-cn.md) | Frame ≤ 64 KB, ACL deny-by-default, 50 goroutines takeover | `property-based-testing`, `mutation-testing`, `adversarial-verification`, `security-audit` |
| **3** | `internal/mux`, `internal/proxy`, `internal/server`, `internal/client` | [ADR-0001](adr/0001-transporte-tls13-yamux.md), [ADR-0002](adr/0002-capas-l4-y-l7-superpuesta.md), [ADR-0004](adr/0004-takeover-atomico-por-cn.md) | SHA-256 10 MB, reconexión RST/half-open < 2 s | `real-integration-testing`, `systematic-debugging`, `clean-architecture`, `architecture-fitness-functions` |
| **4** | `internal/proxy`, `internal/server` | [ADR-0002](adr/0002-capas-l4-y-l7-superpuesta.md) | Multi-subdominio, WS 100 frames, anti-slowloris | `real-integration-testing`, `security-audit`, `code-review` |
| **5** | `internal/inspector`, `internal/client`, `internal/server` | [ADR-0005](adr/0005-tui-bubbletea-inspector-headless.md) | Truncado 200 KB → 64 KB, bypass WS/SSE, Replay, `dropped_events > 0` | `property-based-testing`, `adversarial-verification`, `code-review` |
| **6** | `internal/tui`, `cmd/rift` | [ADR-0005](adr/0005-tui-bubbletea-inspector-headless.md) | Tests `tea.Msg` sin TTY, `SIGINT`/`SIGTERM` limpio | `test-strategy`, `verification-before-completion`, `code-review` |
| **7** | `bench/`, `scripts/`, `README.md` | [ADR-0006](adr/0006-harness-faultconn-y-netem.md) | Overhead L4 p95 < 5 ms, `make bench`, flujo E2E completo | `tech-docs`, `design-doc-mermaid`, `verification-metrics`, `verification-before-completion` |

---

## 5. Estado verificado del entorno local

Comprobación de solo lectura realizada el `2026-12-25` en este entorno:

| Herramienta | Estado | Detalle |
| :--- | :--- | :--- |
| `go` | Disponible | `go1.24.3 linux/amd64` (`/usr/local/go/bin/go`) |
| `golangci-lint` | **Faltante** | Requerido por Gate 0 (`PLAN.md` §2); instalar antes de cerrar la Fase 0 |
| `make` | Disponible | `/usr/bin/make` |
| `git` | Disponible | `/usr/bin/git` (`origin` → `github.com/Jrgil20/rift.git`, rama `main` sin commits) |
| `tc` | Disponible | `/usr/sbin/tc` (opcional para `scripts/netem_stress.sh` en Fase 7) |
| `python3` | Disponible | `/opt/pyenv/shims/python3` |
| `dev-ai-toolkit` | Listo | `~/Jrgil20/dev-ai-toolkit` en `af0f859` + submódulo `external/cloudflare-security-audit` (`c1c8a8c`); 18/18 skills validados |

---

## 6. Criterio de salida ("Listo para Fase 0")

- [ ] Decisiones `D1`–`D8` (al menos `D1` y `D2` para Fase 0) resueltas y reflejadas en `SPEC.md` y `PLAN.md`.
- [ ] Puntos de §3 relevantes para Fases 0–2 acordados (o anotados como fuera de alcance de la v1).
- [ ] Política de `.agents/skills.json` y verificación adversarial/anti-slop definida.
- [ ] `golangci-lint` disponible en el entorno de ejecución (o planificado en el bootstrap de Fase 0).
- [ ] Commit documental inicial en `main` aprobado.
