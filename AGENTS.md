# AGENTS.md — rift

Túnel inverso L4/L7 multiplexado en Go (binario único estático, `CGO_ENABLED=0`).
Fuentes de verdad: [`SPEC.md`](SPEC.md), [`PLAN.md`](PLAN.md) y [`docs/adr/`](docs/adr/).

## Reglas duras

1. **Alcance por fase:** Implementar exclusivamente la fase solicitada de [`PLAN.md`](PLAN.md). No adelantar ni modificar alcance de fases futuras.
2. **Dependencias estrictamente acotadas:** Priorizar biblioteca estándar de Go. Únicas dependencias externas autorizadas:
   - `github.com/hashicorp/yamux`
   - `github.com/charmbracelet/bubbletea`
   - `github.com/charmbracelet/lipgloss`
   - `gopkg.in/yaml.v3`
   - `go.uber.org/goleak` (solo en tests)

   Cualquier otra librería requiere aprobación explícita del usuario.
3. **Disciplina de concurrencia:** Prohibido lanzar goroutines huérfanas. Toda goroutine debe recibir `context.Context` o canal de cierre explícito y finalizar antes de retornar de `Close`/`Shutdown`.
4. **Manejo de errores:** Prohibido usar `panic` fuera de errores irrecuperables de inicialización; prohibido ignorar errores de `Close` en rutas de escritura; usar errores centinela o tipados con `fmt.Errorf("%w", err)`.
5. **Pruebas deterministas:** Prohibido depender de `time.Sleep` largos o frágiles para sincronizar tests; usar canales, sincronización explícita, timeouts cortos inyectables o polling acotado con deadline.
6. **Aislamiento del plano de datos:** La TUI y el inspector nunca pueden bloquear lecturas/escrituras del túnel; toda telemetría pasa por canales acotados no bloqueantes con contador atómico `dropped_events`.
7. **Ambigüedades abiertas:** Antes de implementar una fase afectada por algún punto de [`SPEC.md` §9](SPEC.md#9-discrepancias-y-puntos-por-confirmar), confirmar la decisión con el usuario en lugar de asumir.
8. **Commits atómicos:** Un commit o PR limpio por fase completada, solo después de pasar Gate 0 y el Gate de esa fase. Usar Conventional Commits; sin secretos ni rutas personales.

## Verificación obligatoria antes de cerrar una fase (Gate 0)

```bash
test -z "$(gofmt -l .)"
go vet ./...
golangci-lint run ./...
go test -race -count=1 -timeout 60s ./...
CGO_ENABLED=0 go build -o bin/rift ./cmd/rift
```

En paquetes con concurrencia (`faultnet`, `registry`, `mux`, `proxy`, `server`, `client`, `inspector`), incluir `TestMain` con `goleak.VerifyTestMain(m)`.

## Formato de entrega por fase

Al completar una fase, reportar únicamente:
1. Archivos creados/modificados.
2. Salida resumida de cada comando de Gate 0 y Gate F\[N\].
3. Cualquier desviación técnica detectada.
