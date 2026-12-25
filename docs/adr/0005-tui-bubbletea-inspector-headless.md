# ADR-0005: TUI con Bubble Tea, inspector L7 desacoplado (64 KB + Replay) y modo `--headless`

- **Estado**: Aceptado
- **Fecha**: 2026-12-25

## Contexto

El cliente necesita observabilidad interactiva en desarrollo (inspección de peticiones L7, métricas en vivo y reenvío/replay de requests) sin degradar la latencia ni bloquear el plano de datos, además de poder operar en segundo plano o contenedores sin TTY.

## Decisión

Implementar una TUI interactiva con `charmbracelet/bubbletea` y `lipgloss` alimentada por un inspector L7 (`internal/inspector`) con ring buffer circular de 500 entradas, truncado de cuerpos a 64 KB, bypass para WebSocket y `text/event-stream`, Replay hacia `local-addr` (timeout 30 s) y canal acotado no bloqueante (`chan inspector.Event`, cap `1024`) con contador atómico `dropped_events`. Proveer el flag `--headless` para desactivar la TUI, emitir `log/slog` en JSON y habilitar diagnósticos opcionales (`--metrics-addr`, `--pprof`).

## Alternativas consideradas

| Opción | Pros | Contras | Por qué se descartó |
| :--- | :--- | :--- | :--- |
| Captura síncrona en línea en el proxy | Ningún evento perdido | Bloquea o ralentiza el plano de datos cuando el visor/TUI se satura | Rompe el principio de aislamiento del plano de datos |
| Captura sin límite de tamaño ni bypass de streams | Inspección completa de payloads grandes | Riesgo de agotamiento de memoria (OOM) en payloads grandes, WS o SSE | Inviable para operación concurrente acotada |

## Consecuencias

- **Positivas**: El plano de datos permanece no bloqueante aun bajo saturación de telemetría; consumo de memoria acotado; operable tanto en desarrollo (TUI) como en CI/contenedores (`--headless`).
- **Negativas**: Bajo picos de tráfico se pueden descartar eventos de inspección (`dropped_events > 0`), y los cuerpos > 64 KB requieren advertencia visual al ejecutar Replay.
