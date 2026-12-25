# ADR-0006: Estrategia de pruebas con `FaultConn` en memoria y script opcional `tc netem`

- **Estado**: Aceptado
- **Fecha**: 2026-12-25

## Contexto

La tolerancia a fallos de red (latencia, jitter, sockets half-open en blackhole, cortes RST abruptos y backpressure) debe verificarse de forma determinista y repetible en entornos de CI sin privilegios de superusuario.

## Decisión

Implementar el paquete `internal/faultnet` con `FaultConn` (decorador concurrente sobre `net.Conn`) para inyectar latencia/jitter, blackhole silencioso, errores abruptos (`RST`/`ErrClosed`) y limitación de ancho de banda en memoria, auditado con `go test -race` y `go.uber.org/goleak`. Complementarlo con un script opcional `scripts/netem_stress.sh` basado en `tc netem` para pruebas manuales con degradación real del kernel en Linux.

## Alternativas consideradas

| Opción | Pros | Contras | Por qué se descartó |
| :--- | :--- | :--- | :--- |
| Solo `tc netem` en Linux | Ejercita el stack TCP real del kernel | Requiere Linux y permisos `CAP_NET_ADMIN`/`root`; difícil reproducir condiciones exactas en CI estándar | Bloquea la ejecución determinista sin privilegios |
| Tests solo sobre loopback sano + `time.Sleep` | Rápido de escribir | No detecta bugs de half-open, RST ni backpressure; produce tests frágiles (flaky) | Incompatible con verificación determinista SDD |

## Consecuencias

- **Positivas**: Suites deterministas ejecutables en cualquier máquina y en CI sin `sudo`; verificación automática de carreras y fugas de goroutines en todos los escenarios de fallo.
- **Negativas**: `FaultConn` simula fallos en espacio de usuario (`net.Conn`), por lo que no sustituye completamente la validación con `tc netem` sobre el stack de red real del kernel.
