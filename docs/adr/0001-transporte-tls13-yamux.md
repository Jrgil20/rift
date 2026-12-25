# ADR-0001: Transporte TCP + TLS 1.3 con multiplexación `hashicorp/yamux`

- **Estado**: Aceptado
- **Fecha**: 2026-12-25

## Contexto

Un túnel inverso debe atravesar firewalls corporativos y NAT/CGNAT manteniendo un enlace persistente entre cliente y servidor, capaz de transportar múltiples conexiones concurrentes sin abrir puertos adicionales ni bloquear el enlace ante lentitud de un único flujo.

## Decisión

Usar un único socket TCP cifrado con TLS 1.3 y multiplexado mediante `github.com/hashicorp/yamux`, reservando el Stream 1 para el protocolo de control y abriendo streams dedicados bajo demanda para el plano de datos.

Configuración base de `yamux.Config`: `AcceptBacklog=256`, `EnableKeepAlive=true`, `KeepAliveInterval=5s` (ajustable en tests), `ConnectionWriteTimeout=5s` y `MaxStreamWindowSize=262144` (256 KB).

## Alternativas consideradas

| Opción | Pros | Contras | Por qué se descartó |
| :--- | :--- | :--- | :--- |
| Multiplexor binario propio | Cero dependencias externas | Riesgo alto de deadlocks, control de flujo complejo y desincronización de ventanas | Mayor costo de mantenimiento sin ventaja técnica frente a una librería probada |
| Múltiples conexiones TCP por flujo | Aislamiento nativo a nivel de socket | Mayor carga en firewalls/NAT, múltiples handshakes TLS y fricción tras restricciones de puertos | Incumple el requisito de un único socket persistente |

## Consecuencias

- **Positivas**: Un solo socket atraviesa firewalls corporativos (p. ej., puerto 443); control de flujo por ventana y keepalive nativos integrados.
- **Negativas**: Introduce la dependencia externa `github.com/hashicorp/yamux` y comparte un único socket TCP subyacente entre streams (head-of-line blocking a nivel TCP ante pérdida de paquetes).
