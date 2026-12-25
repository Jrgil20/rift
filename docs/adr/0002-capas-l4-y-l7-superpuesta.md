# ADR-0002: Núcleo L4 (TCP crudo) con capa L7 (HTTP/1.1 y WebSocket) superpuesta

- **Estado**: Aceptado
- **Fecha**: 2026-12-25

## Contexto

El sistema necesita exponer tanto servicios arbitrarios sobre TCP (plano de transporte) como servicios web HTTP/1.1 y WebSocket con enrutamiento por subdominio e inspección no intrusiva del tráfico.

## Decisión

Implementar un núcleo L4 neutral basado en streams TCP bidireccionales con propagación explícita de half-close (`CloseWrite`), y superponer una capa L7 gestionada por `http.Server` y `httputil.ReverseProxy` con enrutamiento por cabecera `Host` (`*.localhost`, RFC 6761) y `Transport.DialContext` respaldado por streams `yamux`.

## Alternativas consideradas

| Opción | Pros | Contras | Por qué se descartó |
| :--- | :--- | :--- | :--- |
| Solo L4 (TCP crudo) | Simplicidad máxima y neutralidad total | Impide enrutamiento por subdominio (`Host`) e inspección L7 / Replay | No cubre los casos de uso HTTP/WebSocket requeridos |
| Solo L7 (HTTP) | Ruteo e inspección directos | Imposibilita tunelizar protocolos TCP arbitrarios | Restringe innecesariamente el alcance del túnel |

## Consecuencias

- **Positivas**: Preserva la neutralidad del plano de datos en L4 mientras habilita subdominios `*.localhost`, conexiones persistentes, chunked encoding y WebSockets (`101 Switching Protocols`) reutilizando la biblioteca estándar de Go.
- **Negativas**: Duplica parcialmente las rutas de despacho y pruebas E2E (L4 en Fase 3 y L7 en Fase 4).
