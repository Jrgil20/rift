# ADR-0004: Takeover atómico de sesión por coincidencia de CN

- **Estado**: Aceptado
- **Fecha**: 2026-12-25

## Contexto

Tras una caída abrupta de red, un cliente puede intentar reconectarse y reclamar su mismo subdominio o puerto TCP antes de que expire el keepalive de la sesión anterior en el servidor (socket half-open o zombi).

## Decisión

Implementar un takeover atómico en `internal/registry` bajo `sync.Mutex`: si un recurso está ocupado por una sesión cuyo `CN` verificado coincide con el del nuevo cliente, el registro reemplaza la entrada asignando un nuevo `session_id` (UUIDv4), responde `takeover: true`, cancela el contexto y cierra la sesión anterior de forma asíncrona. Si el `CN` no coincide, se rechaza con `ERR_RESOURCE_IN_USE`. El `defer` de limpieza solo elimina la entrada si su `session_id` sigue vigente.

## Alternativas consideradas

| Opción | Pros | Contras | Por qué se descartó |
| :--- | :--- | :--- | :--- |
| Rechazar siempre con `ERR_RESOURCE_IN_USE` hasta expirar keepalive | Lógica de registro más simple | Genera downtime evitable mientras la sesión zombi sigue viva | Incumple el criterio de recuperación < 2 s en loopback |
| Desalojar la sesión previa sin verificar CN | Reconexión inmediata | Permite secuestro de subdominio/puerto por otro cliente autenticado | Vulnerabilidad de autorización entre clientes |

## Consecuencias

- **Positivas**: Reconexión transparente y sin downtime para el propietario legítimo; evita que el cleanup tardío de una sesión vieja borre la sesión nueva gracias al chequeo de `session_id`.
- **Negativas**: Requiere sincronización estricta en `internal/registry` y validación de estrés concurrente (50 goroutines + `goleak`).
