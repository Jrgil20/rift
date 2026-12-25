# Registros de Decisiones Arquitectónicas (ADR)

Índice de las decisiones congeladas de **rift** ([`SPEC.md`](../../SPEC.md) §1). Cada archivo documenta una única decisión; un ADR aceptado no se edita, se reemplaza por uno nuevo.

| ID | Título | Estado | Fecha |
| :--- | :--- | :--- | :--- |
| [ADR-0001](0001-transporte-tls13-yamux.md) | Transporte TCP + TLS 1.3 con multiplexación `hashicorp/yamux` | Aceptado | 2026-12-25 |
| [ADR-0002](0002-capas-l4-y-l7-superpuesta.md) | Núcleo L4 (TCP crudo) con capa L7 (HTTP/1.1 y WebSocket) superpuesta | Aceptado | 2026-12-25 |
| [ADR-0003](0003-mtls-pki-ed25519-acl-cn.md) | mTLS 1.3 con PKI local en Go puro (Ed25519) y ACL opcional por CN | Aceptado | 2026-12-25 |
| [ADR-0004](0004-takeover-atomico-por-cn.md) | Takeover atómico de sesión por coincidencia de CN | Aceptado | 2026-12-25 |
| [ADR-0005](0005-tui-bubbletea-inspector-headless.md) | TUI con Bubble Tea, inspector L7 desacoplado (64 KB + Replay) y modo `--headless` | Aceptado | 2026-12-25 |
| [ADR-0006](0006-harness-faultconn-y-netem.md) | Estrategia de pruebas con `FaultConn` en memoria y script opcional `tc netem` | Aceptado | 2026-12-25 |
