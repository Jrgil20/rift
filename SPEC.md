# SPEC SDD: rift — Túnel Inverso L4/L7 Multiplexado en Go

- **Repositorio:** `github.com/Jrgil20/rift`
- **Versión de Spec:** 1.0
- **Fecha:** 2026-12-25 (fuente base: Diciembre 2026)
- **Lenguaje:** Go (binario único estático, `CGO_ENABLED=0`)
- **Metodología:** Spec-Driven Development (SDD) con verificación determinista
- **Fuente de origen:** `01_SPEC_SDD_Arquitectura_y_Protocolo_rift` (Google Drive)

---

## 1. Resumen Ejecutivo y Decisiones Arquitectónicas (ADR)

El proyecto **rift** es un sistema de túnel inverso cliente-servidor empaquetado en un único binario estático concebido para exponer servicios locales restringidos tras NAT o CGNAT hacia interfaces públicas o entornos de prueba. El diseño prioriza el control determinista sobre el socket de red, seguridad criptográfica mutua (mTLS) sin dependencias externas de infraestructura de clave pública (PKI), mínima huella de memoria en entornos de alta concurrencia y tolerancia rigurosa ante desconexiones anómalas mediante validación automatizada de fallos.

### Tabla de Decisiones Congeladas (ADR)

Cada decisión está desarrollada de forma individual en [`docs/adr/`](docs/adr/).

| ID | Dimensión | Decisión Congelada | Justificación Técnica |
| :--- | :--- | :--- | :--- |
| [ADR-0001](docs/adr/0001-transporte-tls13-yamux.md) | Transporte y Multiplexación | TCP + TLS 1.3 + `hashicorp/yamux` | Un solo socket persistente atraviesa firewalls corporativos (puerto 443), gestiona control de flujo por ventana y keepalive nativo, eliminando deadlocks y desincronizaciones de multiplexores caseros. |
| [ADR-0002](docs/adr/0002-capas-l4-y-l7-superpuesta.md) | Capas de Tráfico | Núcleo L4 (TCP crudo) con capa L7 (HTTP/1.1 y WebSocket) superpuesta | Preserva la neutralidad del plano de datos en el nivel de transporte mientras habilita enrutamiento por cabecera `Host` (`*.localhost` conforme a RFC 6761) e inspección de tráfico no intrusiva. |
| [ADR-0003](docs/adr/0003-mtls-pki-ed25519-acl-cn.md) | Seguridad y Autorización | mTLS 1.3 con PKI local en Go puro (Ed25519) + ACL opcional por CN | Prescinde de herramientas externas (OpenSSL, ACME, Vault); garantiza autenticación mutua forzada (`RequireAndVerifyClientCert`) y autorización granular basada en el Common Name (CN). |
| [ADR-0004](docs/adr/0004-takeover-atomico-por-cn.md) | Colisión de Sesión (Half-Open) | Takeover atómico por coincidencia de CN | Si un cliente reconecta tras una caída abrupta de red antes de expirar el keepalive del socket, el servidor desaloja la sesión zombi y reasigna los recursos al nuevo enlace de forma transparente y sin downtime. |
| [ADR-0005](docs/adr/0005-tui-bubbletea-inspector-headless.md) | Observabilidad e Interfaz | TUI (`bubbletea`) con inspector L7 (buffer 64 KB + Replay) y flag `--headless` | Proporciona inspección interactiva en terminal sin penalizar la velocidad de transferencia; desacopla el plano de datos mediante colas acotadas no bloqueantes con descarte controlado. |
| [ADR-0006](docs/adr/0006-harness-faultconn-y-netem.md) | Estrategia de Pruebas | Simulador de fallos en memoria `FaultConn` (`net.Conn`) + script opcional `tc netem` | Habilita suites de pruebas unitarias y de integración totalmente deterministas y ejecutables en CI sin permisos de superusuario, auditadas con `go test -race` y `go.uber.org/goleak`. |

---

## 2. Arquitectura del Sistema y Estructura de Paquetes

### 2.1 Flujo de Datos End-to-End

```mermaid
flowchart LR
    EXT["Cliente Público\n(HTTP/WS o TCP)"] --> SRV["rift serve\n(Control mTLS + L7 HTTP + L4 TCP)"]
    SRV <-->|"TCP + TLS 1.3 (mTLS)\n+ yamux (Stream 1: Control, N: Datos)"| CLI["rift http / rift tcp\n(TUI o --headless)"]
    CLI -->|"io.Copy / HTTP"| LOC["Servicio Local\n(detrás de NAT/CGNAT)"]
    CLI -.->|"chan Event (1024)\nno bloqueante"| INSP["Inspector L7\n(Ring Buffer 500 x 64 KB)"]
    INSP -.->|"Replay (timeout 30s)"| LOC
```

1. **Establecimiento de Control:** El cliente (`rift tcp` o `rift http`) inicia un handshake TCP y negocia TLS 1.3 presentando su certificado de cliente hacia el listener de control del servidor (`rift serve`).
2. **Autenticación e Inicialización Mux:** El servidor valida la cadena del certificado contra la CA raíz local autorizada, extrae la identidad del Common Name (`CN`) e inicializa la sesión `yamux` (el cliente adopta el rol `yamux.Client` y el servidor `yamux.Server`).
3. **Canal de Control:** El Stream 1 de la sesión `yamux` se reserva de manera exclusiva para el protocolo de control (registro, autorización ACL, resolución de takeover, heartbeat de capa de aplicación y aviso de apagado graceful).
4. **Despacho del Plano de Datos:**
   - **Modo L4:** Una conexión pública entrante a un listener TCP dinámico solicita la apertura de un stream `yamux` hacia el cliente; el cliente establece un enlace TCP hacia el servicio local y orquesta un proxy bidireccional mediante `io.Copy` con soporte explícito de half-close.
   - **Modo L7:** El servidor recibe una petición en su listener HTTP público, examina el subdominio del header `Host`, localiza el túnel activo y canaliza la conexión hacia el cliente a través de un nuevo stream `yamux` gestionado por un `httputil.ReverseProxy`.

### 2.2 Estructura de Directorios Objetivo

```text
github.com/Jrgil20/rift/
├── cmd/
│   └── rift/
│       └── main.go              # Punto de entrada CLI, router de subcomandos y flags
├── internal/
│   ├── pki/                     # Primitivas Ed25519, emisión de CA/certificados y constructores tls.Config
│   ├── acl/                     # Parser YAML de control de acceso y motor de evaluación de reglas
│   ├── protocol/                # Framing binario TLV y esquemas de serialización JSON del canal de control
│   ├── registry/                # Registro concurrente de túneles, índices y takeover atómico de sesiones
│   ├── mux/                     # Perfiles de configuración y wrappers de ciclo de vida para yamux
│   ├── proxy/                   # Bridge bidireccional L4 con half-close y ReverseProxy L7 para HTTP/WS
│   ├── server/                  # Listeners de red (control mTLS, HTTP L7, puertos L4 dinámicos) y shutdown
│   ├── client/                  # Motor de conexión, reconexión con backoff/jitter y despacho local
│   ├── inspector/               # Ring buffer concurrente, tap L7 no bloqueante y bypass de streams
│   ├── tui/                     # Interfaz Bubble Tea, visor de tráfico, métricas en vivo y trigger de replay
│   └── faultnet/                # Mock FaultConn sobre net.Conn para inyección determinista de fallos de red
├── bench/                       # Benchmarks reproducibles directo vs L4/L7 (Fase 7)
└── scripts/
    └── netem_stress.sh          # Script opcional tc netem para Linux (Fase 7)
```

---

## 3. Seguridad — PKI Local, mTLS 1.3 y ACL por CN

### 3.1 Generación Criptográfica y Gestión de Certificados

El paquete `internal/pki` implementa la suite criptográfica sobre la biblioteca estándar (`crypto/x509`, `crypto/ed25519`):

- **CA Raíz (`rift pki init --out <dir>`):** Genera par de claves Ed25519 y un certificado X.509 autofirmado con `BasicConstraintsValid=true`, `IsCA=true`, restricciones de uso `KeyUsageCertSign | KeyUsageCRLSign` y vigencia de **5 años**. Emite `ca.crt` y `ca.key`.
- **Emisión de Certificados (`rift pki issue`):** Genera claves Ed25519 y emite certificados firmados por la CA local. Aplica `ExtKeyUsageServerAuth` para tipo servidor y `ExtKeyUsageClientAuth` para tipo cliente, incorporando SANs (Subject Alternative Names) DNS o IP especificados. Vigencia estricta de **1 año**.
- **Modo de Pruebas:** Función `pki.NewEphemeralBundle()` genera en memoria volátil una CA raíz, el par del servidor y *N* certificados de cliente para su uso en suites de pruebas sin persistencia en disco.

### 3.2 Configuración TLS Estricta

- **Versión del Protocolo:** `MinVersion: tls.VersionTLS13` forzada en cliente y servidor. Las suites de cifrado se delegan a las implementaciones seguras por defecto de Go para TLS 1.3.
- **Autenticación Mutua:** El servidor opera bajo `ClientAuth: tls.RequireAndVerifyClientCert`, cargando únicamente la CA local en el pool `ClientCAs`.
- **Extracción de Identidad:** El servidor obtiene el identificador de cliente desde `tlsState.VerifiedChains[0][0].Subject.CommonName`. Todo handshake con CN vacío o inválido aborta la conexión inmediatamente.

### 3.3 Motor de Autorización (ACL)

El paquete `internal/acl` procesa políticas de control de acceso opcionales mediante archivos de configuración YAML:

```yaml
rules:
  - cn: "service-backend"
    allowed_subdomains: ["api", "core-*"]
    allowed_tcp_ports: [9000, "9005-9010"]
    max_tunnels: 2
```

- **Modo AuthN Abierto:** Si no se especifica el flag `--acl`, cualquier cliente con un certificado firmado por la CA local tiene autorización para reclamar cualquier subdominio HTTP disponible o puerto TCP desocupado.
- **Modo Restringido (Deny-by-Default):** Cuando `--acl` está presente, cada solicitud de registro valida que el CN figure en las reglas, que el subdominio o puerto encaje con los patrones definidos y que no se exceda el valor `max_tunnels`. Los rechazos emiten un código `ERR_UNAUTHORIZED` hacia el canal de control y registran una entrada de advertencia en `log/slog`.

---

## 4. Protocolo de Control (Stream 1 de yamux) y Takeover de Sesiones

### 4.1 Formato de Trama (Binary Framing)

El canal de control opera sobre un framing binario con prefijo de longitud:

```text
+---------------+---------------+-----------------------+--------------------------+
| Versión (1B)  | Tipo Msg (1B) | Longitud Payload (4B) | Payload JSON (NB)        |
| 0x01          | uint8         | uint32 (Big-Endian)   | Codificado en UTF-8      |
+---------------+---------------+-----------------------+--------------------------+
```

- El tamaño del payload se limita estrictamente a `MaxControlFrameSize = 65536` bytes (64 KB). Si un frame recibido excede este valor, el extremo receptor corta la conexión de inmediato para mitigar ataques por denegación de servicio en memoria.

### 4.2 Tipos de Mensajes del Sistema

| Código | Mensaje | Dirección | Payload |
| :--- | :--- | :--- | :--- |
| `0x01` | `RegisterReq` | Cliente → Servidor | Petición de alta de túnel |
| `0x02` | `RegisterResp` | Servidor → Cliente | Confirmación o rechazo del registro |
| `0x03` | `Ping` | Bidireccional | Latido de capa de aplicación (`timestamp_ns: int64`) |
| `0x04` | `Pong` | Bidireccional | Respuesta de latido (`timestamp_ns: int64`) |
| `0x05` | `ShutdownNotice` | Bidireccional | Señalización de drenado antes del cierre programado |

#### `0x01` — `RegisterReq`

```json
{
  "mode": "http",
  "subdomain": "api",
  "remote_port": 0,
  "client_version": "1.0"
}
```

#### `0x02` — `RegisterResp`

```json
{
  "ok": true,
  "assigned_endpoint": "api.localhost:8080",
  "session_id": "c4b1d6f2-...",
  "takeover": false,
  "error_code": "",
  "error_msg": ""
}
```

Códigos de error especificados hasta la fecha (catálogo completo pendiente de congelar antes de la Fase 2; ver [§9](#9-discrepancias-y-puntos-por-confirmar)):

| `error_code` | Cuándo se emite |
| :--- | :--- |
| `ERR_UNAUTHORIZED` | Rechazo por política ACL (`--acl` presente) |
| `ERR_RESOURCE_IN_USE` | Subdominio o puerto ocupado por un CN distinto |

#### `0x03` — `Ping` / `0x04` — `Pong`

Latidos de capa de aplicación que transportan un campo `timestamp_ns` (`int64`) para auditar la latencia del canal de control independientemente del keepalive de `yamux`.

#### `0x05` — `ShutdownNotice`

Señalización de drenado emitida antes del cierre programado de un extremo, permitiendo la finalización de streams activos sin disparar lógicas de error por reconexión.

### 4.3 Algoritmo de Takeover Atómico por CN

Para mitigar sesiones zombi resultantes de fallos de red abruptos (half-open sockets), `internal/registry` implementa el siguiente mecanismo:

```text
[Cliente Reconectando]          [Server: Registry]               [Sesión Anterior (Zombi)]
        |                               |                                    |
        |--- RegisterReq (CN=alpha) --->|                                    |
        |                               |-- Conflicto: Recurso en uso        |
        |                               |-- Compara: Propietario.CN == alpha |
        |                               |                                    |
        |                               |-- [Lock Adquirido]                 |
        |                               |-- Sustituye sesión en registry     |
        |                               |-- Marca takeover = true            |
        |<-- RegisterResp (takeover) ---|                                    |
        |                               |-- Dispara cleanup asíncrono ------>|
        |                               |                                    |-- Cancela Context
        |                               |                                    |-- Cierra yamux.Session
        |                               |                                    |-- Libera descriptores
```

1. Ante una solicitud de registro para un recurso ocupado, se evalúa el CN del certificado TLS activo frente al CN de la sesión registrada.
2. Si los identificadores no coinciden, se deniega la operación devolviendo `ERR_RESOURCE_IN_USE`.
3. Si los identificadores coinciden, el registro actualiza sus punteros hacia la nueva sesión dentro de una sección crítica (`sync.Mutex`), asigna un identificador único `session_id` (UUIDv4) y responde afirmativamente indicando `takeover: true`.
4. De forma desacoplada y asíncrona, se cancela el contexto de la sesión zombi y se cierra su instancia de `yamux.Session`.
5. La cláusula `defer` de finalización de cualquier túnel debe comprobar que el `session_id` persistido en el registro coincida con el propio antes de eliminar la entrada, evitando purgar inadvertidamente una sesión legítima establecida durante un takeover.

---

## 5. Plano de Datos L4 (TCP) y L7 (HTTP/1.1 + WebSocket)

### 5.1 Parámetros de Configuración del Multiplexor (`yamux`)

Ambos extremos inicializan `yamux.Config` aplicando los siguientes parámetros base:

| Parámetro | Valor base | Notas |
| :--- | :--- | :--- |
| `AcceptBacklog` | `256` | Backlog de streams entrantes |
| `EnableKeepAlive` | `true` | Detección nativa de sesiones half-open |
| `KeepAliveInterval` | `5s` | Ajustable programáticamente en tests (`100ms` en esta spec; ver [§9](#9-discrepancias-y-puntos-por-confirmar)) |
| `ConnectionWriteTimeout` | `5s` | Timeout de escritura del socket subyacente |
| `MaxStreamWindowSize` | `262144` (256 KB) | Balance entre rendimiento y consumo de RAM por túnel |

### 5.2 Mecánica del Modo L4 (TCP Crudo)

- Al aceptar un registro L4, el servidor inicializa un listener TCP (`net.Listen("tcp", addr)`) en el puerto autorizado (o solicita un puerto dinámico efímero al sistema operativo si `remote_port: 0`).
- Por cada llamada a `Accept()` en dicho puerto, el servidor solicita un nuevo canal bidireccional mediante `yamuxSession.OpenStream()`.
- El cliente recibe el stream a través de `yamuxSession.AcceptStream()` y se conecta al destino local (`net.Dial("tcp", localAddr)`).
- La transferencia utiliza dos goroutines concurrentes con `io.Copy`. Se valida si la conexión subyacente implementa interfaces de cierre parcial (como `CloseWrite()`); al detectarse `EOF` en un sentido, se propaga el half-close hacia el otro extremo para permitir que protocolos como TLS terminen de transmitir datos residuales antes de un corte definitivo de descriptores.

### 5.3 Mecánica del Modo L7 (HTTP/1.1 y WebSocket)

- El servidor centraliza las peticiones externas en un listener HTTP unificado gobernado por un `http.Server` con `ReadHeaderTimeout: 5s` (mitigación de Slowloris) e `IdleTimeout: 60s`.
- Un enrutador extrae el subdominio analizando el valor de la cabecera `Host` (limpiando sufijos de dominio y puertos). Si no existe una asociación en el registro, se expone un error `502 Bad Gateway` estructurado en formato JSON (nota: ver [§9](#9-discrepancias-y-puntos-por-confirmar) respecto a `404/502` en `PLAN.md`).
- La transmisión hacia el cliente se delega en un `httputil.ReverseProxy` configurado con un `http.Transport` personalizado, cuyo método `DialContext` abre streams `yamux` bajo demanda hacia el cliente correspondiente:

```go
transport := &http.Transport{
    DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
        return targetYamuxSession.OpenStream()
    },
    DisableKeepAlives: false,
    MaxIdleConns:      100,
    IdleConnTimeout:   90 * time.Second,
}
```

- Este enfoque preserva la compatibilidad nativa con HTTP/1.1 persistent connections, transferencias segmentadas (`Transfer-Encoding: chunked`) y la negociación de WebSockets con respuesta `101 Switching Protocols`, delegando la gestión del flujo en la biblioteca estándar de Go.

---

## 6. Inspector L7 (Captura 64 KB + Replay) y TUI (Bubble Tea)

### 6.1 Desacoplamiento del Plano de Datos

La telemetría y captura de tráfico no deben comprometer la tasa de transferencia del túnel. El cliente establece un canal de eventos con búfer (`chan inspector.Event`, capacidad `1024`). Las emisiones de tráfico desde el tap proxy usan selecciones no bloqueantes:

```go
select {
case eventChan <- evt:
default:
    atomic.AddUint64(&droppedEventsCount, 1)
}
```

Si el consumidor de telemetría no procesa los datos con la suficiente agilidad, el evento se descarta y se incrementa el contador atómico de descarte (`dropped_events`), garantizando que la latencia del proxy permanezca inalterada.

### 6.2 Almacenamiento en Ring Buffer y Reglas de Truncado

El paquete `internal/inspector` gestiona un búfer circular en memoria volátil protegido por `sync.RWMutex` con una capacidad fija de **500 registros**.

- **Estructura del Registro:** Identificador secuencial (`uint64`), timestamp de inicio, verbo HTTP, `Host`, `Path` con query, código HTTP de respuesta, duración de la transacción, bytes transmitidos y recibidos, mapas de cabeceras, cargas útiles truncadas (`ReqBody`, `RespBody`), flags booleanos de truncamiento (`ReqTruncated`, `RespTruncated`) y flag de auditoría `Replayed`.
- **Límite de Captura:** Los cuerpos de petición y respuesta se capturan hasta un límite máximo de **65536 bytes (64 KB)**. Los bytes adicionales se descartan en el tap del inspector mientras continúan su flujo normal hacia el destino, marcando el flag de truncamiento asociado.
- **Bypass de Streams Continuos:** Si una petición presenta la cabecera `Upgrade: websocket` o la respuesta incluye `Content-Type: text/event-stream`, el inspector omite la captura de los cuerpos, limitándose a registrar metadatos de cabecera para evitar la saturación del ring buffer.

### 6.3 Mecanismo de Replay

El inspector provee la funcionalidad de reenviar cualquier petición capturada contra el servicio local (`local-addr`):

1. Reconstruye una instancia de `http.Request` con el método, URI y cabeceras originales del registro histórico.
2. Inyecta el cuerpo almacenado en el buffer. Si la petición original sufrió truncamiento, se emite una advertencia visual previa en la interfaz.
3. El reenvío se ejecuta a través de un `http.Client` desacoplado con un timeout configurado en **30 segundos**.
4. El resultado del reenvío ingresa al ring buffer como una nueva transacción identificada con `replayed: true`, facilitando la comparación de estados HTTP y latencias.

### 6.4 Interfaz Terminal (TUI) y Operación Headless

- **Estructura de Vistas (Bubble Tea):**
  - **Header:** Métricas de sesión (estado `ONLINE` / `RECONNECTING` / `TAKEOVER`), endpoint público asignado, dirección destino local, contador de reconexiones, sockets activos, percentiles de latencia calculados (`p50`, `p95`) y total de eventos omitidos por saturación.
  - **Tabla Central:** Lista interactiva con navegación de peticiones capturadas (código HTTP, método, ruta, latencia, tamaño).
  - **Panel Inferior / Detalle:** Vista desglosada de cabeceras crudas y cuerpo inspeccionado (con soporte para scroll) de la petición seleccionada.
  - **Atajos:** `j`/`k` o flechas (desplazamiento), `Enter` (abrir detalle), `r` (ejecutar Replay), `c` (limpiar buffer), `q` / `Ctrl+C` (salida ordenada).
- **Modo Headless (`--headless`):** Desactiva Bubble Tea para entornos de producción en segundo plano o contenedores. Dirige la salida de eventos en formato JSON estructurado a través de `log/slog` hacia `stdout`/`stderr` y habilita endpoints de diagnóstico si se declaran (`--metrics-addr` para métricas Prometheus y `--pprof` para depuración en vivo).

---

## 7. Interfaz CLI y Comandos

El binario estático `rift` unifica el ciclo de vida de la PKI, el rol de servidor de borde y las modalidades de túnel cliente mediante los siguientes subcomandos:

| Comando | Argumentos y Flags Principales | Función Técnica |
| :--- | :--- | :--- |
| `rift pki init` | `--out <dir>` | Inicializa una CA raíz generando `ca.crt` y `ca.key` (Ed25519) con vigencia de 5 años. |
| `rift pki issue` | `--ca <dir> --cn <name> --type <server\|client> [--sans <lista>]` | Genera clave y emite un certificado firmado por la CA local configurando flags X.509 apropiados. |
| `rift serve` | `--control-addr <ip:port> --http-addr <ip:port> --base-domain <domain> --ca <crt> --cert <crt> --key <key> [--acl <file.yaml>] [--metrics-addr <ip:port>] [--pprof]` | Inicializa el daemon central de túneles, listeners de control mTLS y enrutamiento L4/L7. |
| `rift http` | `<local-addr> --server <ip:port> --subdomain <name> --ca <crt> --cert <crt> --key <key> [--headless] [--metrics-addr <ip:port>]` | Establece sesión multiplexada mTLS y expone un endpoint HTTP/WebSocket local a través del proxy L7. |
| `rift tcp` | `<local-addr> --server <ip:port> --remote-port <port> --ca <crt> --cert <crt> --key <key> [--headless]` | Establece sesión multiplexada mTLS y expone un socket TCP local en un puerto remoto del servidor (L4). |

---

## 8. Harness de Fallos (`FaultConn`), Requisitos No Funcionales y Benchmarks

### 8.1 Inyector de Fallos (`internal/faultnet`)

Para garantizar la verificación determinista exigida por el enfoque SDD, el paquete `internal/faultnet` implementa `FaultConn`, un decorador concurrente sobre `net.Conn`:

```go
type FaultConn struct {
    net.Conn
    mu          sync.RWMutex
    latency     time.Duration
    jitter      time.Duration
    blackhole   bool
    abruptReset bool
    rateLimiter *rate.Limiter // Ver §9: dependencia golang.org/x/time/rate no listada en PLAN.md
}
```

- **Inyección de Latencia y Jitter:** Suspende goroutines lectoras y escritoras durante un intervalo calculado (`latency ± random(jitter)`), validando la estabilidad de `yamux` ante demoras en el medio físico.
- **Blackhole (Drop Silencioso):** Emula conexiones caídas en modo half-open descartando paquetes sin emitir frames TCP FIN ni RST. Valida que los temporizadores de keepalive identifiquen la degradación del enlace en el intervalo establecido.
- **Corte Abrupto:** Provoca fallos inmediatos devolviendo `net.ErrClosed` o errores de tipo *connection reset by peer* en llamadas concurrentes a `Read` o `Write`, simulando caídas de interfaces físicas.
- **Límite de Ancho de Banda:** Implementa un algoritmo token-bucket para restringir la tasa de transferencia de datos por segundo, verificando la aplicación de backpressure entre streams multiplexados.

### 8.2 Requisitos No Funcionales y Criterios de Aceptación (SDD)

```text
[Suite CI: Requisitos No Funcionales]
  ├── [Race Detection]      -> go test -race ./... (Cero advertencias concurrentes)
  ├── [Goroutine Leaks]     -> goleak.VerifyNone() tras cierres forzados y takeovers
  ├── [Tiempo Takeover]     -> Reconexión + takeover resuelto en < 2.0s sobre loopback
  ├── [Overhead L4 p95]     -> Incremento de latencia < 5.0ms respecto a socket crudo
  ├── [Integridad de Datos] -> Verificación SHA-256 en streams de 10 MB concurrentes
  └── [Compilación]         -> CGO_ENABLED=0, binario estático autocontenido
```

- **Detección de Carreras:** La suite completa de tests debe ejecutarse exitosamente con `go test -race ./...`, reportando cero condiciones de carrera.
- **Aislamiento de Fugas (Leak Detection):** Toda prueba unitaria y de integración sobre ciclos de conexión, interrupciones abruptas (`FaultConn`) y eventos de takeover debe concluir con la validación de `go.uber.org/goleak`, asegurando la liberación total de goroutines y descriptores de archivo.
- **Métricas de Recuperación:** En condiciones de corte de conexión en bucle local (`127.0.0.1`), el ciclo completo de detección, reconexión con backoff y takeover atómico por idéntico CN debe completarse en un tiempo inferior a **2 segundos**.
- **Sobrecarga de Red:** El impacto en latencia percentil 95 (p95) sobre un túnel L4 en loopback local no debe superar los **5 ms** adicionales en comparación con una conexión TCP directa no intermediada.
- **Integridad Criptográfica de Flujo:** Transferencias masivas simultáneas compuestas por **10 o más streams concurrentes** movilizando payloads de **10 MB o más** deben finalizar con sumas de verificación SHA-256 idénticas entre origen y destino (nota: ver [§9](#9-discrepancias-y-puntos-por-confirmar) respecto a 5 conexiones en `PLAN.md`).
- **Independencia del Entorno de Ejecución:** El artefacto final debe compilarse obligatoriamente con `CGO_ENABLED=0`, produciendo un binario estático desacoplado de dependencias dinámicas del sistema operativo (`libc`/`glibc`).

---

## 9. Decisiones Cerradas y Endurecimiento Aplicado

Todas las discrepancias entre `01_SPEC_SDD_Arquitectura_y_Protocolo_rift` y `02_PLAN_Fases_Atomicas_y_Validacion_Agentes_rift`, así como las decisiones operativas y de auditoría adversarial, quedaron cerradas y reflejadas en la implementación:

| Tema | Decisión Cerrada |
| :--- | :--- |
| Token bucket en `FaultConn` | Implementado en biblioteca estándar (sin `golang.org/x/time/rate`) |
| Versión de Go y TUI | `go 1.26` en `go.mod`; migrado a `charm.land/bubbletea/v2` y `charm.land/lipgloss/v2` |
| Catálogo de `error_code` en `RegisterResp` | `ERR_UNAUTHORIZED`, `ERR_RESOURCE_IN_USE`, `ERR_INVALID_REQUEST`, `ERR_MAX_TUNNELS`, `ERR_INTERNAL` |
| `session_id` (UUIDv4) | Generado con `crypto/rand` en biblioteca estándar |
| Integridad L4 y keepalive en tests | `10` streams concurrentes × `10 MB` (SHA-256) y `KeepAliveInterval: 100ms` / `ConnectionWriteTimeout: 200ms` |
| Subdominio inexistente en L7 | `502 Bad Gateway` JSON (`{"error":"bad_gateway","message":"upstream tunnel unavailable"}` sin filtrar errores internos) |
| Defaults CLI y `--pprof` seguro | `--control-addr 127.0.0.1:4443`, `--http-addr 127.0.0.1:8080`, `--base-domain localhost`, `--metrics-addr` en `serve`/`http`/`tcp`; `--pprof` exige `--metrics-addr` en loopback (`127.0.0.1`/`::1`/`localhost`) |
| Redacción de cabeceras sensibles | Activa por defecto (`--redact-headers=true`): enmascara `Authorization`, `Proxy-Authorization`, `Cookie` y `Set-Cookie` en las capturas del inspector sin alterar el tráfico real del túnel |
| `Ping`/`Pong` de aplicación | Soportado bajo demanda en Stream 1 sin emisor periódico; la detección de caída recae en el keepalive nativo de `yamux` |
| `client_version` y `ShutdownNotice` | `client_version` es informativo (no bloquea el registro); ante `ShutdownNotice` o `SIGINT`/`SIGTERM` el extremo cierra listeners/sesiones y espera drenado acotado (`5s` en CLI) antes de salir con código `0` |
| Endurecimiento de auditoría adversarial | Validación atómica de `max_tunnels` bajo mutex en `registry.RegisterWithCheck`; bloqueo de spoofing `X-Forwarded-For`; `Replay` sin redirecciones (`http.ErrUseLastResponse`) ni `HTTP_PROXY`; timeout en `AcceptStream`; tope de 64 KB de cabeceras; validación estricta RFC 1123 de subdominios y CN; sanitización ANSI en TUI |
