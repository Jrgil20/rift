# ADR-0003: mTLS 1.3 con PKI local en Go puro (Ed25519) y ACL opcional por CN

- **Estado**: Aceptado
- **Fecha**: 2026-12-25

## Contexto

Un túnel inverso expone servicios internos hacia interfaces externas y requiere autenticación fuerte del cliente y autorización granular de los recursos que puede reclamar (subdominios y puertos TCP), sin depender de infraestructura PKI externa.

## Decisión

Implementar una PKI local en Go puro (`crypto/x509`, `crypto/ed25519`) mediante `rift pki init` (CA raíz, 5 años) y `rift pki issue` (certificados servidor/cliente con SANs, 1 año), forzar `MinVersion: tls.VersionTLS13` y `ClientAuth: tls.RequireAndVerifyClientCert`, extraer la identidad del `CommonName` verificado y aplicar autorización opcional por YAML (`--acl`) con política deny-by-default cuando el archivo está presente.

## Alternativas consideradas

| Opción | Pros | Contras | Por qué se descartó |
| :--- | :--- | :--- | :--- |
| Herramientas externas (OpenSSL, ACME, Vault) | Ecosistema maduro y rotación automatizada | Dependencias operativas externas; complica el despliegue local y los tests en CI | Contradice el objetivo de binario único estático autocontenido |
| Tokens compartidos (PSK / API keys) sin mTLS | Configuración inicial mínima | No provee identidad criptográfica mutua por certificado ni verificación nativa en el handshake TLS | Menor garantía de autenticación y trazabilidad por CN |

## Consecuencias

- **Positivas**: Cero dependencias externas para PKI; autenticación mutua obligatoria en TLS 1.3; tests herméticos mediante `pki.NewEphemeralBundle()` en memoria; autorización granular opcional por CN.
- **Negativas**: La gestión del ciclo de vida y distribución segura de `ca.key` y certificados recae en el operador (no incluye renovación automática ACME ni revocación CRL/OCSP distribuida en esta versión).
