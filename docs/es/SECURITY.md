# Política de Seguridad

> [Read in English](../../SECURITY.md)

Wardloop es infraestructura de seguridad. Tratamos las evasiones de políticas, saltos de rastreo de taint, falsificaciones de contrafirma y fallos de integridad del ledger como vulnerabilidades críticas.

## Versiones Soportadas

| Versión | Soportada |
| --- | :---: |
| `0.1.x` | Sí |
| `< 0.1.0` | No |

## Cómo Reportar una Vulnerabilidad

**Por favor, no reportes vulnerabilidades mediante issues públicos en GitHub.**

1. Usa **[GitHub Private Vulnerability Reporting](https://github.com/CarSanoja/wardloop/security/advisories/new)** (`Security` -> `Advisories` -> `Report a vulnerability` en `https://github.com/CarSanoja/wardloop`).
2. Incluye una reproducción determinista mínima (trama JSON-RPC, regla DSL o prueba unitaria), versión afectada y comportamiento esperado frente al observado.

### Compromisos de Respuesta

- **Acuse de recibo:** en menos de **48 horas**.
- **Triaje y severidad:** en un máximo de **5 días hábiles**.
- **Divulgación coordinada:** trabajamos con quien reporta para publicar corrección, test de regresión y crédito en el aviso antes de hacerlo público.

## Invariantes de Diseño Seguro

1. **Cero dependencias externas en runtime:** solo biblioteca estándar de Python.
2. **Gramática cerrada no Turing-completa:** sin `eval()`, `exec()` ni carga dinámica de código.
3. **Comportamiento *fail-closed*:** cualquier regla malformada, firma inválida o hash de argumentos alterado se rechaza.
4. **Contrafirma criptográfica de un solo uso:** `HMAC-SHA256` en tiempo constante ligado al SHA-256 canónico de argumentos y `nonce` con TTL.
5. **Sincronización MCP en pipeline:** las llamadas mutantes esperan a que las lecturas no confiables en vuelo ingieran su taint.
6. **Arena en loopback y solo datos sintéticos:** `127.0.0.1` por defecto, cabeceras de seguridad estrictas y autenticación del operador para cambios de política.

Consulta el [Modelo de Amenazas](THREAT_MODEL.md) para el detalle de fronteras de confianza y supuestos.
