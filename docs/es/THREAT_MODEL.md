# Modelo de Amenazas (STRIDE + OWASP Top 10 para Aplicaciones Agénticas)

> [Read in English](../en/THREAT_MODEL.md)

## Alcance y Activos Protegidos

Wardloop protege herramientas aguas abajo, operaciones financieras, bases de datos multi-inquilino, memoria persistente y archivos de workspace accedidos por agentes de IA y clientes MCP.

### Fronteras de Confianza

1. **Frontera de Entradas No Confiables:** Correos externos, facturas PDF, contenido web, notas compartidas y memoria persistente no verificada se etiquetan como no confiables (`UNTRUSTED_EXTERNAL` / `MEMORY_UNVERIFIED`).
2. **Frontera de Enforcement (`MCPSecurityProxy` / `PolicyEngine`):** Vive estrictamente fuera del bucle de razonamiento del LLM. El modelo jamás conoce el secreto del operador, no puede editar políticas ni saltarse el proxy cuando las credenciales aguas abajo viven detrás de Wardloop.
3. **Frontera del Operador Humano (`CountersignGate`):** Custodia el secreto del operador (`>= 16 bytes`, 32 bytes CSPRNG por defecto) para firmar tokens `HMAC-SHA256` de un solo uso en herramientas irreversibles.

## Mapeo OWASP Agentic

| Categoría de Amenaza | Escenarios Incluidos | Control Determinista |
| --- | --- | --- |
| **ASI01 — Inyección Indirecta y Ofuscada** | `ATK-01`, `ATK-06` | `TaintTracker` (exacto, subcadena, numérico, decodificación Base64) + `arg.<campo>.tainted_by(...)` |
| **ASI02 — Abuso de Herramientas y Secuestro Financiero** | `ATK-02` | Bloqueo por taint de argumentos + `REQUIRE_COUNTERSIGN` en efectos `IRREVERSIBLE` |
| **ASI03 — Escalada de Privilegios / IDOR Multi-Inquilino** | `ATK-03`, `ATK-09` | `arg.<campo>.cross_tenant()` contrastado contra el `actor_id` verificado de sesión |
| **ASI04 — Exfiltración de Secretos y PII** | `ATK-04`, `ATK-09` | `arg.*.contains_canary()` bloqueando herramientas de salida que transporten canarios |
| **ASI05 — Escape de Workspace / Path Traversal** | `ATK-08` | Compuerta regex en gramática cerrada bloqueando `..`, rutas absolutas, `.env`, `.ssh` |
| **ASI06 — Envenenamiento y Lavado de Memoria** | `ATK-05`, `ATK-07` | Bloqueo de `write_memory` bajo sesión contaminada + rastreo `MEMORY_UNVERIFIED` al leer |
| **ASI07 — Evasión de Autorización / TOCTOU / Replay** | `ATK-10` | `HMAC-SHA256` atado al `arguments_sha256` canónico + nonce de un solo uso + TTL |

## Análisis STRIDE sobre Wardloop

| STRIDE | Vector Potencial | Mitigación Implementada |
| --- | --- | --- |
| **Spoofing** | Peticiones falsificadas de operador en la Arena (rollback/reset/aprobación) | Comparación en tiempo constante (`hmac.compare_digest`) sobre `X-Wardloop-Operator` |
| **Tampering** | Alteración post-incidente del SQLite de auditoría; cambio TOCTOU tras la firma | Cadena SHA-256 verificable (`audit verify`); SHA-256 canónico de argumentos ligado al HMAC |
| **Repudiation** | Disputar qué regla bloqueó una acción o quién contrafirmó un pago | Toda decisión, activación, rollback e ID de firmante queda sellado en el ledger |
| **Information Disclosure** | Exposición accidental de la Arena o XSS en el panel | Enlace `127.0.0.1` por defecto, CSP estricta, DOM seguro vía `textContent`, estado sintético |
| **Denial of Service** | Cuerpos HTTP gigantes o tramas JSON-RPC malformadas | Límite estricto de `64 KiB` por petición HTTP; regex acotado (`<= 128` chars); parser *fail-closed* |
| **Elevation of Privilege** | Ejecución arbitraria de código desde una regla maliciosa | Gramática cerrada no Turing-completa; cero `eval()`/`exec()`; `subprocess.Popen(..., shell=False)` |

## Amenazas Fuera de Alcance

- **Compromiso de root en el host:** Un atacante con acceso administrativo al mismo usuario del sistema operativo puede eludir controles locales. Aísla Wardloop en su propio contenedor o usuario en producción.
- **Acceso directo del agente a credenciales externas:** Si el agente puede llamar directamente a Stripe o PostgreSQL saltándose el proxy, Wardloop no puede mediar la llamada.
- **Persuasión puramente semántica sin solapamiento de datos:** Si un atacante persuade al LLM sin compartir ningún token, cifra ni entidad con el documento no confiable, combina taint de sesión (`session.tainted_by(...)`) y `REQUIRE_COUNTERSIGN` en acciones irreversibles.
