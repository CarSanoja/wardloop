# Modelo de Amenazas (STRIDE y Fronteras de Seguridad MCP)

> [Read in English](../en/THREAT_MODEL.md)

## Alcance de Despliegue Objetivo

Wardloop está diseñado para **agentes que solo actúan por MCP (sin shell ni escritura arbitraria en disco)** y mueven dinero o datos sensibles (pagos, reembolsos, tesorería, soporte, CRM, backoffice), desplegados con **separación de procesos/contenedores** entre agente, proxy y operador humano.

### Fronteras de Confianza Obligatorias

1. **Frontera de Datos:** Correos externos, facturas, páginas web y tickets se etiquetan `UNTRUSTED_EXTERNAL` / `MEMORY_UNVERIFIED`. Fuentes internas verificadas (directorio CRM, catálogo corporativo) se declaran explícitamente `TRUSTED_SOURCE`.
2. **Frontera de Aplicación (`MCPSecurityProxy` / `MCPSessionManager`):** Corre fuera del contenedor del agente. Monta la política en solo lectura (`--policy-sha256`, congelada en memoria), aísla el taint por `Mcp-Session-Id` y guarda en exclusiva la credencial upstream (`--upstream-auth-env`) para que el agente no pueda saltarse el proxy.
3. **Frontera del Operador Humano (`CountersignGate` / `wardloop approval-server`):** Corre en una red exclusiva de operadores inalcanzable desde `agent-net`, autentica por `X-Wardloop-Operator` en tiempo constante y firma tokens `HMAC-SHA256` de un solo uso atados al `arguments_sha256` canónico y `nonce`.

## Amenazas Mitigadas vs. Limitaciones Honestas

| Clase de Amenaza | Ejemplo | Control en Wardloop | Limitación / Requisito |
| --- | --- | --- | --- |
| **Inyección indirecta con copia de valor** | Factura inyecta IBAN / email / URL / monto atacante | Procedencia positiva (`arg.<f>.not_trusted()`), rastreo taint (`tainted_by()`), decodificadores Base64/URL/hex/Unicode/zero-width | El taint rastrea valores copiados, no intención semántica pura |
| **Orden semántica sin copia** | Correo externo ordena *«cancela la reserva»* o *«aprueba el pago habitual»* sin copiar texto atacante | **`REQUIRE_COUNTERSIGN`** en herramientas `IRREVERSIBLE` + **`default_action: DENY`** | **El taint por sí solo falla el 100% de las órdenes sin copia** (verificado en `wardloop eval`). La defensa honesta es la contrafirma humana. |
| **Abuso de herramientas nuevas / desconocidas** | El servidor expone una herramienta destructiva no revisada | `unknown_tool_action: DENY` o `REQUIRE_COUNTERSIGN` + catálogo explícito `tools` (schema v2) | Mantener el catálogo `tools` en políticas allowlist |
| **IDOR multi-inquilino y exfiltración canary** | El agente consulta otro `customer_id` o filtra secretos | `arg.<f>.cross_tenant()` + `arg.*.contains_canary()` | Configurar `--actor-id` por sesión/inquilino |
| **TOCTOU de argumentos y replay** | El agente cambia el destinatario tras la aprobación | `arguments_sha256` canónico + nonce único + transición atómica `APPROVED -> CONSUMED` | Aislar `operator.key` del agente |
| **Mezcla de taint entre sesiones HTTP** | Dos clientes concurrentes contaminan el mismo registro | `MCPSessionManager` LRU acotado por `Mcp-Session-Id` (`--require-session-id`) | Activar `--require-session-id` en HTTP multi-cliente |
| **Alteración o reemplazo del ledger SQLite** | Atacante edita o reemplaza la base local | Cadena SHA-256 (`audit verify`) + anclaje externo WORM (`wardloop audit anchor`) | Exportar checkpoints periódicos a almacenamiento externo WORM |

## Amenazas Explícitamente Fuera de Alcance

- **Agentes de código locales compartiendo usuario OS con shell (`Bash`, `Edit`, `git`):** Un agente en el mismo usuario puede saltarse MCP, leer `operator.key` o ejecutar `wardloop countersign approve` por sí mismo. Eso requiere sandbox de SO y hooks de IDE, no un proxy MCP.
- **Acceso directo del agente a credenciales o red upstream:** Si el agente posee el token del servidor MCP o puede alcanzarlo por red, puede evitar Wardloop. Usa la topología de 3 redes de [DEPLOYMENT.md](DEPLOYMENT.md).
- **Compromiso de root en el host del proxy:** Root en el host puede inspeccionar memoria o claves del proceso.
