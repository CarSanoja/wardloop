# Guía de Integración MCP

> [Read in English](../en/MCP_INTEGRATION.md)

`wardloop proxy` es un **proxy de seguridad JSON-RPC 2.0 para Model Context Protocol (MCP)** sin dependencias externas que soporta los transportes `stdio` y **Streamable HTTP**.

> **Advertencia de producción:** No ejecutes Wardloop bajo el mismo usuario OS y directorio escribible que un agente con shell o acceso libre al disco. Para una separación real de confianza, sigue [DEPLOYMENT.md](DEPLOYMENT.md).

## 1. Clasificación de Herramientas y Fail-Closed en Desconocidas

Wardloop clasifica cada llamada `tools/call` en orden estricto de prioridad:

1. **Catálogo `tools` de la política (`schema_version: 2`):** coincidencia exacta > prefijo más largo (`delete_*`). Las pistas del servidor nunca pueden rebajarla.
2. **Overrides por CLI:** `--trusted-tools`, `--untrusted-tools`, `--irreversible-tools`.
3. **Anotaciones MCP `tools/list`:** `ToolAnnotations` informativas (`readOnlyHint`, `destructiveHint`, `openWorldHint`) con defaults fail-closed según especificación MCP (`readOnlyHint=false`, `destructiveHint=true`, `openWorldHint=true`).
4. **Política para herramientas desconocidas:** cuando `unknown_tool_action` está definido (`DENY` o `REQUIRE_COUNTERSIGN`), cualquier herramienta no declarada falla cerrado de inmediato.

## 2. Política Congelada por SHA-256 y Modo Observación

Por defecto, Wardloop **congela** la política en memoria al arrancar (`hot_reload=False`) y admite verificación SHA-256 para impedir manipulaciones en disco:

```bash
POLICY_HASH=$(shasum -a 256 examples/policies/payments_allowlist_mcp.json | awk '{print $1}')

# Arranca en modo observación para medir falsos positivos antes de bloquear
wardloop proxy \
  --policy examples/policies/payments_allowlist_mcp.json \
  --policy-sha256 "$POLICY_HASH" \
  --state-dir .wardloop \
  --mode observe \
  -- wardloop sample-mcp

# Resume qué se habría bloqueado o detenido (mcp_would_block / mcp_would_countersign)
wardloop audit summary --db .wardloop/audit.db
```

*(El flag opt-in `--hot-reload` es solo para desarrollo local y falla cerrado si el archivo se vacía o corrompe.)*

## 3. Modo HTTP Streamable (Aislamiento por Sesión y Auth del Proxy)

En modo HTTP, cada cliente recibe su propio `TaintTracker` y cola de llamadas pendientes mediante `MCPSessionManager` (LRU acotado, `--max-sessions 256`) indexado por `Mcp-Session-Id`. Con `--upstream-auth-env`, el proxy posee la credencial upstream y elimina cualquier cabecera `Authorization` enviada por el cliente:

```bash
export UPSTREAM_MCP_TOKEN="sk-solo-upstream"

wardloop proxy \
  --policy examples/policies/payments_allowlist_mcp.json \
  --policy-sha256 "$POLICY_HASH" \
  --state-dir /var/lib/wardloop \
  --listen 127.0.0.1:8790 \
  --upstream-url https://mcp.internal.example/mcp \
  --upstream-auth-env UPSTREAM_MCP_TOKEN \
  --require-session-id \
  --max-sessions 256 \
  --wait-countersign 60
```

## 4. Aprobación Fuera de Banda del Operador

Ejecuta `wardloop approval-server` en un proceso o contenedor exclusivo del operador (`operator-net`) al que el agente no tenga acceso:

```bash
export WARDLOOP_OPERATOR_KEY="reemplaza-con-clave-fuerte-operador"
wardloop approval-server --state-dir /var/lib/wardloop --host 127.0.0.1 --port 8795
```

Con `--wait-countersign 60`, el proxy retiene llamadas `REQUIRE_COUNTERSIGN` hasta 60 segundos y las libera automáticamente al aprobarse por `POST /api/tickets/<id>/approve` (o `wardloop countersign approve <id> --signer ...`). Los rechazos fallan cerrado al instante.

## 5. Scaffolding (`wardloop init`)

Genera un pack v2 validado (`payments`, `ecommerce`, `stripe`, `github`, `postgres`, `filesystem`) y su configuración MCP:

```bash
wardloop init --client claude --pack payments --server-name payments-guarded -- python3 payments_mcp.py
```
