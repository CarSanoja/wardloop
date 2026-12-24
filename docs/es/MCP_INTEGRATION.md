# Guía de Integración MCP

> [Read in English](../en/MCP_INTEGRATION.md)

`wardloop proxy` es un proxy **Model Context Protocol (MCP) JSON-RPC 2.0 sobre `stdio`** sin dependencias externas. Envuelve cualquier comando de servidor MCP existente después de `--` sin modificar ni el cliente ni el servidor destino.

## Prueba Local de Extremo a Extremo

Usa el servidor MCP sintético integrado (`wardloop sample-mcp`) para probar el proxy en segundos:

```bash
wardloop proxy \
  --policy examples/policies/ecommerce_default.json \
  --db .wardloop/mcp-audit.db \
  --actor-id CUST-ALICE \
  -- wardloop sample-mcp
```

## Uso con Claude Code, Codex o Cursor

Configura tu cliente MCP para invocar `wardloop proxy` en lugar de llamar al servidor directamente (ver [examples/claude_code_mcp.json](../../examples/claude_code_mcp.json)):

```json
{
  "mcpServers": {
    "finance-mcp": {
      "command": "wardloop",
      "args": [
        "proxy",
        "--policy", "/ruta/absoluta/a/policy.json",
        "--db", "/ruta/absoluta/a/wardloop-audit.db",
        "--actor-id", "tenant-123",
        "--untrusted-tools", "read_inbox,fetch_invoice,browse_url",
        "--",
        "python3", "/ruta/absoluta/a/tu_servidor_mcp.py"
      ]
    }
  }
}
```

## Configuración en 1 Comando (`wardloop init`)

Genera un paquete de políticas validado (`ecommerce`, `filesystem`, `github`, `postgres` o `stripe`) y el archivo listo para Claude Code, Cursor o Codex:

```bash
wardloop init --client claude --pack postgres --server-name pg-guarded -- python3 postgres_mcp.py
```

## Modo Proxy MCP HTTP JSON-RPC

Para proteger un servidor MCP remoto por HTTP con el mismo motor de taint, gramática cerrada y contrafirmas:

```bash
wardloop proxy \
  --policy examples/policies/github_mcp.json \
  --state-dir .wardloop \
  --listen 127.0.0.1:8790 \
  --upstream-url https://mcp.ejemplo.com/mcp
```

## Aprobación de Llamadas Irreversibles desde Otra Terminal

Al pasar `--state-dir .wardloop`, los tickets pendientes se guardan en SQLite con clave de operador `0600`:

```bash
wardloop countersign list --state-dir .wardloop --status PENDING
wardloop countersign approve CSG-XXXXXXXXXXXX --signer cfo-maria --state-dir .wardloop
```

## Recarga en Caliente sin Reiniciar

`MCPSecurityProxy` supervisa la marca de modificación (`mtime`) del archivo indicado en `--policy`. Cuando actualizas la política en disco, Wardloop recarga atómicamente el motor en la siguiente llamada `tools/call` — **sin reconectar el cliente ni reiniciar el agente**.

## Qué Ocurre al Bloquear o Retener una Llamada

- **`DENY`:** Wardloop nunca reenvía la petición JSON-RPC al servidor destino. Devuelve de inmediato un error MCP estructurado (`isError: true`) con `rule_id`, `rule_dsl`, `policy_hash` y `taint_matches`, registrando el evento en el ledger SHA-256.
- **`REQUIRE_COUNTERSIGN`:** Congela la ejecución, crea un ticket pendiente con `arguments_sha256` y `nonce` de un solo uso, y devuelve `COUNTERSIGN_REQUIRED` hasta recibir un token `_wardloop_countersign` válido firmado por el operador para ese hash exacto.
