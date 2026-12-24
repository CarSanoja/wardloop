# Guía de Despliegue con Separación de Confianza

> **Principio de seguridad:** Ejecutar Wardloop bajo el mismo usuario del sistema operativo y directorio escribible que un agente con acceso a shell **no** hace cumplir la contrafirma ni la inmutabilidad de la política: el agente podría leer `operator.key` o llamar directamente al servidor MCP upstream. En producción, la separación de confianza es obligatoria.

## Arquitectura Recomendada (3 Redes Aisladas)

```text
  [Agente solo MCP]         (agent-net)          [wardloop-proxy]         (upstream-net, interna)      [Servidor MCP Upstream]
  - SIN credenciales      ───────────────────▶   - Política montada :ro   ──────────────────────────▶  - Exige token Bearer
  - SIN shell / disco                            - Fijada con --policy-sha256                          - Inalcanzable desde agente
  - SIN operator.key                             - Inyecta UPSTREAM_MCP_TOKEN
                                                 - Taint aislado por sesión
                                                        │
                                                volumen compartido
                                               (countersign.db +
                                                operator.key +
                                                   audit.db)
                                                        │
  [Operador Humano]     (127.0.0.1:8795)        [wardloop-approval]
  - X-Wardloop-Operator  ───────────────────▶   - API de aprobación fuera de banda
  - Firma args exactos                          - Nunca conectado a agent-net
```

## Despliegue Paso a Paso

### 1. Fija la política por SHA-256

```bash
shasum -a 256 examples/policies/payments_allowlist_mcp.json
```

Copia el hash en `POLICY_SHA256` dentro de `deploy/separated-trust/.env`. Wardloop verifica el digest al arrancar (`--policy-sha256`) y mantiene la política congelada en memoria (`--hot-reload` viene **desactivado** por defecto).

### 2. Empieza en modo observación (`observe`)

Configura `WARDLOOP_MODE=observe` en `.env` y levanta el stack:

```bash
cp deploy/separated-trust/.env.example deploy/separated-trust/.env
# edita deploy/separated-trust/.env
docker compose -f deploy/separated-trust/compose.yaml up -d --build
```

Ejecuta tráfico representativo y revisa qué habría bloqueado o detenido antes de activar el bloqueo real:

```bash
wardloop audit summary --db /ruta/a/wardloop-state/audit.db
```

Cuando confirmes cero falsos positivos, cambia a `WARDLOOP_MODE=enforce` y reinicia `wardloop-proxy`.

### 3. Aprueba acciones irreversibles fuera de banda

Cuando el agente invoca una herramienta protegida con `REQUIRE_COUNTERSIGN` (por ejemplo `wire_transfer` hacia un proveedor verificado en CRM), `wardloop-proxy` retiene la llamada hasta `WAIT_COUNTERSIGN_SECONDS` mientras emite un ticket atado al SHA-256 canónico exacto de los argumentos.

El operador inspecciona y aprueba por el canal exclusivo de operadores:

```bash
# Listar tickets pendientes
curl -s -H "X-Wardloop-Operator: $WARDLOOP_OPERATOR_KEY" \
  "http://127.0.0.1:8795/api/tickets?status=PENDING"

# Aprobar ticket (libera automáticamente la llamada retenida)
curl -s -X POST \
  -H "X-Wardloop-Operator: $WARDLOOP_OPERATOR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"signer_id":"cfo@empresa.com"}' \
  "http://127.0.0.1:8795/api/tickets/CSG-XXXXXXXXXXXX/approve"

# O rechazarlo (falla cerrado de inmediato)
curl -s -X POST \
  -H "X-Wardloop-Operator: $WARDLOOP_OPERATOR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"signer_id":"secops@empresa.com","note":"Beneficiario no verificado"}' \
  "http://127.0.0.1:8795/api/tickets/CSG-XXXXXXXXXXXX/reject"
```

### 4. Ancla el ledger de auditoría externamente

Una cadena hash local en SQLite detecta ediciones en sitio, **no** el reemplazo completo ni el truncado de la base de datos. Exporta checkpoints periódicos hacia almacenamiento WORM externo (p. ej. S3 Object Lock, syslog append-only o un registro Git firmado):

```bash
# Exportar manifiesto checkpoint
wardloop audit anchor \
  --db /var/lib/wardloop/audit.db \
  --out /backup/anchors/checkpoint-2026-01-01.json

# Verificar continuidad contra el checkpoint externo (detecta rollback o reemplazo del DB)
wardloop audit anchor \
  --db /var/lib/wardloop/audit.db \
  --verify /backup/anchors/checkpoint-2026-01-01.json
```
