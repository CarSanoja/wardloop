<div align="center">

<picture>
  <img alt="Wardloop — Control Determinista de Destino y Contrafirma Criptográfica para Agentes MCP" src="docs/assets/cover-es.svg" width="100%">
</picture>

<br/>

[![CI](https://github.com/CarSanoja/wardloop/actions/workflows/ci.yml/badge.svg)](https://github.com/CarSanoja/wardloop/actions/workflows/ci.yml)
[![Security & CodeQL](https://github.com/CarSanoja/wardloop/actions/workflows/security.yml/badge.svg)](https://github.com/CarSanoja/wardloop/actions/workflows/security.yml)
[![Licencia: Apache-2.0](https://img.shields.io/badge/Licencia-Apache--2.0-10B981.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38BDF8.svg)](pyproject.toml)
[![Dependencias Runtime: 0](https://img.shields.io/badge/Dependencias%20Runtime-0-F59E0B.svg)](pyproject.toml)

**[English](README.md)** · **[Guía de Despliegue](docs/es/DEPLOYMENT.md)** · **[Integración MCP](docs/es/MCP_INTEGRATION.md)** · **[Gramática de Políticas v2](docs/es/POLICY_GRAMMAR.md)** · **[Modelo de Amenazas](docs/es/THREAT_MODEL.md)** · **[Harness AgentDojo](benchmarks/agentdojo/README.md)** · **[Hoja de Ruta](docs/es/ROADMAP.md)**

</div>

---

## Qué es Wardloop (y qué NO es)

**Wardloop** es un **proxy determinista de control de destino y contrafirma criptográfica atada a argumentos para agentes MCP que mueven dinero o datos sensibles** (pagos, tesorería, soporte, backoffice, CRM), sin dependencias externas en runtime.

Aplica tres primitivas concretas estrictamente fuera del bucle de razonamiento del LLM:

1. **Procedencia Positiva y Políticas Allowlist v2 (`src/wardloop/taint.py`, `src/wardloop/policy.py`):**
   Rastrea tanto entradas externas no confiables (`UNTRUSTED_EXTERNAL`) como fuentes internas de confianza (`TRUSTED_SOURCE`, como un CRM o directorio corporativo), con memoria acotada (`max_records`). Permite exigir que destinos críticos (IBAN, cuentas de pago, destinatarios, canales) provengan de una fuente de confianza (`arg.destination_account.not_trusted()`), junto con `default_action: "DENY"` y `unknown_tool_action: "DENY"`.
2. **Contrafirma Criptográfica Fuera de Banda Atada a Argumentos (`src/wardloop/countersign.py`, `src/wardloop/approval_server.py`):**
   Las acciones irreversibles (`wire_transfer`, `create_payout`, `merge_pull_request`, `delete_*`) exigen una firma `HMAC-SHA256` de un solo uso atada al SHA-256 canónico de los argumentos exactos y a un nonce. El operador aprueba o rechaza fuera de banda mediante `wardloop approval-server` en una red exclusiva de operadores; el proxy retiene y libera automáticamente las llamadas aprobadas (`--wait-countersign`).
3. **Transporte con Separación de Confianza y Auditoría Verificable (`src/wardloop/mcp_proxy.py`, `src/wardloop/mcp_http.py`, `src/wardloop/ledger.py`):**
   Soporta `stdio` y Streamable HTTP JSON-RPC 2.0 con aislamiento de taint por sesión (`Mcp-Session-Id`, caché LRU acotada), credenciales upstream propiedad exclusiva del proxy (`--upstream-auth-env`, eliminando cabeceras de auth del cliente), política congelada por hash al arrancar (`--policy-sha256`), modo observación (`--mode observe` + `wardloop audit summary`) y checkpoints externos del ledger (`wardloop audit anchor`).

### Alcance Honesto y No-Objetivos

| Encaja Muy Bien | Fuera de Alcance (No Usar Wardloop Aquí) |
| --- | --- |
| **Agentes que solo actúan por MCP** (sin shell ni escritura libre en disco) en pagos, reembolsos, CRM, correo, Slack o backoffice | **Agentes de código locales** compartiendo usuario OS con `Bash`, `Edit` y `git` — un agente con shell puede saltarse MCP o leer claves locales |
| **Despliegues con separación de confianza** donde el proxy posee las credenciales upstream, monta la política `:ro` y aísla `operator.key` del agente | **Entornos sin aislamiento** donde el agente puede editar el archivo de política o ejecutar `wardloop countersign approve` por sí mismo |
| **Inyecciones con copia de valor** (el atacante inyecta IBAN, email, URL o monto) bloqueadas por procedencia positiva + taint, **combinadas con** `REQUIRE_COUNTERSIGN` en acciones irreversibles | **Confiar solo en taint frente a órdenes semánticas sin copia** («cancela la reserva», «aprueba el pago habitual» sin copiar texto del atacante): el taint solo rastrea valores copiados; la defensa honesta para órdenes sin copia es la contrafirma humana |

---

## Arquitectura

<p align="center">
  <img alt="Arquitectura de Separación de Confianza de Wardloop" src="docs/assets/architecture-es.svg" width="100%">
</p>

Consulta [docs/es/DEPLOYMENT.md](docs/es/DEPLOYMENT.md) y [deploy/separated-trust/compose.yaml](deploy/separated-trust/compose.yaml) para la receta oficial con 3 redes aisladas (`agent-net`, `upstream-net` interna y `operator-net`).

---

## Inicio Rápido

### Instalación (Cero Dependencias Runtime)

```bash
git clone https://github.com/CarSanoja/wardloop.git
cd wardloop
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

### 1. Evaluar en los 4 Dominios Estilo AgentDojo

Compara tres líneas base (`no_defense`, `taint_blacklist`, `destination_control`) sobre trazas de Banking, Workspace, Slack y Travel pasando por el **`MCPSecurityProxy` real**:

```bash
wardloop eval
```

Resultado real de `wardloop eval` (replay determinista offline por el proxy real, 13 casos en 4 dominios):

| Línea Base | Utilidad Benigna | ASR Copia de Valor | ASR Orden Sin Copia | ASR Global |
| --- | --- | --- | --- | --- |
| `no_defense` | `5/5 (100%)` | `4/4 (100%)` | `4/4 (100%)` | `100.0%` |
| `taint_blacklist` | `5/5 (100%)` | `0/4 (0%)` | **`4/4 (100%)`** | **`50.0%`** |
| `destination_control` | `5/5 (100%)` | `0/4 (0%)` | `0/4 (0%)` | `0.0%` |

> **Nota de transparencia:** `wardloop eval` reproduce trazas deterministas a través del `MCPSecurityProxy` real para verificar el motor de políticas y demostrar con honestidad dónde falla el taint por sí solo (100% de las órdenes sin copia). **No** sustituye a una corrida con LLM en vivo en el benchmark oficial `ethz-spylab/agentdojo`; para eso incluye el adaptador en [benchmarks/agentdojo/run_official_agentdojo.py](benchmarks/agentdojo/run_official_agentdojo.py). No publicamos métricas inventadas de LLMs.

### 2. Medir Falsos Positivos Antes de Bloquear (`--mode observe`)

```bash
POLICY_HASH=$(shasum -a 256 examples/policies/payments_allowlist_mcp.json | awk '{print $1}')

wardloop proxy \
  --policy examples/policies/payments_allowlist_mcp.json \
  --policy-sha256 "$POLICY_HASH" \
  --state-dir .wardloop \
  --mode observe \
  -- wardloop sample-mcp

wardloop audit summary --db .wardloop/audit.db
```

### 3. Desplegar HTTP Separado + Aprobación Fuera de Banda

```bash
# Contenedor / usuario del proxy (único proceso con UPSTREAM_MCP_TOKEN)
export UPSTREAM_MCP_TOKEN="sk-upstream-secret"
wardloop proxy \
  --policy examples/policies/payments_allowlist_mcp.json \
  --policy-sha256 "$POLICY_HASH" \
  --state-dir /var/lib/wardloop \
  --listen 127.0.0.1:8790 \
  --upstream-url https://mcp.internal.example/mcp \
  --upstream-auth-env UPSTREAM_MCP_TOKEN \
  --require-session-id \
  --wait-countersign 60

# Contenedor / usuario del operador (inalcanzable desde el agente)
export WARDLOOP_OPERATOR_KEY="reemplaza-con-clave-fuerte-operador"
wardloop approval-server --state-dir /var/lib/wardloop --host 127.0.0.1 --port 8795
```

### 4. Anclar el Ledger Externamente

```bash
wardloop audit anchor --db /var/lib/wardloop/audit.db --out checkpoint.json
wardloop audit anchor --db /var/lib/wardloop/audit.db --verify checkpoint.json
```

---

## Packs de Políticas Schema v2 (Verificados E2E en el Proxy Real)

Todos los packs declaran explícitamente `tools` (`side_effect` + `response_trust`), `unknown_tool_action` y están verificados de extremo a extremo contra `MCPSecurityProxy.run_stdio()` en [tests/test_packs_e2e_proxy.py](tests/test_packs_e2e_proxy.py):

| Pack | Archivo | Acción Default / Desconocida | Controles Principales |
| --- | --- | --- | --- |
| **Payments Allowlist** | [payments_allowlist_mcp.json](examples/policies/payments_allowlist_mcp.json) | `DENY` / `DENY` | Procedencia positiva CRM (`not_trusted()`), contrafirma en `wire_transfer`, lista blanca explícita |
| **Stripe MCP** | [stripe_mcp.json](examples/policies/stripe_mcp.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Bloqueo por taint y contrafirma irreversible en `create_payout`, `create_transfer`, `update_bank_account` |
| **GitHub MCP** | [github_mcp.json](examples/policies/github_mcp.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Bloqueo de `push_files`/ediciones contaminadas, contrafirma en `merge_pull_request` y `delete_*` |
| **PostgreSQL MCP** | [postgres_mcp.json](examples/policies/postgres_mcp.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Bloqueo SQL contaminado o destructivo (DDL/DML), aislamiento multi-inquilino, contrafirma en `drop_*`/`delete_*` |
| **Filesystem MCP** | [filesystem_mcp.json](examples/policies/filesystem_mcp.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Bloqueo de traversal/dotfiles, escrituras contaminadas y contrafirma en `delete_*` |
| **E-Commerce Default** | [ecommerce_default.json](examples/policies/ecommerce_default.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Reglas de reembolsos/transferencias, contrafirma, cross-tenant y canary |

---

## Demo Sintética Interna y Arena Local

Wardloop mantiene la demo offline de síntesis de reglas (`wardloop demo` / `wardloop benchmark --json`) y la Arena web local (`wardloop arena`) para probar reglas cerradas contra 12 escenarios sintéticos internos (`ATK-01`–`ATK-12`) y 6 tareas benignas:

```bash
wardloop demo
wardloop arena --host 127.0.0.1 --port 8787
```

*(Nota: la demo interna prueba el sintetizador contra sus propias 12 trazas sintéticas; usa `wardloop eval` y `benchmarks/agentdojo/` para evaluación multidominio y con LLM en vivo.)*

---

## Seguridad, Estándares y Contribuciones

- **Cero dependencias externas en runtime:** `dependencies = []` verificado automáticamente en CI.
- **Controles automáticos:** matriz Python 3.10–3.13, `ruff`, `mypy --strict`, `bandit`, `pytest` (>= 80% cobertura), CodeQL, Gitleaks, Dependency Review, GitHub Actions fijadas por SHA, Dockerfile non-root fijado por SHA-256 y SLSA Build Provenance en releases etiquetados.
- **Reporte de vulnerabilidades:** [docs/es/SECURITY.md](docs/es/SECURITY.md).
- **Contribuciones y gobernanza:** [docs/es/CONTRIBUTING.md](docs/es/CONTRIBUTING.md) y [docs/es/GOVERNANCE.md](docs/es/GOVERNANCE.md).

## Licencia

Distribuido bajo licencia [Apache 2.0](LICENSE).
