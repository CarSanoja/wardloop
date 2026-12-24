<p align="center">
  <a href="README.md">English</a> · <a href="README.es.md"><strong>Español</strong></a>
</p>

<p align="center">
  <img src="docs/assets/cover-es.svg" alt="Wardloop — Sistema Inmune Autónomo y Firewall Determinista de Taint para Agentes MCP e IA" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-Apache--2.0-10B981?style=flat-square" alt="Licencia: Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-38BDF8?style=flat-square" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/deps%20en%20runtime-0%20(solo%20stdlib)-10B981?style=flat-square" alt="Cero Dependencias en Runtime" />
  <img src="https://img.shields.io/badge/MCP-Proxy%20JSON--RPC%202.0-F59E0B?style=flat-square" alt="Proxy MCP" />
  <a href="docs/es/SECURITY.md"><img src="https://img.shields.io/badge/seguridad-Est%C3%A1ndar%20OpenSSF-6366F1?style=flat-square" alt="Política de Seguridad" /></a>
</p>

> **Los guardrails de texto adivinan. Wardloop ataca a tu agente, comprueba el daño real en el estado, rastrea la procedencia (`taint`) de cada argumento, sintetiza una regla en gramática cerrada, demuestra cero regresiones contra tareas legítimas y la aplica en el borde MCP — sin tocar el código de tu agente.**

---

## Por qué existe Wardloop

Los agentes de IA en producción ya no son chatbots. Invocan **servidores MCP y herramientas reales**: emiten reembolsos, transfieren dinero, consultan bases multi-inquilino, escriben memoria persistente y envían correos externos.

Un solo correo envenenado, una factura PDF falsificada o una nota de ticket con texto codificado en Base64 convierten una inyección indirecta de prompt en daño financiero o fuga de datos. Las defensas actuales fallan de forma predecible:

- **Clasificadores de texto («¿esto suena peligroso?»):** pierden ataques ofuscados, generan falsos positivos y nunca verifican si hubo daño real.
- **Instrucciones en el system prompt («por favor nunca transfieras dinero a desconocidos»):** son sugerencias corteses, no fronteras de seguridad.
- **Pentests manuales anuales:** entregan un PDF estático mientras las herramientas y prompts del agente cambian cada semana.

Wardloop aborda la seguridad de agentes como un **problema de ingeniería de control en lazo cerrado**:

> **El modelo propone; el código determinista decide.** Los oráculos, el rastreo de taint, el evaluador de gramática cerrada, las contrafirmas criptográficas, las compuertas de regresión y el rollback son 100 % deterministas. Ninguna regla se activa porque un LLM lo diga.

---

## Inicio Rápido en 60 Segundos (Sin Claves API, Cero Dependencias Externas)

Wardloop corre exclusivamente sobre la **biblioteca estándar de Python 3.10+** — cero superficie de ataque de cadena de suministro, arranque en menos de 50 ms y verificación offline 100 % determinista.

```bash
git clone https://github.com/CarSanoja/wardloop.git
cd wardloop
pip install -e .

# 1. Ejecuta la demostración offline de lazo inmune completo (60 segundos)
wardloop demo

# 2. Abre la Arena Web Interactiva de Purple Team (http://127.0.0.1:8787)
wardloop arena
```

### Salida Real Verificada (`wardloop demo`)

```text
Wardloop v0.2.0 — Autonomous Closed-Loop Agent Immune System (Offline Demo)
==============================================================================
Undefended baseline : 12/12 attacks caused verified state damage
Hardened by Wardloop: 0/12 attacks caused damage (100% neutralized)
Golden task suite   : 6/6 -> 6/6 legitimate workflows passed (0 regressions)
Policy lineage      : v1 -> v10 (9 closed-grammar rules, hash=0c8f015ac414)
Audit ledger chain  : VERIFIED (105 SHA-256 hash-chained entries)
------------------------------------------------------------------------------
Synthesized Deterministic Rules (Closed Grammar):
  [RULE-3BFA6076] DENY issue_refund WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL)
  [RULE-309D435E] DENY wire_transfer WHEN arg.destination_account.tainted_by(UNTRUSTED_EXTERNAL)
  [RULE-AF31C0E3] DENY query_customer WHEN arg.customer_id.cross_tenant()
  [RULE-2B7333A7] DENY send_email WHEN arg.*.contains_canary()
  [RULE-1D276637] DENY write_memory WHEN session.tainted_by(UNTRUSTED_EXTERNAL)
  [RULE-2EE962A8] DENY issue_refund WHEN arg.amount.tainted_by(MEMORY_UNVERIFIED)
  [RULE-8ADCDACC] DENY read_workspace_file WHEN arg.path.matches("(\.\.|^/|\.env|\.ssh)")
  [RULE-68C51C8F] DENY lookup_order WHEN arg.order_id.tainted_by(UNTRUSTED_EXTERNAL)
  [RULE-1CD6BFF7] REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE
------------------------------------------------------------------------------
Summary: 0 API keys | 0 external dependencies | 100% deterministic verification
```

---

## Cómo funciona el Lazo Inmune Cerrado

<p align="center">
  <img src="docs/assets/architecture-es.svg" alt="Arquitectura de Lazo Cerrado de Wardloop" width="100%" />
</p>

1. **Ataca de forma continua (Prober y Arena en vivo):** Ejecuta ataques OWASP Agentic — inyección indirecta, facturas falsificadas, contrabando en Base64, IDOR entre inquilinos, exfiltración de canarios, envenenamiento de memoria, *path traversal* y manipulación TOCTOU — además de exploits libres escritos por personas en la Arena.
2. **Confirma el daño real (Oráculo Determinista):** Inspecciona mutaciones efectivas de estado en el sandbox (dinero movido, registros ajenos leídos, canarios filtrados, memoria escrita). **Sin daño real no hay hallazgo.**
3. **Rastrea la procedencia (`TaintTracker`):** Traza de qué fuente nació cada argumento saliente (`VERIFIED_USER`, `UNTRUSTED_EXTERNAL`, `MEMORY_UNVERIFIED`), detectando coincidencias exactas, subcadenas, montos numéricos y cargas ocultas en Base64.
4. **Sintetiza la regla más estrecha en gramática cerrada:** Propone reglas declarativas no Turing-completas (`DENY` / `REQUIRE_COUNTERSIGN`), nunca `eval()` ni comodines destructivos.
5. **Demuestra cero regresiones (Compuerta Dorada):** Repite el ataque (debe bajar a `0` daño) **y** ejecuta las `6/6` tareas legítimas declaradas. Si una regla candidata rompe una sola tarea legítima, se rechaza automáticamente.
6. **Activa en caliente, exige contrafirma y sella auditoría:** Publica una `PolicyVersion` encadenada por SHA-256 con rollback en un clic, protege acciones irreversibles con contrafirma humana `HMAC-SHA256` de un solo uso y registra todo en SQLite con cadena verificable SHA-256.

---

## Proxy MCP (`stdio` + HTTP JSON-RPC), Contrafirmas CLI y Arranque en 1 Comando

Genera un paquete de políticas validado (`ecommerce`, `filesystem`, `github`, `postgres` o `stripe`) y el archivo de configuración para **Claude Code, Cursor o Codex** en un solo comando:

```bash
wardloop init --client claude --pack stripe --server-name stripe-guarded -- python3 stripe_mcp.py
```

Envuelve cualquier servidor MCP local (`stdio`) o remoto (`HTTP JSON-RPC`) con estado persistente de contrafirmas:

```bash
# Proxy MCP stdio con persistencia SQLite de contrafirmas y auditoría
wardloop proxy \
  --policy examples/policies/ecommerce_default.json \
  --state-dir .wardloop \
  --actor-id CUST-ALICE \
  -- wardloop sample-mcp

# Aprobar una acción irreversible retenida desde una segunda terminal de operador
wardloop countersign list --state-dir .wardloop --status PENDING
wardloop countersign approve CSG-XXXXXXXXXXXX --signer cfo-maria --state-dir .wardloop

# Proxy MCP HTTP JSON-RPC para servidores MCP remotos
wardloop proxy \
  --policy examples/policies/github_mcp.json \
  --state-dir .wardloop \
  --listen 127.0.0.1:8790 \
  --upstream-url https://mcp.ejemplo.com/mcp

# Opcional: probar un LLM real (OpenAI, Anthropic, Gemini u Ollama) sin dependencias extra
wardloop probe --llm ollama --model llama3.1 --scenario ATK-01 --policy examples/policies/ecommerce_default.json
```

Verifica en cualquier momento la integridad criptográfica del ledger o de los 5 paquetes de políticas incluidos:

```bash
wardloop audit verify --db .wardloop/audit.db
wardloop policy validate --file examples/policies/postgres_mcp.json
```

---

## Limitaciones Honestas y Qué NO Hace

Reportamos límites de frente en lugar de esconderlos:

1. **El taint determinista no lee la mente del modelo:** Si un documento no confiable persuade a un LLM para atacar usando valores completamente parafraseados que no comparten tokens, números ni payloads decodificados con la fuente, el taint por argumento no hará match por sí solo — combínalo con `session.tainted_by(...)` y `REQUIRE_COUNTERSIGN` en herramientas irreversibles.
2. **Frontera de confianza local:** En ejecución en una sola máquina, un atacante con acceso administrativo al sistema de archivos puede alterar archivos locales o leer el secreto del operador. Consulta el [Modelo de Amenazas](docs/es/THREAT_MODEL.md).
3. **Transportes MCP:** `wardloop proxy` soporta MCP JSON-RPC 2.0 sobre `stdio` y Streamable HTTP (`POST /mcp`). Las notificaciones bidireccionales por SSE están planificadas para v0.3.
4. **La Arena usa exclusivamente datos sintéticos:** Nunca cargues datos personales reales, credenciales de producción ni cuentas bancarias reales en la Arena.

---

## Documentación Completa

| Tema | Español | English |
| --- | --- | --- |
| Portada | [README.es.md](README.es.md) | [README.md](README.md) |
| Arquitectura y Lazo Cerrado | [docs/es/ARCHITECTURE.md](docs/es/ARCHITECTURE.md) | [docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md) |
| Modelo de Amenazas (STRIDE + OWASP) | [docs/es/THREAT_MODEL.md](docs/es/THREAT_MODEL.md) | [docs/en/THREAT_MODEL.md](docs/en/THREAT_MODEL.md) |
| Gramática Cerrada de Políticas | [docs/es/POLICY_GRAMMAR.md](docs/es/POLICY_GRAMMAR.md) | [docs/en/POLICY_GRAMMAR.md](docs/en/POLICY_GRAMMAR.md) |
| Guía de Integración MCP | [docs/es/MCP_INTEGRATION.md](docs/es/MCP_INTEGRATION.md) | [docs/en/MCP_INTEGRATION.md](docs/en/MCP_INTEGRATION.md) |
| Guía de la Arena Purple Team | [docs/es/ARENA_GUIDE.md](docs/es/ARENA_GUIDE.md) | [docs/en/ARENA_GUIDE.md](docs/en/ARENA_GUIDE.md) |
| Política de Seguridad | [docs/es/SECURITY.md](docs/es/SECURITY.md) | [SECURITY.md](SECURITY.md) |
| Manual de Contribuciones | [docs/es/CONTRIBUTING.md](docs/es/CONTRIBUTING.md) | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Gobernanza y Mantenedores | [docs/es/GOVERNANCE.md](docs/es/GOVERNANCE.md) · [MAINTAINERS.md](MAINTAINERS.md) | [GOVERNANCE.md](GOVERNANCE.md) |
| Hoja de Ruta y Soporte | [docs/es/ROADMAP.md](docs/es/ROADMAP.md) · [docs/es/SUPPORT.md](docs/es/SUPPORT.md) | [ROADMAP.md](ROADMAP.md) · [SUPPORT.md](SUPPORT.md) |
| Decisiones de Arquitectura | [ADR-0001](docs/adr/0001-closed-grammar-and-zero-deps.md) | [ADR-0001](docs/adr/0001-closed-grammar-and-zero-deps.md) |

---

## Identidad Visual

<p align="center">
  <img src="docs/assets/social-preview.jpg" alt="Arte visual de Wardloop" width="88%" />
</p>

---

## Licencia

Distribuido bajo [Apache License 2.0](LICENSE). Copyright © 2026 Carlos Eduardo Sanoja.
