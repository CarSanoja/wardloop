# Hoja de Ruta (Roadmap)

> [Read in English](../../ROADMAP.md)

Wardloop evoluciona con disciplina: cada hito preserva **cero dependencias externas en el núcleo**, **semántica determinista *fail-closed*** y **evidencia reproducible sin regresiones**.

## `v0.1.0` — Base Fundacional *(Publicado)*

- [x] Motor de procedencia y taint (`exacto`, `subcadena`, `numérico` y decodificación Base64)
- [x] Motor de políticas en gramática cerrada con linaje SHA-256 y rollback en un clic
- [x] Compuerta estructural con contrafirmas `HMAC-SHA256` de un solo uso (anti-TOCTOU y anti-*replay*)
- [x] Oráculos deterministas de daño real + sintetizador + compuerta dorada (`6/6`)
- [x] Benchmark OWASP Agentic / MCP de 10 ataques (`10/10 -> 0/10`)
- [x] Proxy MCP JSON-RPC 2.0 sobre `stdio` con sincronización de lecturas en pipeline
- [x] Arena web interactiva (EN/ES) + ledger SQLite encadenado por SHA-256

## `v0.2.0` — Transporte, Evasiones y Ecosistema MCP *(Publicado)*

- [x] Modo proxy MCP HTTP JSON-RPC (`wardloop proxy --upstream-url`)
- [x] Decodificadores adicionales de taint (doble URL-encoding, hex, escapes Unicode, strip zero-width) + escenarios `ATK-11`/`ATK-12`
- [x] Paquetes comunitarios de políticas MCP (`filesystem`, `github`, `postgres`, `stripe`) + `wardloop init`
- [x] Almacén SQLite persistente de contrafirmas + CLI `wardloop countersign list|approve|reject`
- [x] Adaptador opcional para LLMs reales sin dependencias (`wardloop probe --llm openai|anthropic|gemini|ollama`)
- [x] Endurecimiento de la Arena (clave de operador fuera del HTML + rate limiting por IP)
- [ ] Publicación en PyPI mediante Trusted Publishing (OIDC) (`uvx wardloop`)

## `v0.3.0` — Multi-Agente y Observabilidad Empresarial

- [ ] Propagación de taint entre múltiples agentes y almacenes de memoria compartida
- [ ] Exportador estructurado OpenTelemetry (OTLP/JSON) sin inflar dependencias
- [ ] Adaptador opcional de mutación adversarial con LLMs (siempre acotado por oráculos deterministas)
- [ ] Generador de reportes comparativos de benchmark (`wardloop benchmark --report`)

## `v1.0.0` — Estabilidad Formal de Gramática

- [ ] Especificación congelada EBNF v1 con garantía de retrocompatibilidad
- [ ] Auditoría externa independiente e insignia OpenSSF Best Practices
