# Protocolo local

Base V2.3.1, versión RPC anunciada `23`. El transporte es HTTP sobre `127.0.0.1:8765` y usa mensajes JSON. No se publica como API de red. La implementación de referencia es `telegram-bridge/remote.py` y `plugins/away-mode/runtime.ts`; no instalar versiones mezcladas del puente y plugin.

La firma HMAC-SHA-256 se calcula con la clave efímera y el prefijo ASCII `SDD-REMOTE-V2\n<direction>\n<nonce>\n<timestamp>\n` seguido de los bytes exactos del cuerpo. Dirección `request` o `response`. Los encabezados X-SDD-Nonce, X-SDD-Time y X-SDD-Signature autentican la petición; la respuesta se verifica usando el nonce y timestamp de la petición. El puente rechaza repeticiones y ventanas temporales inválidas. No reutilices firmas ni generes peticiones manuales en una instalación real.

Flujos principales (nombres de operaciones, no ejemplos de credenciales):

| Flujo | Operaciones |
|---|---|
| Diagnóstico | `diagnose`, `status` |
| Activación | `activation_request`, `activation_poll`, `activation_cancel` |
| Avisos y estado | `publish`, `heartbeat`, `disable` |
| Consulta | `ask` (opciones/abierta) o `publish` (binaria), `poll`, `ack`, `cancel` |
| Chat local | `chat_claim`, `chat_check`, `chat_finish` |
| Petición a la raíz | `request_take`, `request_check`, `request_finish`, `request_result` |
| Parada | `stop_take`, `stop_finish` |

La identidad de la sesión se comprueba en OpenCode, no se acepta una ruta o sesión arbitraria proporcionada por Telegram. Las herramientas `remote_*` solo las puede invocar el Orchestrator raíz de este proyecto. Los permisos `permission.asked` generan aviso sin resolución remota. La API opcional `session.context` facilita texto filtrado; `session.prompt` y los eventos `session.inbox.*` permiten entregar y correlacionar `/request`; `session.list` y `session.interrupt` permiten la parada. Si esas API faltan, se debe considerar la función no disponible o incompleta, no sustituirla por ejecución de shell.

## Dependencias de plugins

Se conserva la estructura de importación entre `away-mode`, `sdd-security`, `sdd-hooks/core.ts` y `model-routing/notices.ts`. Solo `away-mode/index.ts` y `sdd-security/index.ts` registran plugins. Los módulos de soporte no son plugins independientes. La ubicación instalada es `.opencode/plugins/` y la política local debe coincidir con `security.config.json`.
