---
description: Solicita modo de notificaciones (TOTP salvo habilitación local explícita).
agent: orchestrator
subagent: false
---

Invoca remote_mode con mode="notify" una sola vez. Por defecto el usuario confirma con TOTP en Telegram; el puente puede omitir esa confirmación exclusivamente si el operador inició el puente con la opción local correspondiente. No supongas que está activo: informa del resultado real. No solicites decisiones remotas, no autorices comandos ni inicies trabajo.
