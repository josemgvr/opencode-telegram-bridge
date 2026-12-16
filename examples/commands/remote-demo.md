---
description: Demostración ficticia de una pregunta con opciones por Telegram.
agent: orchestrator
subagent: false
---

Comprueba `remote_status`; si no hay Away activo, explica que debe activarse con /away y termina. Si está activo, llama una sola vez a `remote_question` con kind="scope_change", format="options", summary="Para la demo ficticia, ¿qué formato de informe elegimos?", options=["Texto", "Tabla"], recommendation="Tabla", reason="Facilita comparar tres valores inventados.". Muestra exclusivamente el resultado de la consulta. No escribas archivos, no ejecutes comandos y no inicies trabajo adicional.
