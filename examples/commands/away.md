---
description: Solicita la activación humana TOTP de Away en la sesión raíz.
agent: orchestrator
subagent: false
---

Invoca remote_mode con mode="away" una sola vez. Informa de que el usuario debe confirmar la solicitud y el código TOTP en su chat privado. Solo declara Away activo si la herramienta confirma su activación. No implementes nada ni ejecutes shell. Los permisos nativos siguen siendo exclusivamente locales.
