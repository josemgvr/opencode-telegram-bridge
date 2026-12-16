# Extensiones opcionales

La demo principal no necesita Ollama, batería, enrutador de modelos ni acceso a datos reales. Activa una extensión cada vez y verifica primero la instalación básica.

## Chat local (Ollama)

Añade `--allow-chat` al arranque del puente. El chat informativo usa el endpoint fijo `http://127.0.0.1:11434/api/chat` con el modelo `lfm3:1.7b-q4_K_M`. Debes provisionar Ollama y un modelo compatible localmente si quieres utilizar texto libre informativo; no se descargan ni se instalan automáticamente. El nombre es el utilizado por el código de origen, no una garantía de disponibilidad en un catálogo actual. El texto de respuesta se filtra y no ejecuta herramientas ni se entrega al Orchestrator. `--allow-session-context` (requiere `--allow-chat`) amplía la entrada con texto reciente filtrado de la sesión raíz y, si existe y supera las comprobaciones, una lectura acotada de `specs/memory.md`. Deshabilitado por defecto. No crees ese fichero con datos privados en una demo.

## `/request` (Away, opt-in explícito)

```bash
bash telegram-bridge/start.sh --project "$PWD" --allow-away --allow-agent-questions --allow-chat --allow-orchestrator-requests
```

Tras activar Away, envía al chat privado `/request Resume la demo ficticia.`. Revisa el texto final y confirma su desafío TOTP. La entrega se hace a la sesión raíz cuando está inactiva, mediante `session.prompt` con `delivery:'queue'` e ID propio. No se reintenta automáticamente una entrega de resultado incierto. Se correlaciona la respuesta filtrada con el identificador de esa entrada; no se toma la última respuesta cualquiera. Requiere `--allow-chat` por diseño de la CLI, pero la entrega de `/request` no necesita Ollama; el texto normal de chat sí. No sustituye una autorización nativa. `/chat_off` revoca chat y peticiones pendientes según su estado.

## `/stop`

Disponible en Away con confirmación TOTP. El plugin revalida el proyecto y la ascendencia de las sesiones, solicita interrupción con `resume:false` y comunica cuántas interrupciones se observaron y cuántas quedaron sin confirmar. Bloquea nuevas peticiones remotas. No revierte archivos ni detiene todos los procesos del SO. No se promete una parada instantánea o completa.

## Batería, informes, Notify y avisos de modelo

- `--battery-alerts`: Linux; consulta `/sys/class/power_supply` y avisa al desconectar el cargador o bajar de 50, 25 y 10 %. Puede no estar disponible en sobremesas/VM.
- `--report-file /ruta/local/informe.html`: preautoriza un HTML local de hasta 5 MiB, leído por el puente al arrancar. `/report_file` exige confirmación; no concede acceso a otros archivos. Revisa su contenido antes de permitirlo.
- `--notify-without-totp`: excepción explícita para Notify. No usar en la demo inicial; no activa Away ni concede permisos nativos.
- `--max-hours`: vigencia máxima de 1–24 h, por defecto 8 h. Los presupuestos configurados son avisos observados, no un contador exacto ni una parada automática.
- `plugins/model-routing/notices.ts`: conserva el evento local `notifySwitch` con `directory`, `sessionID` y `agent`. No se incluye el enrutador ni una matriz de modelos. El texto enviado al bot es genérico y no asegura qué modelo se seleccionó ni por qué. Para desarrollar una extensión, verifica el ámbito y usa el mismo módulo/símbolo; no confíes en esos avisos como prueba de enrutamiento.

Todas estas extensiones conservan sus limitaciones; no se han probado con Ollama real, un bot real o la API real de OpenCode en esta edición.
