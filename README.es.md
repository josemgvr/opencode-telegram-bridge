# OpenCode Telegram Bridge

[English](README.md) · **Español**

**Human-in-the-loop control for OpenCode, with Telegram notifications, scoped questions and TOTP confirmation.**

Integración local para recibir avisos de OpenCode y responder consultas del agente raíz desde un chat privado de Telegram. Incluye un perfil estricto de herramientas y un instalador de demostración que no modifica proyectos existentes.

> Versión candidata a publicación 0.1.0 · Linux primero. El protocolo local es SDD Remote 23 (base V2.3.1). La versión de OpenCode indicada por el proyecto de origen es 2.5.1; esta edición se ha probado con dobles del SDK y no se ha certificado aún con un OpenCode real, un bot real ni Windows. No es una sandbox ni un producto oficial de OpenCode o Telegram.

## Qué permite

| Función | Comportamiento |
|---|---|
| Notify | Avisos y métricas parciales. Activación TOTP por defecto. No responde permisos nativos. |
| Away | Consultas humanas del agente raíz, con opciones, recomendación y motivo. Requiere activación TOTP y habilitación local para consultas. |
| Confirmación | Desafío de un solo uso, ligado a la petición, chat, sesión y contenido confirmado. Expira; no se reutiliza el contador TOTP. |
| Seguridad | HMAC de petición y respuesta por loopback, TOTP protegido en reposo, política nativa deny-by-default y hooks de protección de herramientas. |
| Extensiones opcionales | Chat local Ollama, contexto filtrado, `/request` confirmado por TOTP, `/stop` en Away, batería, informe HTML preautorizado y avisos de extensiones de modelos. |

La aplicación **no concede permisos nativos por Telegram**. El TOTP de una consulta no autoriza shell, no cambia las políticas de herramientas y no constituye una aprobación general. `/request` sí introduce texto en la sesión raíz si el operador lo habilita explícitamente y lo confirma: no es una herramienta de ejecución remota de comandos. Las autorizaciones locales siguen siendo necesarias.

## Arquitectura

```mermaid
flowchart LR
    U[Operador y Authenticator] --> T[Chat privado Telegram]
    T <-->|HTTPS / long polling| P[Puente Python]
    P --> S[Estado privado local]
    P <-->|HTTP loopback / HMAC| A[Plugin away-mode]
    A --> O[Orchestrator raíz de OpenCode]
    G[SDD Security] --> O
    G --> J[Registro local de categorías]
    A -. opcional .-> L[Ollama local]
```

- `telegram-bridge/`: transporte Telegram, colas, autenticación, estado, batería y lanzadores Linux.
- `plugins/away-mode/`: adaptador de OpenCode, control de sesión, consultas, respuesta filtrada y parada.
- `plugins/sdd-security/`: guards de workspace, archivos, shell, entorno, red, búsqueda acotada y auditoría.
- `plugins/sdd-hooks/core.ts`: únicamente el registro compartido; no contiene el flujo de trabajo privado.
- `plugins/model-routing/notices.ts`: interfaz de avisos; no instala ni implementa el cambio automático de modelo.
- `examples/`: agente raíz y comandos de demo, sin identificador de proveedor ni credenciales.
- `install.py` e `install-manifest.json`: copia explícita a un **proyecto nuevo** y genera el perfil estricto local.

## Requisitos

- Linux, usuario normal con HOME privado en un sistema de archivos local. Ubuntu recomendado. No ejecutar el puente, el instalador ni OpenCode con sudo/root.
- Python 3.10 o superior, Bash y `cryptography` (mínimo declarado: 43; versión probada en este paquete: 43.0.0 con Python del sistema).
- OpenCode V2 con las API de plugin `permission.hook('evaluate')`, `permission.assert`, `tool.transform`, `tool.hook`, `shell.hook` y `session.get`. El adaptador necesita además eventos de sesión; `/request` y `/stop` requieren las API adicionales descritas en `docs/PROTOCOL.md`.
- Proveedor/modelo configurado localmente por el operador. No se distribuye ningún proveedor ni clave de API. Para las pruebas sin credenciales se usa Node.js 22, con soporte de ejecución de TypeScript por eliminación de tipos.
- Bot de Telegram dedicado, chat privado y aplicación Authenticator compatible con TOTP SHA-1, seis dígitos, periodo de 30 s. No usar simultáneamente el mismo bot con otro consumidor de `getUpdates`.

En Ubuntu, instala los paquetes desde una terminal local:

```bash
sudo apt update
sudo apt install python3 python3-cryptography
/usr/bin/python3 -c 'import cryptography; print(cryptography.__version__)'
opencode --version
```

Si la versión de `cryptography` de tu distribución no alcanza el mínimo declarado, utiliza una distribución compatible o un entorno Python gestionado por el operador y adapta los lanzadores de forma coherente. Los scripts suministrados usan `/usr/bin/python3`, no activan un venv automáticamente. `requirements.txt` declara el requisito para instalaciones y CI. La demo básica no necesita Node como servicio, Ollama, Docker ni credenciales de un modelo específico.

## Instalación reproducible: proyecto de demostración

Desde el directorio de este repositorio:

```bash
/usr/bin/python3 -B install.py --project "$HOME/opencode-telegram-demo"
cd "$HOME/opencode-telegram-demo"
```

El destino **no debe existir**. El instalador no instala paquetes, no conecta a la red, no toca tu configuración global y rechaza sobrescribir proyectos. Crea `telegram-bridge/`, `.opencode/plugins/`, `.opencode/agents/orchestrator.md`, los comandos, un documento ficticio y `opencode.jsonc`. Si falla, revisa el directorio parcial y no inicies OpenCode allí.

Configura un proveedor y selecciona un modelo mediante los mecanismos locales de OpenCode. El agente de ejemplo no fija ningún modelo. No añadas credenciales al repositorio ni a los ejemplos. Revisa antes de iniciar cualquier configuración global, otros plugins, MCP, instrucciones, worktrees y permisos existentes: las garantías dependen también del host. No uses esta demo para acceder a proyectos privados. Para migrar a un proyecto existente, revisa las diferencias manualmente; esta edición no es una actualización directa de una instalación personalizada.

El perfil estricto es el predeterminado. La herramienta shell se deniega, incluso si un comando parece de solo lectura. El agente de ejemplo solo puede consultar el canal y hacer preguntas; los roles SDD restantes se reservan para integraciones avanzadas y **no se instalan**. No habilites `--allow-project-checks` en una demostración pública: ejecutar scripts de proyecto no está aislado por el sistema operativo.

### 1. Vincular el bot (una vez)

Crea un bot con BotFather y abre su chat privado. Desde una terminal interactiva y sin registro de pantalla:

```bash
cd "$HOME/opencode-telegram-demo"
/usr/bin/python3 -E -s -B telegram-bridge/remote.py setup
```

1. Introduce el token en la entrada oculta. No se guarda.
2. Envía al bot el comando `/pair` mostrado en consola y verifica localmente la identidad del chat antes de confirmar.
3. Crea una frase aleatoria de desbloqueo larga (mínimo 16 caracteres) y una cuenta TOTP nueva en el Authenticator con la semilla que muestra la terminal. No fotografíes ni envíes la semilla por Telegram.
4. Confirma con el código que se solicita. Espera al siguiente código TOTP antes de activar Away; el utilizado en el alta queda consumido.

El estado se guarda fuera del proyecto en `~/SDDRemoteHardened/`. Si ya existe, el alta no lo reemplaza: utiliza una cuenta de prueba separada o revisa tu vinculación existente. No copies el estado de otra máquina.

### 2. Iniciar el puente (terminal A)

```bash
cd "$HOME/opencode-telegram-demo"
bash telegram-bridge/start.sh --project "$PWD" --allow-away --allow-agent-questions
```

Introduce el token del bot y la frase de desbloqueo cuando se soliciten. El puente muestra una clave efímera de canal de 64 caracteres hexadecimales. No la copies a un archivo, al historial, al chat o a un gestor de sesiones compartido. El RPC escucha exclusivamente en `127.0.0.1:8765`; no abras ese puerto al exterior.

### 3. Iniciar OpenCode (terminal B)

```bash
cd "$HOME/opencode-telegram-demo"
bash telegram-bridge/start-opencode.sh "$PWD"
```

Pega la clave efímera en la entrada oculta. El lanzador verifica la configuración estricta y, por defecto, exige un gestor systemd de usuario y aplica límites de cgroup (MemoryHigh 6 GiB, MemoryMax 8 GiB, swap 1 GiB, CPU 200 %, TasksMax 128). Son valores de referencia, no un dimensionamiento universal; revísalos localmente si tu equipo tiene otras capacidades. Si no tienes systemd de usuario, `--no-limits` es una decisión local explícita: mantiene los guards pero elimina esos límites de recursos. No es una sandbox en ninguno de los dos casos.

Selecciona el agente raíz `orchestrator` y un modelo localmente configurado. Dentro de OpenCode ejecuta:

```text
/security-status
/remote-diagnose
```

Exige ambos resultados `[OK]`; no continúes si las herramientas no están disponibles o la comprobación falla. La comprobación de archivos del lanzador no demuestra que los hooks estén activos: las dos comprobaciones de runtime son necesarias. Si la clave no llega al servidor de OpenCode, cierra instancias previas y revisa el modo `--standalone`. No desactives la política ni los guards para resolver errores.

### 4. Demostración sin datos reales

Dentro de OpenCode:

```text
/away
```

Confirma la activación en Telegram con el Authenticator. Después, ejecuta `/remote-demo`. El agente pregunta si el informe ficticio debe ser Texto o Tabla, recomienda Tabla y explica el motivo. Elige la opción o utiliza el flujo de edición de la recomendación que ofrece el bot, comprueba el texto final y responde al desafío TOTP asociado. El resultado solo corresponde a esa consulta; no modifica archivos.

Prueba también `/away-off` en OpenCode o `/away_off` en Telegram. En Notify (`/notify`) solo se reciben avisos; no hay autorización para consultas Away. `/remote-diagnose` nunca activa un modo por sí mismo.

## Comandos principales

| OpenCode | Función |
|---|---|
| `/security-status` | Comprobar el guard local. |
| `/remote-diagnose`, `/away-status` | Diagnóstico y estado sin activar. |
| `/away`, `/notify` | Solicitar activación. |
| `/remote-demo` | Consulta con opciones ficticias. |
| `/report` | Encolar resumen numérico observado. |
| `/away-off` | Desactivar modo remoto; no detener procesos. |

Telegram: `/status`, `/progress`, `/metrics`, `/report`, `/pending`, `/away_off`, `/revoke_all`, `/chat_off` y `/help`. `/report_file` requiere un HTML preautorizado mediante `--report-file` y confirmación; `/stop` y `/request` tienen las condiciones adicionales de `docs/EXTENSIONS.md`. No se distribuyen comandos `/do` ni `/otp` para aprobar herramientas: responde al desafío TOTP del bot en su contexto.

## Pruebas sin credenciales

Desde la raíz del código fuente, como usuario Linux normal:

```bash
python3 -B -m unittest discover -s telegram-bridge/tests
python3 -B -m unittest discover -s tests
node --experimental-strip-types --test tests/*.test.ts
```

Las pruebas Python usan un Telegram simulado y estado temporal; algunas ejercitan HTTP local. Las TypeScript usan un SDK simulado, sin descargar OpenCode ni ejecutar comandos reales de agentes. La CI incluida repite estas comprobaciones en Linux. Una ejecución satisfactoria no sustituye la demo real ni una revisión de seguridad. Véase `docs/VALIDATION.md`.

## Seguridad y privacidad

Lee [SECURITY.md](SECURITY.md) antes de utilizarlo. Telegram para bots no es un canal de cifrado de extremo a extremo. Los filtros reducen las filtraciones accidentales pero no garantizan la detección de todos los secretos. Los plugins no aíslan el proceso de OpenCode, otros plugins, el proveedor de modelos, root ni procesos del mismo UID. No uses datos confidenciales en la demo. No publiques los registros, el estado, el historial ni los informes reales.

## Estado de publicación y licencia

Edición candidata. Consulta [la guía de publicación](docs/PUBLICATION.md) para conocer los pasos de validación. [`LICENSE-MIT.example`](LICENSE-MIT.example) es una propuesta, **no una licencia aplicada**. Ese archivo no concede permisos de redistribución.
