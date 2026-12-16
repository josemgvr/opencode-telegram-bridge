# Modelo de seguridad y comunicación de incidencias

## Alcance

El puente enlaza una identidad de Telegram (bot, usuario y chat privado), un proyecto canónico y una sesión raíz `orchestrator`. El canal HTTP solo usa loopback y autentica los mensajes mediante HMAC-SHA-256 con clave efímera, nonce y tiempo. La respuesta se verifica antes de aceptar datos. Las solicitudes se mantienen acotadas y las decisiones remotas caducan. El identificador de proyecto se deriva de la ruta canónica; no se envía la ruta original al bot como parte de los avisos numéricos.

TOTP confirma una activación o petición concreta, no la identidad del modelo ni el cumplimiento de todas las reglas de negocio. Los códigos de un solo uso se verifican con tolerancia de reloj, contador antirrepetición persistente y bloqueo temporal por fallos. El texto y las opciones de la consulta se vinculan al desafío; una edición exige confirmar el nuevo contenido. La autorización se limita a la consulta original. No equivale a firma legal ni aprobación de permisos nativos de OpenCode.

En Linux, la semilla está cifrada mediante AES-256-GCM y scrypt (N=2^17, r=8, p=1) con sal y nonce aleatorios. Los archivos de estado requieren dueño correcto y modo 0600; su directorio 0700. Se rechazan enlaces, ancestros no confiables y accesos concurrentes al estado. El token del bot se solicita al operador y no se persiste. SQLite conserva metadatos de auditoría y autenticación, no un permiso remoto general.

El perfil estricto usa políticas nativas y guards adicionales. Se bloquean shell, Code Mode y herramientas desconocidas; se limitan rutas y roles; se rechazan enlaces simbólicos, hard links, montajes internos y rutas ambiguas; se protege la configuración. Las búsquedas y consultas de documentación están acotadas. El acceso a los archivos depende de la correcta carga del SDK y de las reglas nativas. La protección de archivos no es atómica frente a un proceso local malicioso que cambie el árbol simultáneamente.

## Límites importantes

- No es una sandbox, un firewall ni una separación de privilegios. Root, otros procesos del mismo UID, dependencias comprometidas, plugins ajenos y el propio proceso de OpenCode quedan fuera de esta frontera. Una clave de entorno inicial puede permanecer accesible a procesos locales autorizados incluso si se elimina posteriormente del entorno del runtime. El cifrado del estado no protege una sesión desbloqueada.
- Los permisos de shell se resuelven localmente. El perfil opcional de comprobaciones de proyecto ejecuta código mutable y no es una alternativa a la sandbox. No lo habilites para esta demo.
- El filtro de URL valida entradas conocidas; no controla toda la red del proceso ni garantiza el comportamiento de redirecciones de herramientas externas. Tampoco controla qué recibe el proveedor del modelo.
- Telegram para bots no ofrece cifrado extremo a extremo. Los mensajes pueden permanecer en Telegram. TOTP no oculta texto ni evita por sí solo todos los ataques de ingeniería social. Verifica cada texto antes de confirmar y no pegues códigos en chats ajenos.
- Los filtros de texto son heurísticos; pueden permitir un secreto no reconocido u omitir información legítima. No enviar código confidencial, credenciales, rutas sensibles, historial real ni archivos arbitrarios. El chat opcional y `/request` aumentan la superficie de exposición; el primero llama a Ollama local y el segundo entrega texto a la sesión/modelo de OpenCode.
- `/stop` interrumpe el árbol de sesiones descubierto y revalidado, informa resultados parciales y bloquea peticiones remotas. No mata arbitrariamente procesos del SO, no revierte archivos, no garantiza que una operación externa ya iniciada se detenga ni elimina toda la cola de OpenCode. Revocar no deshace una decisión ya aplicada. Comprueba el estado local.
- Un aviso, un resumen numérico o un registro JSONL no demuestra que una tarea esté aceptada ni que el sistema sea invulnerable. Si se alcanza el límite del journal o falla la escritura, la auditoría puede quedar incompleta.
- Esta edición usa el guard Linux. El código histórico de DPAPI y su auxiliar PowerShell se conserva como referencia, no como soporte Windows integrado. No se ha certificado en Windows ni NTFS.

## Respuesta a incidentes

Desactiva el modo desde el operador local o `/revoke_all`; comprueba el estado y, si procede, detén OpenCode y el puente localmente. Revoca el token del bot en BotFather si se sospecha exposición y vuelve a vincular de forma controlada. Para TOTP, utiliza el procedimiento local `totp-reset` tras comprobar el estado, no compartas la semilla. No borres registros indiscriminadamente si necesitas investigar una incidencia.

Una vez publicado el repositorio, utiliza el canal privado de notificación de vulnerabilidades del repositorio (si está habilitado). No publiques tokens, códigos, semillas, informes, datos personales ni procedimientos de explotación contra instalaciones ajenas. El propietario debe habilitar y mantener ese canal antes de anunciar soporte.
