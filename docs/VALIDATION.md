# Validación de la edición candidata

## Ejecutada en esta preparación

- Linux, Python del sistema con cryptography 43.0.0: 70 pruebas del puente, 69 superadas y una omitida (DPAPI de Windows).
- Una prueba del instalador en un directorio temporal nuevo: superada. Comprueba la política estricta, archivos instalados y rechazo de sobrescritura.
- Node.js 22.16.0: 33 pruebas TypeScript superadas con `--experimental-strip-types`. Incluyen HMAC interoperable, activación y consulta con opciones mediante SDK simulado, revocación, avisos sin aprobación nativa, guard de rutas, búsqueda acotada, feedback e interrupción de descendientes simulados.
- Total: 103 pruebas superadas y una omitida, sin fallos en esas ejecuciones. No se han usado credenciales reales.

## Pendiente antes de una release estable

Esta lista es una prueba de integración manual con un bot dedicado y datos ficticios. No marcar como completada hasta tener evidencias.

- [ ] Extraer/clonar el paquete en una máquina Linux limpia, instalar los requisitos y crear un proyecto demo nuevo como usuario normal.
- [ ] Registrar versión exacta de OpenCode y comprobar que el SDK carga ambos plugins, `/security-status` y `/remote-diagnose` muestran `[OK]`.
- [ ] Vincular bot, confirmar usuario/chat, comprobar permisos del estado y reinicio sin pérdida del contador antirrepetición.
- [ ] Activar Notify y Away, rechazar código erróneo, expirado o repetido. Confirmar que no se concede shell desde Telegram.
- [ ] Ejecutar `/remote-demo`, elegir opción, editar la recomendación según el flujo del bot, rechazar y expirar una consulta. Verificar que la respuesta llega a la consulta original y no autoriza una acción distinta.
- [ ] Habilitar `/request` con flags locales, probar entrega y respuesta asociada, revocar una petición pendiente y comprobar que Notify no permite enviarla.
- [ ] Probar `/stop` en un árbol ficticio con un agente activo y otra sesión ajena. Confirmar interrupciones, bloqueo posterior de peticiones y posibles resultados parciales.
- [ ] Probar optional Ollama, batería e informe HTML con datos sintéticos si se anuncian como extensiones validadas.
- [ ] Comprobar cierre, reinicio, revocación, permisos nativos y comportamiento de las dos suscripciones entre plugins reales.
- [ ] Revisar licencias, dependencias, credenciales, historial y resultados CI antes de publicar.

No se ha probado OpenCode real ni Bot API real en este entorno. Los tests TypeScript ejecutan módulos, no compilan contra el SDK real. Windows queda fuera de esta release: la validación de DPAPI, ACL, NTFS y portabilidad del guard/configurador siguen pendientes. Las pruebas no constituyen una auditoría independiente exhaustiva.
