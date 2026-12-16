# Checklist de publicación

Nombre sugerido: `opencode-telegram-bridge`. Descripción sugerida: *Human-in-the-loop Telegram integration for OpenCode, with scoped TOTP decisions and strict tool guards.*

Este paquete separa el código reutilizable del proyecto de origen. Se distribuye una estructura de instalación nueva, un Orchestrator de demo, los siete comandos remotos y de seguridad más un comando de consulta ficticia, los tests y un perfil estricto. No se incluye el router automático de modelos, los demás agentes, sus prompts, las skills ni los hooks SDD de productividad. La matriz privada de modelos se ha reemplazado por un aviso genérico; los nombres de roles se conservan como parte de las comprobaciones del código.

## Antes de crear un repositorio público

1. Revisa `README.md`, `SECURITY.md`, las limitaciones y la checklist de validación. Ejecuta las pruebas desde una extracción limpia. La CI está preparada, no se ha ejecutado en GitHub en esta entrega.
2. Confirma la titularidad y permisos de redistribución del código y cualquier recurso de terceros. Verifica atribuciones y licencias. Se propone MIT en `LICENSE-MIT.example`: solo si estás autorizado, sustituye el marcador de titular, revisa el texto y renómbralo a `LICENSE`. No publiques el repositorio sin resolver este punto. No se atribuye aquí autoría de terceros ni se concede una licencia en nombre del titular.
3. Usa **un repositorio nuevo**, sin importar el historial de otro repositorio ni copiar su `.opencode/`. Revisa todo lo que vayas a versionar. Excluye tokens, semillas (incluso cifradas), claves efímeras, estado `SDDRemoteHardened`, configuraciones reales, logs, bases de datos, informes y conversaciones. `.gitignore` ayuda, pero no sustituye la revisión de archivos ni elimina secretos del historial. Los fixtures del código son sintéticos.
4. Habilita notificaciones privadas de seguridad en GitHub y configura un bot dedicado a la demo. No uses capturas con identificadores de usuarios, rutas reales, códigos TOTP, datos reales o token de BotFather.
5. Ejecuta el recorrido manual de `docs/VALIDATION.md` y actualiza la matriz de plataformas/SDK con resultados reales. Anuncia Windows cuando el guard, ACL y DPAPI hayan sido validados allí.

## Preparar el primer commit (operador local)

Desde la raíz de la extracción, después de resolver la licencia y comprobar el contenido:

```bash
git init -b main
git add README.md README.es.md SECURITY.md CHANGELOG.md LICENSE .gitignore .github docs examples plugins telegram-bridge tests install.py install-manifest.json requirements.txt
git diff --cached --stat
git diff --cached --name-only
# Revisa los archivos staged antes del commit.
git commit -m "Initial public candidate for OpenCode Telegram Bridge"
```

Crea un repositorio vacío en tu cuenta GitHub, preferiblemente privado hasta concluir la revisión. Añade su URL real como `origin` y ejecuta `git push -u origin main` cuando proceda. No utilices un remoto inventado. Este paquete no configura tu cuenta ni publica nada por sí mismo. Si actualizas el archivo de licencia u otros archivos, el manifiesto SHA-256 de la entrega dejará de describir exactamente esos archivos; está destinado a verificar la extracción original, no a versionarse como contenido funcional.

Demo sugerida para portafolio: mostrar el estado `[OK]`, activar Away, enviar una consulta de formato Texto/Tabla, confirmar el texto exacto con TOTP sin mostrar el código, ver la respuesta en la sesión original, mostrar un aviso de permiso resuelto localmente y desactivar el modo. Publica el vídeo únicamente cuando esa demo funcione con una instalación real.
