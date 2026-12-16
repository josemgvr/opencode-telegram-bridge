# Changelog

## 0.1.0-rc.1 — Public candidate

- Base: archivos del puente V2.3.1 y los plugins suministrados en su revisión más reciente, RPC 23.
- Conserva consultas con recomendación, TOTP, `/request`, feedback, `/stop`, chat local y batería como capacidades de origen con opt-in y limitaciones documentadas.
- Elimina la configuración y avisos de modelos específicos del proyecto, el enrutador automático y los hooks de productividad no necesarios.
- Generaliza el ámbito de tests y las referencias de rutas del guard. Añade protección de configuración de build Rust. El ejemplo instala únicamente un agente raíz con permisos de demo.
- Instalador de proyecto nuevo por manifiesto explícito, documentación, pruebas de regresión adaptadas y CI Linux sin credenciales.
- Linux como plataforma inicial de pruebas. Windows y SDK/bot reales pendientes de validación. Licencia definitiva pendiente de decisión del titular.
