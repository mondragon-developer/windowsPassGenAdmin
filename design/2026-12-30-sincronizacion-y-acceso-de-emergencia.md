# SecurePass: sincronización entre dispositivos y acceso de emergencia

Fecha: 2026-12-30 · Estado: aprobado por el dueño del proyecto el 2026-12-30

Este documento describe qué se va a construir y por qué. No es el plan de trabajo
paso a paso; ese se escribe después de aprobar este diseño.

Marcas usadas en el texto:

- **[Decidido]**: lo decidió el dueño del proyecto en la conversación.
- **[Propuesta]**: lo decidió quien redactó el diseño; el dueño puede cambiarlo.
- **[Constructor]**: se deja a criterio de quien lo construya.

## 1. Para qué

SecurePass 1.2.2-dev es un generador de contraseñas y una bóveda cifrada que solo
funciona en una computadora. El dueño quiere:

1. Usar la misma bóveda desde todos sus dispositivos: computadoras con Windows y
   macOS, teléfono y tableta. **[Decidido]**
2. Poder ver sus contraseñas desde un dispositivo ajeno solo en una emergencia
   extrema, por ejemplo si pierde todos sus dispositivos a la vez. **[Decidido]**
3. Que el repositorio sea público y de uso general: sin secretos dentro, y con
   los criterios de seguridad más estrictos. **[Decidido]**

## 2. Metas, lo que no se hará y lo que sería un fracaso

### Metas

- La bóveda se cifra y se descifra únicamente en el dispositivo del usuario. El
  servidor guarda un archivo que no puede leer.
- La app de escritorio sigue funcionando sin internet. La sincronización es un
  añadido, no un requisito para abrir la bóveda.
- El acceso de emergencia funciona sin ningún dispositivo propio, sin correo y
  sin teléfono.
- Cualquier persona puede desplegar su propia instancia desde el repositorio
  público, con su propia cuenta de Cloudflare.
- La seguridad no depende de que el código o el diseño sean secretos.

### Lo que no se hará en esta versión

- Tailscale ni ninguna red privada entre dispositivos. **[Decidido]**
- Compartir bóvedas entre varias personas. Cada despliegue sirve a un solo dueño.
- Sincronizar más de una bóveda. Con la sincronización activa, el perfil tiene
  una sola bóveda registrada. **[Propuesta]**
- Abrir un archivo local con el código de emergencia. El código solo funciona a
  través del servidor (sección 9). No es una forma de recuperar una frase
  maestra olvidada.
- Apps nativas para teléfono, extensión de navegador o autocompletado.
- Desbloqueo con huella o rostro.
- Borrado de entradas. Hoy la app no lo tiene; si se añade después, la fusión de
  cambios de la sección 7 necesita registrar los borrados.
- Espera obligatoria de horas antes de entregar el acceso de emergencia.

### Lo que sería un fracaso aunque funcione

- Que el servidor, el correo de avisos o los registros contengan alguna vez una
  contraseña, la frase maestra, el código de emergencia o una llave sin cifrar.
- Que exponer el servidor local de la app de escritorio a la red sea necesario.
  Ese servidor sigue atendiendo solo a la misma máquina.
- Que el repositorio contenga un secreto, un identificador de cuenta, un dominio
  personal o un correo personal.
- Que un cambio hecho sin conexión en un dispositivo se pierda al sincronizar.
- Que el acceso de emergencia dependa de algo que se pierde junto con los
  dispositivos.

## 3. Restricciones

- Punto de partida: la rama `master` con la versión 1.2.2-dev (formato de bóveda
  `VAULT3`, Python 3.11, Flask, dependencias fijadas con hash, pruebas con
  `unittest`).
- El teléfono no puede ejecutar la app de Python, así que el cliente de teléfono
  es una app web. **[Decidido]**
- El mismo formato de bóveda tiene que poder leerse y escribirse desde Python y
  desde un navegador.
- Plataforma del servidor: Cloudflare Workers en el plan gratuito. **[Decidido]**
  Datos comprobados en la documentación de Cloudflare el 2026-12-30:
  - Los Durable Objects con almacenamiento SQLite están disponibles en el plan
    gratuito, con 1 GB por objeto.
  - Un Worker puede enviar correo gratis a direcciones de destino verificadas de
    la misma cuenta, que es justo lo que necesitan los avisos al dueño.
  - Un Worker puede servir archivos estáticos y fijar sus cabeceras de respuesta.
- Hasta la fase final, todo se prueba solo con datos ficticios.

## 4. Enfoques considerados

| Enfoque | Qué ofrece | Por qué sí o por qué no |
|---|---|---|
| A. Red privada (Tailscale) hacia la computadora de casa | No hay nada en internet | Descartado. Si se pierden todos los dispositivos no queda copia ni nada a qué conectarse, y exige que la computadora de casa esté encendida. |
| B. Copia cifrada en Cloudflare, con cifrado en el dispositivo | Funciona con todo apagado y sobrevive a la pérdida de los dispositivos | **Elegido.** El servidor guarda un archivo ilegible. |
| C. Mezcla: Tailscale para el uso diario y Cloudflare solo como respaldo | Menos tráfico por internet | Descartado. Son dos sistemas que mantener y probar, y no añade protección: la copia cifrada ya vive en Cloudflare. |

El dueño aprobó el enfoque B.

## 5. De quién nos protegemos

| Situación | Qué consigue el atacante | Qué lo frena |
|---|---|---|
| Espía la red | Un archivo cifrado | TLS y el cifrado en el dispositivo |
| Copia el almacenamiento del servidor | El archivo cifrado | Derivación de llave costosa sobre una frase maestra de 15 caracteres o más; el registro de emergencia va además sellado con una llave que no está en el almacenamiento |
| Roba un dispositivo bloqueado | La copia local cifrada y la llave de ese dispositivo | Con la llave del dispositivo solo puede leer el archivo cifrado. Cambiar algo en el servidor exige además la prueba de bóveda abierta (sección 6), que necesita la frase maestra. El dueño revoca el dispositivo |
| Encuentra el papel del código de emergencia | 24 palabras sin etiqueta | No sabe qué son ni dónde se usan; necesita la frase de emergencia; 5 intentos y bloqueo de 24 horas; el dueño recibe un aviso |
| Tiene el papel y lo usa para mantener bloqueado el acceso de emergencia | Impide el acceso de emergencia mientras siga intentando | El dueño lo desbloquea con el reinicio desde su cuenta de Cloudflare (sección 8) y genera otro código |
| Devuelve una versión vieja de la bóveda | Intenta que el dueño pierda cambios | Cada dispositivo recuerda el número de revisión más alto que vio y rechaza uno menor |

Límites que se documentarán tal cual, sin suavizarlos:

1. **La app web se descarga del servidor cada vez.** Quien controle la cuenta de
   Cloudflare o el proceso de publicación puede servir una versión alterada que
   robe la frase maestra. Las medidas de la sección 10 reducen ese riesgo; no lo
   eliminan. La app de escritorio no tiene este riesgo porque no carga código del
   servidor.
2. **La cuenta de Cloudflare del dueño es la raíz de confianza.** Quien la
   controle puede borrar los datos o reiniciar el registro de dispositivos. No
   puede leer la bóveda sin la frase maestra.
3. **Un dispositivo con software malicioso mientras la bóveda está abierta** ve
   todo. Ningún gestor de contraseñas protege de eso.
4. **Un dispositivo ajeno usado en una emergencia** puede registrar lo que se
   escribe y se muestra, incluida la llave de la bóveda. Por eso una vista de
   emergencia obliga después a una rotación completa (sección 9), y el dueño
   debe cambiar las contraseñas que vio.
5. **Revocar un dispositivo no borra la copia que ya tenía.**
6. **El límite de 15 minutos de cada vista de emergencia** lo aplica la propia
   página. Quien tenga el código y la frase correctos obtiene la bóveda
   completa. Lo que sí garantiza el servidor es que esa sesión no puede escribir.

## 6. La bóveda: formato `VAULT4`

`VAULT3` deriva una llave de la frase maestra y genera llaves nuevas en cada
guardado. Eso impide tener una segunda forma de abrir la bóveda. `VAULT4` separa
la llave que cifra los datos de las llaves que la abren.

- **Llave maestra de la bóveda:** 256 bits al azar. Nunca sale del dispositivo
  sin cifrar. Tiene un identificador de llave que cambia en cada rotación
  completa, y un contador de rotación (la época) que empieza en 1 y sube en cada
  rotación completa. La ranura queda sellada a la bóveda, a la llave y a la época.
  El número de revisión cuenta los guardados dentro de una época y vuelve a 1 en
  cada rotación.
- **Ranuras de llave:** cada ranura guarda la llave maestra cifrada con una llave
  distinta. Hay dos:
  - Ranura de la frase maestra: llave derivada con Argon2id de la frase maestra.
    Viaja dentro del archivo de la bóveda.
  - Ranura de emergencia: descrita en la sección 9. Solo la guarda el servidor;
    nunca está en un archivo local.
- **Contenido:** en cada guardado se deriva una llave de contenido nueva con
  HKDF-SHA-256 a partir de la llave maestra y 32 bytes al azar, y se cifra con
  AES-256-GCM.
- **Datos autenticados:** la versión del formato, el identificador de la bóveda,
  el identificador de llave, la época, el número de revisión y los parámetros de la ranura
  forman parte de lo que se autentica. Alterar cualquiera hace fallar el
  descifrado.
- **Entradas:** `site`, `username` y `password` como hoy, más `id` (identificador
  único) y `updated` (fecha del último cambio). Sin estos dos campos no se
  pueden fusionar cambios de dos dispositivos.
- **Argon2id [Propuesta]:** 64 MiB de memoria, 3 pasadas, 1 hilo, sal de 16
  bytes. Los parámetros se guardan en la ranura para poder subirlos después.
  **[Constructor]** puede ajustarlos tras medir en el dispositivo más lento,
  nunca por debajo del mínimo que recomienda OWASP. Al leer se aceptan entre 19 MiB
  y 256 MiB y entre 2 y 8 pasadas; fuera de ese rango el archivo se rechaza antes
  de derivar ninguna llave, para que un archivo malicioso no agote la memoria.
- **Desbloqueo:** abrir la ranura de la frase es la única comprobación de la
  frase maestra. El verificador PBKDF2 que hoy vive en el archivo `.env` se
  elimina en los perfiles `VAULT4`, porque sería un blanco más barato de
  adivinar que la ranura.
- **Sesión:** una sesión abierta guarda la llave maestra, no la frase. Guardar
  una entrada vuelve a cifrar el contenido y no toca la ranura. Así un
  dispositivo no deshace un cambio de frase hecho en otro.
- **Prueba de bóveda abierta:** un valor derivado con HKDF de la llave maestra,
  en un solo sentido. El servidor guarda solo su resumen. Demuestra que quien
  hace la petición abrió la bóveda, sin revelar la llave maestra.
- **Cambio de frase maestra:** vuelve a cifrar solo la ranura de la frase. No
  cambia la llave maestra ni la ranura de emergencia. Por eso no deja fuera a
  quien conocía la frase anterior y guardó una copia vieja del archivo: esa
  persona puede seguir leyendo lo que se escriba después. Por eso, al cambiar la
  frase, la app pregunta «¿sospechas que alguien conoce tu frase?»; si la
  respuesta es sí, hace una rotación completa en lugar de solo cambiar la frase
  (decisión del dueño, 2026-12-31).
- **Rotación completa:** crea una llave maestra y un identificador de llave
  nuevos, y exige generar un código de emergencia nuevo. Es para cuando la
  llave pudo quedar expuesta. Un dispositivo con una sesión abierta que recibe
  por sincronización un identificador de llave distinto se bloquea al instante
  y pide desbloquear de nuevo; lo mismo si cambian la época o la ranura, porque
  una llave en sesión no prueba nada sobre ellas (sección 7 del documento del
  formato). Un dispositivo que ya vio la rotación rechaza
  cualquier archivo de una época anterior, aunque la frase lo abra: así quien
  conservó la llave retirada no puede hacerse pasar por la actual. Lo que cada
  dispositivo recuerda de un arranque a otro se guarda fuera del archivo y se
  construye con la sincronización (fase 4). Antes de eso, en una sola
  computadora, solo una sesión abierta rechaza una copia más vieja; al volver a
  abrir con la frase se acepta, como hoy.
  *Cambio del 1 de enero de 2027, por decisión del dueño:* la parte local de esa
  memoria se adelantó. Cada computadora anota ya, junto a su configuración,
  cuál es el archivo más nuevo que abrió o guardó de cada bóveda: el
  identificador de su llave, cuántas veces se cambió esa llave y su número de
  guardado. No anota la llave ni el archivo. Y no usa uno más viejo sin
  explicar por qué y preguntar. La sincronización lo ampliará con lo que diga
  el servidor. El detalle está en
  `design/2027-01-01-copia-mas-vieja-de-la-boveda.md`.
- **Migración:** `VAULT3` se convierte a `VAULT4` con el mecanismo de
  actualización confirmada que ya existe. Un perfil con varias bóvedas las
  convierte todas juntas con el mecanismo de varios archivos de `rotation.py`,
  cada una con su propia llave maestra y la misma frase. Las pruebas de
  migración e interrupción actuales se extienden al formato nuevo.
- **Dos implementaciones, un solo comportamiento:** el repositorio incluye un
  archivo de vectores de prueba. La implementación de Python y la de JavaScript
  tienen que producir y aceptar exactamente los mismos resultados, y la
  integración continua lo comprueba en ambas.
- **Una sola forma de escribir cada archivo:** el lector solo acepta el
  encabezado y el contenido si coinciden byte por byte con lo que un escritor
  produce. Así dos programas distintos nunca entienden cosas distintas del mismo
  archivo. Cada escritor vuelve a leer lo que escribió antes de entregarlo.
- **Descripción exacta:** `design/vault4-format.md` es la referencia del formato
  para cualquier implementación.
- **Límite conocido:** un carácter que Unicode todavía no tenía asignado cuando se
  construyó uno de los programas puede normalizarse distinto en otro más nuevo. La
  app debe rechazar frases nuevas que contengan esos caracteres.

## 7. El servicio de sincronización

Un Worker de Cloudflare con un único Durable Object con SQLite, que es
transaccional y da respuestas coherentes de inmediato. Eso importa para los
contadores de intentos: un almacenamiento con retraso permitiría más intentos de
los debidos.

- **Qué guarda:** el archivo cifrado actual y su número de revisión; hasta 20
  revisiones cifradas anteriores **[Propuesta]**; la lista de dispositivos con
  sus llaves públicas; el resumen de la prueba de bóveda abierta; el registro de
  emergencia; y los contadores de intentos.
- **Tamaño máximo sincronizado [Propuesta]:** 1 MiB. Una bóveda de mil entradas
  ocupa unos cientos de kilobytes.
- **Dos niveles de permiso:**
  - Leer el archivo cifrado: basta la firma de un dispositivo registrado.
  - Todo lo que cambia algo (escribir la bóveda, registrar o revocar
    dispositivos, crear o reemplazar el registro de emergencia, restaurar una
    revisión): firma del dispositivo y además la prueba de bóveda abierta.
- **Escritura con comprobación de revisión:** si otro dispositivo guardó antes,
  el servidor rechaza la escritura. El cliente descarga, fusiona y reintenta.
- **Fusión en el cliente:** se comparan tres versiones por `id` de entrada: la
  última sincronizada, la local y la del servidor. Si las dos partes cambiaron
  la misma entrada, se conserva la del servidor y la local se añade como una
  entrada aparte marcada como conflicto. Nunca se descarta ninguna.
- **Revisiones anteriores:** sirven para que el dueño deshaga un guardado
  dañado. Restaurar una revisión la publica como una revisión nueva, con número
  mayor, de modo que no choca con la protección contra versiones viejas. Se
  borran todas al cambiar la frase maestra y en una rotación completa, porque
  guardan ranuras de la frase anterior.
- **Qué recibe y qué no recibe el servidor:** nunca recibe la frase maestra, la
  frase de emergencia, el código de emergencia, la llave maestra ni el
  contenido de una entrada. Sí recibe valores de autenticación derivados de
  ellos en un solo sentido, de los que no se puede obtener ninguna llave. No se
  usa un protocolo de contraseña sin revelación (PAKE): añadiría mucho código
  criptográfico propio para una mejora pequeña, dado que esos valores ya no
  permiten descifrar nada. **[Propuesta]**
- **Registros:** el servicio no registra cuerpos de peticiones ni valores de
  autenticación.

## 8. Dispositivos

- **Identidad:** cada dispositivo crea un par de llaves ECDSA P-256. En la app
  web la llave privada se marca como no extraíble. En escritorio se guarda en el
  almacén de credenciales del sistema operativo. **[Constructor]** elige la
  biblioteca de escritorio, fijada con hash.
- **Cada petición va firmada:** la firma cubre el método, la ruta, el resumen del
  cuerpo, la hora y un valor de un solo uso. El servidor rechaza horas fuera de
  un margen corto y valores repetidos. No hay credenciales de larga duración que
  se puedan copiar.
- **Primer dispositivo:** al desplegar, el dueño genera en su máquina un código
  de arranque de alta entropía y lo guarda como secreto del Worker. El primer
  dispositivo lo presenta una vez y sube la bóveda inicial; después el arranque
  queda deshabilitado.
- **Añadir un dispositivo:** el nuevo muestra un código corto que resume su llave
  pública. Un dispositivo ya registrado y desbloqueado muestra el mismo código;
  el dueño comprueba que coinciden y aprueba. La aprobación es una firma del
  dispositivo antiguo sobre la llave del nuevo, acompañada de la prueba de
  bóveda abierta. El servidor no acepta un dispositivo sin ambas.
- **Un dispositivo que ya tiene una bóveda local [Propuesta]:** al unirse adopta
  la bóveda sincronizada. La app ofrece importar las entradas de la bóveda
  local, después de abrirla con su propia frase; entran como entradas nuevas. El
  archivo local anterior se conserva sin tocar y deja de estar registrado. Nada
  se reemplaza ni se fusiona sin que el dueño lo elija.
- **Una sola bóveda con la sincronización activa [Propuesta]:** activar la
  sincronización exige un perfil con una sola bóveda registrada, y mientras esté
  activa no se pueden registrar otras ni cambiar la ruta activa. Así un cambio
  de frase que llega por sincronización nunca deja otras bóvedas del mismo
  equipo con la frase anterior.
- **Quitar un dispositivo:** desde cualquier dispositivo registrado y
  desbloqueado.
- **Límite [Propuesta]:** 10 dispositivos.
- **Avisos por correo:** alta y baja de dispositivos.
- **Reinicio desde la cuenta de Cloudflare [Propuesta]:** el último recurso
  cuando no queda ningún dispositivo y el código de emergencia no sirve. El
  dueño entra a su cuenta de Cloudflare y carga un código de arranque nuevo. Un
  dispositivo nuevo lo presenta junto con la prueba de bóveda abierta, es decir,
  necesita la frase maestra. Eso registra el dispositivo, revoca los demás,
  borra el registro de emergencia y quita cualquier bloqueo. Sin la frase
  maestra, lo único posible es borrar todo y empezar de cero.

### App de escritorio (Windows y macOS)

Sigue siendo la app actual. Se añade un módulo de sincronización que no cambia el
almacenamiento local: lee el archivo local, habla con el servicio y fusiona. El
código de red queda detrás de una interfaz, de modo que las pruebas usan un
servidor simulado y el resto de la app no sabe si hay sincronización. Sin
configurar la sincronización, la app se comporta como hoy.

### App web para teléfono y tableta

- Páginas estáticas con JavaScript propio, sin marcos de trabajo y sin código de
  terceros cargado desde otros sitios.
- Única dependencia de terceros: una implementación de Argon2id en WebAssembly,
  copiada dentro del repositorio, con su hash fijado y verificada contra los
  vectores de prueba del estándar. Los navegadores no traen Argon2id.
- Funciones de la primera versión **[Propuesta]:** ver, copiar, añadir, editar y
  generar entradas; cambiar la frase maestra; rotación completa; generar el
  código de emergencia; y la recuperación de la sección 9. Estas últimas son
  necesarias porque el primer dispositivo nuevo tras una pérdida total puede ser
  un teléfono.
- Guarda en el teléfono solo el archivo cifrado y la llave del dispositivo. Pide
  la frase maestra en cada desbloqueo y aplica los mismos tiempos de bloqueo que
  el escritorio.
- Se puede instalar en la pantalla de inicio.

## 9. Acceso de emergencia

El acceso de emergencia existe solo con la sincronización configurada. El código
se genera desde un dispositivo registrado, desbloqueado y con conexión.

### Qué tiene el dueño

1. **El código:** 256 bits al azar escritos como 24 palabras con el esquema
   BIP-39, que incluye una suma de control para detectar errores al copiar. La
   lista de palabras, en español o en inglés, se elige al generarlo. Se muestra
   una sola vez. **[Decidido: código muy largo guardado en físico]**
2. **La frase de emergencia [Propuesta]:** una frase que el dueño memoriza, de 12
   caracteres como mínimo y distinta de la frase maestra. Sin ella el papel no
   abre nada.

### Cómo se guarda el código

- La pantalla y la hoja para imprimir muestran solo las 24 palabras numeradas.
  Sin nombre de la app, sin dirección web y sin explicación. **[Decidido: que
  nadie sepa qué es]**
- Antes de aceptar el código, la app pide volver a escribir varias palabras para
  confirmar que se copió bien.
- Se ofrece guardarlo como imagen sin etiquetas. La app advierte que una foto
  que se sube sola a una galería en la nube deja de ser una copia física.
- No se ofrece esconder el código dentro de otra foto: las aplicaciones de
  mensajería y las galerías recomprimen las imágenes y lo destruyen.
- El dueño tiene que recordar la dirección de su instancia. Si el dominio deja
  de renovarse, el acceso de emergencia deja de existir.

### Qué guarda el servidor

- Un resumen del valor de autenticación derivado del código.
- Un verificador de la frase de emergencia, mezclado con un secreto del Worker.
- La ranura de emergencia, sellada con una llave que es secreto del Worker. Una
  copia del almacenamiento sin ese secreto no sirve para probar frases.
- El estado del código y los contadores de intentos.

La llave que abre la ranura de emergencia se deriva del código y de la frase de
emergencia juntos. Ninguno de los dos por separado la abre, y el servidor no
puede abrirla.

### Uso 1: ver en una emergencia, desde un dispositivo ajeno

1. El dueño abre la página de emergencia de su instancia y escribe las 24
   palabras. La página deriva del código un valor de autenticación y lo envía.
2. Si el valor es correcto, el servidor devuelve los parámetros necesarios y un
   reto de un solo uso, y avisa por correo de que alguien presentó el código.
3. El dueño escribe la frase de emergencia. La página calcula la prueba y la
   envía.
4. Si la prueba falla, el contador sube. Al quinto fallo el acceso de emergencia
   queda bloqueado 24 horas, incluso para la frase correcta. Cada fallo genera
   un aviso.
5. Si la prueba es correcta, el servidor entrega la ranura de emergencia y la
   bóveda cifrada. La página las descifra en memoria.
6. La sesión es de solo lectura: el servidor no le entrega ninguna capacidad de
   escritura. La página no guarda nada y borra todo a los 15 minutos. Mientras
   la pestaña no está visible oculta el contenido, sin borrarlo, para que el
   dueño pueda ir a otra pestaña a iniciar sesión y volver.
   **[Decidido: solo lectura y 15 minutos por vista]**
7. La primera vista correcta abre una ventana de 24 horas. Dentro de ella el
   dueño puede abrir más vistas, cada una de 15 minutos y repitiendo los pasos
   1 a 5 con el mismo contador de intentos y los mismos avisos. El servidor
   lleva la cuenta de la ventana. **[Decidido: varias vistas en 24 horas]**
8. Al cerrarse la ventana, el código queda marcado como **usado para ver** y no
   vuelve a abrir una vista de emergencia.
9. Desde la primera vista, cualquier dispositivo registrado que se desbloquee
   exige una rotación completa y un código nuevo antes de seguir, porque la
   llave de la bóveda estuvo en un equipo ajeno. Esa rotación anula el código y
   cierra la ventana aunque no hayan pasado las 24 horas.

### Uso 2: recuperar en un dispositivo nuevo propio [Propuesta]

Sin esto, quien perdió todos sus dispositivos vería sus contraseñas durante un
día y quedaría fuera, porque registrar un dispositivo exige la aprobación de
otro.

1. En el dispositivo nuevo, el dueño elige recuperar y presenta el código y la
   frase de emergencia, con los mismos pasos, avisos y contador del Uso 1.
2. El servidor entrega solo la bóveda cifrada, no la ranura de emergencia.
3. El dueño escribe la frase maestra. El dispositivo abre la bóveda y presenta
   la prueba de bóveda abierta. Un fallo aquí cuenta en el mismo contador.
4. El servidor registra el dispositivo nuevo y revoca todos los anteriores.
5. El dispositivo hace una rotación completa y genera un código de emergencia
   nuevo. El código anterior queda anulado.
6. Un código ya usado para ver sigue sirviendo para una recuperación durante 30
   días desde la primera vista **[Propuesta]**. Pasado ese plazo queda anulado.

Quien olvide la frase maestra puede ver con el Uso 1 durante su ventana de 24
horas, pero no recuperar.

### Simulacro

Desde un dispositivo registrado, el dueño puede comprobar que su código y su
frase de emergencia funcionan sin gastar el código y sin recibir la bóveda. Un
respaldo que nunca se probó no es un respaldo.

### Correo

El correo solo sirve para avisar. Ningún paso del acceso de emergencia depende
de recibir un correo. **[Decidido]**

## 10. Publicación: repositorio público, sin secretos

- **Nada personal en el repositorio:** ni tokens, ni identificadores de cuenta,
  ni dominios, ni correos. La configuración de despliegue es una plantilla con
  valores de ejemplo, y los valores reales se cargan como secretos de Cloudflare.
- **Detección de secretos:** análisis del historial completo antes de la primera
  publicación de esta función, análisis en cada cambio dentro de la integración
  continua y protección de envíos activada en GitHub.
- **Dependencias:** fijadas con hash en Python, como ya están, y con archivo de
  bloqueo con integridad en la parte de JavaScript. El Worker no tiene
  dependencias en ejecución.
- **Integración continua:** todas las acciones fijadas por identificador de
  commit (hoy varias usan etiquetas como `@v4`), permisos mínimos por flujo y
  auditoría de dependencias.
- **Rama `master` protegida:** cambios solo por solicitud de fusión con las
  comprobaciones en verde. Hoy no está protegida.
- **Despliegue del servicio:** solo desde la integración continua, desde una
  versión etiquetada y con aprobación manual del dueño.
- **App web:** política de seguridad de contenido estricta, sin scripts en línea,
  sin orígenes de terceros, y cabeceras que impiden incrustarla en otra página.
  Cada versión publica el resumen de sus archivos, para que cualquiera compare
  lo desplegado con el repositorio.
- **Documentación pública en inglés**, como el `README` actual: un `SECURITY.md`
  con el modelo de amenazas de la sección 5, sus límites y cómo reportar un
  fallo, y una guía para desplegar una instancia propia.
- **Cuenta de Cloudflare del dueño:** verificación en dos pasos con llave física
  o aplicación de autenticación. Es una tarea del dueño, fuera del código.

## 11. Orden de construcción

Cada fase termina con sus pruebas en verde y una solicitud de fusión.

1. Formato `VAULT4` con ranura de frase, sesión con llave maestra, migración
   desde `VAULT3` y vectores de prueba compartidos. Sin red.
2. Endurecimiento del repositorio de la sección 10.
3. Servicio de sincronización y registro de dispositivos, probado en local.
4. Sincronización en la app de escritorio.
5. App web para teléfono y tableta.
6. Código de emergencia, página de emergencia, recuperación, simulacro y
   reinicio desde la cuenta.
7. Despliegue en la cuenta del dueño y paso a datos reales, después de un
   simulacro completo de pérdida total con datos ficticios.

## 12. Lo que queda a criterio de quien construye

- Nombres de módulos, rutas exactas del servicio y esquema de las tablas.
- Lenguaje del Worker (JavaScript o TypeScript) y herramientas de prueba.
- Codificación en bytes de `VAULT4`, siempre que cumpla la sección 6 y quede
  fijada por los vectores de prueba.
- Detalles de la firma de peticiones y de las derivaciones con HKDF, siempre
  que cumplan las secciones 6 a 9.
- Textos e interfaz, siguiendo el estilo actual de la app.
