# Fase 2: decisiones tomadas y pendientes

Fecha: 2026-12-31 · Plan: `design/plans/2026-12-31-phase-2-repository-hardening.md` ·
Diseño: `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md`, sección 10 ·
Fase anterior: `design/2026-12-31-decisiones-fase-1b.md` ·
Lo que le toca al dueño: `design/2026-12-31-fase-2-ajustes-del-dueno.md`

Este documento reúne las decisiones que se tomaron en nombre del dueño del
proyecto mientras se ejecutaba el plan de la fase 2, para que pueda revisarlas y
cambiar la que no le parezca. Cada una dice qué se decidió, por qué y qué cuesta
si resulta equivocada.

## 1. Qué se construyó

La fase 2 no toca la aplicación. Endurece el repositorio que la contiene: qué se
comprueba en cada cambio, con qué permisos corren las comprobaciones y qué
impide que un secreto o una dependencia vulnerable entren sin que nadie lo vea.

| Archivo | Qué hace |
|---|---|
| `.github/workflows/ci.yml` (nuevo; reemplaza a `migration.yml`) | El flujo `Checks`, con cuatro trabajos: la batería completa en Linux, la aplicación empaquetada en Windows y en macOS, el análisis de secretos de todo el historial y la auditoría de dependencias |
| `.github/workflows/build-windows-exe.yml` y `release-windows-exe.yml` | Cada acción quedó fijada a un commit exacto, el permiso por defecto es de solo lectura y ninguna descarga del código deja su credencial en disco. Por lo demás no cambiaron |
| `tests/test_workflows.py` (nuevo) | Las reglas de los flujos, como pruebas. También guarda la huella de cuatro archivos para que no cambien sin que se declare |
| `tests/history_scan.py` y `tests/test_history_scan.py` (nuevos) | El análisis de secretos: los archivos de cada commit y lo que dicen los commits y las etiquetas. Rechaza además un archivo que no sea texto y una dirección de correo que no sea anónima. Con sus pruebas |
| `.gitleaks.toml` (nuevo) | Lo que el analizador puede pasar por alto, y por qué |
| `tests/dependency_audit.py` y `tests/test_dependency_audit.py` (nuevos) | La auditoría de cada dependencia fijada, sea para el sistema que sea, y sus pruebas |
| `requirements-audit.in` y `requirements-audit.txt` (nuevos) | El auditor de dependencias, fijado con sus huellas |
| `.github/dependabot.yml` (nuevo) | Una propuesta semanal con las actualizaciones menores de las acciones fijadas; una versión mayor llega sola |
| `SECURITY.md` (nuevo) y `README.md` | Cómo reportar un fallo, qué protege la aplicación y qué no; qué comprueba cada cambio |

Nada cambió en `src/`, `web/` ni `installers/`, y la versión sigue en
`1.2.2-dev`.

### Qué pasa ahora con cada cambio

Cada solicitud de fusión, y cada envío a `master`, corre `Checks`:

1. **Suite on Linux:** las 178 pruebas de la batería, con las advertencias tratadas como errores.
2. **Packaged app** en Windows y en macOS: construye la aplicación, corre sus
   137 pruebas dentro de una copia limpia, interrumpe una migración y maneja la
   página con el ejecutable ya empaquetado.
3. **No secret in the history:** revisa todos los commits, sus archivos y lo
   que dicen, con un analizador fijado por su huella. Rechaza también un
   archivo que no sea texto y una dirección de correo que no sea anónima.
4. **Dependencies without known vulnerabilities:** consulta los avisos públicos
   para cada dependencia fijada. Este trabajo corre además cada lunes, porque un
   aviso puede aparecer sin que el repositorio cambie.

### La idea que más pesó: no creerle a la herramienta

Cuatro veces en esta fase una comprobación resultó pasar sin haber comprobado
lo que decía: la prueba de las reglas de los flujos, el análisis de secretos,
la auditoría de dependencias y, en la revisión final, otra vez el análisis. La
regla que salió de ahí, y que queda para las fases siguientes:

- Una prueba que busca cada forma de romper una regla siempre deja una afuera.
  Es mejor aceptar una sola forma de escribir cada cosa y rechazar el resto.
- Una herramienta externa puede terminar con éxito sin haber trabajado. Antes de
  aceptar su resultado se le planta algo que debe encontrar.
- Lo que define una comprobación no debe poder cambiar en silencio. Cuatro
  archivos tienen su huella guardada en una prueba: quien los cambia tiene que
  cambiar la huella en el mismo commit.

## 2. Cómo se comprobó

### En el entorno de trabajo (Linux)

- **La batería completa**, con las advertencias tratadas como errores, después de
  cada tarea y de cada corrección. La corrió quien implementaba y la repitió, por
  separado, quien coordinaba. Al final: 178 pruebas, todas en verde.
- **Cada archivo entregado se comparó byte por byte** con el que resulta del
  texto del plan, para que el plan y el repositorio no se separen.
- **El analizador de secretos**, construido desde el código fuente de la versión
  fijada, sobre todos los commits, incluida la historia anterior a la
  reescritura. Con las reglas por defecto solo marcó datos de prueba publicados
  a propósito: los vectores de prueba del formato y una constante que es la
  respuesta conocida de un cálculo con una llave publicada.
- **El auditor de dependencias**, con la versión fijada: las 53 dependencias
  fijadas de los cuatro archivos, incluidas las tres que solo se instalan en
  Windows o en macOS. Ninguna tiene un aviso conocido.
- **Intentos de burlar cada comprobación.** A cada revisor se le pidió que
  lograra pasar algo indebido. Cada forma que encontró quedó como un caso de
  prueba. Además, cada script se debilitó a propósito de varias maneras para
  confirmar que alguna prueba falla: unas cincuenta en total. Las 23 de la
  ronda final hacen fallar alguna prueba, todas. De las anteriores, las pocas
  que ninguna prueba detecta están en la sección 7 y las protege la huella.

### En GitHub, dentro de la solicitud de fusión 1

`Checks` corrió 15 veces durante la fase, todas en verde. Las pasadas que
mostraron algo por primera vez están en la tabla. Los identificadores son los
que tienen los commits hoy. Las pasadas corrieron sobre los commits de antes de
la segunda reescritura (sección 4), que guardan los mismos archivos.

| Commit | Qué se vio por primera vez |
|---|---|
| `112734f` | `Checks` en una solicitud de fusión: 141 pruebas en Linux; 137 y las dos líneas PASS en Windows y en macOS |
| `9a8dc0d` | El analizador oficial descargado y comprobado contra su huella |
| `659fa1b` | El script del análisis: las llaves plantadas, todas reportadas |
| `0de7f31` | Las llaves plantadas en archivos que git tenía orden de ocultar |
| `ab07182` | Las cinco comprobaciones juntas |
| `e869b22` | El script de la auditoría: las 53 dependencias, una por una |
| `791e64b` | La pasada sobre lo que dicen los commits y las etiquetas, con el analizador oficial; 178 pruebas en Linux |

Una pasada completa tarda entre cuatro y cinco minutos y medio.

### Lo que no se pudo comprobar

- **Los ajustes de GitHub.** El acceso con que se trabajó puede leerlos solo en
  parte y no puede cambiarlos.
- **La documentación de GitHub.** No se pudo consultar desde el entorno de
  trabajo. Lo que el otro documento dice sobre planes y menús está escrito de
  memoria, y lo avisa.
- **Cuatro acciones fijadas** que solo corren al enviar a `master` o al
  publicar una versión, y **las pruebas de esta fase en Windows** (sección 6).

## 3. Decisiones tomadas, en orden

### Antes de empezar

- **R1. La primera tarea fija también un flujo que la segunda reemplaza.** La
  batería, con la prueba de las reglas, tiene que pasar en cada commit. Cuesta
  dos líneas editadas que viven un solo commit.
- **R2. Las pruebas leen los flujos como texto, sin un lector de YAML.** El
  entorno fijado de la aplicación no trae uno y el plan prohíbe una dependencia
  nueva. Si resulta equivocada: un flujo válido escrito de otra manera falla
  hasta que se reescribe, que es el lado seguro.
- **R4. Cada trabajo repite sus propios pasos de preparación.** Los trabajos no
  comparten nada a propósito; una acción compartida sería un archivo más que
  fijar y revisar. Cuesta cuatro bloques cortos que hay que mantener parejos.

R3 decía que el analizador de secretos no podía correrse en esta máquina. Dejó
de ser cierto durante la fase y la reemplazó R10.

### Durante la ejecución

- **R5 y R7. La prueba de las reglas se escribió tres veces.** La primera
  versión buscaba línea por línea. La revisión la burló con un archivo `.yaml`,
  un permiso extra tras una línea en blanco y un ajuste comentado. La segunda
  buscaba cada forma de romper una regla, y otra revisión la burló de unas
  quince maneras. La tercera acepta una sola forma de escribir cada cosa y
  rechaza todo lo demás. Cuesta que un flujo correcto pero escrito distinto
  falle: por ejemplo, un paso cuyo nombre contenga la palabra `uses`.
- **R6. La regla sobre secretos vale para todos los flujos.** Un flujo que
  mencione solicitudes de fusión no puede contener la palabra `secrets`. Por
  eso el trabajo del analizador se llama `leaks`.
- **R8 y R9. La prueba de que `Checks` sigue entero también se reescribió.**
  Primero fijaba el disparador, los comandos y los dos sistemas, y la revisión
  logró adelgazar las comprobaciones de cuatro maneras sin que fallara. Ahora
  guarda la huella del archivo completo. La única excepción son las versiones
  de las acciones fijadas, para que las propuestas de Dependabot pasen solas.
  Cuesta una línea cada vez que el flujo cambia, y un límite que se explica en
  la sección 6.
- **R10. El analizador se corrió antes de escribir su trabajo.** El ejecutable
  oficial no se puede descargar desde el entorno de trabajo, pero la misma
  versión se construyó desde su código fuente. Revisó todos los commits,
  incluida la historia anterior a la reescritura. Solo marcó datos de prueba
  publicados a propósito, en tres archivos.
- **R11, R12 y R14. El análisis no acepta la palabra del analizador.** La
  revisión mostró que el trabajo, como estaba escrito, podía terminar en verde
  sin haber analizado nada. El analizador, por sí solo:
  - termina con éxito cuando no pudo leer el historial;
  - no mira lo que añade un commit de fusión;
  - no mira los archivos que git tiene orden de no mostrar, y una sola línea en
    `.gitattributes` oculta así archivos en todos los commits;
  - se salta una línea si lleva cierto comentario, y cualquier hallazgo listado
    en un archivo `.gitleaksignore`;
  - usa el mismo código de salida para «encontré algo» y para «fallé».

  Ahora el trabajo corre `tests/history_scan.py`. Antes de leer la historia le
  da al analizador un repositorio desechable con un bloque con forma de llave
  privada en cada carpeta, más uno que solo añade un commit de fusión, en una
  línea con ese comentario, y todos en archivos que git tiene orden de ocultar.
  Tiene que reportarlos todos. Cuesta más código que mantener: un script que,
  tras la revisión final, tiene unas 230 líneas y 21 pruebas.

  El mismo script corre git sin los ajustes de la máquina. La segunda revisión
  encontró que, lanzado desde un gancho de git, hacía sus commits de prueba en
  el repositorio real de quien lo ejecutaba. Eso quedó corregido y comprobado.
- **R13. La auditoría de dependencias recibió el mismo trato antes de
  escribirse.** El auditor omite, con una nota y terminando con éxito, un
  paquete que no logra consultar. Ahora corre en modo estricto, y antes se le
  pregunta por una versión con un aviso conocido: tiene que fallar y nombrarlo.
  Si ese aviso se retirara algún día, el trabajo fallaría de forma visible.

- **R15 y R16. La auditoría tampoco acepta la palabra del auditor.** La revisión
  encontró lo que la exploración previa no: corriendo en Linux, el auditor pasa
  por alto, sin decirlo, toda dependencia marcada «solo para Windows» o «solo
  para macOS». Tres paquetes con los que se construye el ejecutable publicado
  nunca se habían auditado, y el trabajo salía en verde. Ahora el trabajo corre
  `tests/dependency_audit.py`, que lee él mismo cada versión fijada, pregunta
  por cada archivo por separado y acepta la respuesta solo si nombra todo lo que
  preguntó. Una línea que no sea una versión fijada es un error. Cuesta otro
  script con sus 15 pruebas, y depende de la forma en que el auditor escribe su
  respuesta: si esa forma cambia, el trabajo falla de manera visible.
- **Las propuestas de Dependabot van agrupadas,** una por semana. La revisión
  final limitó el grupo a las actualizaciones menores (R23).
- **R17, R18 y R19. La política de seguridad dice lo que la aplicación hace, no
  lo que se quería que hiciera.** La tarea pedía comprobar cada frase contra el
  código y detenerse ante una que no fuera cierta. Quien la ejecutó se detuvo
  dos veces, y la revisión encontró otras dos cosas. Están en la sección 5,
  porque una de ellas es un hallazgo sobre la aplicación.
- **La línea sobre versiones con soporte** dice lo que es cierto de un proyecto
  de este tamaño: los arreglos se hacen en `master` y salen con la versión
  siguiente. Es una política escrita en nombre del dueño, y la revisión final
  pidió que el dueño la confirme. La confirmó el 1 de enero de 2027
  (sección 5).

### La revisión final de toda la fase

Con las cinco tareas terminadas, toda la fase se revisó una vez más, de punta a
punta, con cada hallazgo que las revisiones anteriores habían dejado abierto.
No encontró nada crítico. Encontró cinco cosas importantes. El proceso da una
sola ronda de correcciones para ellas, y después una sola revisión de esa
ronda.

- **R20. El análisis leía los archivos de los commits y nada más.** Una clave
  escrita en el mensaje de un commit, o en el de una etiqueta, terminaba en
  «sin secretos». Había dos salidas: escribir con más cuidado la frase que
  prometía «toda la historia», o cerrar el hueco. Se cerró. El script le
  entrega ahora al analizador un segundo texto, con lo que dice cada commit y
  cada etiqueta.

  Al hacerlo apareció otro caso de la misma familia. El analizador se salta,
  sin avisar, un texto que empiece como un programa o como un PDF: lee cero
  bytes y dice «sin secretos». Por eso el texto empieza siempre con una línea
  fija, y el resultado solo vale si el analizador dice que leyó exactamente
  los bytes que recibió.

  El mismo script rechaza además un commit del camino a `master`, o una
  etiqueta puesta sobre uno de ellos, cuya dirección de autor no sea anónima.
  Nombra el commit y nunca la dirección, porque lo que imprime es público. Si
  resulta equivocada: el commit de un colaborador externo con su propia
  dirección dejaría las comprobaciones en rojo hasta que se amplíe la regla a
  propósito.
- **R21. Un archivo que no es texto era invisible.** Un archivo en UTF-16, que
  es lo que escribe un PowerShell antiguo al guardar la salida de un comando,
  pasaba con una clave dentro. Ahora cada archivo de cada commit tiene que ser
  texto UTF-8, salvo los que el script lista a propósito, que hoy son los dos
  iconos. Cuesta una línea, y la huella del script, cada vez que entre un
  archivo que no sea texto.
- **R22. Las pruebas de esta fase no han corrido nunca en Windows.** `Checks`
  las corre en Linux. En Windows corren con `Build Windows EXE`, que se dispara
  al llegar un cambio a `master`. No se cambió ningún flujo. Se intentó una
  pasada manual sobre la rama de trabajo y GitHub la rechazó, así que quedó en
  la lista del dueño, entre lo que va antes de fusionar.
- **R23. La primera propuesta de Dependabot habría traído seis versiones
  mayores juntas,** de las que `Checks` puede probar dos. El grupo quedó
  limitado a las actualizaciones menores, y cada versión mayor llega sola.
  Cuesta hasta cinco propuestas la primera semana. La opción no se pudo
  comprobar contra la documentación de GitHub. Si estuviera mal escrita, se
  vería en la página de Dependabot del repositorio.
- **R24. En privado y con cuenta gratuita, `Checks` agota el cupo del mes en
  una fase de trabajo.** No se cambió el flujo: el repositorio hoy es público,
  y qué corre en cada solicitud es decisión del dueño. Quedó en su lista, junto
  a la decisión de la visibilidad, con las cuentas corregidas.
- **R25. Lo menor que entró en la misma ronda:**
  - La auditoría pasaba por alto toda línea que empezara con un espacio, porque
    así empiezan las huellas de cada versión. Una versión fijada escrita con
    sangría no se leía ni se reportaba, y pip la instala. Ahora una línea con
    sangría solo puede ser una huella o un comentario.
  - Una prueba nueva obliga a preguntar por la segunda lista de un paquete
    fijado en dos versiones. Antes, preguntar solo por la primera pasaba.
  - La prueba que le pregunta a git qué archivos fijan versiones se salta fuera
    de una copia del repositorio, donde antes terminaba en error.
  - Cuando git se niega, el script del análisis termina con lo que git dijo.
  - La prueba de la huella dejaba fuera cualquier cosa que terminara como una
    versión fijada, en cualquier línea. Ahora solo la versión de una línea
    `uses:`.
  - La descarga del analizador se reintenta tras una espera agotada o un error
    pasajero del servidor.
  - `SECURITY.md` dice qué hacer cuando el botón de reporte no aparece.
  - El README decía «los dos archivos `.in`». Son cuatro.
- **R26. La ronda se entregó como un solo commit,** con los dos archivos
  grandes reemplazados enteros. El plan conserva, bajo cada tarea, la versión
  anterior y una nota que remite a la tarea 6. Cuesta unas 500 líneas más en el
  plan.

### La revisión de esa ronda

La ronda se revisó una sola vez, como manda el proceso. La revisión confirmó
los quince puntos, uno por uno. Encontró además que tres frases nuevas de la
propia ronda prometían de más.

- **R27. «Lee cada archivo de cada commit» no era cierto.** El analizador se
  salta algunos archivos por su nombre, tengan lo que tengan dentro: los
  archivos de bloqueo de npm, yarn, pnpm, Pipenv y Poetry, las imágenes, las
  fuentes, los PDF y los documentos de Word, los `.bin`, `go.sum`, lo que esté
  bajo `node_modules` y su propia configuración. Una clave escrita en uno de
  ellos pasa. El límite estaba anotado desde la tarea 3; lo nuevo era la frase.

  Se midió con una clave plantada en cada una de las 72 rutas que ha tenido el
  repositorio. Se reporta en 69. En tres no: la configuración del analizador,
  los vectores de prueba que esa configuración exime a propósito y un icono.
  Hoy no hay ningún otro archivo de esos tipos.

  Se corrigieron las frases y no el mecanismo. La revisión más completa ya
  había sopesado ese límite y lo había dejado anotado. Un mecanismo nuevo en la
  única detección de secretos merece su propia revisión, y a este proceso no le
  quedaba ninguna. Cerrarlo de verdad es la primera tarea de la fase siguiente
  (sección 7), que es también la que trae un archivo de bloqueo de JavaScript.
  Si resulta equivocada: hasta entonces, una clave dentro de un archivo de esos
  tipos pasaría el análisis. Antes tendría que entrar al repositorio un archivo
  así.
- **R28. Dos frases menores quedaron escritas como son.** La regla de las
  direcciones mira la dirección de autor de cada commit y de cada etiqueta, no
  una dirección escrita dentro de un mensaje. Y el reintento de la descarga
  vale para una espera agotada o un error pasajero del servidor, no para una
  conexión rechazada.

Estas últimas correcciones son solo de palabras: la nota inicial del script,
una frase del README y la huella del script. No pasaron por otra revisión.

## 4. La historia de `master` se reescribió

El dueño lo pidió el 31 de diciembre de 2026. Nueve de los dieciséis commits de
`master` llevaban una dirección de correo que no era la anónima de GitHub, y
uno una línea de coautor.

Qué se hizo:

- Cada commit de `master` lleva ahora la dirección anónima de GitHub del dueño.
  La línea de coautor ya no está.
- El contenido no cambió: cada commit guarda exactamente el mismo árbol de
  archivos, la misma fecha y el mismo mensaje. Se comprobó uno por uno.
- La rama de trabajo se rehízo encima de la historia nueva, con sus commits
  firmados.
- Antes de reescribir se guardó una copia completa, que no está en el
  repositorio.

Equivalencia de los commits de `master`:

| Antes | Ahora | Fecha | Commit |
|---|---|---|---|
| `076543b` | `efb2cf4` | 2025-12-08 | Initial commit (etiqueta `v1.0.0`) |
| `3c758f7` | `24e6ea6` | 2025-12-20 | Auto-update checker (etiqueta `v1.1.0`) |
| `35900fb` | `b172beb` | 2025-12-20 | Azure Trusted Signing |
| `5a497ae` | `c540b53` | 2025-12-20 | signtool en la integración continua |
| `0e4e15c` | `3625825` | 2025-12-20 | One-click auto-update (etiqueta `v1.1.1`) |
| `2c075b4` | `0a9824e` | 2026-06-10 | AES-encrypted vault |
| `b337f85` | `29286ce` | 2026-06-10 | Versión 1.2.0 (etiqueta `v1.2.0`) |
| `beac8a0` | `d329a72` | 2026-06-10 | Arreglo de la compilación de prueba |
| `1917577` | `f9ab051` | 2026-06-11 | Icono en los ejecutables |
| `2cd0140` | `8a13319` | 2026-12-25 | Endurecimiento de la bóveda |
| `353ffa2` | `d02147a` | 2026-12-25 | SecurePass 1.2.2-dev |
| `8bf6436` | `613422d` | 2026-12-25 | Comprobación al volver a la pestaña |
| `62cab02` | `020c8e4` | 2026-12-25 | Instaladores aislados |
| `ff5d1ca` | `46ec4d1` | 2026-12-25 | Arquitectura exacta en macOS |
| `4256fa6` | `2113b5a` | 2026-12-25 | Cliente de firma fijado |
| `0b70987` | `d9db09c` | 2026-12-25 | Firma temporal de prueba |

### Una segunda reescritura: quién figura en los commits de la rama de trabajo

El dueño lo pidió el 1 de enero de 2027. Los 81 commits de la rama de trabajo
llevaban, como autor y como quien los registró, el nombre que pone el entorno
donde se hizo el trabajo. Ahora llevan el nombre y la dirección anónima del
dueño, como los commits de `master`.

- Cada commit guarda exactamente los mismos archivos, el mismo mensaje y las
  mismas dos fechas. Se comprobó uno por uno, y después otra vez por otro
  camino.
- Los commits ya no van firmados. La firma que llevaban era del entorno de
  trabajo. Bajo el nombre del dueño, GitHub la habría mostrado como «no
  verificada». Los commits de `master` tampoco van firmados.
- Todos los identificadores de la rama cambiaron. Los que cita este documento
  son los nuevos.
- Antes de reescribir se guardó una copia completa, que no está en el
  repositorio.
- GitHub conserva un tiempo los commits anteriores. Se llega a ellos con su
  identificador exacto, y desde la página de la solicitud de fusión, que anota
  cada envío forzado.

Desde ese día, los commits nuevos de este trabajo se hacen también a nombre del
dueño y sin firma.

### Lo que falta

Solo puede hacerlo el dueño: cuatro ramas de prueba y las cuatro
etiquetas de versión siguen apuntando a la historia anterior. El acceso con que
se hizo este trabajo puede enviar commits a ramas, pero no puede borrar ramas
ni mover etiquetas. Los pasos están en el documento de ajustes del dueño.

## 5. Decisiones que le tocan al dueño

### Lo que el dueño respondió el 1 de enero de 2027

A las preguntas del cierre de la fase, el dueño respondió que sí a todo:

1. **Corregir en la aplicación el hueco de la copia vieja,** con un plan corto
   propio, antes de publicar una versión. Su diseño se le presenta aparte.
2. **El repositorio será privado,** como había pedido el 31 de diciembre, y el
   trabajo de macOS sale de las solicitudes de fusión. Ese cambio va al final
   del mismo plan, para que el arreglo de la aplicación se pruebe antes en
   macOS. Pasarlo a privado sigue siendo un paso que solo el dueño puede dar.
3. **La frase de `SECURITY.md` sobre las versiones que reciben arreglos** queda
   confirmada como está.
4. **Los commits de la rama de trabajo figuran a su nombre** (sección 4).
5. **Guardar automáticamente las contraseñas que se usan en los dispositivos**
   tendrá su propia conversación de diseño.

Lo que sigue en esta sección es el detalle de cada una, como estaba antes de
esas respuestas.

### Un hallazgo sobre la aplicación, de la fase 1B

Al comprobar la política de seguridad contra el código apareció una diferencia
entre lo que la fase 1B decía y lo que la aplicación hace.

**Lo que se decía:** si alguien pone una copia más vieja de la bóveda en lugar
de la actual mientras la aplicación está abierta, la sesión lo nota y se
bloquea. Lo decían el README y el registro de decisiones de la fase 1B.

**Lo que pasa:** eso vale solo dentro de una misma sesión abierta, cuando lee o
guarda. No vale en estos casos, todos reproducidos con datos de prueba:

- Cada vez que se desbloquea, la aplicación abre el archivo con la frase y lo
  toma como está. La página se bloquea sola a los 30 segundos sin actividad,
  así que el siguiente desbloqueo nunca está lejos.
- Lo mismo al cambiar la frase, al cambiar la ruta de la bóveda y al abrir un
  archivo: las tres acciones vuelven a abrir el archivo con la frase escrita.
- Con dos pestañas, una sesión no sabe lo que la otra guardó después.
- Incluso cuando la sesión abierta lo nota y se bloquea, basta volver a
  escribir la frase para quedar sobre la copia vieja, sin ningún aviso.

**Qué significa:** no expone ninguna contraseña. Quien pueda escribir en el
disco, o un programa de respaldo que restaure un archivo viejo, puede hacer que
la bóveda vuelva a un estado anterior sin que la aplicación avise. Una
contraseña cambiada después de esa copia se perdería.

**Qué se hizo en esta fase:** el README y la política de seguridad dicen ahora
exactamente eso, y la comprobación dejó de figurar como protección. El registro
de la fase 1B lleva una nota de corrección. La aplicación no se tocó, porque el
plan de esta fase no cambia nada bajo `src/`.

**Qué se recomienda:** que la aplicación recuerde, fuera del archivo, cuál fue
la versión más nueva que vio de cada bóveda, y se niegue a abrir una más vieja
sin un aviso claro. El diseño ya prevé ese registro para la sincronización
(fase 3). Dos caminos:

1. Adelantar una versión local de ese registro, como un cambio propio, antes de
   publicar una versión con el formato nuevo. Es lo recomendado.
2. Esperar a la fase de sincronización, y publicar mientras tanto con el límite
   escrito, como está hoy.

### Público o privado

El diseño aprobado dice que el repositorio es público, y el dueño pidió después
ponerlo en privado. Solo el dueño puede cambiarlo. Lo que cambia con cada
opción está en el documento de ajustes, apartado 1. En resumen:

- Las contraseñas no dependen de esto: no están en el repositorio.
- En privado con cuenta gratuita no hay protección de rama, ni detección de
  secretos de GitHub, ni reporte privado de fallos, y las comprobaciones tienen
  un cupo que alcanza para unas 14 solicitudes fusionadas al mes. La solicitud
  de esta fase sola habría gastado cerca de la mitad.
- Si queda privado, hay dos cosas que decidir en ese mismo momento: si vale la
  pena la cuenta Pro, que devuelve la protección de rama, y si el trabajo de
  macOS sale de las solicitudes de fusión para que el cupo rinda. Cuando el
  cupo se acaba, las comprobaciones no arrancan y todo sale en rojo sin que
  haya nada mal.
- La versión 1.2.0 ya publicada busca actualizaciones en las versiones
  publicadas de este repositorio. En privado deja de encontrarlas.
- Si queda privado de forma permanente, el diseño debe decirlo: hoy su sección
  1.3 dice «público».

### Lo demás

- **Fusionar la solicitud 1.** Lleva las fases 1A, 1B y 2. No se fusionó desde
  este trabajo: es decisión del dueño. El documento de ajustes dice qué va
  antes.
- **La frase de `SECURITY.md` sobre qué versiones reciben arreglos.** Dice que
  los arreglos se hacen en `master` y salen con la versión siguiente, y que una
  versión ya publicada no se parcha. Es un compromiso público a nombre del
  dueño, y necesita su sí. Si prefiere otro, es una frase.
- **El nombre de autor de los commits de este trabajo.** El dueño pidió que los
  mensajes de los commits no llevaran el enlace de la sesión ni el nombre del
  modelo, y no los llevan. El campo de autor de esos commits no se tocó: lleva
  el nombre que pone el entorno donde se hizo el trabajo, con una dirección
  anónima. Si el dueño prefiere que figuren a su nombre, es otra reescritura de
  la rama de trabajo, que conviene hacer antes de fusionar.
- **Los nombres de la cuenta de firma y de su perfil de certificado** siguen en
  dos archivos. No son secretos y ya estaban en la historia pública. La regla
  desde ahora: ningún identificador de cuenta de un servicio entra en un
  archivo.
- **El identificador del paquete de prueba de macOS** se queda. Se elige uno
  neutro cuando se prepare una versión para macOS.
- **Guardar automáticamente las contraseñas que se usan en los dispositivos,**
  que el dueño mencionó como tarea siguiente, no está en el diseño aprobado: su
  sección 2 deja fuera el autocompletado y las extensiones de navegador. Antes
  de construirlo necesita su propia conversación de diseño.

## 6. Límites conocidos

- **La prueba de la huella corre dentro del flujo que vigila.** Un cambio que
  impida que la batería corra en una solicitud de fusión impide también que
  esta prueba corra ahí. Se nota en el envío a `master` que sigue a la fusión,
  o al correr la batería a mano. Lo cierra de verdad la protección de rama con
  comprobaciones obligatorias, que es un ajuste del dueño.
- **Nada obliga a mirar las comprobaciones antes de fusionar.** Sin protección
  de rama, una solicitud en rojo se puede fusionar igual.
- **Otra versión de la misma acción pasa la prueba de la huella,** incluida una
  más antigua. Una prueba que lee texto no puede distinguirlas.
- **El análisis de secretos lee cada commit, no cada byte.** Las reglas por
  defecto del analizador dejan fuera algunos tipos de archivo de texto, como
  los archivos de bloqueo y su propia configuración. Un archivo que no sea
  texto UTF-8 ya no pasa en silencio: tiene que estar anotado en el script.
  La anotación vale para la ruta, tenga lo que tenga dentro.
- **El analizador se salta algunos archivos por su nombre,** tengan lo que
  tengan dentro: archivos de bloqueo de npm, yarn, pnpm, Pipenv y Poetry,
  imágenes, fuentes, PDF, documentos de Word, `.bin`, `go.sum`, lo que esté
  bajo `node_modules` y su propia configuración. Hoy son tres archivos: la
  configuración, los vectores de prueba y un icono (R27). La nota inicial de
  `tests/history_scan.py` lo dice.
- **En los mensajes de los commits no hay excepciones.** Un mensaje que cite un
  dato de prueba con forma de clave hace fallar el análisis, y la salida es
  reescribir el mensaje.
- **La regla de las direcciones mira el camino al commit que se revisa,** no
  las ramas y etiquetas viejas que el dueño todavía tiene que borrar. Acepta
  `noreply@` de cualquier servidor, así que un dominio personal escrito así
  pasaría. Y no mira direcciones escritas dentro de los archivos ni dentro de
  los mensajes de los commits.
- **Un secreto que contenga una línea en blanco,** dentro de un mensaje muy
  largo, podría quedar partido en dos trozos y no verse. El analizador corta
  los textos largos en las líneas en blanco.
- **Cualquier número de commits mayor que cero pasa.** Comparar ese número con
  el de git se descartó: un commit que solo cambia permisos o renombra un
  archivo no cuenta para el analizador, y una comparación exacta fallaría con
  un commit honesto.
- **Si git muriera a mitad de la lectura sin decir nada,** el análisis vería
  una historia más corta y no lo notaría. Haría falta algo como quedarse sin
  memoria.
- **El script del análisis no corre en una copia que git solo acepta por un
  ajuste `safe.directory` de la máquina.** Se detiene en su primer comando. Es
  el precio de ignorar los ajustes de la máquina.
- **Las reglas de los flujos no cubren todo.** No miran `${{ github.token }}`
  en un flujo de solicitudes de fusión (es el mismo permiso de solo lectura),
  un secreto bajo `on: issue_comment`, un trabajo que pida todos los permisos,
  ni una imagen de contenedor sin fijar. Ningún flujo de hoy hace nada de eso.
- **Un nombre de evento escrito con caracteres de escape** pasa la prueba de
  las reglas. La prueba protege de errores, no de alguien que quiera esconder
  uno, que igual podría editar la prueba.
- **Cuatro acciones quedaron fijadas sin haberse ejecutado todavía, y las
  pruebas de esta fase no han corrido en Windows.** `actions/upload-artifact`
  corre por primera vez con su commit fijado cuando corre `Build Windows EXE`:
  en el primer envío a `master`, o antes si el dueño lo lanza a mano. Ese mismo
  flujo corre la batería completa en Windows, con las 41 pruebas de esta fase,
  que hasta ahora solo corrieron en Linux. Se intentó lanzarlo desde este
  trabajo y GitHub lo rechazó: el acceso con que se trabajó no puede iniciar
  flujos. `actions/download-artifact`, `azure/login` y
  `softprops/action-gh-release` solo corren al publicar una versión.
- **`[skip ci]` en el mensaje de un commit apaga `Checks` para ese envío,** y
  nada avisa. La pasada siguiente revisa de todos modos la historia completa.
- **La pasada de los lunes no es una alarma confiable por sí sola.** GitHub
  apaga los flujos programados de un repositorio público tras 60 días sin
  actividad, y avisa de un fallo solo a quien cambió el horario por última
  vez. Los avisos de Dependabot sí lo son.
- **No hay forma de aceptar un aviso de vulnerabilidad que todavía no tenga
  arreglo.** El primero dejaría la auditoría en rojo hasta que el arreglo
  salga. La lista de excepciones, con fecha y motivo y bajo la huella, se
  añade cuando haga falta.
- **Un archivo de pruebas nuevo que no se anote en `tests/run_native.py`** no
  corre nunca en Windows ni en macOS, y nada lo nota.
- **Nadie propone versiones nuevas del analizador ni del auditor.** Se
  actualizan a mano.

## 7. Pendiente

### Del dueño, en GitHub

Todo está en `design/2026-12-31-fase-2-ajustes-del-dueno.md`: decidir la
visibilidad, terminar la limpieza de la historia (cuatro ramas de prueba y
cuatro etiquetas), los permisos de las comprobaciones, Dependabot, la cuenta y,
si el plan lo permite, la protección de `master`.

### Hallazgos menores que se dejaron como están

De las revisiones de cada tarea:

- La prueba de las reglas rechaza, por diseño, flujos correctos escritos de
  otra manera: un paso cuyo nombre diga `uses`, `persist-credentials: 'false'`
  entre comillas, un bloque `with:` con cuatro espacios, o la palabra
  `secrets` en un comentario.
- Parte del script del análisis solo la protege la huella. Quitarle a git el
  entorno limpio, o las opciones `--force` y `-z`, no hace fallar ninguna
  prueba.
- El análisis necesita git 2.31 o posterior.
- Una carpeta `node_modules` subida al repositorio haría fallar la prueba de
  las claves plantadas, que es lo correcto, pero con un mensaje que no explica
  la causa.
- En el script de la auditoría, quitar la línea que borra la respuesta anterior
  no hace fallar ninguna prueba. La protege la huella.
- `SECURITY.md` dice que la versión 1.2.0 «no tiene estas protecciones». Es un
  poco más amplio que los hechos: su página sí se bloqueaba a los 30 segundos.
  El error deja a la versión vieja peor de lo que era, así que nadie confía en
  algo que falte.

De la revisión final, además de lo que está en la sección 6:

- La descarga del cliente de firma en el flujo de publicación sigue sin fijar.
  Es parte de reparar la publicación.

Cerrados, y anotados aquí para que la lista esté completa. En la ronda final:
el texto en UTF-16, el mensaje de git que la traza ocultaba, la línea con
sangría en la auditoría, la prueba que fallaba sin `.git` y la segunda lista
sin preguntar. Antes, en la tarea 4: el aviso de vulnerabilidad que salía
repetido.

### Antes de publicar una versión

- Decidir sobre el hallazgo de la sección 5.
- Renovar en `test-installers.yml` el commit revisado contra el que compara el
  código de la aplicación. Nombra uno que solo existe en la historia anterior,
  y que además es anterior al formato nuevo de la bóveda.
- Actualizar en `SECURITY.md` el párrafo que nombra `1.2.2-dev` y `v1.2.0`:
  queda viejo con la versión siguiente.
- Reparar el camino de publicación. La firma falló dos veces en diciembre, y la
  descarga del cliente de firma sigue sin fijar ni comprobar.
- Lo que el registro de la fase 1B dejó para antes de publicar.

### Para las fases siguientes

- **Primera tarea de la fase siguiente: lo que las comprobaciones no miran,
  a la vista.** Cuatro cosas pequeñas de la misma familia:
  1. Plantar una clave en cada ruta que haya tenido el repositorio, para que
     cada archivo que el analizador se salta por su nombre tenga que estar
     anotado (R27).
  2. Revisar también las direcciones escritas dentro de los mensajes de los
     commits. Eso sostendría sola la regla del dueño sobre las líneas de
     coautor.
  3. Una prueba de que cada archivo `tests/test_*.py` está anotado en
     `tests/run_native.py` o en una lista de excluidos con nombre, para que una
     prueba nueva no se quede sin correr en Windows y en macOS.
  4. Correr en Windows y en macOS, dentro de `Checks`, las pruebas de las
     propias comprobaciones. Hoy solo corren ahí después de fusionar.
- **Fase 3 (servicio de sincronización):** el archivo de bloqueo de la parte de
  JavaScript, con integridad; el registro de la versión más nueva vista de cada
  bóveda; la parte del modelo de amenazas que trata de la sincronización.
  También decidir si un archivo de bóveda subido por error cuenta como secreto
  para el análisis: hoy no, y `.gitignore` no los excluye.
- **Fase 5 (app web):** la política de seguridad de contenido.
- **Fase 7 (despliegue):** el flujo de despliegue con aprobación manual. En un
  repositorio privado no hay entornos de GitHub con revisores, así que la
  aprobación tendría que ser el propio dueño lanzando el flujo a mano. También
  la guía para desplegar una instancia propia y la verificación en dos pasos de
  la cuenta de Cloudflare.
- Cualquier cambio a `ci.yml`, a `.gitleaks.toml` o a los dos scripts tiene que
  cambiar su huella en `tests/test_workflows.py` en el mismo commit.
