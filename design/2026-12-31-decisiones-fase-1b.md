# Fase 1B: decisiones tomadas y pendientes

Fecha: 2026-12-31 · Plan: `design/plans/2026-12-31-phase-1b-vault4-in-the-app.md` ·
Formato: `design/vault4-format.md` · Fase anterior: `design/2026-12-30-decisiones-fase-1a.md`

Este documento reúne las decisiones que se tomaron en nombre del dueño del
proyecto mientras se ejecutaba el plan de la fase 1B, para que pueda revisarlas y
cambiar la que no le parezca. Cada una dice qué se decidió, por qué y qué cuesta
si resulta equivocada.

## 1. Qué se construyó

La fase 1A dejó escrito el formato de bóveda `VAULT4` como una biblioteca que la
aplicación todavía no usaba. La fase 1B conecta la aplicación a esa biblioteca.
Desde ahora SecurePass crea, abre y guarda sus bóvedas en `VAULT4`, y convierte
las de versiones anteriores.

| Archivo | Qué cambió |
|---|---|
| `src/vaults.py` (nuevo, 82 líneas) | Un archivo `VAULT4` tal como lo usa una sesión: abrirlo con la frase, leerlo y escribirlo con la llave que la sesión guarda, y bloquear la sesión si el archivo ya no es el que ella conocía |
| `src/password_utils.py` | El perfil: marca el formato (`VAULT_FORMAT=4`), ya no guarda ningún verificador de la frase, actualiza los perfiles anteriores, cambia la frase y, si se pide, reemplaza la llave |
| `src/rotation.py` | Las copias que se preparan durante un cambio de varias bóvedas pueden estar en cualquiera de los dos formatos |
| `src/sessions.py`, `src/web_app.py` | La sesión web guarda llaves de bóveda y nunca la frase; cada petición que abre otra bóveda trae su propia frase |
| `src/cli.py` | La consola guarda una llave y ofrece la actualización |
| `src/vault4/codec.py`, `src/vault.py` | Dos garantías que la aplicación necesita: distinguir «la frase no abre» de «el contenido está dañado», y releer cada archivo escrito antes de reemplazar el anterior |
| `web/index.html`, `web/app.js` | La pregunta sobre la sospecha, y la frase al cambiar de ubicación y al abrir otro archivo |
| `README.md` | Cómo se usa, cómo se actualiza y qué protege, según lo que la aplicación hace ahora |
| `tests/` | 54 pruebas nuevas (de 83 a 137) y una prueba en navegador más amplia |

### Qué cambia para quien usa la aplicación

1. **La primera vez que se abre un perfil de una versión anterior, la aplicación
   pide actualizarlo.** Pide la frase o el PIN anterior y la frase nueva dos
   veces. Se puede conservar la misma frase si ya tiene entre 15 y 256
   caracteres. Antes de convertir muestra la lista de bóvedas con su número de
   entradas, y solo convierte al confirmar. Un perfil de la versión 1.2.2
   convierte juntas todas sus bóvedas registradas.
2. **El archivo de configuración ya no guarda nada derivado de la frase.** Antes
   guardaba un verificador, que es un resumen de la frase con el que se
   comprobaba. Ahora la única comprobación es abrir la bóveda: si la frase la
   abre, es la correcta.
3. **Mientras está desbloqueada, la aplicación guarda la llave de la bóveda y no
   la frase.** Por eso pide la frase otra vez para cambiar la ubicación de
   guardado o para abrir otro archivo de bóveda.
4. **Al cambiar la frase, la aplicación pregunta «Could someone else know your
   current passphrase?»** (¿podría alguien más conocer tu frase actual?). Con
   «No» cambia solo la frase. Con «Sí, o no estoy seguro» reemplaza además la
   llave de cada bóveda listada, y exige que la frase nueva sea distinta de la
   actual. Sin ese reemplazo, quien conociera la frase
   anterior y guardara una copia vieja del archivo podría leer lo que se escriba
   después.
5. **Una sesión abierta se bloquea si alguien pone en lugar de la bóveda una
   copia más vieja.** No escribe nada y vuelve a pedir la frase.

   *Corrección del 31 de diciembre de 2026, al cerrar la fase 2.* La frase es
   cierta, pero promete más de lo que la aplicación da. En cuanto se vuelve a
   escribir la frase, la aplicación toma la copia vieja como está, sin avisar.
   Lo mismo pasa al cambiar la frase, al cambiar la ruta de la bóveda y al
   abrir el archivo de nuevo. Y con dos pestañas, una sesión no sabe lo que la
   otra guardó. El detalle y lo que se recomienda están en la sección 5 de
   `design/2026-12-31-decisiones-fase-2.md`.

### Lo que la fase 1A había dejado para esta fase

| Punto anotado en la fase 1A | Estado |
|---|---|
| Leer cada archivo escrito antes de reemplazar el que está en disco | Hecho |
| No guardar nada tomado de un encabezado sin abrir | Hecho: la sesión solo recuerda el encabezado de un archivo que abrió con su llave |
| Usar `codec.may_replace` para decidir si un archivo sustituye al de confianza, y bloquear la sesión si lo rechaza | Hecho |
| Obtener cada bóveda abierta de una función de apertura | Hecho |
| Preguntar por la sospecha al cambiar la frase | Hecho |
| No registrar trazas de error con variables | Se mantiene: es una regla del plan y nada la cambió |
| Política de la frase, incluida la regla de Unicode | La regla de 1.2.2 sigue igual y ya rechaza los caracteres sin asignar. Falta aplicarla a la forma normalizada (sección 5) |
| Migración desde `VAULT3`, bloqueo de archivos y empaquetado | Hecho. El empaquetado se comprobó en Linux, Windows y macOS |

## 2. Cómo se comprobó

- Las 137 pruebas automáticas pasan con las advertencias tratadas como errores:
  48 del formato, 14 de `src/vaults.py`, 65 de la aplicación (42 del
  almacenamiento y 23 del servidor web) y 10 de migración con procesos reales
  que se interrumpen.
- Los archivos de prueba los escribió quien escribió el plan, y cada agente los
  recibió para copiarlos sin tocarlos. Así quien programa no puede ajustar la
  prueba a su código.
- Quien escribió el plan hizo aparte una segunda implementación completa, que
  nunca entró al proyecto. Las pruebas pasan en las dos, y el código de cada
  tarea se probó además dentro de la otra.
- Se sembraron a propósito 47 errores: 31 en esa segunda implementación antes de
  empezar, 6 en la página web y 10 tras la revisión final. Las pruebas detectaron
  los 47.
- Barrido de interrupciones: se detuvo un proceso justo antes y justo después de
  cada escritura en 7 situaciones (actualizar una y dos bóvedas de 1.2.2,
  actualizar un perfil 1.2.0 con PIN, y cambiar la frase o reemplazar la llave
  de una y de dos bóvedas). Tras cada corte, un segundo proceso encontró una
  sola frase que abre todas las bóvedas, todas las entradas y nada pendiente, y
  pudo hacer otro cambio.
- La página se probó en un navegador real (Chromium) contra el servidor real.
- La instalación que encuentra una bóveda de 1.2.2 sin su configuración se
  recorrió de principio a fin en el navegador: con una frase que no abre esa
  bóveda no escribe nada; con la correcta la actualiza y la vuelve a abrir con
  sus entradas.
- El ejecutable empaquetado se construyó y se probó en Linux: migración
  interrumpida, restauración y uso desde la página.
- Cada tarea tuvo una revisión independiente. Las tareas 3, 4 y 5 necesitaron
  una ronda de correcciones cada una.
- Al final, una revisión leyó todo el cambio de una vez. Además de leer, probó:
  ejecutó el código de la versión 1.2.2 contra tres estados escritos por la
  versión nueva (un perfil ya actualizado y dos actualizaciones interrumpidas) y
  comprobó que la versión vieja se niega a operar y no cambia ningún archivo.
- Las correcciones que pidió esa revisión tuvieron su propia revisión. Esta puso
  registros sin cifrar en lugar de la bóveda en siete estados distintos de la
  configuración, incluidos los que deja un cambio interrumpido, y todos se
  rechazaron. También usó el código real de 1.2.2 para comprobar que un perfil
  que 1.2.2 sabía actualizar se sigue pudiendo actualizar.
- La reproducción con la que el revisor demostró el fallo de la edición (R15)
  se volvió a ejecutar contra el código corregido: el diálogo se cierra y ya no
  se puede guardar nada en el otro archivo.
- **Windows y macOS:** comprobados el 2026-12-31 en la integración continua del
  repositorio, con la autorización del dueño y sobre el mismo commit que la rama
  de trabajo. En cada sistema pasaron las 137 pruebas y la comprobación del
  ejecutable empaquetado: 4 min 52 s en Windows y 3 min 52 s en macOS.

## 3. Decisiones tomadas, en orden

### Antes de empezar

| N.º | Decisión | Por qué | Qué cuesta si está mal |
|---|---|---|---|
| R1 | Cada archivo de pruebas conserva su propio generador de bóvedas `VAULT3` de ejemplo | La prueba de migración corre como programa aparte con solo `src` copiado; un ayudante compartido sería un archivo más que empaquetar | Mantener iguales tres copias de unas diez líneas |
| R2 | Durante una sola tarea intermedia (la 3), la sesión web siguió guardando la frase | Para revisar por separado el cambio del almacenamiento y el de la sesión | Un commit de la historia donde la sesión web aún guardaba la frase. El estado final no la guarda |
| R3 | Se trabajó directamente en la rama designada, sin copia de trabajo aparte | La sesión solo puede publicar en esa rama y el clon es desechable | Nada |

### Durante la ejecución

| N.º | Decisión | Por qué | Qué cuesta si está mal |
|---|---|---|---|
| R4 | Solo un perfil anterior se actualiza. Un perfil actual rechaza cualquier archivo registrado que no sea `VAULT4` | El plan, leído al pie de la letra, habría dejado convertir registros sin cifrar dentro de un perfil actual con cualquier frase. Lo encontró el agente que programó la tarea 3 | Nada: solo rechaza más |
| R5 | Si falta una bóveda registrada, la actualización se detiene, nombra el archivo y dice qué hacer: restaurarlo o quitar su ruta de `OTHER_VAULTS` | Saltarla en silencio la dejaría con la frase y el formato viejos si reaparece | Quien esté en ese caso debe restaurar un archivo o editar la configuración a mano antes del primer uso. Es una decisión del dueño (sección 4) |
| R6 | Toda operación lee primero la configuración, dentro del candado del perfil | La seguridad no debe depender del orden en que otros módulos llaman. El revisor logró escribir en un perfil marcado como «de una versión más nueva» con llamadas directas | Una lectura pequeña de archivo por operación |
| R7 | Se ampliaron las pruebas entregadas para fijar R4, R5 y R6 y dos casos más | La revisión mostró que nada los fijaba | Más pruebas que mantener |
| R8 | Un archivo que la sesión ya abrió se vuelve a leer con la llave que guarda, sin pedir su frase | Después de editar una entrada, la página relee el archivo. El plan original habría rechazado esa relectura y la habría contado como intento fallido | Una rama más en una petición |
| R9 | Cambiar la ubicación de guardado olvida también el archivo que se estaba viendo | Una edición dirigida a una vista que ya no existe debe rechazarse sin costar toda la sesión | Dos asignaciones |
| R10 | Se ampliaron las pruebas entregadas para R8 y R9, para contar los intentos fallidos y para fijar que desbloquear calcula la llave una sola vez | La revisión mostró que no estaban fijados | Más pruebas que mantener |
| R11 | Al elegir otro archivo con «Open File», el que estaba en pantalla se retira de inmediato | El servidor pasa al archivo nuevo en cuanto se elige, antes de pedir su frase. La página no debe mostrar como editable uno que el servidor ya no acepta | Quien cancela la apertura del segundo tiene que abrir otra vez el primero con su frase. Es una decisión del dueño (sección 4) |
| R12 | En el `README`, «el origen no puede estar vacío» y «solo se convierte el archivo activo» valen solo para perfiles anteriores a 1.2.1 | El texto se contradecía: una bóveda de 1.2.2 vacía sí se actualiza, y todas las registradas se convierten | Solo redacción |
| R13 | Se amplió la prueba en navegador: la respuesta a la pregunta se envía tal como se dio, se borra al cerrar el diálogo, la página deja el modo de primera vez cuando la instalación encuentra una bóveda anterior, y R11 en los dos sentidos | Una respuesta invertida conservaría en silencio una llave que el dueño dijo que podía estar comprometida, y nada lo comprobaba | Una prueba más larga |

### Tras la revisión final de todo el conjunto

La revisión final leyó todo el cambio de una vez, sin haber participado en las
tareas. No encontró fallos críticos. Encontró sólido el almacenamiento, la
recuperación tras un corte y el manejo de la sesión. Pidió tres correcciones
importantes, y de su lista de hallazgos menores se tomaron dos más. Las hizo un
solo agente en un solo commit, y otra revisión las confirmó.

| N.º | Decisión | Por qué | Qué cuesta si está mal |
|---|---|---|---|
| R14 | Los registros sin autenticación solo se leen al actualizar un perfil anterior a 1.2.1 | El plan los admitía en cualquier perfil anterior con un solo archivo, y eso incluía los de 1.2.1 y 1.2.2. Quien pudiera escribir el archivo de la bóveda sin conocer la frase habría logrado que la actualización adoptara sus registros. La versión 1.2.2 ya los rechazaba | Nada: solo rechaza más |
| R15 | El diálogo de edición se cierra cuando la lista se oculta o se vuelve a mostrar | Mientras el selector de archivos del sistema está abierto, la página sigue respondiendo. Una edición empezada sobre una lista podía guardarse dentro de otro archivo abierto después. El revisor lo reprodujo con la página y el servidor reales | Una edición a medias se descarta cuando cambia la lista que tenía debajo |
| R16 | Si se responde «Sí», la frase nueva tiene que ser distinta de la actual | Reemplazar la llave no protege de nada si la frase que quizá alguien conoce sigue abriendo la bóveda | La comprobación está en la petición web. Cualquier otro uso futuro del reemplazo de llave tendrá que aplicar la suya |
| R17 | El lector de la configuración ignora la marca de orden de bytes y rechaza un archivo que no esté en UTF-8 | R5 pide editar ese archivo a mano. Una marca delante de la primera línea hacía que un perfil de 1.2.2 pareciera nuevo y dejaba un verificador viejo en el archivo | Dos líneas |
| R18 | Se corrigieron cuatro textos que ya no eran ciertos | Dos frases del `README`, el final del diálogo de actualización (ahora dice que la frase se puede conservar) y un comentario | Solo redacción |
| R19 | Se ampliaron las pruebas para R14 a R17 | Nada fijaba esos comportamientos | Más pruebas que mantener |

La revisión final no pidió revertir ninguna decisión anterior. Señaló que R4 y
R11 se quedaban cortas (de ahí salieron R14 y R15) y que R5 cuesta más de lo
que se había anotado (sección 4, punto 1).

## 4. Decisiones que le tocan al dueño

1. **Una bóveda registrada que ya no existe detiene la actualización (R5).** La
   aplicación nombra el archivo y pide restaurarlo o quitar su ruta de la lista
   `OTHER_VAULTS` del archivo de configuración. Quitarla exige hoy editar ese
   archivo a mano, y en Windows la ruta va con barras dobles. La revisión final
   opina que la solución real es poder «olvidar esta bóveda» desde la
   aplicación. **Recomendación:** añadirlo junto con el aviso de qué bóveda
   falló en cada rechazo (sección 6).
2. **Elegir otro archivo con «Open File» cierra el que estaba en pantalla
   (R11).** Si después se cancela, hay que abrir de nuevo el primero con su
   frase. La alternativa es que la sesión pueda tener varios archivos abiertos a
   la vez: es más cómoda y le da a la sesión acceso a más archivos.
   **Recomendación:** dejarlo como está.
3. **Probar en Windows y macOS: hecho el 2026-12-31.** El dueño autorizó
   publicar la rama `test/securepass-migration-vault4-1b`, y la integración
   continua pasó en los dos sistemas. El límite de 15 minutos del flujo
   `migration.yml` sobra: la ejecución más larga tardó 4 min 52 s. Esa rama de
   prueba ya se puede borrar.
4. **Cuándo publicar una versión.** La versión sigue en `1.2.2-dev` y los
   instaladores no se tocaron. La lista de lo que falta antes está en la
   sección 6.
5. **El campo de autor de los commits de esta rama es el de la herramienta que
   los creó, no el del dueño**, y un commit de junio en `master` nombra un modelo
   en su mensaje. Ninguna de las dos cosas es de esta fase. Queda para la fase 2
   decidir si se reescribe esa historia antes de publicar.
6. **La firma de código de Azure falló dos veces en diciembre** en la
   integración continua. Hay que arreglarla antes de una versión oficial.

## 5. Límites conocidos

- **La aplicación todavía no recuerda cuál fue el archivo más nuevo que vio.**
  Si alguien pone una copia vieja pero válida en lugar de la bóveda mientras la
  aplicación está cerrada, se abre con la frase. Una sesión ya abierta sí lo
  nota y se bloquea. El registro que lo impide llega con la sincronización.

  *Corrección del 31 de diciembre de 2026, al cerrar la fase 2.* «Mientras la
  aplicación está cerrada» se queda corto. Pasa en cada desbloqueo, y la
  página se bloquea sola a los 30 segundos sin actividad. La sesión abierta lo
  nota y se bloquea, pero el desbloqueo siguiente acepta la copia vieja. Ver
  la sección 5 de `design/2026-12-31-decisiones-fase-2.md`.
- **Cambiar la frase sin reemplazar la llave no deja fuera a quien conocía la
  anterior** y guardó una copia vieja del archivo. Por eso la aplicación
  pregunta (sección 1, punto 4).
- **Tras un corte al final de un cambio de varias bóvedas pueden quedar copias
  temporales** (`.securepass-rotation-*`) junto a las bóvedas. Están cifradas y
  son iguales a las bóvedas de ese momento, pero nada las borra, y después de
  un reemplazo de llave siguen abriéndose con la frase y la llave anteriores.
  Ya ocurría en 1.2.2.
- **Si el perfil no se puede leer al arrancar** (por ejemplo, porque lo
  escribió una versión más nueva), el lanzador web se detiene antes de abrir su
  ventana y la página solo dice «Profile unavailable». El motivo no llega a la
  persona.
- **Mientras el selector de archivos del sistema está abierto, la página sigue
  respondiendo.** R15 cierra el caso que dañaba datos. Quedan combinaciones
  raras que solo molestan: por ejemplo, pulsar «Hide» con el selector abierto
  termina bloqueando la aplicación (leído en el código, no probado).
- **Una frase equivocada al abrir otro archivo cierra el diálogo**, y hay que
  elegir el archivo otra vez.
- **Cambiar de ubicación calcula la llave 4 o 5 veces seguidas.** En una
  computadora lenta puede tardar más de 5 segundos, y la página puede tomarlo
  por un bloqueo.
- **La regla de la frase (de 15 a 256 caracteres) se aplica al texto tal como
  se escribe**, y la bóveda usa su forma normalizada. Una misma frase escrita
  de dos maneras, por ejemplo con los acentos compuestos o descompuestos, puede
  cumplir la regla en una y no en la otra.
- **Python no puede garantizar que la llave se borre de la memoria** al
  bloquear.

## 6. Pendiente

### Hallazgos menores que se dejaron como están

De las revisiones de cada tarea:

- El mensaje «Cannot authenticate…» está escrito en dos archivos del formato
  (`codec.py` y `keys.py`).
- El documento del formato podría decir que «la frase no abre» no prueba que
  la frase sea incorrecta: una ranura movida a otro encabezado se rechaza igual.
- `vaults.update` no tiene un comentario que explique su contrato.
- `tests/test_vaults.py` no prueba un cambio que falla después de que otra
  sesión escribió. Tampoco fija por sí misma que la escritura pasa por la
  escritura atómica; eso lo fija otra prueba.
- El mensaje «Older vault format. Upgrade or re-encrypt this file first.» está
  escrito en dos sitios. Cuando un respaldo anterior ocupa el lugar de la bóveda
  de un perfil ya actualizado, es lo único que se muestra, y la aplicación no
  ofrece ahí ninguna de las dos acciones que nombra.
- El consejo de quitar la ruta de `OTHER_VAULTS` aparece también cuando el
  archivo que falta es la bóveda activa de un perfil antiguo, donde no aplica.
- Una frase que no se puede codificar da «Passphrase required.» en vez de un
  rechazo normal. En un perfil con PIN sin cifrar, la misma entrada da un error
  interno; la traza no muestra secretos.
- En la tarea 3 no quedó registrada la ejecución fallida inicial de
  `tests.test_migration`.
- `verify_pin` responde «no» a una entrada vacía o demasiado larga antes de
  leer la configuración.
- Ninguna prueba bloquea la página con el diálogo de la frase de otro archivo
  abierto.

Dos hallazgos menores dejaron de aplicar: «Open File» respondía con un bloqueo
de la sesión al final de la tarea 3, y la tarea 4 lo resolvió; y la nota de que
la página sigue respondiendo con el selector abierto resultó ser el fallo que
corrige R15.

De la revisión final:

- Un rechazo sobre una bóveda registrada no dice cuál, salvo cuando falta el
  archivo. Una bóveda secundaria con otra frase se informa como «Incorrect
  current passphrase.» aunque la frase actual sea correcta.
- La consola termina con error si se escribe mal la frase en «Change save
  path».
- Una entrada que el formato nuevo no puede guardar detiene la actualización
  sin decir cuál es.
- Las llaves de archivos abiertos antes quedan en la sesión hasta ocultar,
  cambiar de ubicación o bloquear.
- «Open File» solo se prueba de principio a fin con respuestas simuladas del
  selector de archivos.
- `src/vault.py` conserva el escritor de `VAULT3`, que ya solo usan dos
  pruebas.
- El `README`, en el paso 4 de la actualización, dice que una bóveda anterior
  «solo se abre con la configuración que se guardó con ella». Es más estricto
  que la realidad: sin ninguna configuración, la instalación la adopta con su
  frase.

De la revisión de las correcciones finales:

- Un archivo de configuración al que un editor le puso una marca de orden de
  bytes justo antes de la línea del PIN, y que después pasó por una segunda
  instalación en 1.2.2, queda con un PIN sin cifrar junto a un verificador
  nuevo. Con R17 ese perfil cuenta como anterior a 1.2.1 y admitiría registros
  sin autenticación. Hace falta esa edición a mano: quien solo puede escribir el
  archivo de la bóveda no puede provocarlo.
- Si la bóveda de un perfil de 1.2.1 o 1.2.2 contiene registros sin
  autenticación, el rechazo dice «Legacy or plaintext entry. Upgrade the active
  vault first.», que no ayuda a quien ya está actualizando. El diálogo de
  actualización sigue diciendo que convierte «any plaintext», y para esos
  perfiles ya no es cierto.
- La confirmación de una edición y la petición de la frase de otro archivo usan
  el mismo diálogo. Si el selector de archivos responde mientras se confirma
  una edición, el diálogo cambia de propósito sin avisar y la edición se
  descarta. No se escribe nada incorrecto, y ya ocurría antes de esta fase.

### Antes de publicar una versión

- Mostrar el motivo cuando el perfil no se puede leer al arrancar.
- Borrar las copias temporales viejas cuando no hay ningún cambio pendiente.
- Subir el número de versión y revisar los instaladores.
- Arreglar la firma de código.

### Para la fase de endurecimiento del repositorio

Siguen pendientes los cuatro puntos anotados en la fase 1A. El plan de esta fase
es `design/plans/2026-12-31-phase-2-repository-hardening.md`.

### Para la fase de sincronización

Siguen pendientes los tres puntos anotados en la fase 1A. El primero, guardar
fuera del archivo la última revisión, época y llave de confianza, es el que
quita el primer límite de la sección 5.

### Para la fase de la app web

- Definir la regla de la frase sobre su forma normalizada antes de escribir
  una segunda implementación.
- Impedir que la página se use mientras el selector de archivos está abierto,
  o reemplazar ese selector.
- Poder «olvidar esta bóveda» desde la aplicación, y nombrar la bóveda en cada
  rechazo.
- Permitir reintentar la frase en el diálogo de «Open File».
- Sigue pendiente de la fase 1A: añadir a los archivos de ejemplo casos de la
  regla «qué archivo es más nuevo».
