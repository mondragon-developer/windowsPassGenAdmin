# Copia más vieja de la bóveda: decisiones tomadas y pendientes

Fecha: 2027-01-02 · Diseño: `design/2027-01-01-copia-mas-vieja-de-la-boveda.md` ·
Plan: `design/plans/2027-01-01-older-copy-of-the-vault.md` ·
Fase anterior: `design/2026-12-31-decisiones-fase-2.md` ·
Lo que le toca al dueño en GitHub: `design/2026-12-31-fase-2-ajustes-del-dueno.md`

Este documento reúne las decisiones que se tomaron en nombre del dueño del
proyecto mientras se ejecutaba el plan, para que pueda revisarlas y cambiar la
que no le parezca. Cada una dice qué se decidió, por qué y qué cuesta si resulta
equivocada. El diseño aprobado sigue siendo la referencia: sus secciones finales,
fechadas, dicen lo que cambió después de aprobarlo.

## 1. Qué se construyó

Antes de este trabajo, quien pusiera en el lugar de la bóveda una copia
anterior y válida de ella misma (un programa de copias de seguridad, una carpeta
sincronizada, alguien con acceso al disco) lograba que la aplicación la abriera
con la frase maestra y nada más. Lo guardado después de esa copia desaparecía
sin aviso. La política de seguridad lo declaraba como algo no cubierto.

Ahora la computadora lleva una memoria del archivo más nuevo que ha abierto o
guardado de cada bóveda, y compara con ella cada archivo antes de usarlo.

| Archivo | Qué hace |
|---|---|
| `src/seen.py` (nuevo) | La memoria: el archivo `seen.json`, junto a los ajustes. Por cada bóveda anota tres datos del encabezado del archivo más nuevo: el identificador de la llave, cuántas veces se reemplazó esa llave y el número de guardado. No guarda ninguna llave ni nada de lo que la bóveda contiene |
| `src/vaults.py` | La comparación, en un solo lugar. Cada forma de abrir un archivo de bóveda pasa por aquí |
| `src/password_utils.py`, `src/web_app.py`, `src/cli.py` | Llevan la pregunta y la respuesta entre la bóveda y la persona: en la ventana, la respuesta `409` con la explicación; en la consola, la frase `use this copy` |
| `web/index.html`, `web/app.js` | El diálogo «This file may be an older copy», con «Do not open» y «Use this copy anyway» |
| `tests/test_seen.py` (nuevo), `tests/test_vaults.py`, `tests/test_security.py`, `tests/browser_native.py` | 44 pruebas nuevas y un recorrido en un navegador real con la aplicación empaquetada |
| `README.md`, `SECURITY.md`, sección 6 del diseño general | Qué hace la memoria y, sobre todo, qué no puede saber |
| `.github/workflows/ci.yml`, `tests/test_workflows.py`, `design/2026-12-31-fase-2-ajustes-del-dueno.md` | macOS deja de correr en cada solicitud de fusión (última tarea; sección 4) |

El formato de la bóveda y el archivo de ajustes no cambiaron. No hay ninguna
dependencia nueva. La versión sigue en `1.2.2-dev`.

### Un ejemplo, paso a paso

1. El domingo la bóveda está en su guardado número 12. Un programa de copias
   guarda ese archivo.
2. El lunes agregas tres contraseñas. La bóveda queda en el guardado 15 y la
   memoria de la computadora anota «15».
3. El martes el programa de copias, o una carpeta sincronizada, vuelve a poner
   el archivo del domingo.
4. Al desbloquear, después de comprobar la frase maestra, la aplicación no abre
   el archivo. Muestra: «This file is save 12 of the vault. The last one this
   computer opened was save 15. Anything saved after save 12 is not in this
   file.» y dos botones.
5. Con **Do not open** no pasa nada: el archivo queda como está. Puedes buscar
   el más nuevo entre las versiones que guarda tu programa de copias y
   reponerlo, guardando antes una copia del que está ahí. Con **Use this copy
   anyway** el archivo se abre y desde ese momento es el más nuevo para esta
   computadora. Ese es el camino de quien restauró una copia a propósito.

Variantes del mismo ejemplo:

- **La copia es de antes de un cambio de llave.** No hay números que comparar.
  La explicación dice: «This file comes from before the key of the vault was
  last replaced, or from another copy of the vault. Anything saved since then
  is not in this file.»
- **La memoria está dañada o el sistema no deja leerla.** La aplicación no
  puede saber si el archivo es el más nuevo y lo dice con esas palabras. Un sí
  abre el archivo y empieza la memoria de nuevo.
- **Una sesión ya estaba abierta cuando llegó la copia.** No pregunta: se
  bloquea, sin mostrar nada de ese archivo ni escribir en él. La pregunta llega
  al desbloquear.
- **En la consola.** Imprime la misma explicación y pide escribir
  `use this copy`. Cualquier otra respuesta deja el archivo sin abrir.
- **Nadie responde.** Si la pregunta aparece al desbloquear y pasan 30
  segundos sin actividad, la página se bloquea: eso responde que no y borra la
  frase que se había escrito.

### Qué pasa ahora en cada lugar

| Dónde | Con una copia más vieja |
|---|---|
| Desbloquear | Comprueba la frase, explica y pregunta. El sí vale solo para la explicación que se mostró |
| **Open File** | Igual que desbloquear |
| Una sesión abierta que lee o guarda | Se bloquea. No muestra nada del archivo ni escribe en él |
| La frase pedida de nuevo dentro de una sesión | Se bloquea. No mueve la memoria |
| Cambio de frase maestra | Se detiene antes de escribir y nombra el archivo. Deja pasar un solo caso: la copia cuyo archivo más nuevo, de la misma bóveda, también está registrado |
| **Change Path** hacia un archivo que ya existe | Se rechaza con la explicación y señala **Open File** |
| Actualización desde un formato anterior | Se detiene, nombra el archivo y dice qué hacer: guardar primero una copia de la bóveda y de los ajustes, y después reponer ambos desde el mismo respaldo, el más reciente |
| La consola | Explica y pregunta; vuelve a preguntar si la razón cambió entre tanto |

Y cuándo se mueve la memoria: después de un desbloqueo, una lectura, un
guardado y un cambio de frase ya escrito en los archivos. Siempre después del
archivo, nunca antes. Si la memoria no se puede escribir, el guardado no falla:
la memoria se queda atrás y se vuelve a intentar con el siguiente archivo.

### La idea que más pesó: que la protección no deje afuera a su dueño

Tres de los cinco ajustes al diseño, y varias de las decisiones de la sección
3, vienen de lo mismo: una protección contra copias viejas que le impide al
dueño entrar a su propia bóveda es un fallo peor que el que corrige. Por eso:

- Restaurar una copia a propósito siempre tiene un camino: el sí.
- Una bóveda movida copiándola deja dos archivos registrados, y el cambio de
  frase sigue funcionando.
- Una memoria que no se puede leer no bloquea: pregunta.
- Una memoria que no se puede escribir no hace fallar un guardado.

La segunda idea: **un documento de seguridad no puede prometer más de lo que
hace el código.** La tarea de los documentos se corrigió cinco veces por eso
(sección 3), y cada corrección la encontró alguien que comparó la frase con el
código, no alguien que la leyó.

La tercera salió de la revisión final: **lo que no tiene una prueba no está
garantizado.** El orden «primero los archivos, después la memoria» estaba en
las reglas del plan y el código lo cumplía, pero invertirlo no hacía fallar
ninguna prueba. Ahora sí.

## 2. Cómo se comprobó

### En el entorno de trabajo (Linux)

- **Primero un prototipo completo.** Cada archivo del plan se escribió y se
  probó antes en una copia aparte del repositorio. El plan se generó a partir
  de esos archivos, y un segundo programa reconstruyó cada archivo solo con el
  texto del plan para confirmar que coinciden, los 19.
- **La batería completa**, con las advertencias tratadas como errores, después
  de cada tarea y de cada corrección. La corrió quien implementaba y la
  repitió, por separado, quien coordinaba. Al final: 222 pruebas, todas en
  verde (eran 178 al terminar la fase 2).
- **Cada archivo entregado se comparó byte por byte** con el que resulta del
  texto del plan, y cada mensaje de commit con el que el plan da.
- **La aplicación empaquetada**, construida y recorrida en un navegador real:
  su propia copia de la batería (181 pruebas) y un recorrido que pone una copia
  más vieja en el lugar de la bóveda, deja la pregunta sin responder hasta que
  la página se bloquea sola, responde que no, comprueba que no se abrió,
  responde que sí y comprueba lo que quedó. El mismo recorrido, con la página
  sin el límite de tiempo, falla: la prueba vigila lo que dice vigilar.
- **77 debilitamientos a propósito** del código nuevo (por
  ejemplo: comparar con «mayor» en vez de «mayor o igual», saltarse la
  comparación en un camino, dejar que el sí acepte cualquier razón, avisar a la
  memoria antes de escribir las bóvedas). Cada uno hace fallar al menos una
  prueba. Dos que al principio no fallaban mostraron pruebas flojas, que se
  reforzaron, y los dos que encontró la revisión final tienen ahora su prueba.
- **El análisis de secretos** de todo el historial, con el analizador fijado,
  antes de cada publicación: «No secret in the history.»
- **La expresión nueva del flujo** se evaluó con la biblioteca que GitHub
  publica para esas expresiones, para cada tipo de ejecución: una solicitud de
  fusión da Windows solo; un envío y una ejecución a mano dan Windows y macOS.

### En GitHub, dentro de la solicitud de fusión 1

`Checks` corrió doce veces durante este trabajo (pasadas 17 a 28), todas en
verde.

| Commit | Qué se vio |
|---|---|
| `5c0c99e`, `4355c41` | La memoria y sus pruebas, en Linux, Windows y macOS |
| `61f3c1d`, `c703387` | La comparación en cada forma de abrir un archivo |
| `7fa5f1c`, `ab562a7` | La pregunta en la página, con el navegador, en Windows y en macOS |
| `959d184` | Los documentos |
| `6aa4a71` | Todo el código del plan, con las tres correcciones finales. Última pasada con macOS que incluye cambios de código |
| `00e861b` | Última pasada con macOS |
| `cf54140` | Cuatro comprobaciones, ningún trabajo de macOS: lo que buscaba la última tarea |
| `ad7a941` | La ronda de correcciones de la revisión final. La aplicación empaquetada en Windows recorre la espera nueva de 30 segundos |
| `8fc83e4` | El código final, después de la revisión de esa ronda |

macOS no ha corrido sobre la ronda de correcciones: es el paso 2 de la sección
5.

### Lo que no se pudo comprobar

- **El lado «Windows y macOS» de la expresión nueva, en GitHub,** y con él
  **macOS sobre la ronda de correcciones.** Corre con un envío a `master` o al
  iniciar el flujo a mano, y ninguna de las dos cosas se puede hacer desde el
  entorno de trabajo. La expresión está comprobada con la biblioteca de GitHub,
  no con una pasada real. Las correcciones son lógica de Python y de la página,
  sin nada propio de un sistema, y pasaron en Linux y en Windows.
- **La pregunta de la página en Open File y en la primera configuración, en un
  navegador.** La comprobación empaquetada no puede manejar el selector de
  archivos del sistema ni empezar desde cero. El lado del servidor de las dos
  está probado; el de la página está leído.

## 3. Decisiones tomadas, en orden

### Antes de escribir el plan: cinco ajustes al diseño aprobado

Los tres primeros salieron de probar un prototipo completo antes de escribir
el plan. Los dos últimos, de la revisión independiente de la segunda tarea.
Los cinco están descritos en las secciones finales del diseño.

| Ajuste | Qué pasaba | Qué pasa ahora |
|---|---|---|
| 1 | Una bóveda movida copiándola deja dos archivos registrados. El anterior contaba como «copia más vieja» y ningún cambio de frase volvía a ser posible | El cambio de frase deja pasar esa copia cuando el archivo más nuevo de la misma bóveda también está registrado |
| 2 | La frase pedida dentro de una sesión movía la memoria, y eso impedía pasar la ruta a una copia más vieja aun después de revisarla | Solo mueven la memoria un desbloqueo, una lectura, un guardado y un cambio de frase ya escrito |
| 3 | Si la memoria no se podía escribir un instante, un guardado que sí estaba en la bóveda se informaba como fallido | La memoria sigue al archivo lo mejor que puede y nunca hace fallar un guardado |
| 4 | Tras un cambio de frase, la copia que se dejó pasar quedaba reescrita y la memoria ya no la distinguía de la nueva | Cuando el cambio queda escrito, la memoria avanza al archivo más nuevo de cada bóveda |
| 5 | Un «sí» a secas aceptaba el archivo que hubiera en ese momento, aunque fuera otro que el explicado | El «sí» es la explicación misma, devuelta: solo vale para ese archivo |

### Al revisar el plan, antes de la primera tarea

- **P1. `_follow` atrapa el error y sigue.** Es a propósito: una memoria que no
  se puede escribir no debe convertir en fallido un guardado que sí está en la
  bóveda. Si resulta equivocada: la memoria se atrasa sin que nadie lo sepa, y
  la política de seguridad lo declara como límite.
- **P2. El texto de una razón está escrito en dos archivos de pruebas.** Los dos
  corren por separado en la copia empaquetada y no importan nada uno del otro,
  como antes de este plan. Cuesta cambiar el texto en dos lugares.
- **P3. `Review.settle()` es un método que hay que acordarse de llamar.** El
  perfil lo llama en un solo lugar, y dos debilitamientos que quitan la llamada
  hacen fallar una prueba cada uno. Si resulta equivocada: alguien lo olvida
  más adelante y una copia vieja se reescribe. La revisión final volvió sobre
  esto y la decisión se retiró en R22.

### Durante la ejecución

- **R1. Tarea 1: la memoria ilegible ya no se reinicia sola.** La revisión vio
  que una lectura que falla un instante, seguida de una escritura que sí
  funciona, borraba lo anotado de las demás bóvedas. Ahora solo el sí de la
  persona la empieza de nuevo. Costó un commit más y un parámetro (`anew`).
- **R2. Tarea 2: la memoria avanza cuando el cambio de frase queda escrito.**
  El hallazgo importante de esa revisión: después de un cambio de frase, la
  copia que se dejó pasar abría sin pregunta, y con llave nueva el archivo
  completo se reportaba como el viejo. Cuesta una derivación de llave más por
  bóveda en cada cambio, y queda un hueco si el programa se detiene justo entre
  los archivos y la memoria, que el plan nombra.
- **R3. Tarea 2: cuatro hallazgos menores corregidos en la misma ronda.** El sí
  atado a su razón, la ruta nueva comprobada sin mover la memoria, la
  comparación por identidad y un nombre de variable. Cada uno quitaba una forma
  de que la memoria o un sí significaran otra cosa que la que se le dijo a la
  persona.
- **R4. Tarea 3: al salir de la primera configuración, el diálogo entero pasa a
  ser el de desbloqueo.** El hallazgo importante de esa revisión: tras un no en
  la primera configuración quedaban las palabras de «crear frase». Se corrigió
  en un solo lugar en vez de dos.
- **R5. Tarea 3: el foco vuelve al campo tras un no, y la frase se toma una
  sola vez,** antes de la pregunta. Dos líneas cada una.
- **R6. Tarea 4: cinco frases corregidas antes del commit.** Quien implementaba
  se detuvo porque dos frases del plan eran verdad solo en parte. Los textos
  son de quien escribe el plan: se corrigieron ahí y se aplicaron. No hacerlo
  habría dejado una política de seguridad que dice más que el código.
- **R7. Tarea 4: la memoria no guarda ninguna llave, dicho sin ambigüedad.**
  La frase en español decía «su llave»; ahora dice «el identificador de su
  llave». Un lector de un documento de seguridad no debe quedar pensando que
  hay una llave escrita junto a los ajustes.
- **R8. Tarea 4: los dos hallazgos importantes y los cinco menores de su
  revisión, todos corregidos.** Los textos decían «la aplicación explica y
  pregunta» sin decir que eso pasa solo cuando la frase abre la copia, y no
  decían qué responder cuando la memoria no se puede leer. El caso del dueño
  (un programa de copias repone un archivo viejo) es justo del que hablan esas
  frases. Cuesta frases más largas en el README.
- **R9. El título del diálogo pasó de «An older copy» a «This file may be an
  older copy».** El mismo diálogo pregunta cuando la memoria no se puede leer,
  y entonces el archivo puede ser el actual.
- **R10. Tres correcciones de código se hicieron antes de la última tarea y no
  en la ronda final:** la memoria sigue al cambio de frase en cuanto los
  archivos están escritos, la consola vuelve a preguntar, y una prueba para un
  límite que no tenía ninguna. La razón: después de la última tarea, lo que se
  envía a la solicitud de fusión ya no se comprueba en macOS, y estas tocan lo
  que un cambio de frase escribe en el disco.
- **R11. Tarea 4: lo que necesita una frase escrita se dice aparte de lo que
  no.** La pregunta y el rechazo que nombra un archivo llegan solo después de
  que una frase lo abrió; una sesión abierta no necesita frase para notarlo y
  se bloquea. La primera redacción las mezclaba y decía menos protección de la
  que hay. Y la carpeta se dice «por defecto».
- **R12. Siete frases más se corrigieron en un commit final de la tarea 4, sin
  una revisión propia.** Eran conocidas y de una oración cada una, y la
  revisión final lee esas mismas frases. Si resulta equivocada: una corrección
  inexacta llega a la revisión final sin haber sido revisada, que es para lo
  que está la revisión final.
- **R13. La frase sobre la memoria en una copia de seguridad usa la redacción
  de quien implementaba.** La primera prometía una pregunta después de toda
  restauración sin la memoria; solo la hay cuando esta computadora todavía
  guarda una memoria más nueva que la bóveda restaurada.
- **R14. Tarea 5: el lado «Windows y macOS» de la expresión no corrió en
  GitHub, y no se trata como un hueco de la tarea.** Está comprobado con la
  biblioteca de GitHub; el otro lado corrió de verdad. Si resulta equivocada:
  el primer envío a `master` mostraría un error en ese trabajo; la corrección
  es una línea y esa pasada no fusiona ni publica nada.

### La revisión final de toda la rama

La hizo un revisor independiente, sobre todo lo que cambió desde `b6237e3`.
Su veredicto: **lista para fusionar con correcciones; ningún hallazgo
crítico.** No encontró forma de abrir, reescribir o dar por más nueva una copia
más vieja sin la frase y sin un sí, ni un camino corriente que deje afuera al
dueño. Escribió cinco programas de prueba propios y probó tres debilitamientos
por su cuenta.

Señaló cuatro puntos importantes y seis menores, y clasificó los diez
pendientes que se le entregaron. Cada uno tiene su decisión:

- **R15. El orden «primero los archivos, después la memoria» no tenía prueba
  en un cambio de varias bóvedas.** Corregido: tres pruebas nuevas. Los dos
  debilitamientos que el revisor probó ahora hacen fallar una prueba cada uno.
- **R16. Un sí en Open File a una copia de la bóveda en uso baja la vara para
  la bóveda misma.** La memoria guarda una marca por bóveda, así que ese sí
  deja la copia como la más nueva hasta que la aplicación vuelve a leer o a
  guardar el archivo en uso. Mientras tanto, una copia más vieja del archivo en
  uso abre sin pregunta si no es más vieja que la copia mirada. Se respondió
  con palabras y con una prueba: los dos documentos lo dicen y dicen qué hacer
  (pulsar **Load Passwords** después de mirar un respaldo, antes de que la
  página se bloquee). La solución de fondo cambia el diseño aprobado y queda
  para el dueño (sección 5). Si resulta equivocada: el hueco sigue hasta que el
  dueño decida. Solo se abre después de un sí del propio dueño a una copia de
  su bóveda, y se cierra cuando la aplicación vuelve a cargar o a guardar el
  archivo en uso.
- **R17. Dos rechazos daban un consejo imposible de seguir.** (a) Dos archivos
  de una misma bóveda con una llave nueva cada uno: el README dice ahora que
  Open File no abre ese camino y cuál sí, y una prueba lo fija. (b) Una
  actualización rechazada por una copia más vieja señalaba Open File, que un
  perfil sin actualizar no alcanza: ahora dice otro camino (su redacción final
  está en R30). Sacar el consejo de la excepción, para que cada pantalla diga
  el suyo, queda para después, como lo ordenó el revisor.
- **R18. La pregunta al desbloquear no tenía límite de tiempo** mientras la
  página guardaba la frase escrita. Corregido: los mismos 30 segundos sin
  actividad del diálogo de actualización. Cuesta unos 35 segundos más en cada
  pasada de la aplicación empaquetada, y quien lee más de 30 segundos tiene que
  hacer clic, pulsar una tecla o desplazar la página: mover el ratón no cuenta
  como actividad, igual que en el resto de la página.
- **R19. Un sí que no se puede anotar** respondía con el aviso general de
  almacenamiento. Ahora nombra la ruta de `seen.json`, y el README dice que
  borrarlo empieza la memoria de nuevo y qué cuesta eso.
- **R20. `seen.json` no tiene número de versión. Se deja así.** El formato del
  perfil, en los ajustes, ya hace que una versión anterior rechace un perfil
  más nuevo antes de tocar la memoria. Si resulta equivocada: la fase que
  amplíe la memoria tendrá que subir el formato del perfil o usar otro archivo.
- **R21. `anew=why is UNREADABLE` se deja así.** La primera revisión de la
  tarea 2 pidió lo contrario de lo que pide esta, y dos debilitamientos fijan
  el comportamiento. Un tipo propio para la razón llegará con atar el sí al
  archivo.
- **R22. La revisión de varios archivos ya no depende de que alguien se
  acuerde de cerrarla. La decisión P3 queda retirada.** `settle()` es ahora lo
  que entrega los archivos reescritos, en orden, o rechaza: sin cerrarla no hay
  qué escribir. Si resulta equivocada: es un cambio en la clase más delicada,
  hecho en la última ronda; por eso se repitieron sobre él la batería, la
  aplicación empaquetada y los debilitamientos.
- **R23. Tres de cuatro redacciones corregidas.** Una copia hecha en medio de
  un guardado puede traer una memoria un guardado por delante; una sesión que
  se bloquea «no muestra nada de ese archivo ni escribe en él»; el módulo dice
  «el identificador de la llave». La cuarta se deja: la respuesta `409` trae un
  texto que la página nunca muestra.
- **R24. El paso 6 del README dice qué hacer después de «Do not open».**
- **R25. La nota del dueño, corregida en tres lugares** (pendientes 8, 9 y
  10): las propuestas de Dependabot ya no corren macOS, un cambio de versión de
  dos acciones se prueba en macOS después de fusionar, y las ramas de prueba
  todavía lo corren.
- **R26. Seis pendientes esperan,** como los clasificó el revisor (sección 7).
- **R27. Tres recomendaciones del revisor quedan para el dueño:** iniciar
  `Checks` a mano antes de fusionar, atar el sí al archivo y no a la frase, y
  un segundo intento antes de dar la memoria por ilegible.
- **R28. Once conductas que el revisor dejó fuera de su juicio:** ninguna se
  cambia en esta rama. Tres se le nombran al dueño porque son límites que este
  plan no creó (sección 5).

Las correcciones las aplicó un solo agente, en cinco commits, con los
archivos ya probados juntos. Antes de confirmar los documentos comparó cada
frase nueva con el código, las quince, y dejó cuatro observaciones:

- **R29. Las cuatro observaciones se corrigieron en un sexto commit de la misma
  ronda.** La primera era seria: el README decía que, para trabajar en el otro
  de dos archivos con llaves distintas, había que ponerlo en el lugar de la
  bóveda, sin decir que eso reemplaza el archivo en uso, que puede tener más
  entradas. Ahora dice que primero se guarde una copia del archivo en uso y que
  el otro se copie, no se mueva. Las otras tres: la frase de la consola volvió
  junto al sí al que pertenece; «lee o guarda» pasó a «carga o guarda», con el
  siguiente desbloqueo nombrado, porque la frase pedida de nuevo dentro de una
  sesión no cierra el hueco; y el sí que no se puede anotar nombra `seen.json`
  también cuando lo escrito no se puede releer.

### La revisión de esa ronda

El proceso da una sola revisión de las correcciones, y no hay una segunda
ronda. La hizo otro revisor independiente. Su resultado: **los once hallazgos
quedaron resueltos,** y las cuatro zonas delicadas del código están limpias: el
orden de los archivos reescritos, el rechazo de una actualización, el sí que no
se puede anotar y el temporizador de la página.

Encontró un problema nuevo, importante, en una frase de la propia ronda, y
cuatro menores:

- **R30. El mensaje nuevo de la actualización rechazada podía hacer perder
  entradas, y se corrigió con la redacción del revisor.** Decía «repón los
  ajustes y la bóveda desde el mismo respaldo». El respaldo que corresponde a
  unos ajustes anteriores a la actualización trae la bóveda de antes de la
  actualización: seguir el consejo reemplazaba todo lo guardado después. El
  revisor lo reprodujo: 3 entradas antes, 1 después. Ahora el mensaje empieza
  por «primero guarda en otro lugar una copia de esta bóveda y de los ajustes»
  y pide el respaldo más reciente. Con él se corrigieron dos frases del README
  (guardar una copia del archivo que está antes de reponer el más nuevo, y
  pulsar **Load Passwords** «antes de que la página se bloquee», porque se
  bloquea sola a los 30 segundos) y la cuenta de hallazgos del diseño. Como ya
  no quedaba revisión, el mismo agente comparó estas frases con el código
  antes de confirmarlas. Si resulta equivocada: tres frases y un mensaje llegan
  con una comprobación independiente en vez de dos.
- **R31. «No se puede escribir, así que esta copia no se toma» puede no ser
  cierto en un caso, y se deja.** Si la escritura de la memoria falla después
  de dejar el archivo en su lugar, la memoria ya se movió y el siguiente
  desbloqueo abre la copia sin preguntar de nuevo. En ese intento no se entrega
  nada y la persona ya había dicho que sí. Era igual antes de esta ronda.
- **R32. La nota de costo de R18 estaba mal y se corrigió aquí:** mover el
  ratón no cuenta como actividad.

El revisor no vio equivocada ninguna de las decisiones que dejaron algo como
estaba.

## 4. macOS sale de las solicitudes de fusión

El dueño lo aprobó el 1 de enero de 2027, junto con pasar el repositorio a
privado: en un repositorio privado los minutos de macOS cuentan diez veces.

- Una solicitud de fusión corre cuatro comprobaciones: la batería en Linux, la
  aplicación empaquetada en Windows, el análisis de secretos y la auditoría de
  dependencias.
- La aplicación empaquetada en macOS corre con cada envío a `master` y cuando
  el flujo `Checks` se inicia a mano sobre cualquier rama.
- Las comprobaciones que se pueden exigir antes de fusionar son esas cuatro.
  Exigir la de macOS bloquearía toda fusión, porque en una solicitud ya no
  corre.

Lo que cambia para el dueño: antes de fusionar algo que toque lo que la
aplicación escribe en el disco, conviene iniciar `Checks` a mano sobre la rama
(pestaña **Actions**, flujo **Checks**, botón **Run workflow**, elegir la rama).
El otro documento lo dice paso a paso.

## 5. Decisiones que le tocan al dueño

Nada de esto impide fusionar. Son decisiones que cambian el diseño aprobado, o
pasos que solo el dueño puede dar.

### 1. Mirar un respaldo sin tomarlo (recomendado, antes de la sincronización)

Hoy un sí en **Open File** hace de esa copia la más nueva de su bóveda. Si es
una copia de la bóveda en uso, la protección de esa bóveda baja hasta la
siguiente lectura o guardado (R16).

La propuesta del revisor, que aquí se recomienda: que el sí en **Open File**
muestre el archivo y no mueva la memoria; que **Change Path** haga su propia
pregunta; y que el sí quede atado al archivo (una huella de su encabezado) y no
a la frase de la explicación. Cierra de paso dos pendientes: dos copias distintas que
comparten explicación, y la actualización junto a una copia más vieja, que
tendría su pregunta en el diálogo de actualización.

Es un plan corto: una regla más en la sesión, la página, la consola y sus
pruebas. Mientras no se haga, la regla práctica es una: **después de mirar un
respaldo con Open File, pulsar Load Passwords enseguida, antes de que la página
se bloquee o de cerrar la aplicación.** La página se bloquea sola a los 30
segundos sin actividad.

### 2. Antes de fusionar: iniciar `Checks` a mano sobre la rama

Pestaña **Actions**, flujo **Checks**, botón **Run workflow**, elegir la rama
de la solicitud. Es la primera pasada de macOS sobre la ronda de correcciones,
y la primera pasada real del lado «Windows y macOS» de la línea nueva del
flujo.

### 3. Leer las secciones finales del diseño

`design/2027-01-01-copia-mas-vieja-de-la-boveda.md` termina con cuatro
secciones escritas después de la aprobación. Aflojan el texto aprobado en tres
cosas: el cambio de frase deja pasar una copia junto al archivo más nuevo de su
bóveda; la memoria sigue al archivo «lo mejor que puede» y no hace fallar un
guardado; y un sí en Open File vale para la bóveda entera.

### 4. Una pista cuando la frase es incorrecta

Una copia de antes de un cambio de frase responde «frase incorrecta» con la
frase actual, sin decir nada de su edad. Decir más obligaría a leer un
encabezado que nadie abrió y a contárselo a quien no mostró la frase. Se
recomienda dejarlo así. El README dice qué probar.

### 5. Dónde vive la memoria

Está junto a los ajustes, en la carpeta que por defecto también tiene la
bóveda. Restaurar la carpeta entera se lleva las dos. Guardarla en otro lugar
ayudaría poco: la sincronización, que llevará un contador en un segundo lugar,
es la que resuelve esto. Se recomienda esperar a ese diseño.

### 6. Tres límites que este plan no creó

- **Otra bóveda del mismo dueño puesta en el lugar de la que está en uso** abre
  sin pregunta: la memoria es por bóveda y no sabe cuál debería estar en cada
  ruta. Se puede cerrar anotando en los ajustes el identificador de la bóveda
  de cada ruta.
- **Una frase escrita y no enviada, o que quedó tras un error,** espera en el
  campo de desbloqueo sin límite. El límite nuevo cubre solo la pregunta.
- **Los diálogos de la página** no tienen papel de diálogo, no retienen el foco
  y no cierran con Escape.

## 6. Límites conocidos

Lo que la memoria no puede saber. Los tres documentos lo dicen; aquí está
junto.

- **Quien repone la bóveda y la memoria a la vez.** Alguien que puede escribir
  los dos archivos, y también una copia de seguridad o una carpeta sincronizada
  que restaura los dos. Por defecto la bóveda está en la carpeta de los
  ajustes, así que restaurar esa carpeta entera lo hace. No queda nada con qué
  comparar.
- **Una computadora sin memoria.** La primera vez que ve una bóveda, o si
  `seen.json` se borró, toma el primer archivo que se le muestra.
- **Una copia bajo una frase anterior.** Una copia de antes de un cambio de
  frase abre solo con la frase que tenía. Con la actual, la aplicación responde
  que la frase es incorrecta y no dice nada sobre la edad del archivo.
- **Un archivo cambiado en otra computadora.** Pasa si tiene la misma llave y
  un número de guardado igual o mayor, o si su llave se reemplazó más veces.
  Solo la sincronización, con un contador en un segundo lugar, resuelve cuál
  vale.
- **Una memoria atrasada.** Si no se pudo escribir, o si un cambio de frase se
  cortó entre los archivos y la memoria, la memoria dice menos hasta que los
  archivos se abren otra vez. En ese hueco, una copia que el cambio dejó pasar
  puede abrir como la más nueva.
- **Una memoria ilegible.** La aplicación pregunta por cada archivo que se
  desbloquea o se abre, y una sesión abierta se bloquea. Un sí empieza la
  memoria de nuevo con esa sola bóveda.
- **Dos archivos de una misma bóveda que recibieron cada uno una llave nueva.**
  Cada uno es «copia más vieja» del otro para esta computadora.
- **Después de un sí.** La copia aceptada es la más nueva de su bóveda para
  esta computadora, sea cual sea el archivo por el que se dio el sí. Después de
  un sí en **Open File** a una copia de la bóveda en uso, una copia más vieja
  del archivo en uso abre sin pregunta si no es más vieja que esa copia, hasta
  que la aplicación vuelve a cargar o a guardar el archivo en uso. Todavía no
  hay un modo de mirar una copia sin tomarla (sección 5).

## 7. Pendiente

### Del dueño, en GitHub

En este orden. El detalle de cada paso está en
`design/2026-12-31-fase-2-ajustes-del-dueno.md`.

1. Confirmar que la cuenta oculta su dirección de correo.
2. Pasar el repositorio a privado.
3. Iniciar a mano `Build Windows EXE` y `Checks` sobre la rama.
4. Fusionar la solicitud 1.
5. Borrar las ramas y etiquetas viejas, y exigir las cuatro comprobaciones.

### Hallazgos menores que se dejaron como están

| Qué | Por qué espera |
|---|---|
| La consola pregunta con el cerrojo del perfil tomado, durante un cambio de ruta | Solo se alcanza si la memoria se vuelve ilegible entre dos pasos de un mismo comando. Cuesta un «Vault busy» en otro proceso mientras la pregunta está en pantalla |
| Dos copias más viejas distintas pueden compartir una misma explicación | Lo que la persona aceptó sigue siendo cierto del archivo que se toma. Se cierra al atar el sí al archivo (sección 5) |
| La memoria puede quedarse atrás si la escritura de la bóveda falla después de dejar el archivo en su lugar | La causa es anterior a este plan. La política de seguridad ya dice que en ese hueco la memoria «dice menos» |
| Una segunda pregunta mientras hay una en pantalla pisa a la primera | Sigue la convención de la página; no se encontró un camino con el ratón |
| La pregunta en Open File y en la primera configuración no se recorre en un navegador | La comprobación no puede manejar el selector de archivos del sistema. El lado del servidor está probado |
| Avisos de PyInstaller al construir en esta máquina | Son del entorno de trabajo, no del cambio |
| `seen.json` sin número de versión (R20) | El formato del perfil ya cubre el caso |
| `anew=why is UNREADABLE` (R21) | Dos revisores pidieron cosas opuestas; el comportamiento está fijado por pruebas |
| El texto `error` de la respuesta `409` termina con el consejo de Open File (R23) | La página no lo muestra |
| El consejo «Open it with Open File…» vive dentro de la excepción (R17) | Cada pantalla debería decir el suyo; va con el plan de la sección 5 |
| Un solo intento de leer la memoria (R27) | Si en Windows una sesión se bloquea sola con el aviso de memoria ilegible, añadir un segundo intento |
| «…así que esta copia no se toma» puede no ser cierto si la escritura falla después de reemplazar el archivo (R31) | No se entrega nada en ese intento, y la persona ya había dicho que sí |
| El rechazo de una actualización no nombra `seen.json` cuando la memoria es ilegible | Con la memoria ilegible, borrarla deja que la actualización use la bóveda tal como está. Va con la pregunta propia en el diálogo de actualización |
| El mensaje de la actualización rechazada hace guardar una copia de la bóveda, y no dice cómo sacar de ella lo guardado después | Una vez dentro, esa copia se abre con **Open File**. El mensaje no promete más |
| Una derivación de llave de más al tomar un archivo con su frase anterior | Es tiempo, no seguridad |

### Para las fases siguientes

- El plan corto de la sección 5: mirar sin tomar, la pregunta propia en
  **Change Path** y en la actualización, y el sí atado al archivo.
- La fase que amplíe la memoria sube el formato del perfil o usa otro archivo.
- Lo que la fase 2 dejó anotado: una llave plantada en cada ruta del historial,
  las direcciones dentro de los mensajes de commit, una prueba de que cada
  archivo de pruebas está en `INPUTS`, y las pruebas de las propias
  comprobaciones en Windows y macOS.
- Guardar automáticamente las contraseñas que el dueño usa en sus
  dispositivos: tiene su propia conversación de diseño.
