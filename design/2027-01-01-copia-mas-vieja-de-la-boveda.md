# Que la computadora note una copia más vieja de la bóveda

Fecha: 2027-01-01 · Estado: aprobado por el dueño el 1 de enero de 2027 ·
Diseño general: `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md`, sección 6 ·
De dónde sale: `design/2026-12-31-decisiones-fase-2.md`, sección 5 ·
Plan: `design/plans/2027-01-01-older-copy-of-the-vault.md`

## Para qué

Un archivo de bóveda no dice nada de los archivos que vinieron después. Por eso
una copia vieja se abre con la frase igual que la actual.

Un ejemplo. El martes se guarda una contraseña nueva. El miércoles un programa
de respaldo vuelve a poner el archivo del lunes. La aplicación lo abre sin decir
nada, y la contraseña del martes ya no está.

No se expone ninguna contraseña. Lo que se pierde es lo guardado después de esa
copia, y nadie se entera.

El diseño general ya preveía que cada dispositivo recordara el archivo más
nuevo que vio, y lo dejaba para la sincronización (fase 4). Este cambio adelanta
la parte local.

## Qué tiene que lograr

- Una copia más vieja no se abre sin que la persona lo sepa y lo acepte.
- Vale en todos los caminos por los que se abre una bóveda: desbloquear, abrir
  otro archivo, cambiar la frase, cambiar la ruta, la configuración inicial, dos
  pestañas a la vez y la consola.
- Restaurar un respaldo a propósito sigue siendo posible, con un paso claro.

## Qué no intenta

- Proteger de quien puede cambiar a la vez la bóveda y lo que la computadora
  recuerda. Eso lo hará el servidor de sincronización.
- Compartir esa memoria entre computadoras. También llega con la
  sincronización.

## Qué sería un fracaso aunque funcione

- Dejar a la persona sin acceso a su bóveda: por un registro dañado, por un
  corte de energía a mitad de un cambio, o por un respaldo legítimo.
- Avisar en falso después de un cambio interrumpido.
- Decirle algo sobre el archivo a quien no tiene la frase.

## Restricciones

- No cambia el formato de la bóveda ni el archivo de configuración.
- Ninguna dependencia nueva.
- Las pruebas usan datos ficticios.
- Los textos de la aplicación van en inglés, como el resto de su interfaz.

## Caminos considerados

1. **Guardar la memoria dentro del archivo de configuración.** Es un archivo
   menos. Pero ese archivo tiene su propio formato y lleva el diario de los
   cambios interrumpidos. Tocarlo arriesga lo que ya está probado de la
   migración.
2. **Un archivo propio junto a la configuración, bajo el mismo cerrojo.** Es el
   elegido. No toca nada de lo que existe y se puede probar por separado.
3. **Abrir igual y avisar después.** Es lo menos molesto. Pero el aviso llega
   cuando la sesión ya usa la copia vieja, y el primer guardado la consolida.
4. **Negarse sin salida.** Es lo más estricto. Pero deja sin acceso a quien
   restaura un respaldo a propósito, que es justo el fracaso que hay que evitar.

## El diseño

**Qué recuerda la computadora.** Por cada bóveda: qué llave tenía, cuántas
veces se cambió esa llave y el número de guardado del archivo más nuevo que esta
computadora abrió o escribió. Son los mismos datos con que el formato ya
compara dos archivos.

**Dónde.** En un archivo pequeño, `seen.json`, en la carpeta de la
configuración. Se escribe entero y comprobado, como los demás, y bajo el mismo
cerrojo.

**Cuándo compara.** Cada vez que un archivo se abre, con la frase o con la
llave de una sesión.

**Qué pasa si el archivo es más viejo:**

| Dónde | Qué hace |
|---|---|
| Al desbloquear | Explica y pregunta. Botones: «Do not open» y «Use this copy anyway» |
| Al abrir otro archivo | Lo mismo |
| En la configuración inicial, si ya había una bóveda | Lo mismo |
| Dentro de una sesión: al leer, al guardar o al confirmar la frase | La sesión se bloquea. El aviso aparece al volver a desbloquear |
| Al cambiar la frase o la ruta, si la copia vieja es de otra bóveda de la lista | Se niega, no escribe nada y dice dónde revisarla: «Open File» |
| En la consola | Explica y pide escribir `use this copy` |

**Qué dice.** Según el caso:

- Mismo juego de llaves: «This file is save 41 of the vault. The last one this
  computer opened was save 57. Anything saved after save 41 is not in this
  file.»
- De antes de un cambio de llave: «This file comes from before the key of the
  vault was last replaced, or from another copy of the vault. Anything saved
  since then is not in this file.»
- El registro no se puede leer: «This computer's record of the vaults it has
  opened cannot be read, so it cannot tell whether this file is the newest
  one.»

**Si la persona acepta,** esa copia pasa a ser la más nueva para esta
computadora. Si el registro no se podía leer, empieza uno nuevo.

**Cuándo avanza la memoria.** Solo después de abrir o de escribir un archivo.
Nunca a mitad de un cambio de varias bóvedas. Así la memoria nunca va por
delante del archivo, y un cambio interrumpido no deja a la computadora
desconfiando de un archivo bueno.

**A quien no tiene la frase no se le dice nada.** La frase se comprueba
primero. Que se le pregunte a la persona no cuenta como intento fallido.

## Lo que no cubre

Quedará escrito en `SECURITY.md`:

- Quien pueda cambiar a la vez la bóveda y el registro puede devolver los dos
  juntos.
- Una computadora que nunca abrió la bóveda, o a la que se le borró el
  registro, confía en el primer archivo que ve.
- Un archivo escrito en otra computadora a partir de una copia vieja pasa, si
  su número de guardado no es menor. La memoria compara números: no sabe de
  qué archivo salió cada uno. Mientras no haya sincronización, llevar la
  bóveda a mano entre dos computadoras que guardan cada una por su lado puede
  perder lo de una de ellas sin aviso.
- Después de «Use this copy anyway», esa copia es la más nueva.

## El otro cambio del mismo plan: macOS sale de las solicitudes de fusión

El dueño lo aprobó junto con la decisión de pasar el repositorio a privado. En
un repositorio privado, un minuto de macOS cuenta por diez.

- En cada solicitud de fusión corren las pruebas en Linux, la aplicación
  empaquetada en Windows, el análisis de secretos y la auditoría.
- La aplicación empaquetada en macOS corre cuando un cambio llega a `master` y
  cuando el flujo se lanza a mano.
- Lo que se pierde: un fallo que solo ocurra en macOS se ve después de
  fusionar, no antes.

Va al final del plan, para que el arreglo de la bóveda se pruebe antes en
macOS.

## Lo que queda para quien lo construye

Los nombres internos y el reparto del código entre módulos, siempre que la
comparación viva en un solo lugar: el módulo por el que la aplicación toca los
archivos de bóveda.

## Tres ajustes hechos al probar el diseño, después de la aprobación

Antes de escribir el plan se construyó un prototipo completo y se probó con
casos que este diseño no nombraba. Tres de ellos lo cambiaron. Ninguno cambia
lo que la persona ve en el caso normal: un archivo, una computadora.

**1. Dos archivos registrados de la misma bóveda.** Quien mueve su bóveda
copiándola a otra carpeta y cambiando la ruta deja dos archivos en la lista de
la aplicación: el nuevo, que sigue avanzando, y el anterior, que se queda
atrás. Con el diseño tal como estaba, ese archivo anterior contaba como «copia
más vieja» y ningún cambio de frase volvía a ser posible. Ahora el cambio de
frase deja pasar una copia más vieja en un solo caso: cuando el archivo más
nuevo de esa misma bóveda también está en la lista. Nada de esa bóveda falta
en lo que el cambio reescribe. En cualquier otro caso se niega, como antes, y
ahora dice de qué archivo habla.

**2. La frase que se pide dentro de una sesión compara, pero no mueve la
memoria.** Antes la movía. Eso impedía cambiar la ruta hacia una copia más
vieja de la misma bóveda incluso después de revisarla con «Open File»: al
pedir la frase, la memoria volvía al archivo más nuevo y la copia quedaba
rechazada otra vez. Ahora solo mueven la memoria un desbloqueo, una lectura y
un guardado.

**3. Si la memoria no se puede escribir, la aplicación sigue.** En Windows, un
antivirus o un programa de respaldo puede tener ese archivo abierto un
instante. Con el diseño tal como estaba, un guardado que sí había quedado en
la bóveda se informaba como fallido. Ahora la memoria sigue al archivo lo
mejor que puede: si no se puede escribir, se queda atrás y vuelve a intentarlo
con el siguiente archivo que se acepte. Mientras tanto avisa menos. Hay una
excepción: aceptar una copia más vieja exige poder anotarlo. Si no se puede,
la copia no se abre y la aplicación dice que el almacenamiento local no está
disponible. Y una memoria que el sistema no deja leer se trata igual que una
dañada: la misma pregunta.

Dos límites más, que se suman a «Lo que no cubre»:

- Mientras la memoria no se pueda escribir, avisa menos. Nadie se entera.
- Dos archivos de una misma bóveda que recibieron cada uno una llave nueva son,
  para esta computadora, copias más viejas el uno del otro. Solo uno puede ser
  el más nuevo a la vez. Cambiar la frase funciona con los dos en la lista.
  Pasar del uno al otro con «Change Path» no: se niega. Para usar el otro hay
  que ponerlo en el lugar del archivo de la bóveda y desbloquear; la
  aplicación pregunta y, con un sí, lo toma.

## Dos ajustes más, hallados al revisar la segunda tarea del plan

**4. Cuando un cambio de frase queda escrito, la memoria avanza.** El ajuste 1
deja pasar, en un cambio de frase, una copia más vieja cuando el archivo más
nuevo de su bóveda también está en la lista. El cambio reescribe los dos. Si la
memoria se quedaba donde estaba, después del cambio ya no distinguía el uno del
otro: la copia vieja se abría sin pregunta y, cuando el cambio daba una llave
nueva, la aplicación llegaba a señalar como viejo el archivo completo. La
revisión lo reprodujo con tres archivos registrados, todos alcanzables con
«Change Path». Ahora, cuando el cambio ya está en los archivos, la memoria
avanza a lo que quedó del archivo más nuevo de cada bóveda. A mitad del cambio
sigue sin escribirse nada. Un efecto visible: un respaldo hecho antes de un
cambio de frase se anuncia como copia más vieja al abrirlo en esta
computadora, aunque la bóveda no se haya vuelto a desbloquear.

**5. El «sí» de la persona va atado a la explicación que recibió.** Antes
bastaba un «sí» a secas. Si un programa de respaldo cambiaba el archivo
mientras la pregunta estaba en pantalla, ese «sí» aceptaba un archivo distinto
del que se había explicado. Ahora la página devuelve la explicación misma, y la
aplicación solo toma el archivo si esa explicación sigue siendo la suya. Si ya
no lo es, explica otra vez y vuelve a preguntar.

Además, al cambiar la ruta hacia un archivo que ya existe, la memoria ya no
avanza antes de que la configuración quede escrita. Avanza con el desbloqueo
que sigue.

Un límite más:

- Si el programa se detiene justo entre escribir los archivos de un cambio de
  frase y mover la memoria, la memoria se queda atrás hasta que esos archivos
  se vuelvan a abrir. En ese hueco, una copia que el cambio dejó pasar puede
  pasar por la más nueva.

## Precisiones hechas al escribir y revisar los documentos

La revisión de los textos del README y de la política de seguridad encontró
frases de este diseño que decían más de lo que la aplicación hace. Quedan
precisadas aquí. Lo que sigue corrige, donde difiere, lo escrito más arriba.

- **El aviso llega después de que la frase abre el archivo.** Una copia de
  antes de un cambio de frase solo abre con la frase que tenía entonces. Con la
  frase actual la aplicación responde «frase incorrecta», cuenta un intento
  fallido y no dice nada de copias viejas. Es un caso probable: un programa de
  respaldo devuelve el archivo de la semana pasada después de que la frase
  cambió. Al escribir la frase de entonces, la aplicación sí avisa y pregunta.
- **Qué se compara.** No es solo el número de guardado. Con la misma llave,
  pasa el archivo cuyo número de guardado no es menor. Con otra llave, pasa el
  que cuenta más cambios de llave. Por eso una copia vieja a la que otra
  computadora le dio una llave nueva pasa aquí como la más nueva.
- **Restaurar la carpeta entera restaura también la memoria.** La memoria está
  en la carpeta de la configuración, que por defecto es también la de la
  bóveda. Un respaldo o una carpeta sincronizada que devuelve la carpeta
  completa devuelve las dos cosas a la vez, y entonces no hay nada que
  comparar. El aviso cubre el caso en que vuelve solo el archivo de la bóveda,
  o en que la bóveda está en otra carpeta.
- **La memoria no guarda ninguna llave.** Guarda, por cada bóveda, su
  identificador, el identificador de su llave, cuántas veces se cambió esa
  llave y el número de guardado.
- **Cuando la memoria no se puede leer,** la pregunta aparece con todos los
  archivos, también con uno que está al día. El título del cuadro dice por eso
  «This file may be an older copy». Si no hay motivo para pensar que el archivo
  fue reemplazado, la respuesta es «Use this copy anyway», y la memoria empieza
  de nuevo con esa bóveda.
- **«Abrió o escribió» es «abrió o guardó».** Una actualización desde un
  formato anterior convierte todas las bóvedas registradas y no anota ninguna:
  cada una se anota cuando se abre.

## Lo que cambió la revisión final

La revisión de toda la rama no encontró ninguna forma de abrir, reescribir o
dar por más nueva una copia más vieja sin la frase y sin un sí. Señaló cuatro
puntos: tres se corrigieron y del cuarto, que ahora explican los documentos, la
solución de fondo queda para decisión del dueño. Lo que sigue corrige, donde
difiere, lo escrito más arriba.

- **Un sí vale para la bóveda, no para un archivo.** La memoria guarda una sola
  marca por bóveda. Por eso un sí en **Open File** a una copia de la bóveda en
  uso deja esa copia como la más nueva de la bóveda hasta que la aplicación
  vuelve a cargar o a guardar el archivo en uso. Mientras tanto, también en el
  siguiente desbloqueo, una copia más vieja de ese archivo abre sin pregunta si
  no es más vieja que la copia que se miró. La frase pedida de nuevo dentro de
  una sesión no cierra ese hueco: compara y no mueve nada. Después, la copia
  que se miró vuelve a ser una copia más vieja: al abrirla, la aplicación
  pregunta otra vez, y una sesión que todavía la muestra se bloquea al tocarla.
  El README y la política de seguridad lo dicen, y dicen qué hacer: después de
  mirar un respaldo, pulsar **Load Passwords** antes de que la página se
  bloquee o de cerrar la aplicación. Una prueba fija las dos consecuencias.
- **Queda para el dueño: mirar una copia sin tomarla.** La solución de fondo es
  que un sí en **Open File** muestre el archivo y no mueva la memoria. Necesita
  una segunda regla en la sesión y una pregunta propia en **Change Path**, así
  que cambia el diseño aprobado y no se hizo en esta rama.
- **Dos archivos de una misma bóveda con una llave nueva cada uno.** Cada uno
  es una copia más vieja del otro para esta computadora. **Change Path** de uno
  al otro se rechaza, y un sí en **Open File** no abre ese camino: desde ese sí
  el archivo en uso pasa a ser el viejo, y la frase que pide **Change Path**
  termina la sesión. El camino que funciona: guardar antes una copia del
  archivo en uso en otro lugar, porque sus entradas pueden ser distintas,
  copiar el otro archivo a su lugar y desbloquearlo ahí. El README lo dice y
  una prueba lo fija.
- **La actualización junto a una copia más vieja.** El rechazo ya no señala
  **Open File**, que un perfil sin actualizar no puede alcanzar porque no tiene
  sesión. Dice que primero se guarde en otro lugar una copia de la bóveda y de
  los ajustes, porque esa bóveda puede tener más que cualquier respaldo, y que
  después se repongan los ajustes y la bóveda desde el mismo respaldo, el más
  reciente que haya.
- **La pregunta, antes de una sesión, tiene límite de tiempo.** Son los 30
  segundos sin actividad que ya tenía el diálogo de actualización. Después la
  página se bloquea, lo que responde que no y borra el campo de la frase.
- **Un sí que no se puede anotar dice qué archivo revisar.** Cuando la memoria
  no se puede escribir, la respuesta nombra la ruta de `seen.json` en vez del
  aviso general de almacenamiento, tanto si el sistema rechaza la escritura
  como si lo escrito no se puede releer. Borrar ese archivo empieza la memoria de
  nuevo, y hasta que cada bóveda se abre otra vez la aplicación toma el primer
  archivo que se le muestra.
- **La revisión de varios archivos entrega lo reescrito solo al cerrarse.**
  `settle()` devuelve lo que cada archivo pasa a ser, en el orden en que se le
  dieron, o rechaza. Quien llama ya no tiene que acordarse de nada antes de
  escribir: sin `settle()` no hay qué escribir.
- **«Primero los archivos, después la memoria» tiene ahora su prueba** en un
  cambio de varias bóvedas, y también que tomar un archivo con su frase
  anterior no mueve la memoria.
