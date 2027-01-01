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
