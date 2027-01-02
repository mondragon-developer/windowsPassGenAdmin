# Fase 1A: decisiones tomadas y pendientes

Fecha: 2026-12-30, actualizado el 2026-12-31 · Plan: `design/plans/2026-12-30-phase-1a-vault4-codec.md` ·
Formato resultante: `design/vault4-format.md`

Este documento reúne las decisiones que se tomaron en nombre del dueño del
proyecto mientras se ejecutaba el plan, para que pueda revisarlas y cambiar la
que no le parezca. Cada una dice qué se decidió, por qué y qué cuesta si resulta
equivocada.

## 1. Qué se construyó

Un paquete nuevo, `src/vault4/`, que lee y escribe el formato de bóveda `VAULT4`.
La aplicación todavía no lo usa: conectarlo es la fase 1B.

| Archivo | Para qué sirve |
|---|---|
| `src/vault4/keys.py` | Toda la criptografía: frase a llave (Argon2id), derivación (HKDF) y cifrado (AES-256-GCM) |
| `src/vault4/entries.py` | La forma de una entrada y de la lista de entradas |
| `src/vault4/layout.py` | Los bytes del archivo y el encabezado en su única forma válida |
| `src/vault4/codec.py` | Crear, abrir, guardar, cambiar la frase y rotar la llave |
| `tests/test_vault4.py`, `tests/test_vault4_vectors.py` | 47 pruebas del paquete |
| `tests/vault4_vectors.py`, `tests/vectors/vault4.json` | 9 archivos de ejemplo que deben abrir y 48 que deben rechazarse |
| `design/vault4-format.md` | La descripción exacta del formato para cualquier implementación |

## 2. Cómo se comprobó

- Las 83 pruebas del repositorio pasan (las 36 que ya existían y las 47 nuevas).
- Las constantes de las pruebas se calcularon con bibliotecas independientes de la
  que usa el proyecto.
- Un decodificador escrito solo a partir del documento del formato, sin código del
  proyecto, abre los 9 archivos válidos, los reconstruye byte por byte y rechaza los
  48 inválidos por la razón indicada.
- Dos implementaciones escritas por separado producen exactamente los mismos
  archivos.
- La revisión final abrió y reconstruyó los archivos también con JavaScript, y no
  encontró ningún archivo que un lector aceptara y el otro rechazara entre unos
  10 000 archivos alterados.
- Los retoques del 2026-12-31 tuvieron su propia revisión independiente, que
  comparó el código con el documento del formato punto por punto. No pidió
  cambios en el código; encontró que una prueba dejaba pasar tres formas de
  romper la regla de R30, y eso se corrigió y se comprobó sembrando cada defecto.

## 3. Decisiones tomadas, en orden

### Antes de empezar: correcciones al plan

| N.º | Decisión | Por qué | Qué cuesta si está mal |
|---|---|---|---|
| R1 | Las pruebas nuevas juntan sus importaciones al principio del archivo | Es la convención del lenguaje | Nada |
| R2 | Una frase vacía o inválida da el mensaje «Passphrase required.» | Es el mismo texto que ya usa la app | Cambiar un texto |
| R3 | Las pruebas llevan resultados conocidos, calculados con bibliotecas independientes | Detecta errores de unidades, como bytes por KiB | Regenerar constantes |
| R4 | Todo el cifrado vive en `keys.py`; la llave envuelta mide siempre 48 bytes | Un solo lugar que auditar, y un tamaño fijo impide ciertos archivos trucados | Un cambio pequeño de código |
| R5 | Los identificadores se validan antes de usarse | No se escapan errores internos | Quitar una comprobación |
| R6 | Las derivaciones exigen una llave de 32 bytes | Rechaza llaves mal formadas pronto | Quitar una comprobación |
| R7 | El texto de una entrada debe poder escribirse en UTF-8 | Un carácter roto haría fallar el guardado | Quitar una comprobación |
| R8 | Descartada: quedó cubierta por R18 | — | — |
| R9 | El escritor del encabezado rechaza lo que el lector rechazaría | Nunca se escribe un archivo ilegible | Quitar una comprobación |
| R10 | El contenido se escribe siempre con las claves en el mismo orden | Otra implementación puede reproducir el archivo exacto | Cambiarían los archivos de ejemplo |
| R11 | Se añadieron pruebas del orden de los valores al azar y de contenidos mal formados | El plan los llamaba parte del contrato y no los probaba | Más pruebas que mantener |
| R12 | Sustituida por R24 | — | — |
| R13 | El generador de ejemplos puede ejecutarse como programa | Hace falta para regenerarlos | Nada |
| R16 | `codec.py` no usa la biblioteca de criptografía directamente | Consecuencia de R4 | Nada |
| R17 | Existe una función para los datos autenticados del encabezado | El escritor los necesita antes de cifrar | Nada |
| R18 | El lector solo acepta el encabezado en su única forma válida | Dos programas nunca entienden cosas distintas del mismo archivo | Quitar una comprobación y un ejemplo |
| — | La frase se normaliza con NFKC | Una frase con tilde escrita en Mac y en Windows abre la misma bóveda | Límite: ver la sección 5 |
| — | Se trabajó en la rama asignada, sin crear otra copia de trabajo | Esta sesión solo puede subir a esa rama | Nada |

### Durante la ejecución

| N.º | Decisión | Por qué | Qué cuesta si está mal |
|---|---|---|---|
| — | Cada commit llevaba el nombre del modelo que lo escribió. Sustituida el 2026-12-31 por la decisión del dueño (sección 4) | — | — |
| R19 | Sustituida por R22 | — | — |
| R20 | Un ejemplo incluye una frase con letra de ancho completo y espacio ideográfico | Sin él, un cliente con la normalización equivocada pasaba todos los ejemplos | Quitar una variante |
| R21 | Un ejemplo guarda una contraseña con un carácter descompuesto | Fija que las contraseñas guardadas nunca se alteran | Cambiar un valor |

### Tras la revisión final de toda la rama

| N.º | Decisión | Por qué | Qué cuesta si está mal |
|---|---|---|---|
| R22 | El lector solo acepta el contenido en su única forma válida | La revisión halló cinco casos en que un navegador y Python habrían entendido distinto un mismo archivo | Un cliente con un defecto al escribir es rechazado hasta corregirlo; R23 lo limita |
| R23 | Cada escritor vuelve a leer lo que escribió antes de entregarlo | Nunca se entrega un archivo que el propio lector rechace, ni una bóveda que la frase no pueda abrir | Un descifrado más por guardado |
| R24 | Todo rechazo al leer el contenido da «Invalid vault.» | Una sola clase de error, igual en cualquier implementación | Cambiar un texto |
| R25 | Al leer se aceptan como máximo 256 MiB y 8 pasadas | El máximo anterior dejaba que un archivo malicioso costara 14 segundos y 1 GiB por intento | Si algún día el valor normal supera 256 MiB, hay que actualizar antes los clientes viejos |
| R26 | El encabezado lleva un contador de rotación sellado en la ranura | Sin él, quien conservara la llave anterior podía hacerse pasar por la actual después de una rotación | Un campo más; cambiarlo después exigiría migrar archivos |
| R27 | Un ajuste de tipo equivocado es «archivo inválido»; uno fuera de rango es «ajustes no admitidos» | La clase del error no depende del orden de las comprobaciones | Cambiar una clase de error |
| R28 | Cambiar la frase o rotar conserva los ajustes de la bóveda, o los sube al valor normal | Antes una bóveda con ajustes más fuertes volvía al valor normal sin avisar | Nada |
| R29 | 27 ejemplos más de archivos que deben rechazarse, con la etapa en que se rechazan | 22 de 23 defectos de lectura sembrados pasaban los ejemplos anteriores | Más ejemplos que mantener |
| — | El texto descifrado ya no viaja en el error cuando se rechaza un contenido | El error anterior llevaba adjunto el contenido completo de la bóveda | Nada |
| — | El riesgo de reutilizar una bóveda abierta después de escribir queda documentado; la interfaz no cambia todavía | Cambiarla corresponde a la fase 1B, que es la que guarda sesiones | La fase 1B cambia cuatro funciones |
| — | Cambiar la frase sigue sin cambiar la llave maestra, y ahora está dicho donde corresponde | Cambiarlo obligaría a generar un código de emergencia nuevo en cada cambio de frase | Decisión de producto para la fase 1B (sección 4) |
| — | El límite de Unicode queda documentado; la regla la aplicará la aplicación | La biblioteca no puede saber qué versión usan los otros clientes | Una bóveda que abre en una sola plataforma, para 99 caracteres raros |
| — | Lo que la revisión dejó fuera de su alcance se asigna a las fases siguientes | No pertenece a la fase 1A | Ver la sección 6 |
| R30 | Un archivo abierto con una llave que el dispositivo ya tenía solo se acepta si su encabezado es idéntico al de confianza; si no, hay que abrirlo con la frase | Abrir con la llave no comprueba la ranura, así que no prueba nada sobre una llave o una época nuevas | Un dispositivo podría rechazar una rotación verdadera |

### Retoques del formato (2026-12-31, tarea 7 del plan)

| N.º | Decisión | Por qué | Qué cuesta si está mal |
|---|---|---|---|
| R31 | Una bóveda abierta recuerda si la abrió la frase, y `may_replace` aplica la regla de R30 | Así la fase 1B no puede olvidarse de la regla | Cambiar una función |
| R32 | Una rotación reinicia el número de revisión en 1 | Es la salida si alguien publica un archivo con la revisión máxima | Cambian los archivos de ejemplo |
| R33 | La escritura del encabezado se compara antes de mirar los rangos, y los ajustes deben caber en un entero exacto | Dos lectores dan siempre la misma clase de error | Cambiar el orden de dos comprobaciones |
| R34 | 12 ejemplos de rechazo más, y un guardado y un cambio de frase después de la rotación | Fijan lo que los ejemplos todavía no cubrían | Más ejemplos que mantener |
| R35 | Los retoques se hicieron como una sola tarea con una revisión, sin otra revisión de toda la rama | El cambio es pequeño y la revisión cubre todo su alcance | Una revisión menos de lo habitual |
| R36 | La prueba de la regla de R30 cambia el identificador de la bóveda, el de la llave y la época uno por uno | La revisión mostró que, cambiados solo juntos, una regla que olvidara uno de los tres seguía pasando la prueba | Nada: son tres comprobaciones más |
| R37 | Un ejemplo de rechazo para un ajuste con valor negativo | Sin él, un lector que solo comprobara «entero exacto» respondería «ajustes no admitidos» donde Python responde «archivo inválido» | Un ejemplo más que mantener |

## 4. Decisiones del dueño (2026-12-31)

1. **Cambiar la frase no deja fuera a quien conocía la anterior.** Quien supiera la
   frase vieja y guardara una copia vieja del archivo puede seguir leyendo lo que
   se escriba después. Solo la rotación completa lo impide, y la rotación exige un
   código de emergencia nuevo. **Decidido:** al cambiar la frase, la app pregunta
   «¿sospechas que alguien conoce tu frase?» y rota solo si la respuesta es sí. Se
   construye en la fase 1B.
2. **Los commits no llevan enlace a la sesión ni nombre de modelo.** **Decidido:**
   se quitaron de los mensajes de los commits de esta rama y no se añaden a los
   nuevos. El contenido, las fechas y el autor de cada commit no cambiaron.

## 5. Límites conocidos

- Un carácter que Unicode aún no tenía asignado cuando se construyó un programa
  puede normalizarse distinto en otro más nuevo. La app debe rechazar frases nuevas
  con esos caracteres.
- Un archivo malicioso dentro del rango aceptado todavía puede costar una
  derivación de llave, de hasta 256 MiB y 8 pasadas.
- El tamaño del archivo revela el tamaño total de las entradas.
- Quien tenga la llave maestra actual puede escribir cualquier cosa, incluido un
  archivo con el número de revisión más alto posible. Una rotación reinicia la
  cuenta, así que se puede seguir escribiendo; con la época más alta posible, no.
  Los contadores protegen de una llave retirada, no de la actual.

## 6. Pendiente

### Retoques del formato: hechos el 2026-12-31

1. La regla de R30 está en el código (`codec.may_replace`) y fijada con una prueba
   que cambia cada dato del encabezado por separado.
2. Los ejemplos de rechazo que faltaban: contador en 0 o en 2^53; ajuste negativo,
   con decimales o de 2^53; encabezado mal escrito y fuera de rango a la vez; fecha
   negativa o de 2^53; identificador de entrada en mayúsculas o de otra longitud.
3. Un guardado y un cambio de frase después de una rotación, en pruebas y ejemplos.
4. La escritura del encabezado se compara antes de comprobar los rangos.
5. Una rotación reinicia el número de revisión.

### Hallazgos menores que se dejaron como están

- `keys.unseal` da un error interno, no uno de bóveda, si recibe algo que no son
  bytes. No se puede llegar ahí desde un archivo.
- La derivación de llave corre antes que algunas comprobaciones baratas al
  escribir. Cuesta 0,16 segundos en una llamada que falla.
- Faltan tres pruebas de casos que funcionan: anidamiento excesivo en el contenido,
  ausencia de derivación con archivos truncados y el límite exacto de 16 MiB.
- Descartados por la revisión final: anotar los tipos de `keys.py`, que `pack`
  valide un argumento nulo y ahorrar derivaciones en el generador de ejemplos.
- Un comentario de `codec.py` dice que la comparación de escritura rechaza `1.0`
  en el contenido; lo rechaza la comprobación de enteros, que va antes. El
  resultado es el mismo.

### Para la fase 1B

El plan de esta fase es `design/plans/2026-12-31-phase-1b-vault4-in-the-app.md`.

- Leer cada archivo escrito antes de reemplazar el que está en disco.
- No guardar nada tomado de un encabezado sin abrir.
- Usar `codec.may_replace` para decidir si un archivo recibido sustituye al de
  confianza, y bloquear la sesión cuando lo rechace.
- Obtener cada bóveda abierta de una función de apertura. No construirla ni
  copiarla a mano: la marca de «abierta con la frase» se copiaría con ella.
- Al cambiar la frase, preguntar «¿sospechas que alguien conoce tu frase?» y hacer
  una rotación completa si la respuesta es sí (sección 4).
- No registrar nunca trazas de error con variables: contienen la llave y la frase.
- Política de la frase, incluida la regla de Unicode.
- Migración desde `VAULT3`, bloqueo de archivos y empaquetado.

### Para la fase de sincronización

- Guardar fuera del archivo la última revisión, época y llave de confianza, para
  rechazar una copia vieja también después de reiniciar la app. Estaba anotado
  para la fase 1B y el plan de esa fase lo movió aquí: en una sola computadora ese
  registro quedaría junto a la bóveda, bajo el mismo acceso, así que no protegería
  de nada y rompería la forma documentada de restaurar un respaldo. Con la
  sincronización sí protege, porque el servidor no puede tocarlo. Hasta entonces
  solo una sesión abierta rechaza una copia más vieja.
- Fusionar dos archivos guardados a partir del mismo y ordenar dos rotaciones
  hechas a partir del mismo.
- El protocolo de la prueba de bóveda abierta, que hoy es un valor fijo.

### Para la fase de la app web

- Añadir a los archivos de ejemplo casos de la regla «qué archivo es más nuevo»
  (sección 7 del formato). Hoy dos implementaciones podrían discrepar en esa
  regla sin que falle ningún ejemplo.

### Para la fase de endurecimiento del repositorio

- Identificadores personales que ya estaban en el repositorio, fuera de este
  cambio.
- Decidir si se reescribe la historia de `master` antes de publicar: un commit
  anterior a este trabajo nombra un modelo en su mensaje.
- Que las pruebas corran en cada solicitud de fusión, y proteger `master`.
- Excluir `tests/vectors/vault4.json` del detector de secretos: sus llaves y
  contraseñas son datos de prueba publicados.
