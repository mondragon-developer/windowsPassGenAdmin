# Fase 2: lo que le toca al dueño en GitHub

Fecha: 2026-12-31 · Plan: `design/plans/2026-12-31-phase-2-repository-hardening.md` ·
Decisiones de la fase: `design/2026-12-31-decisiones-fase-2.md`

La fase 2 dejó en el repositorio todo lo que se puede dejar en archivos: las
comprobaciones automáticas, las reglas de los flujos y la política de seguridad.
Lo que sigue son ajustes de GitHub que no viven en archivos. Solo el dueño del
repositorio puede cambiarlos, y ninguno se cambió durante la fase.

Cada apartado dice qué es el ajuste, dónde está y cómo comprobar después que
quedó puesto. Los comandos usan la herramienta `gh` de GitHub y se escriben
desde una carpeta que tenga el repositorio descargado: `gh` rellena solo
`{owner}` y `{repo}`.

Un aviso sobre este documento: los nombres de los menús y lo que incluye cada
plan de GitHub están escritos de memoria, porque la documentación de GitHub no
se pudo consultar desde el entorno donde se hizo este trabajo. Si un menú se
llama distinto o una opción no aparece, manda lo que diga la pantalla.

## Antes de fusionar la solicitud 1

La solicitud de fusión 1 lleva a `master` las fases 1A, 1B y 2. Fusionarla es
decisión del dueño. Tres cosas van antes, en este orden:

1. **La dirección de correo de la cuenta** (apartado 9). Al fusionar desde la
   página de GitHub, el commit de la fusión lleva la dirección que la cuenta
   tenga puesta. Lo que hoy se ve en la solicitud indica que ya es la anónima,
   pero conviene confirmarlo. Desde esta fase, el trabajo
   `No secret in the history` falla si un commit o una etiqueta del camino a
   `master` lleva una dirección que no sea anónima. Avisa, pero cuando el
   commit ya existe.
2. **La decisión del apartado 1:** público o privado y, si es privado, qué
   comprobaciones corren en cada solicitud.
3. **Una pasada en Windows.** Las 41 pruebas que añadió esta fase solo han
   corrido en Linux. En Windows corren con `Build Windows EXE`, que se dispara
   solo cuando un cambio llega a `master`. Para verlo antes de fusionar:
   pestaña **Actions**, a la izquierda **Build Windows EXE**, botón **Run
   workflow**, elegir la rama de la solicitud y confirmar. Tarda unos cinco
   minutos. Si sale en verde, quedan probadas también en Windows, junto con la
   versión fijada de `actions/upload-artifact`. Si sale en rojo, conviene no
   fusionar todavía. Esta pasada se intentó lanzar desde el trabajo de la fase
   y GitHub la rechazó: el acceso con que se trabajó no puede iniciar flujos.

## 1. Primero, una decisión: ¿público o privado?

El diseño aprobado dice que el repositorio es público. El 31 de diciembre de
2026 el dueño pidió ponerlo en privado. Las dos cosas son posibles; lo que
cambia es qué protección da GitHub sin costo.

Una cosa no cambia en ningún caso: **las contraseñas no están en el
repositorio.** Aquí solo vive el código del programa. La bóveda se guarda
cifrada en cada dispositivo y, cuando exista la sincronización, cifrada en el
servicio. Que el código sea público o privado no la expone ni la protege.

| | Público | Privado, cuenta gratuita | Privado, cuenta Pro |
|---|---|---|---|
| Minutos de comprobaciones automáticas | Sin límite | 2 000 al mes | 3 000 al mes |
| Proteger `master` (apartado 5) | Sí | No | Sí |
| Detección de secretos de GitHub y bloqueo de envíos (apartado 6) | Sí | No | No |
| Reporte privado de fallos (apartado 7) | Sí | No | No |
| Avisos y actualizaciones de Dependabot (apartado 8) | Sí | Sí | Sí |
| Aprobación manual antes de desplegar, con entornos de GitHub | Sí | No | No |

En un repositorio privado, un minuto en macOS cuenta como 10 y uno en Windows
como 2. Las cuentas, con los tiempos medidos en esta fase:

| Qué | Minutos del cupo |
|---|---|
| Una pasada de `Checks` en una solicitud de fusión, sin macOS | unos 15 |
| Una pasada de `Checks` cuando un cambio llega a `master`, con macOS | unos 65, de los que unos 50 son de macOS |
| Una solicitud que se fusiona: su pasada, la pasada en `master` y la construcción de Windows | unos 90 |
| La pasada de los lunes, que solo audita dependencias | 1 |

Con 2 000 minutos al mes alcanza para unas 22 solicitudes fusionadas. Son menos
si a una solicitud se le envían cambios varias veces, porque cada envío es otra
pasada de unos 15 minutos: la solicitud de la fase 2 corrió `Checks` más de una
docena de veces.
Cuando el cupo se acaba, los trabajos no arrancan y todas las comprobaciones
salen en rojo sin que haya nada mal.

Otra consecuencia de pasarlo a privado: la versión 1.2.0 ya publicada busca
actualizaciones en las versiones publicadas de este repositorio. Con el
repositorio privado deja de encontrarlas, y las descargas de esas versiones
dejan de ser públicas.

Qué cubre el repositorio por sí mismo cuando GitHub no lo hace:

- **Detección de secretos:** el trabajo `No secret in the history` de `Checks`
  revisa todos los commits en cada cambio. Funciona igual en público y en
  privado.
- **Reglas de los flujos:** `tests/test_workflows.py` falla si un flujo rompe
  una regla, o si `Checks`, la configuración del analizador o uno de sus dos
  scripts cambian sin que se declare.
- **Lo que no puede cubrir:** nada impide fusionar una solicitud con las
  comprobaciones en rojo, ni enviar directo a `master`. Eso solo lo impide la
  protección de rama.

Desde el 1 de enero de 2027, por decisión del dueño, el trabajo de macOS ya no
corre en las solicitudes de fusión. Corre cuando un cambio llega a `master` y
cuando el flujo se lanza a mano. También corre con un envío a una rama de
prueba `test/securepass-migration-*` o `test/securepass-security-*`, mientras
existan: la sección 3 pide borrarlas. Cada pasada de una solicitud bajó de unos
65 minutos del cupo a unos 15. Lo que se pierde: un fallo que solo ocurra en
macOS se ve después de fusionar, no antes.

## 2. Cómo entra un cambio a `master` desde ahora

1. El cambio se hace en una rama y se abre una solicitud de fusión.
2. GitHub corre `Checks` sola. Tarda unos cinco minutos.
3. Con las cuatro comprobaciones en verde, se fusiona. Con alguna en rojo, no.
   La quinta, la aplicación empaquetada en macOS, corre después, cuando el
   cambio llega a `master`.

Si la que falla es `Suite on Linux` con un mensaje que termina en
`set its digest in AGREED to …`, alguien cambió el flujo, la configuración del
analizador o uno de los dos scripts. La prueba pide confirmar que el cambio es
intencional: quien lo hizo copia esa huella en `tests/test_workflows.py`, en el
mismo commit. Si nadie quería ese cambio, lo que se deshace es el cambio.

## 3. Terminar la limpieza de la historia

La historia de `master` se reescribió el 31 de diciembre de 2026 para que
ningún commit lleve una dirección de correo que no sea la anónima de GitHub.
Cuatro ramas de prueba y las cuatro etiquetas de versión siguen apuntando a la
historia anterior, y mientras existan, esas direcciones siguen siendo
alcanzables.

El orden importa, porque mover una etiqueta de versión dispara el flujo que
construye, firma y publica.

1. **Apagar el flujo de publicación.** Pestaña **Actions**, a la izquierda
   **Release All Platforms**, botón **···** arriba a la derecha, **Disable
   workflow**.
2. **Borrar las ramas de prueba.** En la página principal, enlace **branches**,
   y el icono de la papelera en cada rama que empiece por `test/securepass-`.
   Todo lo que contienen está en `master`.
3. **Mover las etiquetas.** En una terminal, dentro de una copia recién
   descargada del repositorio:

   ```
   git tag -f v1.0.0 efb2cf46c1c1fa9a5608e9aef950f7a63dc24b1e
   git tag -f v1.1.0 24e6ea6b92029069321bbb254b1cb5e0cfab475e
   git tag -f v1.1.1 3625825972a68a8563837d68b819776479e833b7
   git tag -f -a v1.2.0 29286ce649ec02c8012378a41bc371420deb7e95 -m "SecurePass v1.2.0 - AES-encrypted vault, passphrases, auto-lock, entry editing, custom passwords"
   git push --force origin v1.0.0 v1.1.0 v1.1.1 v1.2.0
   ```

   Antes de la cuarta línea, `git config user.email` debe mostrar la dirección
   anónima de GitHub (apartado 9), porque esa etiqueta guarda quién la creó. Si
   se crea con otra dirección, `No secret in the history` saldrá en rojo en la
   pasada siguiente y habrá que crearla de nuevo.
4. **Volver a encender el flujo.** **Actions**, **Release All Platforms**,
   **Enable workflow**.

Comprobación:

```
gh api repos/{owner}/{repo}/branches --jq '.[].name'
gh api repos/{owner}/{repo}/tags --jq '.[] | .name + " " + .commit.sha'
gh api repos/{owner}/{repo}/releases --jq '.[] | .tag_name + " " + (.assets | length | tostring)'
```

Se espera: ninguna rama `test/securepass-`; las cuatro etiquetas con los
identificadores de arriba; y cada versión publicada con los mismos archivos que
tenía.

GitHub conserva un tiempo los commits antiguos aunque nada apunte a ellos. Solo
se llega a ellos con su identificador exacto. Para que se borren del todo hay
que pedirlo al soporte de GitHub.

## 4. Permisos de las comprobaciones automáticas

Todos los flujos del repositorio ya piden permiso de solo lectura por sí
mismos. Este ajuste hace que también sea así para un flujo nuevo que olvide
pedirlo.

**Settings**, **Actions**, **General**:

- En **Workflow permissions**, elegir la opción de solo lectura (**Read
  repository contents and packages permissions**) y dejar sin marcar **Allow
  GitHub Actions to create and approve pull requests**.
- En **Actions permissions**, elegir la opción que permite solo acciones
  seleccionadas, marcar **Allow actions created by GitHub** y escribir en la
  lista: `azure/login@*, softprops/action-gh-release@*`. Si aparece una casilla
  para exigir que las acciones estén fijadas a un commit completo, marcarla: es
  la misma regla que ya comprueba `tests/test_workflows.py`.
- En **Fork pull request workflows**, pedir aprobación para todos los
  colaboradores externos. Solo aplica si el repositorio es público.

Comprobación:

```
gh api repos/{owner}/{repo}/actions/permissions/workflow
gh api repos/{owner}/{repo}/actions/permissions
```

Se espera `"default_workflow_permissions": "read"`,
`"can_approve_pull_request_reviews": false` y `"allowed_actions": "selected"`.

## 5. Proteger `master`

Disponible si el repositorio es público o la cuenta es Pro.

**Settings**, **Rules**, **Rulesets**, **New branch ruleset**:

- **Enforcement status:** Active. **Bypass list:** vacía.
- **Target branches:** Include default branch.
- Marcar **Restrict deletions**, **Block force pushes** y **Require a pull
  request before merging**.
- Marcar **Require status checks to pass** y añadir las cuatro comprobaciones
  que corren en cada solicitud: `Suite on Linux`,
  `Packaged app on windows-latest`, `No secret in the history` y
  `Dependencies without known vulnerabilities`. No añadir
  `Packaged app on macos-latest`: en una solicitud no corre, y una
  comprobación obligatoria que nunca llega deja la solicitud esperando para
  siempre.

Esta regla impide los envíos forzados a `master`, así que va después del
apartado 3.

Una segunda regla, **New tag ruleset** con el patrón `v*` y las casillas
**Restrict creations**, **Restrict updates** y **Restrict deletions**, deja las
etiquetas de versión en manos del dueño. En su **Bypass list** va el dueño,
porque es quien publica las versiones.

Comprobación:

```
gh api repos/{owner}/{repo}/rulesets --jq '.[] | .name + " " + .target + " " + .enforcement'
```

## 6. Detección de secretos de GitHub

Disponible si el repositorio es público.

**Settings**, **Advanced Security** (en algunas cuentas, **Code security**):
activar **Secret Protection** y, dentro, **Push protection**. La primera revisa
lo que ya está en el repositorio. La segunda rechaza un envío que lleve un
secreto antes de que llegue a guardarse.

Comprobación:

```
gh api repos/{owner}/{repo} --jq .security_and_analysis
```

Se espera `"status": "enabled"` en `secret_scanning` y en
`secret_scanning_push_protection`.

## 7. Reporte privado de fallos

Disponible si el repositorio es público. `SECURITY.md` dice que los fallos se
reportan por esta vía; este ajuste es el que la abre. Mientras esté apagado, el
botón no aparece, y `SECURITY.md` indica qué hacer en ese caso: abrir un aviso
público que solo diga que hay algo que reportar, sin detalles.

**Settings**, **Advanced Security**, **Private vulnerability reporting**,
**Enable**.

Comprobación:

```
gh api repos/{owner}/{repo}/private-vulnerability-reporting
```

Se espera `{"enabled": true}`.

Mientras el repositorio sea privado, esta vía no existe y tampoco hace falta:
nadie de fuera puede ver el código.

`SECURITY.md` dice además qué versiones reciben arreglos: los arreglos se hacen
en `master` y salen con la versión siguiente, y una versión ya publicada no se
parcha. Es un compromiso público escrito en nombre del dueño. Si prefiere otro,
por ejemplo dar arreglos a la 1.2.0, es una frase que cambiar.

## 8. Dependabot

Disponible en cualquier caso. Dependabot hace dos cosas distintas.

**Propone versiones nuevas de las acciones fijadas.** El archivo
`.github/dependabot.yml` ya lo pide: una propuesta semanal con todas las
actualizaciones menores juntas. Una versión mayor de una acción llega sola, en
su propia propuesta, para que se pueda decidir una por una. Las seis acciones
están hoy en versiones mayores anteriores a la última, así que la primera
semana pueden llegar hasta cinco propuestas, y cada una es otra pasada de
`Checks`: sin macOS, unos 15 minutos del cupo.

Lo que una pasada en verde demuestra de una propuesta, y lo que no:

| Acción | ¿La usa `Checks`? | Cómo probar su propuesta |
|---|---|---|
| `actions/checkout`, `actions/setup-python` | Sí | El verde de `Checks` basta para Linux y Windows. En macOS la propuesta se prueba después de fusionar, cuando llega a `master`. Para verlo antes: pestaña **Actions**, **Checks**, **Run workflow**, elegir la rama de la propuesta |
| `actions/upload-artifact` | No | Pestaña **Actions**, **Build Windows EXE**, **Run workflow**, elegir la rama de la propuesta |
| `actions/download-artifact`, `azure/login`, `softprops/action-gh-release` | No | Solo corren al publicar una versión. Aceptarlas justo antes de una publicación de prueba, o dejarlas abiertas hasta entonces |

Conviene leer qué cambia cada propuesta antes de aceptarla. Dependabot no
propone versiones nuevas del analizador de secretos ni del auditor: están
fijados a mano (apartado 11).

**Avisa de vulnerabilidades en las dependencias de Python.** Esto se enciende en
**Settings**, **Advanced Security**: activar **Dependency graph**,
**Dependabot alerts** y **Dependabot security updates**.

Comprobación:

```
gh api -i repos/{owner}/{repo}/vulnerability-alerts
```

Se espera una primera línea con `204`. Un `404` significa que los avisos están
apagados.

## 9. La cuenta del dueño

Estos ajustes son de la cuenta, no del repositorio: icono de la cuenta arriba a
la derecha, **Settings**.

- **Emails:** marcar **Keep my email addresses private** y **Block command
  line pushes that expose my email**. La misma página muestra la dirección
  anónima, que termina en `@users.noreply.github.com`. En cada computadora:

  ```
  git config --global user.email "LA_DIRECCIÓN_ANÓNIMA"
  ```

- **Password and authentication:** verificación en dos pasos con una llave
  física o una aplicación de autenticación, y los códigos de recuperación
  guardados fuera de la computadora.
- **Copias anteriores del repositorio:** borrarlas y descargarlo de nuevo. Una
  copia de antes de la reescritura conserva la historia anterior y no se puede
  mezclar con la nueva.

## 10. Los secretos de la firma de código

El flujo de publicación usa secretos de Azure guardados en GitHub
(**Settings**, **Secrets and variables**, **Actions**). No hay ninguna señal de
que se hayan expuesto: no aparecen en ningún archivo ni en la historia, y
ningún flujo que corra en una solicitud de fusión puede leerlos. Queda una
revisión para el día en que se repare la publicación: confirmar que solo
existen los que el flujo usa y renovar los que tengan más de un año.

## 11. Lo que conviene saber de las comprobaciones

- **`[skip ci]` en el mensaje de un commit** hace que GitHub no corra `Checks`
  para ese envío, y nada avisa. No usarlo. La pasada siguiente revisa de todos
  modos la historia completa.
- **La pasada de los lunes no es una alarma de la que depender.** GitHub avisa
  de su fallo por correo a quien cambió por última vez el horario del flujo, y
  en un repositorio público apaga los flujos programados tras 60 días sin
  actividad. Los avisos de Dependabot del apartado 8 son la alarma confiable.
- **Un aviso de vulnerabilidad que todavía no tiene arreglo** deja en rojo
  `Dependencies without known vulnerabilities` en todas las solicitudes hasta
  que el arreglo salga. Hoy no existe una lista de excepciones. Si llega el
  caso, se pide: una lista con fecha y motivo, vigilada por la misma huella que
  el script.
- **Un archivo que no sea texto** (una imagen nueva, un PDF) hace fallar
  `No secret in the history`, porque el analizador no puede leerlo. Se resuelve
  anotando su ruta en la lista `BINARY` de `tests/history_scan.py` y la huella
  nueva del script en `tests/test_workflows.py`. Es a propósito: un archivo
  que no es texto tiene que quedar anotado.
- **Una dirección de correo escrita dentro de un archivo, o en el mensaje de
  un commit,** no la detecta nadie. El análisis revisa la dirección de autor
  de cada commit y de cada etiqueta, no lo que dice el texto. Sigue siendo
  cosa de quien lee el cambio.
- **El analizador se salta algunos archivos por su nombre,** tengan lo que
  tengan dentro: archivos de bloqueo de JavaScript y de Python, imágenes,
  fuentes, PDF y documentos de Word, entre otros. Hoy son tres archivos del
  repositorio: la configuración del propio analizador, los vectores de prueba
  y un icono. Si entra un archivo de esos tipos, su contenido no se revisa.
  Cerrar ese hueco es la primera tarea de la fase siguiente.
- **El analizador de secretos y el auditor están fijados a una versión,** y
  nadie propone versiones nuevas. Conviene revisarlos un par de veces al año.
  Cambiar la del analizador son dos líneas de `ci.yml`, la versión y su huella,
  más la huella de `ci.yml` en `tests/test_workflows.py`.

## 12. Orden recomendado

1. La cuenta: correo privado y verificación en dos pasos (apartado 9). Va
   primero porque el siguiente commit, o la fusión desde la página, lleva la
   dirección que la cuenta tenga puesta.
2. Decidir público o privado y, si es privado, qué corre en cada solicitud
   (apartado 1).
3. La pasada en Windows y, si sale bien, fusionar la solicitud 1.
4. Limpiar la historia (apartado 3).
5. Permisos de las comprobaciones (apartado 4) y Dependabot (apartado 8), que
   valen en cualquier caso.
6. Si el repositorio queda público o la cuenta es Pro: proteger `master`
   (apartado 5). Si queda público: apartados 6 y 7.
