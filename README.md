# WinSec-Analyzer

**Windows Security Auditor — Windows 11 Endpoint Configuration Evidence & Assessment**

> **Estado: EN DESARROLLO.** Este repositorio es un prototipo funcional a nivel
> de codigo, con **validacion parcial en Windows 11 y PowerShell 5.1**. No
> constituye un producto certificado, un escaner de vulnerabilidades ni una
> auditoria oficial NIST.

WinSec-Analyzer es una herramienta en desarrollo, preparada para GitHub y desarrollada principalmente
en **PowerShell** para recolectar configuraciones de seguridad de estaciones de
trabajo **Windows 11**, almacenarlas en snapshots JSON trazables y analizarlas
posteriormente utilizando **NIST CSF 2.0** y una linea base propia,
**WinSec Baseline**. Los resultados pueden correlacionarse entre dominios sin
volver a ejecutar consultas al equipo.

**Autor/alias:** mrRoot  
**GitHub:** https://github.com/MrFixRoot/WinSec-Analyzer  
**LinkedIn:** https://www.linkedin.com/in/normanlp/

## Alcance y compatibilidad

- **Unicamente Windows 11 de tipo cliente:** Home, Pro, Enterprise, Education
  (algunas APIs solo estan presentes en determinadas ediciones).
- **Excluye expresamente Windows Server y Windows 10.** Se valida ProductType=1
  y build >= 22000 antes de permitir un escaneo.
- **Solo el equipo local:** no hay sondeo de redes, ejecucion remota ni cambios de
  configuracion.
- **Windows PowerShell 5.1 x64** como referencia del CI.
  **PowerShell 7.6.11 y 7.7.0 x64** se verificaron en Windows 11 Pro 26H2.
  DISM usa la capa local de compatibilidad con Windows PowerShell al consultar
  caracteristicas opcionales desde PowerShell 7.
  [Microsoft Learn](https://learn.microsoft.com/es-es/powershell/module/microsoft.powershell.core/about/about_windows_powershell_compatibility)
- Ejecucion exclusivamente como administrador elevado, incluido el analisis
  de capturas y los comandos publicos. Un fallo de fuente debe registrarse, no
  interpretarse como PASS ni como configuracion deshabilitada.
- La recoleccion usa `STANDARD` de forma predeterminada. `-Deep` agrega a
  `WindowsFirewall` los tipos de interfaz del `ActiveStore` local. Los otros
  collectors consultan las mismas fuentes en ambos modos.

## Por que separar Scan y Analyze

1. **Scan (`-s`)**: consulta Windows 11, recoge propiedades seguras de cada
   fuente y guarda un JSON por collector mas un `manifest.json` con hashes.
2. **Analyze (`-a <control|seccion> -n` o `-w`)**: lee y analiza el snapshot;
   **no vuelve a consultar Windows**.
3. **Correlate (`-r 1..4` o `-r` para todas)**: une configuraciones del MISMO
   snapshot, registra evidencia faltante y produce observaciones para revision.
4. **Report (`-Report`)**: crea un indice JSON, HTML o CSV de lo recolectado y analizado.

Un collector **no asigna PASS/FAIL**. Ese estado es exclusivo de reglas de
WinSec Baseline explicitas, verificadas y compatibles con la edicion/perfil.

## Seis dominios / 32 collectors

| Dominio | Collectors incluidos (IDs del catalogo) | Fuentes y ejemplos |
|---|---|---|
| **System Security** (8) | WindowsDefender, WindowsFirewall, BitLocker, SecureBoot, TPM, UAC, CredentialGuard, SmartScreen | Antivirus y politicas; firmas; firewall perfiles/reglas/filtros; cifrado; UEFI, TPM, LSA, VBS, SmartScreen |
| **Network Security** (6) | SMB, RDP, WinRM, TCPListeners, NetworkAdapters, DNSAndProxy | SMB cliente/servidor, NLA, WinRM, TCP/UDP, interfaces, IP, rutas, DNS, proxy flags |
| **Identity & Access** (6) | LocalUsers, LocalGroups, LocalAdministrators, GuestAccount, PasswordPolicy, PrivilegeRights | Usuarios, membresia, Guest por SID, politicas de contrasena/bloqueo, derechos locales |
| **Services & Hardening** (6) | Services, WindowsFeatures, StartupEntries, SystemHardening, PowerShellPolicy, InstalledSoftware | Servicios, caracteristicas Windows, inicio automatico, UAC/LSA, PowerShell, apps |
| **Logging & Auditing** (3) | AuditPolicy, PowerShellLogging, EventLogConfiguration | `auditpol`, Script Block/Module Logging, transcripcion, canales y retencion |
| **Patch Management** (3) | WindowsUpdate, InstalledHotfixes, PendingReboot | Politicas de WU, servicios, hotfixes visibles, reinicio pendiente |

**Total: 32 collectors con archivos individuales `.ps1` y ~99 familias de
items de evidencia** en `catalog/evidence-inventory.json`. El inventario recoge
**evidencias a recolectar**, no un total de reglas evaluativas ni una garantia
de cobertura completa. Las propiedades disponibles varian segun permisos y
edicion de Windows 11. Algunos collectors son deliberadamente parciales para
proteger secretos o evitar costes excesivos.

## Requisitos

Windows 11 cliente, una de las versiones de PowerShell verificadas, acceso a
cmdlets locales de Windows y permisos de administrador elevados obligatorios. No se
requiere acceso a Internet para escanear ni analizar JSON ya guardado.

## Instalacion

Descargar/clonar el repositorio y abrir una terminal **Windows PowerShell 5.1 x64**
o **PowerShell 7 x64** (versiones verificadas arriba) desde su directorio. No modificar ExecutionPolicy del
equipo como paso automatico. Utilizar las politicas de ejecucion aprobadas en la organizacion.

```powershell
Import-Module .\WinSecAnalyzer.psm1 -Force
.\run.ps1
```

Desde una consola interactiva sin elevar, WinSec solicita autorizacion mediante
UAC y relanza la aplicacion conservando los parametros y el directorio de trabajo.
Este relanzamiento se verifico en PowerShell 7.6.11 y 7.7.0 x64.
La politica efectiva del nuevo proceso debe permitir la carga de los scripts.
Si solo la sesion actual tiene permiso para ejecutarlos, inicia primero una
consola elevada con la politica aprobada para el entorno.
La invocacion original termina sin ejecutar collectors. Si ya esta elevado,
continua sin solicitar permisos otra vez. Si cancelas o falla la elevacion,
WinSec finaliza con un mensaje de error; no reintenta automaticamente.
El mismo requisito se aplica a `winsec` y a todos los comandos cortos importados.

El menu interactivo solicita **120 columnas × 35 filas**, sujeto a los limites
del host de consola. Para abrir WinSec en una ventana nueva de Windows Terminal
con ese tamano visible, ejecuta lo siguiente desde PowerShell x64 elevado en la
raiz del repositorio. Usa el mismo interprete y la ruta relativa a `run.ps1`.
Windows Terminal puede conservar el tamano visible de una ventana ya abierta cuando
WinSec ajusta la consola interna. [Opciones de Windows Terminal](https://learn.microsoft.com/en-us/windows/terminal/command-line-arguments)

```powershell
$powerShellExe = (Get-Process -Id $PID).Path
$terminalArguments = '-w new --size 120,35 new-tab -d "{0}" "{1}" -NoProfile -File .\run.ps1' -f $PWD.Path, $powerShellExe
Start-Process -FilePath wt.exe -ArgumentList $terminalArguments -WindowStyle Normal
```

Para tareas programadas o automatizacion, inicia PowerShell con un token ya
elevado y usa `-NonInteractive`. WinSec no solicita UAC en este modo, con el
host `-NonInteractive`, entrada/salida redirigida o un entorno CI detectado.
Los hosts sin consola interactiva tambien requieren elevacion previa.

```powershell
.\run.ps1 -s system -NonInteractive
```

Sin elevacion previa, `run.ps1` devuelve el codigo 740; una cancelacion UAC
devuelve 1223 y otros fallos devuelven un codigo distinto de cero.
Los comandos importados generan un error terminante y establecen `$LASTEXITCODE`.
El manifiesto conserva `elevated: true`, sin credenciales ni datos del token.

## Uso

### Menu y sesion interactiva

```powershell
.\run.ps1
```

Al iniciar el menu se valida Windows 11 y se registra el equipo local en
`device/inventory.json`: hostname, fabricante, modelo, CPU y RAM. Si una
fuente falla, se conserva lo disponible y se muestra su advertencia.
Una propiedad que falla al leerse se notifica como error de lectura; un `null`
devuelto correctamente por la fuente se conserva como tal.
El contexto del SO conserva tambien `displayVersion`, `ubr` e
`installationType`, tanto en el inventario como en el `manifest.json` de
cada captura. `ubr` es numerico; los datos opcionales ausentes quedan en
`null` con su advertencia. El contexto y el dispositivo se marcan `PARTIAL`
cuando sus consultas generan advertencias.
El selector muestra la version junto a cada dispositivo, por ejemplo
`Windows 11 24H2`. Si falta en el inventario, consulta el ultimo snapshot
guardado; si tampoco existe alli, muestra `Windows 11 (version unavailable)`.
Cada fila muestra el numero de capturas guardadas y avisa si el historial
esta incompleto, no se puede consultar o el equipo nunca se ha escaneado.
Para el equipo seleccionado, el selector muestra el ultimo intento y el
ultimo escaneo exitoso, con su estado y fecha y hora locales calculadas a partir del
UTC guardado en los manifiestos. Un intento fallido conserva a la vista el
ultimo exito registrado. El historial se actualiza al entrar al selector
y despues de agregar, renombrar o borrar un dispositivo.
No se guardan numeros de serie ni identificadores de CPU. El inventario tambien
descubre equipos con capturas anteriores, sin crear un scan vacio.
Si varias instancias actualizan el inventario, cada registro, cambio de nombre
o eliminacion conserva las actualizaciones ya guardadas de los otros dispositivos.
Mientras una instancia escanea, analiza, correlaciona o genera reportes de un
dispositivo, otra no puede borrarlo ni iniciar esas operaciones para el mismo
equipo en el mismo OutputRoot. Se muestra un aviso para reintentar al terminar;
los otros dispositivos pueden seguir operando. Si la captura fue eliminada,
un analisis o reporte pendiente no vuelve a crear su directorio.

Usa las flechas para seleccionar un equipo y **Enter** para abrirlo.
Tambien puedes escribir su numero y pulsar **Enter una sola vez** para abrirlo
directamente. Se admiten numeros de varias cifras; un numero fuera del listado
mantiene el inventario abierto.
**F2** cambia su nombre visible, inicialmente el hostname; conserva el hostname
de Windows y las rutas de las capturas. **Supr** elimina el dispositivo del
inventario y todos sus datos, incluidas capturas, correlaciones y exportaciones de todas las
ediciones/builds presentes en ese OutputRoot. Para confirmar debes escribir el
hostname exacto; Esc cancela. Tras eliminar el equipo local, `+` permite
registrarlo de nuevo. Al iniciar de nuevo el programa, la deteccion local
tambien puede registrarlo otra vez, con cero capturas anteriores.

Al abrir un equipo, incluido el local, se carga su captura mas reciente.
Los controles conservan tambien el ultimo estado registrado en capturas
anteriores: aparecen como `Scanned (saved)` en lugar de `Not yet`.
Esto se mantiene al cerrar/reabrir el programa o escanear otra seccion.
Solo se permite escanear el equipo local. Cambiar de equipo cierra la sesion
anterior. Esc desde el listado principal vuelve al inventario.

El listado principal contiene solamente:

1. System Security
2. Network Security
3. Identity & Access
4. Services & Hardening
5. Logging & Auditing
6. Patch Management

La correlacion queda aparte, como **PLUS [+]**: pulsa `+` para abrirla.
Pulsa **F1** para la ayuda del contexto. No hay opciones principales 7, 8, 9 ni 0.

- **Q / q** cierra la sesion desde las vistas de navegacion, limpia la consola y muestra
  `Exiting Winsec-Analyzer.`, sin confirmacion.
  Si otra instancia ocupa el dispositivo, sale de la interfaz sin modificar
  la captura que esa instancia esta utilizando.
- **Esc** cancela la entrada sin ejecutarla o vuelve al nivel anterior.
- Los numeros de secciones/controles y sus atajos funcionan sin Enter; los
  comandos y numeros de dispositivos escritos usan Enter.
- El prompt es `>`, con una sugerencia variable debajo. Tras una linea en
  blanco aparece un unico pie: `[Esc] Back/Cancel | [F1] Help | [Q] Exit`.
  PLUS muestra solamente la correlacion.
- **Tab** autocompleta `winsec`, opciones, secciones, controles y numeros
  de correlacion. Con varias coincidencias amplia el prefijo comun y muestra
  alternativas debajo de la entrada. Sigue escribiendo para filtrarlas o pulsa
  Tab para recorrerlas; **Shift+Tab** retrocede. Enter ejecuta el comando.
  Por ejemplo: `w<Tab>-a<Tab>windowsD<Tab>` completa
  `winsec -a windowsDefender `; despues puedes elegir `-n` o `-w`.
  Las listas largas muestran ocho alternativas por pagina; Tab recorre todas.
  El autocompletado del menu no consulta Windows ni ejecuta el texto escrito.
  Los campos de nombre de dispositivo y confirmacion de borrado no lo activan.
- Cada seccion muestra sus controles y el ultimo estado guardado del equipo:
  **Scanned** en verde para `COMPLETED`, **Scanned (partial)** en amarillo,
  **Scan error** en rojo, y **Not yet** si no existe ningun intento guardado.
  Los registros de sesiones anteriores llevan **(saved)** y conservan su color.
  Estos estados no significan cumplimiento.
- Dentro de un control solo aparece **[A] Analyze**, seguido de
  **[N] NIST CSF 2.0** o **[W] WinSec Baseline**, siempre por separado.
- Los nombres de controles se muestran en camelCase, por ejemplo
  `windowsDefender`, `bitLocker`, `tpm` y `uac`.
- En el menu principal, los ejemplos son de secciones. En el listado de
  controles recorren los controles de esa seccion; dentro de un control
  usan solo ese control. La ayuda no repite parrafos de navegacion ni de sesion.
- Los escaneos se escriben como comandos; el menu del control no ofrece Scan.
- Al escanear desde el menu se limpia la consola y se conserva el logo/banner
  mientras se muestra el progreso. Al terminar se limpia de nuevo y se abre
  el listado de controles de esa seccion sin pedir Enter. Un scan global
  vuelve al listado principal.
- Los escaneos vuelven automaticamente, tambien al reutilizar collectors
  de la misma sesion; nunca muestran `Press Enter to return`.
  Al crear un snapshot, la confirmacion temporal muestra
  `Snapshot created: ../<Host>\<UTC_runId>\manifest.json`.
- La franja entre el listado (debajo de PLUS en la vista principal) y el
  prompt muestra las advertencias y los mensajes recientes una sola vez,
  con una linea vacia arriba y abajo. La franja reserva espacio incluso vacia,
  igual en secciones y controles. Si un mensaje necesita mas lineas, conserva
  esa altura durante la sesion para que el prompt no suba al borrarlo.
  Los mensajes desaparecen al empezar a escribir,
  usar Tab/Backspace, pulsar Enter o navegar; la primera tecla se conserva
  como parte del nuevo comando. Un comando invalido vuelve directamente
  al prompt, sin pedir `Press Enter to return`.
  Las notificaciones de archivos o dispositivos solo se generan al crearlos
  o eliminarlos. Abrir una captura
  guardada, reutilizar collectors o actualizar archivos existentes deja la
  franja vacia; no se muestra permanentemente la ruta del snapshot.
  Los errores regresan a esa misma franja, sin repetirse en la cabecera.
  La CLI conserva su salida y usa la ruta abreviada, sin limpiar pantalla.

El primer escaneo crea
`device/Windows11_<Edition>_<Build>/<Host>/<UTC>_<runId>/`.
Las demas secciones agregan evidencia al **mismo runId y manifest**.
Cada collector conserva su JSON individual. Repetir un collector en el mismo
modo verifica su SHA-256 y reutiliza ese archivo, incluidos los intentos
parciales o fallidos que quedaron guardados. Si un collector seleccionado tiene
otro modo o su modo individual no se puede confirmar, el comando requiere
otra sesion o un escaneo independiente. Un collector nuevo puede agregarse en
otro modo. El manifiesto registra `MIXED` cuando hay evidencia guardada de
ambos modos en la captura.

Para una captura independiente con `-Deep`, ejecuta
`./run.ps1 -s windowsFirewall -Deep -NonInteractive`. El bloque adicional
conserva `InstanceID` e `InterfaceType` de hasta 2048 filas. El plazo de cinco
segundos se comprueba durante la enumeracion. Los avisos distinguen el
truncamiento, la fuente no disponible y los errores de consulta.
[Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallinterfacetypefilter?view=windowsserver2025-ps)

Las advertencias de contexto marcan la captura `PARTIAL`; las advertencias
de un collector marcan su evidencia `PARTIAL`, conservando los estados
`ERROR` y `NOT_APPLICABLE` cuando corresponda. Si cambia un dato conocido
de version, revision o tipo de instalacion, se requiere otra captura para
evitar mezclar contextos de Windows distintos.

Al cerrar un run disponible se registra `sessionState=CLOSED` y `finishedAtUtc`.
Si el equipo esta ocupado, Q cierra solo la interfaz local y el manifiesto
conserva su ultimo estado guardado; no se marca como cerrado sin guardarlo.
Una apertura nueva del menu, cambiar de dispositivo o confirmar un reescaneo
permite crear otra captura. Nunca se agrega evidencia a una captura historica;
`collectedAtUtc` distingue el momento de cada control. Si el manifest fue
eliminado, incluso durante el cierre, no se vuelve a crear ni se recrea su directorio.

### Comandos del prompt y del entrypoint

Dentro del menu escribe `winsec`. Desde PowerShell, importa el modulo o usa
`.\run.ps1` con los mismos parametros. Abre el [manual de comandos](help/MANUAL.md)
con `winsec man` o `.\run.ps1 man`. Usa `winsec man -Language en` para leer
el [manual en ingles](help/MANUAL.en.md).

```powershell
winsec -s                     # Todas las secciones
winsec -s system
winsec -s network
winsec -s identity
winsec -s servicesHardening
winsec -s login               # Logging & Auditing; logging sigue disponible
winsec -s patch
winsec -s windowsDefender     # Un solo control

winsec -a windowsDefender -n   # NIST para este control
winsec -a uac -w               # WinSec Baseline para UAC
winsec -a network -n          # Una seccion
winsec -a network -w

winsec -r 1                   # Network + Services
winsec -r 2                   # Identity + Logging
winsec -r 3                   # Network + Identity
winsec -r 4                   # System + Logging
winsec -r                     # Las cuatro correlaciones
```

`-s` equivale a `-Scan`. Escribe el nombre de la seccion sin guion.
`winsec -s system` equivale a `winsec -Scan -Domain system`.
`-a` recibe un control o seccion. Elige `-n` para NIST CSF 2.0 o `-w` para
WinSec Baseline. `-r` admite un numero del 1 al 4. Sin numero ejecuta las
cuatro correlaciones.

```powershell
.\run.ps1 -s system -OutputRoot 'D:\WinSec-Private-Evidence'
.\run.ps1 -a windowsDefender -n -Snapshot 'D:\WinSec-Private-Evidence\captura\manifest.json'
.\run.ps1 -List
.\run.ps1 -Report
.\run.ps1 -Report -ReportFormat All -Snapshot 'D:\WinSec-Private-Evidence\captura\manifest.json'
.\run.ps1 -Help
.\run.ps1 network -Help
```

`-ReportFormat` admite `Json` (predeterminado), `Html`, `Csv` o `All`.
Los reportes se crean dentro de la captura elegida y no ejecutan nuevos escaneos.
En Windows Terminal, usa **Ctrl + clic** en la URL que muestra WinSec para
abrir el archivo generado.
Las rutas relativas de `-Snapshot` y `-OutputRoot` usan el directorio actual de PowerShell.
HTML incluye un resumen de integridad y el indice tecnico; CSV contiene sus filas.
`VERIFIED` indica que el archivo coincide con el SHA-256 registrado;
`MISMATCH`, `MISSING` y `UNVERIFIED` indican diferencia, ausencia o falta de hash valido.
Los resultados derivados llevan `HASHED_DERIVED_OUTPUT`: se registra su hash actual.
Estos estados no acreditan cumplimiento ni autentican al proveedor.
En CSV, los textos que podrian interpretarse como formulas llevan un apostrofo inicial.

Pulsa **F1** para consultar la ayuda de la pantalla actual. El campo empieza
con `winsec`. Usa **Tab** o **Shift+Tab** para completar con la ayuda a la
vista. **Esc** o **F1** cierran la ayuda. **Enter** ejecuta el comando si ya
abriste un equipo y no tienes una confirmacion pendiente.

Desde un resultado, escribe otro comando, completalo con **Tab** o **Shift+Tab**
y ejecutalo con **Enter**. **F1** abre la ayuda debajo del resultado.

En PowerShell puedes consultar la ayuda general con `winsec -Help`, la de una
seccion con `winsec identity -Help` o la de un control con
`winsec -Help -Collector passwordPolicy`. Los controles y sus descripciones se
obtienen del catalogo. Consulta tambien la [ayuda general](help/README.md).

Dentro del menu, `winsec man` abre un indice. Pulsa el numero de un tema
para leerlo y **Esc** para volver al indice. Pulsa **E** para cambiar a ingles
o **S** para volver a espanol.

Analizar sin `-Snapshot` selecciona la captura mas reciente del control/seccion
solicitado, segun su UTC de recoleccion. Las capturas anteriores quedan como
historial; no se sustituyen los ultimos datos por otros mas antiguos para
ocultar archivos faltantes. Cada analisis usa una sola captura y guarda alli
su exportacion. `-Snapshot` permite elegir expresamente una captura historica.

Si abres el menu con `-Snapshot`, selecciona en el inventario el equipo de esa
captura. El menu la usa por defecto al analizar hasta que abras otro equipo o
inicies una captura nueva. Un `-Snapshot` en el comando de analisis tiene
preferencia para ese comando.

Si faltan la captura o sus JSON registrados, el menu pregunta si deseas
reescanear. **Y/S** confirma; **N**, Enter o Esc cancela el analisis.
Confirmar inicia un run nuevo, aun cuando haya otras capturas; conserva el
historial y escanea solo el control o la seccion solicitada. Despues ejecuta
el analisis sobre los nuevos JSON. El reescaneo es una accion separada;
analizar JSON no consulta Windows. La CLI fuera del menu no abre esta pregunta
ni reescanea automaticamente.

Las correlaciones usan la captura actual, sin mezclar sesiones.

La ayuda general lista los nombres de las secciones. La ayuda de cada seccion
enumera sus controles. El manual incluye los comandos completos y sus opciones.

Los escaneos normales comparten **un run activo** hasta cerrar o cambiar de
dispositivo. Un reescaneo confirmado inicia otro run dentro del mismo menu.
Cada escaneo ejecutado fuera del menu crea una captura independiente.
El prompt acepta opciones literales de `winsec`; no ejecuta expresiones
PowerShell, pipelines, redirecciones ni otros comandos.

### Comandos cortos del modulo

Disponibles desde PowerShell despues de importar el modulo:

```powershell
Import-Module .\WinSecAnalyzer.psm1 -Force
win-defender -s
win-defender -a -n
win-defender -a -w
win-firewall -s
win-bitlocker -s
win-update -s
win-network -s
win-network -a -n
win-identity -s
win-logging -s
win-services -s
```

En los comandos cortos, `-a` es un switch porque el objetivo ya esta definido.

## NIST CSF 2.0 y WinSec Baseline

Las opciones se presentan en orden alfabetico y se ejecutan por separado:

- **NIST CSF 2.0 (`-n`):** relaciona evidencia local guardada con categorias
  del marco. En cada categoria, `limitation` documenta el alcance de la
  relacion y las subcategorias pertinentes. `evidence` muestra los collectors
  del objetivo solicitado y sus estados en el snapshot elegido.
  `EVIDENCE_AVAILABLE` indica que la evidencia de esos collectors en la captura
  se verifico y esta registrada como `COMPLETED`. El resultado conserva
  `score: null`.
- **WinSec Baseline (`-w`):** la seleccion inicial para Windows 11 Pro cliente
  comprueba el valor de configuracion de UAC (`EnableLUA`) y si SMBv1 esta
  deshabilitado en el componente servidor local. El [paquete de reglas](config/baselines/WinSec/windows11-pro.json)
  registra las fuentes tecnicas y las condiciones. Una observacion ausente,
  parcial, invalida o con un valor inesperado da `NOT_ASSESSED`. Si ninguna
  regla aplica al objetivo y al equipo del snapshot, devuelve `NOT_CONFIGURED`.
  Las reglas fueron probadas con capturas sinteticas y el resultado conserva
  `score: null`.

El mapeo de `config/mappings/nist-csf-2.0.json` toma como referencia el apendice A
de la publicacion final. [NIST CSWP 29](https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final)

## Correlaciones entre dominios

| ID / comando | Dominios | Hechos relacionados |
|---|---|---|
| 1 | Network Security + Services & Hardening | WinRM, servicios, puertos, SMB, hardening |
| 2 | Identity & Access + Logging & Auditing | Administradores y disponibilidad de audit policy / logging |
| 3 | Network Security + Identity & Access | RDP/NLA, miembros y reglas de firewall |
| 4 | System Security + Logging & Auditing | Defender, firewall y registros habilitados |
| `winsec -r` | Todas | Ejecuta los cuatro conjuntos anteriores |

Las correlaciones unen datos del **mismo snapshot**. Sus controles pueden
haberse recolectado en distintos lotes del mismo run. Si falta evidencia,
aparece `INSUFFICIENT_EVIDENCE`.
La presencia de un puerto local no demuestra exposicion desde Internet.
La ayuda de las opciones 1-4 muestra el numero y los dominios relacionados,
por ejemplo `Correlacion 3: Network Security + Identity & Access`.
La opcion **5 — All Available Correlations** ejecuta las correlaciones
**1, 2, 3 y 4** sobre el mismo snapshot; no es una quinta regla independiente.
Su comando equivalente es `winsec -r` sin numero.

## Estructura de proyecto

```text
WinSec-Analyzer/
├── run.ps1                         # CLI / menu
├── WinSecAnalyzer.psm1              # Modulo PowerShell
├── catalog/
│   ├── collectors.json             # Registry de 32 collectors
│   └── evidence-inventory.json     # Familias de evidencia a recolectar
├── src/
│   ├── core/                        # Validacion, almacenamiento, CLI, analisis
│   ├── collectors/                  # Seis dominios, 32 collectors .ps1
│   └── ui/                          # Banner/menu/estado
├── config/
│   ├── baselines/WinSec/             # Reglas propias y ejemplo inactivo
│   ├── baselines/local/           # Reglas locales propias ignoradas por Git
│   ├── mappings/                   # NIST CSF 2.0
│   └── correlation-rules/          # Cuatro correlaciones
└── device/                          # Snapshots LOCALES ignorados por Git
    └── inventory.json               # Equipos, nombres visibles y hardware permitido
```

### Estructura de una ejecucion

```text
device/
└── Windows11_Pro_26100/
    └── DESKTOP-001/
        └── 20261107T165500Z_<runId>/
            ├── manifest.json
            ├── SystemSecurity/WindowsDefender.json
            ├── SystemSecurity/WindowsFirewall.json
            ├── NetworkSecurity/SMB.json
            ├── IdentityAccess/LocalUsers.json
            ├── ServicesHardening/Services.json
            ├── LoggingAuditing/AuditPolicy.json
            ├── PatchManagement/WindowsUpdate.json
            ├── correlations/
            │   ├── networkSecurity+servicesHardening.json
            │   ├── identityAccess+loggingAuditing.json
            │   ├── networkSecurity+identityAccess.json
            │   └── systemSecurity+loggingAuditing.json
            └── export/
                ├── nistcsf/
                │   ├── windowsDefender.json
                │   └── networkSecurity.json
                └── winsecbaseline/
                    ├── windowsDefender.json
                    └── networkSecurity.json
```

La ubicacion, ejemplos y nombres son ilustrativos. Nunca subir JSON reales
ni el directorio `device/` a repositorios publicos.

Cada correlacion se guarda en `correlations/<seccion>+<seccion>.json` dentro
del mismo run. La opcion 5 genera los cuatro archivos, sin otra copia conjunta.
Los frameworks se guardan en `export/nistcsf/<control|seccion>.json` o
`export/winsecbaseline/<control|seccion>.json`. Los nombres usan camelCase y la seccion
canonica: `winsec -a network -n` genera `export/nistcsf/networkSecurity.json`.
Repetir un analisis actualiza su archivo derivado; conserva los JSON fuente y
su manifest. No se crea la carpeta `analysis/`. El reporte incluye las nuevas
rutas y sus hashes.

La lectura admite los formatos de evidencia 1 y 2. La lectura del formato 3
se limita a `WindowsFirewall`. Los snapshots historicos conservan sus archivos
originales al leerlos. Una evidencia canonica necesita su paquete tecnico exacto,
verificado por SHA-256,
para interpretarse offline; si falta o es incompatible, el analisis informa
el error sin consultar Windows para completar datos. Los escaneos actuales
siguen guardando el formato existente.

## Licencia y responsabilidad

El codigo de WinSec-Analyzer se distribuye bajo **Apache License 2.0
(Apache-2.0)**. El texto completo y sus condiciones estan en [LICENSE](LICENSE).

**Copyright 2026 Norman López P. (mrRoot / MrFixRoot)**, autor y creador original.
[NOTICE](NOTICE) identifica la autoria, el proyecto y su repositorio oficial,
y recoge los avisos de atribucion aplicables. Es informativo y no modifica
los terminos de la licencia.

Al redistribuir el proyecto o una obra derivada, deben cumplirse las condiciones
de la seccion 4 de LICENSE: proporcionar la licencia, identificar los archivos
modificados y conservar los avisos de copyright y atribucion aplicables,
incluidos los de NOTICE. Las aportaciones de terceros conservan los derechos
que les correspondan.

El software se proporciona **tal cual, sin garantias**, con las exclusiones y
limitaciones de responsabilidad establecidas en LICENSE. El usuario debe evaluar
su idoneidad y revisar los resultados; una captura no garantiza la seguridad
del equipo ni acredita cumplimiento oficial.

Los collectors y los criterios de WinSec Baseline se desarrollan dentro del
proyecto. Las referencias tecnicas y los
materiales de terceros conservan sus propios terminos. El uso de NIST CSF 2.0
sirve para relacionar evidencia y no implica aval, puntuacion ni certificacion
oficial.
