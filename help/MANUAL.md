# Manual de WinSec Analyzer

Para Windows 11 cliente. Inicia PowerShell x64 como administrador.
Importa `WinSecAnalyzer.psm1` o ejecuta `./run.ps1` desde PowerShell.

## Primeros pasos

1. Selecciona el equipo local y toma una captura.

       winsec -s system

2. Consulta la evidencia guardada con NIST CSF 2.0.

       winsec -a system -n

3. Genera un informe HTML y abre su enlace.

       winsec -Report -ReportFormat Html

Teclas del menú

    F1                        → Abre la ayuda de la pantalla actual.
    Tab                       → Completa el comando.
    Shift+Tab                 → Retrocede entre sugerencias.
    Esc                       → Vuelve a la pantalla anterior.
    Q                         → Sale.

## Capturar evidencia

    winsec -s                                 # Captura todas las secciones.
    winsec -s identity                        # Captura solo Identity & Access.
    winsec -s windowsDefender                 # Captura solo Windows Defender.
    winsec -s system -Collector tpm           # Captura el control TPM.

Escribe `system` sin guion. `winsec -s system` equivale a `winsec -Scan -Domain system`.

Opciones de captura

    -s                        → -Scan
    -Domain <sección>         → Selecciona la sección por nombre.
    -Collector <control>      → Limita la captura a un control, como tpm o windowsFirewall.
    -Deep                     → Solicita lecturas adicionales si están disponibles, por ejemplo en Windows Firewall.

Secciones disponibles

    system                    → System Security.
    network                   → Network Security.
    identity                  → Identity & Access.
    servicesHardening         → Services & Hardening.
    login                     → Logging & Auditing.
    logging                   → Alias de login.
    patch                     → Patch Management.
    all                       → Todas las secciones.

Abre la ayuda de una sección para ver sus controles.

## Analizar y correlacionar

    winsec -a network -n                      # Consulta la evidencia de red para NIST.
    winsec -a uac -w                          # Evalúa las reglas de WinSec Baseline para UAC.
    winsec -r 1                               # Correlaciona los datos de red y servicios.

Opciones de análisis y correlación

    -a <sección o control>    → -Analyze. Selecciona la evidencia guardada que se va a analizar.
    -n                        → -Nist. Guarda un Markdown con hallazgos y referencias de NIST CSF 2.0.
    -w                        → -WinSecBaseline. Guarda un Markdown con desviaciones, riesgos y referencias técnicas.
    -r                        → -Correlate. Cruza datos de una misma captura.

Usa un solo marco por análisis. Con `-r` o `-Correlation`, el número elige el par.

    1   Network Security + Services & Hardening
    2   Identity & Access + Logging & Auditing
    3   Network Security + Identity & Access
    4   System Security + Logging & Auditing

`winsec -r` y `winsec -Correlation 5` ejecutan las cuatro correlaciones.

## Encontrar capturas y abrir informes

    winsec -List                              # Lista los manifiestos guardados.
    winsec -Report                            # Guarda un informe JSON.
    winsec -Report -ReportFormat Html         # Guarda un informe HTML.
    winsec -Report -ReportFormat All          # Guarda los tres formatos.

Opciones de informes

    -List                     → Muestra los manifiestos guardados o avisa si la lista está vacía.
    -Report                   → Guarda un informe dentro de la captura elegida.
    -ReportFormat Json        → Genera JSON. Es el formato predeterminado.
    -ReportFormat Html        → Genera HTML para leerlo en el navegador.
    -ReportFormat Csv         → Genera CSV para abrirlo en una hoja de cálculo.
    -ReportFormat All         → Genera el informe en los tres formatos.

En Windows Terminal, abre la URL del informe con Ctrl + clic.

## Elegir una captura y una carpeta de datos

    winsec -Report -Snapshot "C:/WinSec/captura/manifest.json"
    winsec -List -OutputRoot "C:/WinSec"

Opciones de almacenamiento

    -Snapshot <ruta>          → Elige una carpeta de captura o su manifest.json.
    -OutputRoot <ruta>        → Indica dónde se guardan y buscan las capturas.

Usa `-Snapshot` para analizar, correlacionar o generar un informe.

Si abres el menú con `-Snapshot`, selecciona el equipo de esa captura.
Para cambiar `-OutputRoot` desde el menú, abre otra sesión. Las rutas
relativas parten del directorio actual de PowerShell.

## Ayuda y opciones de PowerShell

    winsec                                    # Abre el inventario.
    winsec man                                # Abre el manual en español.
    winsec man -Language en                   # Abre el manual en inglés.
    winsec -Help                              # Muestra la referencia rápida.
    winsec network -Help                      # Muestra la ayuda de Network Security.
    winsec -Help -Collector passwordPolicy    # Muestra la ayuda de un control.

Opciones de ejecución

    -Language es              → Abre el manual en español. Es el idioma predeterminado.
    -Language en              → Abre el manual en inglés.
    -h                        → -Help. Consulta la referencia desde PowerShell. En el menú, usa F1.
    -NoBanner                 → Omite el banner al ejecutar un comando.
    -NonInteractive           → Ejecuta la operación desde PowerShell ya elevado sin solicitar UAC.

## Comandos cortos de PowerShell

    win-defender              → Windows Defender.
    win-firewall              → Windows Firewall.
    win-bitlocker             → BitLocker.
    win-update                → Windows Update.
    win-network               → Network Security.
    win-identity              → Identity & Access.
    win-logging               → Logging & Auditing.
    win-services              → Services & Hardening.

    win-defender -s                           # Captura Windows Defender.
    win-defender -a -n                        # Consulta su evidencia para NIST.

Cada comando fija su objetivo y admite las siguientes opciones.

    -Scan (-s)                → Captura el objetivo del comando corto.
    -Analyze (-a)             → Analiza la evidencia guardada de ese objetivo.
    -Nist (-n)                → Exporta el análisis Markdown con referencias de NIST CSF 2.0.
    -WinSecBaseline (-w)      → Exporta el análisis Markdown con riesgos y referencias técnicas.
    -Deep                     → Solicita lecturas adicionales si están disponibles.
    -Snapshot                 → Selecciona una captura guardada.
    -OutputRoot               → Indica la carpeta de datos.
    -Help (-h)                → Muestra la ayuda del objetivo.
    -NonInteractive           → Ejecuta desde PowerShell ya elevado sin solicitar UAC.
