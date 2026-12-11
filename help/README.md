# Ayuda de secciones

Ejecucion obligatoria como administrador elevado. En consola interactiva,
WinSec solicita UAC si hace falta; cancelar finaliza sin ejecutar collectors.
Automatizacion: proceso ya elevado y -NonInteractive; no se solicita UAC.

Escanear todas las secciones:
    winsec -s

Escanear secciones individuales (elige una):
    winsec -s [system|network|identity|servicesHardening|login|patch]

Si otra instancia esta escaneando, analizando, correlacionando o generando
reportes del mismo equipo en el mismo OutputRoot, espera a que termine para
iniciar otra de esas operaciones o eliminarlo con Supr.
El cierre, los analisis y los reportes no vuelven a crear capturas eliminadas.

Analizar una seccion o un control:
    winsec -a [section|control] -n|w
    Elige un nombre y una opcion; no escribas los corchetes ni |.
    Usa la captura guardada y su paquete compatible, sin realizar otro escaneo.

Marcos de referencia:
    -n [n]ist csf 2.0
    -w [w]insec baseline

Secciones disponibles:
    system (System Security)
    network (Network Security)
    identity (Identity & Access)
    servicesHardening (Services & Hardening)
    login (Logging & Auditing)
    patch (Patch Management)

Correlacion PLUS [+]:
    -r co[r]relation

Correlacion 1: Network Security + Services & Hardening
    winsec -r 1
Correlacion 2: Identity & Access + Logging & Auditing
    winsec -r 2
Correlacion 3: Network Security + Identity & Access
    winsec -r 3
Correlacion 4: System Security + Logging & Auditing
    winsec -r 4
Correlacion 5: Ejecuta las correlaciones 1, 2, 3 y 4
    winsec -r

Reportar una captura guardada:
    winsec -Report -ReportFormat [Json|Html|Csv|All]
    Elige un formato; Json es el predeterminado. All crea los tres archivos.
    Html resume los estados y muestra el indice tecnico; Csv permite filtrar sus filas.
    Los reportes se guardan en la captura, sin ejecutar otro escaneo.
    -Snapshot elige la captura; las rutas relativas usan el directorio actual de PowerShell.
