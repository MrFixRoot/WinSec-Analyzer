![WinSec-Analyzer, Windows Security Auditor por mrRoot](assets/winsec-banner.png)

# WinSec-Analyzer

Auditor de configuración de seguridad para **Windows 11 cliente**. Captura evidencia del equipo local y genera análisis e informes **en modo READ-ONLY respecto a la configuración de Windows**.

[![Última versión](https://img.shields.io/github/v/release/MrFixRoot/WinSec-Analyzer)](https://github.com/MrFixRoot/WinSec-Analyzer/releases/latest)
![Windows 11 cliente](https://img.shields.io/badge/Windows-11%20cliente-0078D4)
![PowerShell x64](https://img.shields.io/badge/PowerShell-5.1%20%7C%207.6%20%2F%207.7-2563EB)
[![CI en Windows](https://github.com/MrFixRoot/WinSec-Analyzer/actions/workflows/structure.yml/badge.svg?branch=main)](https://github.com/MrFixRoot/WinSec-Analyzer/actions/workflows/structure.yml)
[![Apache 2.0](https://img.shields.io/badge/licencia-Apache%202.0-334155)](LICENSE)

[Descargar la última versión](https://github.com/MrFixRoot/WinSec-Analyzer/releases/latest) · [Manual en español](help/manual.es.md) · [English manual](help/manual.en.md)

## Requisitos

- Windows 11 cliente x64 y una sesión de PowerShell elevada como administrador.
- Windows PowerShell 5.1 x64 o PowerShell 7 x64. Se verificaron PowerShell 7.6.11 y 7.7.1 en Windows 11 Pro.
- Una política de ejecución aprobada que permita cargar los scripts locales. La captura y el análisis de evidencia guardada funcionan sin conexión.
- La disponibilidad de algunos controles depende de la edición, los componentes instalados y los permisos del proveedor.

## Primeros pasos

Descarga el **Source code (zip)** de la versión, extráelo y abre PowerShell como administrador en la raíz del proyecto.

```powershell
.\run.ps1
```

El menú solicita un tamaño de **120 × 35**. Usa **F1** para abrir la ayuda, **Tab** para autocompletar, **Esc** para volver y **Q** para salir.

![Menú de WinSec-Analyzer con un equipo de demostración y seis secciones](assets/winsec-preview.png)

*Vista del menú con un dispositivo de ejemplo.*

Para trabajar directamente con comandos, importa el módulo desde la misma carpeta.

```powershell
Import-Module .\WinSecAnalyzer.psm1 -Force

winsec -s system
winsec -a system -n
winsec -a uac -w
winsec -Report -ReportFormat Html
```

La secuencia captura **System Security**, genera su análisis NIST y evalúa UAC con WinSec Baseline. El último comando muestra un enlace al informe HTML. En Windows Terminal, ábrelo con **Ctrl + clic**.

## Comandos

| Comando | Resultado |
| --- | --- |
| `winsec -s` | Inicia una captura de los 32 controles. |
| `winsec -s network -Collector smb` | Captura un control dentro de una sección. |
| `winsec -s windowsFirewall -Deep` | Incluye los tipos de interfaz que expone el almacén activo de Windows Firewall. |
| `winsec -a <control o sección> -n` | Exporta a Markdown los hallazgos técnicos y sus referencias a NIST CSF 2.0. |
| `winsec -a <control o sección> -w` | Exporta a Markdown las desviaciones, el riesgo y las referencias de WinSec Baseline. |
| `winsec -r 1` | Correlaciona evidencia de la misma captura. Usa un número del 1 al 4 u omítelo para ejecutar las cuatro correlaciones. |
| `winsec -Report -ReportFormat All` | Guarda un índice de evidencia y análisis en JSON, HTML y CSV. |
| `winsec -List` | Lista los manifiestos guardados. |
| `winsec man` | Abre el manual en español. Usa `winsec man -Language en` para inglés. |

Usa `-Snapshot` con la carpeta o el manifiesto de una captura específica. Usa `-OutputRoot` para elegir dónde se guardan y buscan las capturas. Para automatizar una operación, inicia PowerShell con elevación previa y agrega `-NonInteractive`.

## Cobertura

| Sección | Selector | Evidencia guardada |
| --- | --- | --- |
| System Security | `system` | Defender, firewall, BitLocker, Secure Boot, TPM, UAC, Credential Guard y SmartScreen. |
| Network Security | `network` | SMB, RDP, WinRM, endpoints TCP y UDP, adaptadores, DNS y proxy. |
| Identity & Access | `identity` | Usuarios, grupos, administradores, cuenta de invitado, política de contraseñas y derechos locales. |
| Services & Hardening | `services` | Servicios, características de Windows, inicio automático, endurecimiento local, PowerShell y software. |
| Logging & Auditing | `logging` | Política de auditoría, registro de PowerShell y canales de eventos. |
| Patch Management | `patch` | Windows Update, hotfixes visibles e indicadores de reinicio pendiente. |

- **NIST CSF 2.0** relaciona evidencia y desviaciones técnicas con resultados del marco. El logro de esos resultados se evalúa a nivel organizacional. [NIST CSWP 29](https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final)
- **WinSec Baseline 0.2.0** incluye 17 criterios automáticos para Windows 11 Pro cliente. Los demás controles muestran la evidencia disponible y la revisión contextual pertinente. La severidad se asigna por desviación comprobada. [Paquete de reglas](config/baselines/WinSec/windows11-pro.json)

## Archivos generados y privacidad

Las capturas se guardan en `device/` por defecto. Cada captura contiene un `manifest.json` con el estado y los hashes SHA-256 de la evidencia, más un JSON por control guardado.

| Salida | Ubicación dentro de la captura |
| --- | --- |
| Análisis NIST | `export/nistcsf/<control-o-sección>.md` |
| Análisis WinSec | `export/winsecbaseline/<control-o-sección>.md` |
| Correlaciones | `correlations/` |
| Informes | `report-*.report.json`, `report-*.report.html`, `report-*.report.csv` |

Los análisis conservan también un JSON técnico para integraciones. Analyze, Correlate y Report leen la evidencia de la captura elegida. Una evidencia incompleta o no verificable queda identificada en el resultado. Las capturas históricas en formato canónico requieren su paquete técnico exacto para verificar la evidencia.

Las capturas pueden incluir nombres de equipo, configuraciones locales y datos de inventario. Conserva `device/` y cualquier carpeta de salida personalizada en almacenamiento privado. Al compartir un hallazgo, elimina los identificadores y los datos internos.

## Licencia y responsabilidad

**Copyright 2026 Norman López P. (mrRoot / MrFixRoot).** WinSec-Analyzer se publica bajo **Apache License 2.0**. Al redistribuir el proyecto, entrega la licencia, identifica los archivos modificados y conserva los avisos de atribución aplicables conforme a la sección 4. [LICENSE](LICENSE) · [NOTICE](NOTICE)

El software se proporciona **tal cual, sin garantías**, con los límites de responsabilidad de las secciones 7 y 8 de la licencia. Usa la herramienta en equipos que tengas autorización para auditar y verifica los hallazgos antes de tomar decisiones. Los resultados describen la evidencia local disponible y su alcance técnico.

[Repositorio oficial](https://github.com/MrFixRoot/WinSec-Analyzer) · [Perfil de mrRoot](https://www.linkedin.com/in/normanlp/)
