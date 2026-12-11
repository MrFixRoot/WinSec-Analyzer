# Offline prototype only. Not loaded by WinSec, not an evidence 3 reader/writer.
# Depends on the pure EvidenceContract/NativeRepresentation helpers, never providers.
function Get-WinSecRegistryPilotDefinitions {
    $path = Join-Path $PSScriptRoot 'registry-pilot-definitions.json'
    $model = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($model.kind -cne 'WINSEC_REGISTRY_PILOT_DEFINITIONS_1' -or $model.canonicalWriterEnabled -ne $false) { throw 'REGISTRY_PILOT_DEFINITIONS_INVALID' }
    return @{ model = $model; sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
}

function Get-WinSecRegistryPilotMember {
    param($Record, [string]$Name)
    # Explicit getters distinguish a failed getter from provider-null.
    if ($Record -is [Collections.IDictionary]) {
        foreach ($key in $Record.Keys) {
            if ([string]::Equals([string]$key,$Name,[StringComparison]::Ordinal)) {
                return @{ present = $true; failed = $false; value = $Record[$key] }
            }
        }
    } elseif ($null -ne $Record) {
        foreach ($property in $Record.PSObject.Properties) {
            if ([string]::Equals($property.Name,$Name,[StringComparison]::Ordinal)) {
                try { return @{ present = $true; failed = $false; value = $property.get_Value() } }
                catch { return @{ present = $true; failed = $true; value = $null } }
            }
        }
    }
    return @{ present = $false; failed = $false; value = $null }
}

function Assert-WinSecRegistryPilotOS {
    param($OS)
    if ($OS.family -cne 'Windows11' -or $OS.productType -isnot [int] -and $OS.productType -isnot [long] -or $OS.productType -ne 1 -or
        $OS.build -isnot [int] -and $OS.build -isnot [long] -or $OS.build -lt 22000) { throw 'REGISTRY_PILOT_CONTEXT' }
    foreach ($name in @('displayVersion','ubr','installationType')) {
        if (-not (Get-WinSecRegistryPilotMember $OS $name).present) { throw 'REGISTRY_PILOT_CONTEXT' }
    }
    if (($null -ne $OS.ubr -and ($OS.ubr -isnot [int] -and $OS.ubr -isnot [long] -or $OS.ubr -lt 0)) -or
        ($null -ne $OS.displayVersion -and $OS.displayVersion -isnot [string]) -or
        ($null -ne $OS.installationType -and $OS.installationType -isnot [string])) { throw 'REGISTRY_PILOT_CONTEXT' }
}

function Assert-WinSecRegistryPilotKeys {
    param($Record,[string[]]$Expected)
    if (-not (Test-WinSecContractType $Record 'object')) { throw 'REGISTRY_PILOT_RECORD_FIELDS' }
    $keys = @(Get-WinSecContractNames $Record)
    if ($keys.Count -ne $Expected.Count) { throw 'REGISTRY_PILOT_RECORD_FIELDS' }
    foreach ($key in $keys) { if ($Expected -cnotcontains $key) { throw 'REGISTRY_PILOT_RECORD_FIELDS' } }
}

function Get-WinSecRegistryPilotStatus {
    param([string[]]$States)
    if ($States.Count -eq 0) { throw 'REGISTRY_PILOT_SOURCE_COUNT' }
    if (@($States | Where-Object { $_ -cne 'ERROR' }).Count -eq 0) { return 'ERROR' }
    if (@($States | Where-Object { $_ -cne 'NOT_APPLICABLE' }).Count -eq 0) { return 'NOT_APPLICABLE' }
    if ($States -ccontains 'PARTIAL' -or $States -ccontains 'ERROR') { return 'PARTIAL' }
    return 'COMPLETED'
}

function ConvertTo-WinSecRegistryPilotDocument {
    [CmdletBinding()]
    param(
        [ValidateSet('UAC','SystemHardening','SmartScreen')][string]$Collector,
        [Parameter(Mandatory)]$SourceResults,
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)]$OS
    )
    $definition = Get-WinSecRegistryPilotDefinitions
    $sources = @($definition.model.sources | Where-Object { $_.collector -ceq $Collector })
    if (-not (Test-WinSecContractType $SourceResults 'object')) { throw 'REGISTRY_PILOT_SOURCE_RESULTS_OBJECT' }
    if ($sources.Count -eq 0 -or $RunId -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z') { throw 'REGISTRY_PILOT_IDENTITY' }
    # Supplied context only: this is not a native Windows/admin check.
    Assert-WinSecRegistryPilotOS $OS
    foreach ($id in @(Get-WinSecContractNames $SourceResults)) {
        if (@($sources.id) -cnotcontains $id) { throw 'REGISTRY_PILOT_UNKNOWN_SOURCE' }
    }
    $doc = [ordered]@{
        kind = 'WINSEC_REGISTRY_PILOT_1'; contractVersion = $definition.model.version
        state = 'EXPERIMENTAL_NOT_A_SNAPSHOT'; collector = $Collector; runId = $RunId
        definitionsSha256 = $definition.sha256; status = 'COMPLETED'
        os = [ordered]@{ family = $OS.family; productType = $OS.productType; build = $OS.build; displayVersion = $OS.displayVersion; ubr = $OS.ubr; installationType = $OS.installationType }
        representations = [ordered]@{}; sourceRuns = [ordered]@{}; datasets = [ordered]@{}
    }
    foreach ($source in $sources) {
        $inputMember = Get-WinSecRegistryPilotMember $SourceResults $source.id
        $inputRecord = $inputMember.value
        $query = if ($inputMember.present) { $inputRecord.queryState } else { 'ERROR' }
        $presence = if ($inputMember.present) { $inputRecord.keyPresence } else { 'UNKNOWN' }
        if (@('SUCCESS','ERROR','NOT_APPLICABLE') -cnotcontains $query -or @('PRESENT','ABSENT','UNKNOWN') -cnotcontains $presence) { throw 'REGISTRY_PILOT_SOURCE_STATE' }
        if (($query -ceq 'SUCCESS' -and $presence -ceq 'UNKNOWN') -or ($query -cne 'SUCCESS' -and $presence -cne 'UNKNOWN')) { throw 'REGISTRY_PILOT_SOURCE_STATE' }
        $inputValues = if ($inputMember.present) { $inputRecord.values } else { @{} }
        if ($null -eq $inputValues -or -not (Test-WinSecContractType $inputValues 'object')) { throw 'REGISTRY_PILOT_VALUES_OBJECT' }
        if (($query -cne 'SUCCESS' -or $presence -cne 'PRESENT') -and @(Get-WinSecContractNames $inputValues).Count -ne 0) { throw 'REGISTRY_PILOT_VALUES_WITHOUT_KEY' }
        $warnings = @()
        if ($inputMember.present -and (Get-WinSecRegistryPilotMember $inputRecord 'warnings').present) {
            foreach ($warning in @($inputRecord.warnings)) {
                if ($warning -cne 'SOURCE_WARNING') { throw 'REGISTRY_PILOT_WARNING_CODE' }
                $warnings += 'SOURCE_WARNING'
            }
        }
        $sourceStatus = switch -CaseSensitive ($query) { 'SUCCESS' { 'COMPLETED' }; 'ERROR' { 'ERROR' }; 'NOT_APPLICABLE' { 'NOT_APPLICABLE' } }
        if ($sourceStatus -ceq 'COMPLETED' -and $warnings.Count -gt 0) { $sourceStatus = 'PARTIAL' }
        $run = [ordered]@{ definitionRef = $source.id; runId = $RunId; scope = 'MACHINE'; registryView = $source.registryView; keyPresence = $presence; status = $sourceStatus; warnings = @($warnings); provenance = 'SYNTHETIC_DECLARATION_ONLY' }
        $dataset = [ordered]@{ sourceRef = $source.id; values = [ordered]@{}; fieldStates = [ordered]@{} }
        foreach ($property in @($definition.model.properties | Where-Object { $_.sourceRef -ceq $source.id })) {
            $field = [ordered]@{ availability = 'ABSENT'; quality = 'UNKNOWN'; reason = 'VALUE_NOT_PRESENT' }
            if ($query -cne 'SUCCESS') {
                $field.availability = 'UNAVAILABLE'; $field.reason = if ($inputMember.present) { 'SOURCE_' + $query } else { 'SOURCE_NOT_SUPPLIED' }
            } elseif ($presence -ceq 'ABSENT') { $field.reason = 'KEY_NOT_PRESENT' }
            else {
                $entry = Get-WinSecRegistryPilotMember $inputValues $property.nativeProperty
                if ($entry.present) {
                    if ($entry.failed) { $valueMember = @{ failed = $true } } else { $valueMember = Get-WinSecRegistryPilotMember $entry.value 'value' }
                    if ($valueMember.failed) { $field.availability = 'UNAVAILABLE'; $field.reason = 'PROPERTY_READ_FAILED' }
                    elseif (-not $valueMember.present) { throw 'REGISTRY_PILOT_VALUE_MEMBER_REQUIRED' }
                    else {
                        $kindMember = Get-WinSecRegistryPilotMember $entry.value 'registryKind'
                        if ($kindMember.failed -or -not $kindMember.present -or $kindMember.value -isnot [string] -or $kindMember.value -cnotmatch '\A[A-Za-z][A-Za-z0-9]{0,63}\z') { throw 'REGISTRY_PILOT_KIND_REQUIRED' }
                        try { $encoded = ConvertTo-WinSecNativeValue -Value $valueMember.value -Present }
                        catch { $encoded = $null; $field.availability = 'UNAVAILABLE'; $field.reason = 'REPRESENTATION_UNSUPPORTED' }
                        if ($null -ne $encoded) {
                            if ($encoded.representation.encoding -ceq 'ENUM') { throw 'REGISTRY_PILOT_ENUM_NOT_A_REGISTRY_TYPE' }
                            $field.availability = 'COLLECTED'; $field.quality = 'UNINTERPRETED'
                            $field.reason = if ($null -eq $encoded.value) { 'PROVIDER_RETURNED_NULL' } else { 'CONFIGURATION_NOT_INTERPRETED' }
                            $field.registryKind = $kindMember.value; $field.representationRef = $encoded.representationRef
                            $dataset.values[$property.nativeProperty] = $encoded.value
                            $doc.representations[$encoded.representationRef] = $encoded.representation
                        }
                    }
                    if ($field.availability -ceq 'UNAVAILABLE') {
                        $run.status = 'PARTIAL'; $run.warnings = @($run.warnings + $field.reason | Select-Object -Unique)
                    }
                }
            }
            $dataset.fieldStates[$property.id] = $field
        }
        $doc.sourceRuns[$source.id] = $run; $doc.datasets[$source.id] = $dataset
    }
    $doc.status = Get-WinSecRegistryPilotStatus @($doc.sourceRuns.Values | ForEach-Object { $_.status })
    Assert-WinSecRegistryPilotDocument $doc
    return $doc
}

function Assert-WinSecRegistryPilotDocument {
    param($Document)
    $definition = Get-WinSecRegistryPilotDefinitions
    Assert-WinSecRegistryPilotKeys $Document @('kind','contractVersion','state','collector','runId','definitionsSha256','status','os','representations','sourceRuns','datasets')
    Assert-WinSecRegistryPilotKeys $Document.os @('family','productType','build','displayVersion','ubr','installationType')
    Assert-WinSecRegistryPilotOS $Document.os
    foreach ($map in @($Document.representations,$Document.sourceRuns,$Document.datasets)) {
        if (-not (Test-WinSecContractType $map 'object')) { throw 'REGISTRY_PILOT_MAP_REQUIRED' }
    }
    if ($Document.kind -cne 'WINSEC_REGISTRY_PILOT_1' -or $Document.contractVersion -cne $definition.model.version -or
        $Document.state -cne 'EXPERIMENTAL_NOT_A_SNAPSHOT' -or $Document.definitionsSha256 -cne $definition.sha256) { throw 'REGISTRY_PILOT_CONTRACT_BINDING' }
    $sources = @($definition.model.sources | Where-Object { $_.collector -ceq $Document.collector })
    if ($sources.Count -eq 0 -or $Document.runId -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z') { throw 'REGISTRY_PILOT_IDENTITY' }
    $expectedSources = @($sources.id)
    foreach ($map in @($Document.datasets,$Document.sourceRuns)) {
        $names = @(Get-WinSecContractNames $map)
        if ($names.Count -ne $sources.Count) { throw 'REGISTRY_PILOT_SOURCE_COUNT' }
        foreach ($id in $names) { if ($expectedSources -cnotcontains $id) { throw 'REGISTRY_PILOT_UNKNOWN_SOURCE' } }
    }
    $used = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($source in $sources) {
        $run = Get-WinSecContractField $Document.sourceRuns $source.id
        $data = Get-WinSecContractField $Document.datasets $source.id
        Assert-WinSecRegistryPilotKeys $run @('definitionRef','runId','scope','registryView','keyPresence','status','warnings','provenance')
        Assert-WinSecRegistryPilotKeys $data @('sourceRef','values','fieldStates')
        if (-not (Test-WinSecContractType $data.values 'object') -or -not (Test-WinSecContractType $data.fieldStates 'object') -or $run.warnings -isnot [array]) { throw 'REGISTRY_PILOT_MAP_REQUIRED' }
        if ($run.definitionRef -cne $source.id -or $data.sourceRef -cne $source.id -or $run.runId -cne $Document.runId -or
            $run.scope -cne 'MACHINE' -or $run.registryView -cne 'Registry64' -or $run.provenance -cne 'SYNTHETIC_DECLARATION_ONLY') { throw 'REGISTRY_PILOT_PROVENANCE' }
        if (@('PRESENT','ABSENT','UNKNOWN') -cnotcontains $run.keyPresence -or @('COMPLETED','PARTIAL','ERROR','NOT_APPLICABLE') -cnotcontains $run.status -or
            ($run.status -ceq 'COMPLETED' -and @($run.warnings).Count -gt 0)) { throw 'REGISTRY_PILOT_SOURCE_STATE' }
        if (($run.keyPresence -ceq 'UNKNOWN') -ne ($run.status -in @('ERROR','NOT_APPLICABLE'))) { throw 'REGISTRY_PILOT_SOURCE_STATE' }
        foreach ($warning in @($run.warnings)) { if (@('SOURCE_WARNING','PROPERTY_READ_FAILED','REPRESENTATION_UNSUPPORTED') -cnotcontains $warning) { throw 'REGISTRY_PILOT_WARNING_CODE' } }
        $properties = @($definition.model.properties | Where-Object { $_.sourceRef -ceq $source.id })
        if (@(Get-WinSecContractNames $data.fieldStates).Count -ne $properties.Count) { throw 'REGISTRY_PILOT_FIELD_COUNT' }
        foreach ($name in @(Get-WinSecContractNames $data.fieldStates)) { if (@($properties.id) -cnotcontains $name) { throw 'REGISTRY_PILOT_UNKNOWN_FIELD' } }
        foreach ($name in @(Get-WinSecContractNames $data.values)) { if (@($properties.nativeProperty) -cnotcontains $name) { throw 'REGISTRY_PILOT_UNKNOWN_VALUE' } }
        foreach ($property in $properties) {
            $state = Get-WinSecContractField $data.fieldStates $property.id
            $member = Get-WinSecRegistryPilotMember $data.values $property.nativeProperty
            if ($state.availability -ceq 'COLLECTED') {
                Assert-WinSecRegistryPilotKeys $state @('availability','quality','reason','registryKind','representationRef')
                if (-not $member.present -or $run.keyPresence -cne 'PRESENT' -or $state.quality -cne 'UNINTERPRETED' -or
                    $state.registryKind -isnot [string] -or $state.registryKind -cnotmatch '\A[A-Za-z][A-Za-z0-9]{0,63}\z') { throw 'REGISTRY_PILOT_FIELD_STATE' }
                $descriptor = Get-WinSecContractField $Document.representations $state.representationRef
                if ($null -eq $descriptor) { throw 'REGISTRY_PILOT_REPRESENTATION_MISSING' }
                Assert-WinSecNativeDescriptor $descriptor
                if ($descriptor.encoding -ceq 'ENUM' -or (Get-WinSecRepresentationId $descriptor) -cne $state.representationRef) { throw 'REGISTRY_PILOT_REPRESENTATION_BINDING' }
                Assert-WinSecNativeValue $member.value $descriptor
                $reason = if ($null -eq $member.value) { 'PROVIDER_RETURNED_NULL' } else { 'CONFIGURATION_NOT_INTERPRETED' }
                if ($state.reason -cne $reason) { throw 'REGISTRY_PILOT_FIELD_STATE' }
                [void]$used.Add($state.representationRef)
            } else {
                Assert-WinSecRegistryPilotKeys $state @('availability','quality','reason')
                if ($member.present -or $state.quality -cne 'UNKNOWN' -or (Get-WinSecRegistryPilotMember $state 'representationRef').present -or
                    (Get-WinSecRegistryPilotMember $state 'registryKind').present) { throw 'REGISTRY_PILOT_FIELD_STATE' }
                $expected = switch -CaseSensitive ($run.keyPresence) {
                    'ABSENT' { @('KEY_NOT_PRESENT') }
                    'PRESENT' { @('VALUE_NOT_PRESENT','PROPERTY_READ_FAILED','REPRESENTATION_UNSUPPORTED') }
                    'UNKNOWN' { if ($run.status -ceq 'NOT_APPLICABLE') { @('SOURCE_NOT_APPLICABLE') } else { @('SOURCE_ERROR','SOURCE_NOT_SUPPLIED') } }
                }
                if ($expected -cnotcontains $state.reason -or @('ABSENT','UNAVAILABLE') -cnotcontains $state.availability) { throw 'REGISTRY_PILOT_FIELD_STATE' }
                $availability = if ($state.reason -in @('KEY_NOT_PRESENT','VALUE_NOT_PRESENT')) { 'ABSENT' } else { 'UNAVAILABLE' }
                if ($state.availability -cne $availability -or ($state.reason -in @('PROPERTY_READ_FAILED','REPRESENTATION_UNSUPPORTED') -and
                    ($run.status -cne 'PARTIAL' -or @($run.warnings) -cnotcontains $state.reason))) { throw 'REGISTRY_PILOT_FIELD_STATE' }
            }
        }
    }
    foreach ($id in @(Get-WinSecContractNames $Document.representations)) { if (-not $used.Contains($id)) { throw 'REGISTRY_PILOT_UNUSED_REPRESENTATION' } }
    $statuses = @($sources | ForEach-Object { (Get-WinSecContractField $Document.sourceRuns $_.id).status })
    if ($Document.status -cne (Get-WinSecRegistryPilotStatus $statuses)) { throw 'REGISTRY_PILOT_DOCUMENT_STATUS' }
}

function Get-WinSecRegistryPilotValueProjection {
    param($State,$Descriptor,$Value,[string]$ProviderProfile='UNVERIFIED')
    if ($State.registryKind -ceq 'ExpandString') { return 'REGISTRY_PILOT_LEGACY_EXPANSION_UNVERIFIED' }
    $compatible = switch -CaseSensitive ($State.registryKind) {
        'DWord' { $Descriptor.encoding -ceq 'INTEGER' -and $Descriptor.nativeType -cin @('System.Int32','System.UInt32') }
        'QWord' { $Descriptor.encoding -ceq 'INTEGER' -and $Descriptor.nativeType -cin @('System.Int64','System.UInt64') }
        'String' { $Descriptor.encoding -ceq 'LITERAL' -and $Descriptor.nativeType -ceq 'System.String' }
        'MultiString' { $Descriptor.encoding -ceq 'LITERAL' -and $Descriptor.shape -ceq 'ARRAY' }
        default { $false }
    }
    if (-not $compatible -and $Descriptor.shape -cne 'NULL') { return 'REGISTRY_PILOT_LEGACY_KIND_UNVERIFIED' }
    $signedRegistryInteger = $Descriptor.encoding -ceq 'INTEGER' -and
        (($State.registryKind -ceq 'DWord' -and $Descriptor.nativeType -ceq 'System.Int32') -or
         ($State.registryKind -ceq 'QWord' -and $Descriptor.nativeType -ceq 'System.Int64'))
    if ($signedRegistryInteger -and $Value.StartsWith('-',[StringComparison]::Ordinal) -and $ProviderProfile -cne 'PS7_7_5_4_SOURCE_AUDITED') {
        return 'REGISTRY_PILOT_LEGACY_INTEGER_PROVIDER_UNVERIFIED'
    }
    return $null
}

function Get-WinSecRegistryPilotProjectionPlan {
    [CmdletBinding()]
    param($Document,[ValidateSet('UNVERIFIED','PS7_7_5_4_SOURCE_AUDITED')][string]$ProviderProfile='UNVERIFIED')
    # ValidateSet defaults to case-insensitive binding; profile identity is exact.
    if (@('UNVERIFIED','PS7_7_5_4_SOURCE_AUDITED') -cnotcontains $ProviderProfile) { throw 'REGISTRY_PILOT_PROVIDER_PROFILE' }
    Assert-WinSecRegistryPilotDocument $Document
    $definition = Get-WinSecRegistryPilotDefinitions
    $sources = @(); $ready = 0; $blocked = 0
    foreach ($source in @($definition.model.sources | Where-Object { $_.collector -ceq $Document.collector })) {
        $run = Get-WinSecContractField $Document.sourceRuns $source.id
        $data = Get-WinSecContractField $Document.datasets $source.id
        $blocks = @()
        if ($run.status -in @('ERROR','NOT_APPLICABLE')) {
            $blocks += @(@{propertyId=$null;reason='REGISTRY_PILOT_LEGACY_SOURCE_UNREPRESENTABLE'})
        } else {
            foreach ($property in @($definition.model.properties | Where-Object { $_.sourceRef -ceq $source.id })) {
                $state = Get-WinSecContractField $data.fieldStates $property.id
                $reason = $null
                if ($state.availability -ceq 'UNAVAILABLE') { $reason = 'REGISTRY_PILOT_LEGACY_VALUE_UNREPRESENTABLE' }
                elseif ($state.availability -ceq 'COLLECTED') {
                    $descriptor = Get-WinSecContractField $Document.representations $state.representationRef
                    $value = (Get-WinSecRegistryPilotMember $data.values $property.nativeProperty).value
                    $reason = Get-WinSecRegistryPilotValueProjection $state $descriptor $value $ProviderProfile
                }
                if ($null -ne $reason) { $blocks += @(@{propertyId=$property.id;reason=$reason}) }
            }
        }
        if ($blocks.Count -eq 0) { $ready++ } else { $blocked++ }
        $sources += @([ordered]@{sourceRef=$source.id;legacyGroup=$source.dataProperty;ready=($blocks.Count -eq 0);blocks=@($blocks)})
    }
    return [ordered]@{
        kind='WINSEC_REGISTRY_PROJECTION_PLAN_1';runId=$Document.runId;collector=$Document.collector
        providerProfile=$ProviderProfile;profileEvidence='DOCUMENTARY_OR_SYNTHETIC_NOT_INSTALLED_PROVIDER_ATTESTATION'
        canProjectFully=($blocked -eq 0);readySources=$ready;blockedSources=$blocked;sources=@($sources)
    }
}

function ConvertFrom-WinSecRegistryPilotLegacy {
    [CmdletBinding()]
    param($Document,[ValidateSet('UNVERIFIED','PS7_7_5_4_SOURCE_AUDITED')][string]$ProviderProfile='UNVERIFIED')
    $plan = Get-WinSecRegistryPilotProjectionPlan $Document $ProviderProfile
    # A plan is diagnostics only. Never return ready groups as a complete legacy view.
    if (-not $plan.canProjectFully) {
        foreach ($sourcePlan in $plan.sources) { if ($sourcePlan.blocks.Count -gt 0) { throw $sourcePlan.blocks[0].reason } }
    }
    $definition = Get-WinSecRegistryPilotDefinitions
    $legacy = [ordered]@{}
    foreach ($source in @($definition.model.sources | Where-Object { $_.collector -ceq $Document.collector })) {
        $run = Get-WinSecContractField $Document.sourceRuns $source.id
        $dataset = Get-WinSecContractField $Document.datasets $source.id
        $values = [ordered]@{}
        foreach ($property in @($definition.model.properties | Where-Object { $_.sourceRef -ceq $source.id })) {
            $state = Get-WinSecContractField $dataset.fieldStates $property.id
            if ($state.availability -ceq 'COLLECTED') {
                $descriptor = Get-WinSecContractField $Document.representations $state.representationRef
                $value = (Get-WinSecRegistryPilotMember $dataset.values $property.nativeProperty).value
                $decoded = ConvertFrom-WinSecNativeValue $value $descriptor
                # Audited PS7 source reinterprets negative native DWORD/QWORD bits.
                # Decimal arithmetic is exact here; no dynamic types or host inference.
                if ($ProviderProfile -ceq 'PS7_7_5_4_SOURCE_AUDITED' -and $descriptor.encoding -ceq 'INTEGER' -and $value.StartsWith('-',[StringComparison]::Ordinal)) {
                    if ($state.registryKind -ceq 'DWord') { $decoded=[uint32]([int64]$decoded + [int64]4294967296) }
                    elseif ($state.registryKind -ceq 'QWord') { $decoded=[uint64]([decimal]$decoded + [decimal]::Parse('18446744073709551616',[Globalization.CultureInfo]::InvariantCulture)) }
                }
                $values[$property.nativeProperty] = $decoded
            }
        }
        $legacy[$source.dataProperty] = [ordered]@{ path = $source.path; exists = ($run.keyPresence -ceq 'PRESENT'); values = $values }
    }
    return $legacy
}
