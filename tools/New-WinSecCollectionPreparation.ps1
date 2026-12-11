[CmdletBinding()]
param(
    [string]$SourceRoot = (Split-Path -Parent $PSScriptRoot),
    [string[]]$Collector,
    [string[]]$Domain
)

# Offline source inventory only. Never import, dot-source or invoke a collector.
# Expressions are recorded as source text, not evaluated or treated as bindings.
$ErrorActionPreference = 'Stop'

function Get-PreparationLiteral {
    param($Node)
    if ($Node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        return [pscustomobject]@{ resolved = $true; values = @($Node.Value) }
    }
    $elements = @()
    if ($Node -is [System.Management.Automation.Language.ArrayLiteralAst]) {
        $elements = @($Node.Elements)
    } elseif ($Node -is [System.Management.Automation.Language.ArrayExpressionAst]) {
        $statements = @($Node.SubExpression.Statements)
        if ($statements.Count -ne 1) { return [pscustomobject]@{ resolved = $false; values = @() } }
        $pipeline = $statements[0]
        if ($pipeline -isnot [System.Management.Automation.Language.PipelineAst] -or $pipeline.PipelineElements.Count -ne 1) {
            return [pscustomobject]@{ resolved = $false; values = @() }
        }
        $expression = $pipeline.PipelineElements[0]
        if ($expression -isnot [System.Management.Automation.Language.CommandExpressionAst]) {
            return [pscustomobject]@{ resolved = $false; values = @() }
        }
        return Get-PreparationLiteral $expression.Expression
    } else {
        return [pscustomobject]@{ resolved = $false; values = @() }
    }
    $values = @()
    foreach ($element in $elements) {
        $literal = Get-PreparationLiteral $element
        if (-not $literal.resolved) { return [pscustomobject]@{ resolved = $false; values = @() } }
        $values += @($literal.values)
    }
    return [pscustomobject]@{ resolved = $true; values = @($values) }
}

function Get-PreparationArgument {
    param($Command, [string]$Name, [int]$Position)
    $elements = @($Command.CommandElements)
    for ($i = 1; $i -lt $elements.Count; $i++) {
        if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $elements[$i].ParameterName -ieq $Name) {
            if ($null -ne $elements[$i].Argument) { return $elements[$i].Argument }
            if (($i + 1) -lt $elements.Count) { return $elements[$i + 1] }
            return $null
        }
    }
    # Positional helpers in the existing source have their arguments before switches.
    $index = $Position + 1
    if ($index -lt $elements.Count) {
        for ($i = 1; $i -le $index; $i++) {
            if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst]) { return $null }
        }
        return $elements[$index]
    }
    return $null
}

$resolvedRoot = (Resolve-Path -LiteralPath $SourceRoot).ProviderPath
$catalogPath = Join-Path $resolvedRoot 'catalog/collectors.json'
$inventoryPath = Join-Path $resolvedRoot 'catalog/evidence-inventory.json'
$policyPath = Join-Path $PSScriptRoot 'collection-preparation-policy.json'
$catalog = Get-Content -LiteralPath $catalogPath -Raw -Encoding UTF8 | ConvertFrom-Json
$inventory = Get-Content -LiteralPath $inventoryPath -Raw -Encoding UTF8 | ConvertFrom-Json
$policy = Get-Content -LiteralPath $policyPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($policy.schemaVersion -cne '1') { throw 'PREPARATION_POLICY_VERSION' }
$entries = @($catalog.collectors)
$items = @($inventory.items)
if ($entries.Count -eq 0 -or @($entries.id | Sort-Object -Unique).Count -ne $entries.Count) { throw 'PREPARATION_CATALOG_IDS' }
if ($items.Count -ne $inventory.itemCount -or @($items.id | Sort-Object -Unique).Count -ne $items.Count) { throw 'PREPARATION_INVENTORY_IDS' }
foreach ($entry in $entries) {
    if ($entry.id -cnotmatch '^[A-Za-z][A-Za-z0-9]*$' -or $entry.domain -cnotmatch '^[A-Za-z][A-Za-z0-9]*$' -or $entry.function -cne ('Get-WinSec' + $entry.id + 'Evidence')) {
        throw 'PREPARATION_CATALOG_IDENTITY'
    }
    $topics = @($items | Where-Object { $_.collector -ceq $entry.id })
    if ($topics.Count -ne @($entry.coverage).Count) { throw 'PREPARATION_TOPIC_COVERAGE' }
    foreach ($topic in $topics) {
        if ($topic.domain -cne $entry.domain -or @($entry.coverage) -cnotcontains $topic.evidenceTopic) { throw 'PREPARATION_TOPIC_COVERAGE' }
    }
    if (@($topics.evidenceTopic | Sort-Object -Unique).Count -ne $topics.Count) { throw 'PREPARATION_TOPIC_COVERAGE' }
}
foreach ($item in $items) { if (@($entries.id) -cnotcontains $item.collector) { throw 'PREPARATION_ORPHAN_TOPIC' } }
foreach ($id in @($Collector | Where-Object { $null -ne $_ })) {
    if ($id -ieq 'WindowsFirewall') { throw 'PREPARATION_FIREWALL_SEPARATE_PILOT' }
    if (@($entries.id) -cnotcontains $id) { throw 'PREPARATION_UNKNOWN_COLLECTOR' }
}
foreach ($name in @($Domain | Where-Object { $null -ne $_ })) { if (@($entries.domain) -cnotcontains $name) { throw 'PREPARATION_UNKNOWN_DOMAIN' } }
$selected = @($entries | Where-Object {
    $_.id -cne 'WindowsFirewall' -and
    (-not $Collector -or $Collector -ccontains $_.id) -and
    (-not $Domain -or $Domain -ccontains $_.domain)
})
if ($selected.Count -eq 0) { throw 'PREPARATION_EMPTY_SELECTION' }
$rows = @()
foreach ($entry in $selected) {
    $relative = 'src/collectors/' + $entry.domain + '/' + $entry.id + '.ps1'
    $path = Join-Path $resolvedRoot $relative
    # Do not traverse a source symlink/junction to read material outside this checkout.
    $candidate = Get-Item -LiteralPath $path -Force
    while ($candidate.FullName -ne $resolvedRoot) {
        if (($candidate.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'PREPARATION_SOURCE_REPARSE_POINT' }
        if ($candidate -is [IO.FileInfo]) { $candidate = $candidate.Directory } else { $candidate = $candidate.Parent }
    }
    $tokens = $null; $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors)
    if (@($parseErrors).Count -ne 0) { throw ('PREPARATION_PARSE_ERROR:' + $entry.id) }
    $functions = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
    $function = @($functions | Where-Object { $_.Name -ceq $entry.function })
    if ($function.Count -ne 1) { throw ('PREPARATION_FUNCTION_MISMATCH:' + $entry.id) }
    $body = $function[0].Body
    $commands = @($body.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true))
    $selections = @(); $registry = @(); $calls = @(); $dynamic = @()
    foreach ($command in $commands) {
        $name = $command.GetCommandName()
        if ($null -eq $name) { $dynamic += @([ordered]@{ line = $command.Extent.StartLineNumber; expression = $command.Extent.Text }); continue }
        $calls += @([ordered]@{ name = $name; line = $command.Extent.StartLineNumber; expression = $command.Extent.Text })
        if ($name -ieq 'Select-WinSecProperties' -or $name -ieq 'Get-WinSecRegistryValues') {
            $namesNode = Get-PreparationArgument $command 'Names' 1
            $literal = Get-PreparationLiteral $namesNode
            $selection = [ordered]@{
                line = $command.Extent.StartLineNumber
                resolution = $(if ($literal.resolved) { 'LITERAL_ALLOWLIST' } else { 'UNRESOLVED_EXPRESSION' })
                names = @($literal.values)
                expression = $(if ($null -ne $namesNode) { $namesNode.Extent.Text } else { $null })
                nativeTypes = 'NOT_VERIFIED'
                sourceBinding = 'NOT_PROVEN_BY_STATIC_ANALYSIS'
            }
            if ($name -ieq 'Select-WinSecProperties') { $selections += @($selection) }
            else {
                $pathNode = Get-PreparationArgument $command 'Path' 0
                $pathLiteral = Get-PreparationLiteral $pathNode
                $selection.pathResolution = $(if ($pathLiteral.resolved) { 'LITERAL' } else { 'UNRESOLVED_EXPRESSION' })
                $selection.paths = @($pathLiteral.values)
                $selection.pathExpression = $(if ($null -ne $pathNode) { $pathNode.Extent.Text } else { $null })
                $registry += @($selection)
            }
        }
    }
    $assignments = @($body.FindAll({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))
    $destinations = @()
    foreach ($assignment in $assignments) {
        $left = $assignment.Left
        if ($left -is [System.Management.Automation.Language.MemberExpressionAst] -and
            $left.Expression -is [System.Management.Automation.Language.VariableExpressionAst] -and
            $left.Expression.VariablePath.UserPath -ieq 'data') {
            $member = Get-PreparationLiteral $left.Member
            $destinations += @([ordered]@{
                line = $left.Extent.StartLineNumber
                path = $(if ($member.resolved) { 'data.' + $member.values[0] } else { $null })
                expression = $left.Extent.Text
                resolution = $(if ($member.resolved) { 'SYNTACTIC_ASSIGNMENT_ONLY' } else { 'UNRESOLVED_EXPRESSION' })
            })
        } elseif ($left.Extent.Text -match '^\$data\[') {
            $destinations += @([ordered]@{ line = $left.Extent.StartLineNumber; path = $null; expression = $left.Extent.Text; resolution = 'UNRESOLVED_EXPRESSION' })
        }
    }
    $deepReferences = @($body.FindAll({ param($node)
        $node -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $node.VariablePath.UserPath -ieq 'Deep' -and
        $node.Parent -isnot [System.Management.Automation.Language.ParameterAst]
    }, $true))
    $strings = @($body.FindAll({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true))
    $hives = @()
    foreach ($hive in @('HKLM','HKCU')) {
        if (@($strings | Where-Object { $_.Value -match ('(?i)^' + $hive + '(:|$)') }).Count -gt 0) { $hives += $hive }
    }
    $specific = $policy.collectors.PSObject.Properties[$entry.id]
    if ($null -eq $specific) { throw ('PREPARATION_POLICY_MISSING:' + $entry.id) }
    foreach ($field in @('gates','privacy','measurements')) {
        $values = @($specific.Value.$field)
        if ($values.Count -eq 0 -or @($values | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -ne 0) {
            throw ('PREPARATION_POLICY_INVALID:' + $entry.id)
        }
    }
    $topics = @($items | Where-Object { $_.collector -ceq $entry.id })
    $rows += @([ordered]@{
        id = $entry.id; domain = $entry.domain; function = $entry.function
        preparationState = 'PREPARED_NOT_RUN'
        source = [ordered]@{ path = $relative; sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
        topics = @($topics | ForEach-Object { [ordered]@{ id = $_.id; description = $_.evidenceTopic } })
        declaredSources = @($entry.sources)
        staticCalls = @($calls); unresolvedInvocations = @($dynamic)
        objectSelections = @($selections); registrySelections = @($registry)
        outputAssignments = @($destinations)
        outputAssignmentCoverage = 'NOT_A_COMPLETE_JSON_SCHEMA'
        registryHiveLiterals = @($hives)
        scopeReview = $(if ($hives -contains 'HKCU') { 'CURRENT_USER_POLICY_REQUIRES_EXPLICIT_SCOPE' } else { 'MACHINE_CANDIDATE_NOT_VERIFIED' })
        deep = [ordered]@{ implementation = $(if ($deepReferences.Count -eq 0) { 'NO_BODY_REFERENCE' } else { 'REVIEW_REQUIRED' }); bodyReferences = $deepReferences.Count }
        contract3 = 'NOT_SUPPORTED_BY_CURRENT_FIREWALL_ONLY_READER'
        nativeValidation = 'NOT_RUN'; windowsValidatedProperties = 0
        gates = @($specific.Value.gates); privacy = @($specific.Value.privacy)
        measurements = @($specific.Value.measurements)
    })
}
$domainSummary = @($selected | Group-Object domain | Sort-Object Name | ForEach-Object {
    [ordered]@{ domain = $_.Name; collectors = $_.Count }
})
[pscustomobject][ordered]@{
    schemaVersion = '1'
    kind = 'WINSEC_OFFLINE_COLLECTION_PREPARATION'
    state = 'PREPARED_NOT_RUN'
    catalogSha256 = (Get-FileHash -LiteralPath $catalogPath -Algorithm SHA256).Hash.ToLowerInvariant()
    inventorySha256 = (Get-FileHash -LiteralPath $inventoryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    policySha256 = (Get-FileHash -LiteralPath $policyPath -Algorithm SHA256).Hash.ToLowerInvariant()
    generatorSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    totals = [ordered]@{ registeredCollectors = $entries.Count; registeredTopics = $items.Count; preparedCollectors = $rows.Count; preparedTopics = @($rows | ForEach-Object { $_.topics }).Count }
    domains = @($domainSummary)
    exclusions = @('WindowsFirewall: separate existing pilot')
    nativeQueriesExecuted = $false
    runtimeContext = 'NOT_QUERIED'
    canonicalWriterEnabled = $false
    existingWriterSchemaVersion = '1'
    windowsValidatedProperties = 0
    safetyAudit = 'STATIC_INVENTORY_IS_NOT_EXECUTION_AUTHORIZATION_OR_SAFETY_PROOF'
    commonGates = @($policy.commonGates)
    collectors = @($rows)
}
