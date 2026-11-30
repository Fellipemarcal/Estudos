<#
.SYNOPSIS
    Audita NSGs do Azure em busca de regras que expõem portas sensíveis à internet.

.DESCRIPTION
    Percorre as subscriptions informadas (ou todas as que você tem acesso), lista os
    Network Security Groups e identifica regras de ENTRADA com acesso PERMITIDO vindas
    da internet (Internet, *, 0.0.0.0/0, Any) que cobrem portas sensíveis como
    SSH (22), RDP (3389), SMB (445) e bancos de dados.

    O script apenas LÊ informações. Não altera nenhum recurso.

.PARAMETER SubscriptionId
    Uma ou mais subscriptions a auditar. Se omitido, audita todas as acessíveis.

.PARAMETER PortasSensiveis
    Lista de portas consideradas críticas.

.PARAMETER CaminhoCsv
    Se informado, exporta o resultado para um arquivo CSV.

.EXAMPLE
    .\Audit-NsgOpenRules.ps1

.EXAMPLE
    .\Audit-NsgOpenRules.ps1 -SubscriptionId "00000000-0000-0000-0000-000000000000" -CaminhoCsv ".\auditoria-nsg.csv"

.NOTES
    Requer o módulo Az (Install-Module Az -Scope CurrentUser) e permissão de leitura (Reader).
#>

[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [int[]]$PortasSensiveis = @(22, 3389, 445, 1433, 3306, 5432, 5985, 5986),
    [string]$CaminhoCsv
)

# Origens que representam "qualquer lugar da internet"
$origensPublicas = @('*', 'Internet', 'Any', '0.0.0.0/0', '0.0.0.0', '::/0')

function Test-PortaNoIntervalo {
    param([string]$Intervalo, [int]$Porta)

    if ($Intervalo -eq '*') { return $true }
    if ($Intervalo -match '^(\d+)-(\d+)$') {
        return ($Porta -ge [int]$Matches[1] -and $Porta -le [int]$Matches[2])
    }
    return ($Intervalo -eq "$Porta")
}

# Garante que existe uma sessão no Azure
if (-not (Get-AzContext)) {
    Write-Host 'Nenhuma sessão encontrada. Fazendo login...' -ForegroundColor Yellow
    Connect-AzAccount | Out-Null
}

# Define quais subscriptions auditar
if ($SubscriptionId) {
    $subscriptions = $SubscriptionId | ForEach-Object { Get-AzSubscription -SubscriptionId $_ }
}
else {
    $subscriptions = Get-AzSubscription
}

$resultado = foreach ($sub in $subscriptions) {
    Write-Host "Auditando subscription: $($sub.Name)" -ForegroundColor Cyan
    Set-AzContext -SubscriptionId $sub.Id | Out-Null

    foreach ($nsg in Get-AzNetworkSecurityGroup) {
        $regras = $nsg.SecurityRules | Where-Object {
            $_.Direction -eq 'Inbound' -and $_.Access -eq 'Allow'
        }

        foreach ($regra in $regras) {
            # Só interessa se a origem for a internet
            $origemPublica = $regra.SourceAddressPrefix | Where-Object { $_ -in $origensPublicas }
            if (-not $origemPublica) { continue }

            # Junta as portas da regra (pode ser 1 valor ou vários)
            $intervalos = @($regra.DestinationPortRange)
            $todasPortas = $intervalos -contains '*'

            $expostas = $PortasSensiveis | Where-Object {
                $porta = $_
                $intervalos | Where-Object { Test-PortaNoIntervalo -Intervalo $_ -Porta $porta }
            }

            if (-not $todasPortas -and -not $expostas) { continue }

            [PSCustomObject]@{
                Subscription  = $sub.Name
                ResourceGroup = $nsg.ResourceGroupName
                NSG           = $nsg.Name
                Regra         = $regra.Name
                Prioridade    = $regra.Priority
                Origem        = ($regra.SourceAddressPrefix -join ', ')
                Portas        = if ($todasPortas) { 'TODAS' } else { ($expostas -join ', ') }
                Severidade    = if ($todasPortas) { 'Crítica' } else { 'Alta' }
            }
        }
    }
}

if (-not $resultado) {
    Write-Host 'Nenhuma regra de risco encontrada.' -ForegroundColor Green
    return
}

Write-Host "`n$(@($resultado).Count) regra(s) de risco encontrada(s):`n" -ForegroundColor Red
$resultado | Sort-Object Severidade, Subscription, NSG | Format-Table -AutoSize

if ($CaminhoCsv) {
    $resultado | Export-Csv -Path $CaminhoCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Resultado exportado para: $CaminhoCsv" -ForegroundColor Green
}
