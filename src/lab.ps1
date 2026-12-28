#requires -Version 5.1
<#
.SYNOPSIS
    Démarre le lab puis rafraîchit les alertes de CTI Board, sans autre commande à taper.

.DESCRIPTION
    Dans l'ordre : Docker Desktop, la VM DC1, les nœuds du cluster, l'attente des managers Wazuh, puis
    src/actualiser.sh dans WSL (toutes les 5 minutes, jusqu'à Ctrl+C). Rien n'est publié : les vraies
    alertes vont dans docs/data/local.js, ignoré par Git.

.PARAMETER Minutes
    Intervalle entre deux rafraîchissements.

.PARAMETER SansDC1
    Ne démarre pas la VM DC1 (pas de nouvelles alertes venant du contrôleur de domaine).

.PARAMETER Arret
    Arrête les nœuds du cluster, DC1 et Docker Desktop au lieu de les démarrer.

.EXAMPLE
    .\src\lab.ps1
    .\src\lab.ps1 -Arret
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 120)][int]$Minutes = 5,
    [switch]$SansDC1,
    [switch]$Arret,
    [string]$Dc1Vmx = 'C:\Program Files\Virtual Machines\Windows Server 2022\Windows Server 2022.vmx',
    [string]$Vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe',
    [string]$Vmware = 'C:\Program Files\VMware\VMware Workstation\vmware.exe',
    [string]$DockerDesktop = 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
)
$ErrorActionPreference = 'Continue'
$repo = Split-Path $PSScriptRoot -Parent

function Test-Docker { docker info *> $null; $LASTEXITCODE -eq 0 }
function Get-KindNode { @(docker ps -a --format '{{.Names}}' | Where-Object { $_ -like 'kind-*' }) }
function Test-Dc1Running { @(& $Vmrun -T ws list) -contains $Dc1Vmx }

if ($Arret) {
    if (Test-Docker) {
        $nodes = Get-KindNode
        if ($nodes) { Write-Host 'Arrêt du cluster...'; docker stop $nodes | Out-Null }
    }
    if ((Test-Path $Vmrun) -and (Test-Dc1Running)) {
        Write-Host 'Arrêt propre de DC1...'
        & $Vmrun -T ws stop $Dc1Vmx soft
        if ($LASTEXITCODE -ne 0) { Write-Warning 'DC1 ne s''est pas arrêté : l''éteindre depuis VMware.' }
    }
    if (Test-Docker) { docker desktop stop *> $null }
    Write-Host 'Lab arrêté.' -ForegroundColor Green
    return
}

if (-not (Test-Docker)) {
    Write-Host 'Démarrage de Docker Desktop...'
    Start-Process $DockerDesktop
    foreach ($i in 1..36) { Start-Sleep -Seconds 5; if (Test-Docker) { break } }
    if (-not (Test-Docker)) { throw 'Docker ne répond pas après 3 minutes.' }
}

if (-not $SansDC1) {
    if (-not ((Test-Path $Vmrun) -and (Test-Path $Vmware))) { Write-Warning 'VMware introuvable : démarrer DC1 à la main.' }
    elseif (-not (Test-Dc1Running)) {
        # « vmrun start » échoue sur cette machine (opération annulée) : on passe par l'interface VMware.
        Write-Host 'Démarrage de DC1...'
        Start-Process $Vmware -ArgumentList '-x', "`"$Dc1Vmx`""
        foreach ($i in 1..12) { Start-Sleep -Seconds 5; if (Test-Dc1Running) { break } }
        if (-not (Test-Dc1Running)) { Write-Warning 'DC1 n''a pas démarré : le lancer depuis VMware. La suite continue.' }
    }
}

$nodes = Get-KindNode
if (-not $nodes) { throw 'Aucun nœud du cluster : le créer avec Kubernetes-Kind-HA-Lab.' }
Write-Host 'Démarrage du cluster...'
docker start $nodes | Out-Null

Write-Host 'Attente des managers Wazuh...'
$ready = $false
foreach ($i in 1..60) {
    Start-Sleep -Seconds 5
    $pods = @(wsl.exe -- kubectl get pods -n wazuh --no-headers 2>$null | Where-Object { $_ -match '^wazuh-manager-' })
    if ($pods.Count -ge 2 -and -not ($pods | Where-Object { $_ -notmatch '1/1\s+Running' })) { $ready = $true; break }
}
if (-not $ready) { throw 'Les managers Wazuh ne sont pas prêts après 5 minutes.' }

Start-Process (Join-Path $repo 'docs\index.html')
Write-Host "Alertes rafraîchies toutes les $Minutes minutes. Ctrl+C pour arrêter." -ForegroundColor Green
# wsl.exe attend un chemin Linux : \\wsl.localhost\<distribution>\home\... devient /home/...
$linux = $repo -replace '^.*?\\\\wsl(\.localhost|\$)\\[^\\]+', '' -replace '\\', '/'
wsl.exe --cd $linux -- bash src/actualiser.sh $Minutes
