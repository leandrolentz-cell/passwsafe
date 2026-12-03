# ==============================================================================
# Configurações Iniciais e Autenticação
# ==============================================================================
$CaminhoExportacao = "C:\temp\Inventario_Rede_Dashboard.html"

Write-Host "Por favor, insira as credenciais com permissão de administrador nas máquinas." -ForegroundColor Cyan
$Credenciais = Get-Credential

Write-Host "`nConsultando o Active Directory em busca de computadores..." -ForegroundColor Cyan

# Consulta ao AD (Ignora computadores desativados no domínio)
$BuscaAD = [adsisearcher]"(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
$BuscaAD.PageSize = 1000
$ComputadoresAD = $BuscaAD.FindAll()

$TotalComputadores = $ComputadoresAD.Count
Write-Host "Foram encontrados $TotalComputadores computadores ativos no AD. Iniciando varredura..." -ForegroundColor Magenta

# Configuração da sessão para usar DCOM
$OpcaoSessao = New-CimSessionOption -Protocol Dcom

# Variáveis separadas para organizar a ordem da tabela final
$RowsOnline = ""
$RowsBlocked = ""
$RowsOffline = ""

$TotalOnline = 0
$TotalOffline = 0
$DataColeta = (Get-Date).ToString("dd/MM/yyyy HH:mm")

# Loop por cada computador
foreach ($Comp in $ComputadoresAD) {
    $NomeComputador = $Comp.Properties.name[0]
    
    # Resolução de DNS
    $IP = $null
    try {
        $IP = [System.Net.Dns]::GetHostAddresses($NomeComputador) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -ExpandProperty IPAddressToString -First 1
    } catch {
        $IP = "N&atilde;o resolvido"
    }

    # Teste de Ping
    $StatusPing = $false
    if ($IP -ne "N&atilde;o resolvido") {
        $Ping = New-Object System.Net.NetworkInformation.Ping
        try {
            $Resposta = $Ping.Send($IP, 600)
            if ($Resposta.Status -eq 'Success') { $StatusPing = $true }
        } catch { }
    }

    if ($StatusPing) {
        $TotalOnline++
        Write-Host "Coletando dados: $NomeComputador (IP: $IP)..." -ForegroundColor Green
        
        $CimSession = $null
        try {
            $CimSession = New-CimSession -ComputerName $NomeComputador -Credential $Credenciais -SessionOption $OpcaoSessao -ErrorAction Stop
            
            # Consultas WMI/CIM Base
            $Sistema = Get-CimInstance -CimSession $CimSession -ClassName Win32_ComputerSystem
            $OS = Get-CimInstance -CimSession $CimSession -ClassName Win32_OperatingSystem
            $Processador = Get-CimInstance -CimSession $CimSession -ClassName Win32_Processor | Select-Object -First 1
            $Produto = Get-CimInstance -CimSession $CimSession -ClassName Win32_ComputerSystemProduct
            $RedeConfig = Get-CimInstance -CimSession $CimSession -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled = 'True'" | Select-Object -First 1
            $Discos = Get-CimInstance -CimSession $CimSession -ClassName Win32_LogicalDisk -Filter "DriveType=3"
            
            # ==============================================================================
            # Licenciamento: Windows e Office
            # ==============================================================================
            $StatusSerial = "N&atilde;o Ativado"
            $StatusOffice = "Sem Licen&ccedil;a / N&atilde;o Ativado"
            
            try {
                $Licencas = Get-CimInstance -CimSession $CimSession -ClassName SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL" -ErrorAction Stop
                
                # Windows
                $LicencaWin = $Licencas | Where-Object { $_.Name -match "Windows" } | Select-Object -First 1
                if ($LicencaWin -and $LicencaWin.LicenseStatus -eq 1) {
                    $ChaveOEM = (Get-CimInstance -CimSession $CimSession -ClassName SoftwareLicensingService -ErrorAction SilentlyContinue).OA3xOriginalProductKey
                    if (-not [string]::IsNullOrWhiteSpace($ChaveOEM)) {
                        $StatusSerial = "Ativado (OEM: $ChaveOEM)"
                    } else {
                        $StatusSerial = "Ativado (Final: $($LicencaWin.PartialProductKey))"
                    }
                }

                # Office
                $LicencaOff = $Licencas | Where-Object { $_.Name -match "Office" -or $_.Description -match "Office" } | Select-Object -First 1
                if ($LicencaOff) {
                    if ($LicencaOff.LicenseStatus -eq 1) {
                        $StatusOffice = "Ativado (Final: $($LicencaOff.PartialProductKey))"
                    } else {
                        $StatusOffice = "Inativo (Final: $($LicencaOff.PartialProductKey))"
                    }
                }
            } catch { 
                $StatusSerial = "Erro na valida&ccedil;&atilde;o" 
                $StatusOffice = "Erro na valida&ccedil;&atilde;o"
            }

            # Antivírus
            $AntiVirus = ""
            try {
                $AVQuery = Get-CimInstance -CimSession $CimSession -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop
                $AVAtivos = @()
                foreach ($av in $AVQuery) {
                    if (($av.productState -band 0x1000) -eq 0x1000) { $AVAtivos += $av.displayName }
                }
                $AntiVirus = if ($AVAtivos.Count -gt 0) { $AVAtivos -join ", " } else { "Nenhum AV Ativo" }
            } catch { $AntiVirus = "N&atilde;o detectado / Server" }

            # ==============================================================================
            # Programas Instalados e Extração Limpa da Versão do Office
            # ==============================================================================
            $HKLM = [uint32]2147483650
            $CaminhosReg = @("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
            $Softwares = @()
            $OfficeList = @()

            foreach ($Caminho in $CaminhosReg) {
                $SubChaves = Invoke-CimMethod -CimSession $CimSession -Namespace "root\default" -ClassName StdRegProv -MethodName EnumKey -Arguments @{hDefKey=$HKLM; sSubKeyName=$Caminho} -ErrorAction SilentlyContinue
                if ($SubChaves.sNames) {
                    foreach ($Chave in $SubChaves.sNames) {
                        $App = Invoke-CimMethod -CimSession $CimSession -Namespace "root\default" -ClassName StdRegProv -MethodName GetStringValue -Arguments @{hDefKey=$HKLM; sSubKeyName="$Caminho\$Chave"; sValueName="DisplayName"} -ErrorAction SilentlyContinue
                        if (-not [string]::IsNullOrWhiteSpace($App.sValue)) { 
                            $SoftName = $App.sValue.Trim()
                            $Softwares += $SoftName
                            
                            # Filtro Office
                            if (($SoftName -match "Microsoft Office" -or $SoftName -match "Microsoft 365") -and ($SoftName -notmatch "Proofing|MUI|Click-to-Run|Language|Access Runtime|Web Components|Compatibility")) {
                                $OfficeList += $SoftName
                            }
                        }
                    }
                }
            }
            
            $VersaoOffice = if ($OfficeList.Count -gt 0) { ($OfficeList | Select-Object -Unique | Sort-Object) -join "<br>" } else { "<span style='color:#94a3b8;'>N&atilde;o instalado</span>" }

            $ProgramasHTML = ""
            if ($Softwares.Count -gt 0) {
                foreach ($Soft in ($Softwares | Select-Object -Unique | Sort-Object)) {
                    $ProgramasHTML += "<div class='software-item'>&bull; $Soft</div>"
                }
            } else { $ProgramasHTML = "<span style='color:#94a3b8;'>Nenhum detectado</span>" }

            # Discos
            $DiscosHTML = ""
            foreach ($Disco in $Discos) {
                $CapacidadeGB = [math]::Round($Disco.Size / 1GB, 1)
                $LivreGB = [math]::Round($Disco.FreeSpace / 1GB, 1)
                $OcupadoGB = [math]::Round($CapacidadeGB - $LivreGB, 1)
                $PercOcupado = if ($CapacidadeGB -gt 0) { [math]::Round(($OcupadoGB / $CapacidadeGB) * 100, 0) } else { 0 }
                
                $BarColor = if ($PercOcupado -gt 85) { "#ef4444" } else { "#3b82f6" }

                $DiscosHTML += "<div class='disk-block'>
                    <strong>$($Disco.DeviceID)</strong> Total: ${CapacidadeGB}GB<br>
                    <div class='progress-bar-bg'><div class='progress-bar-fill' style='width: ${PercOcupado}%; background-color: $BarColor;'></div></div>
                    <small style='color:#64748b'>Uso: ${OcupadoGB}GB (${PercOcupado}%) | Livre: ${LivreGB}GB</small>
                </div>"
            }

            $RamGB = [math]::Round($Sistema.TotalPhysicalMemory / 1GB, 1)
            $MacAddr = if ($RedeConfig) { $RedeConfig.MACAddress } else { "Desconhecido" }
            $UsuarioLogado = if ($Sistema.UserName) { $Sistema.UserName } else { "<span style='color:#94a3b8; font-style:italic;'>Nenhum</span>" }

            # ==============================================================================
            # Montagem das Linhas
            # ==============================================================================
            $RowsOnline += "<tr>
                <td><span class='badge badge-success'>ONLINE</span></td>
                <td><strong>$NomeComputador</strong></td>
                <td>$UsuarioLogado</td>
                <td>$($Sistema.Manufacturer)<br><small style='color:#64748b'>$($Sistema.Model)</small></td>
                <td><code style='font-size:11px;'>$($Produto.IdentifyingNumber)</code></td>
                <td><small>$($Processador.Name)</small></td>
                <td><strong>${RamGB} GB</strong></td>
                <td>$DiscosHTML</td>
                <td>$IP</td>
                <td><code style='font-size:11px;'>$MacAddr</code></td>
                <td>$($OS.Caption)</td>
                <td><small style='font-weight:500;'>$StatusSerial</small></td>
                <td><strong>$VersaoOffice</strong></td>
                <td><small style='font-weight:500;'>$StatusOffice</small></td>
                <td>$AntiVirus</td>
                <td><div class='software-container'>$ProgramasHTML</div></td>
                <td><small style='color:#64748b'>$DataColeta</small></td>
            </tr>"

        } catch {
            $TotalOffline++
            $RowsBlocked += "<tr class='row-offline'>
                <td><span class='badge badge-warning'>BLOQUEADO</span></td>
                <td><strong>$NomeComputador</strong></td>
                <td style='color:#b45309; font-style:italic;'><small>Acesso Negado</small></td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
                <td>$IP</td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
                <td><small style='color:#94a3b8'>$DataColeta</small></td>
            </tr>"
        } finally {
            if ($CimSession) { Remove-CimSession -CimSession $CimSession }
        }
    } else {
        $TotalOffline++
        $RowsOffline += "<tr class='row-offline'>
            <td><span class='badge badge-danger'>OFFLINE</span></td>
            <td><strong>$NomeComputador</strong></td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td><span style='color:#94a3b8;'>$IP</span></td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td>-</td>
            <td><small style='color:#94a3b8'>$DataColeta</small></td>
        </tr>"
    }
}

$RowsHTMLFinal = $RowsOnline + $RowsBlocked + $RowsOffline

# ==============================================================================
# Template HTML
# ==============================================================================
$HtmlTemplate = @"
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <title>Invent&aacute;rio de Infraestrutura - Ativos de Rede</title>
    <style>
        /* BASE E LAYOUT DA PÁGINA PARA TELA */
        body { 
            font-family: 'Segoe UI', system-ui, sans-serif; 
            background-color: #f8fafc; 
            color: #1e293b; 
            margin: 0; 
            padding: 20px; 
            height: 100vh; 
            box-sizing: border-box; 
            display: flex; 
            flex-direction: column; 
            overflow: hidden; 
        }
        
        .wrapper { display: flex; flex-direction: column; height: 100%; width: 100%; overflow: hidden; }
        
        /* ELEMENTOS ESTÁTICOS DO TOPO */
        .top-nav { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; flex-shrink: 0; }
        .brand-logo img { max-height: 50px; object-fit: contain; }
        
        .action-buttons { display: flex; gap: 12px; }
        .btn { padding: 10px 18px; border: none; border-radius: 8px; font-weight: 600; font-size: 13px; cursor: pointer; display: flex; align-items: center; gap: 8px; transition: all 0.2s; box-shadow: 0 1px 2px rgba(0,0,0,0.05); color: white; }
        .btn:hover { transform: translateY(-1px); box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); }
        .btn-excel { background-color: #16a34a; }
        .btn-excel:hover { background-color: #15803d; }
        
        .dashboard-header { background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: white; padding: 20px 25px; border-radius: 12px; margin-bottom: 20px; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); flex-shrink: 0; }
        .dashboard-header h1 { margin: 0; font-size: 22px; font-weight: 600; }
        .dashboard-header p { margin: 6px 0 0 0; opacity: 0.8; font-size: 13px; }
        
        .cards-summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 15px; margin-bottom: 20px; flex-shrink: 0; }
        .card { background: white; padding: 15px 20px; border-radius: 10px; box-shadow: 0 1px 3px rgba(0,0,0,0.05); border: 1px solid #e2e8f0; border-left: 5px solid #3b82f6; }
        .card.card-online { border-left-color: #10b981; }
        .card.card-offline { border-left-color: #ef4444; }
        .card-title { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 700; }
        .card-value { font-size: 28px; font-weight: 700; color: #0f172a; margin-top: 5px; }
        
        .search-box { margin-bottom: 20px; flex-shrink: 0; }
        .search-input { width: 100%; max-width: 450px; padding: 12px 16px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; outline: none; transition: all 0.2s; box-sizing: border-box; }
        .search-input:focus { border-color: #3b82f6; box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.15); }
        
        /* ZONA DE ROLAGEM */
        .table-layer { 
            flex: 1; min-height: 0; overflow: auto; background: white; border-radius: 12px; 
            border: 1px solid #e2e8f0; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.05); position: relative;
        }
        
        table { border-collapse: separate; border-spacing: 0; text-align: left; font-size: 13px; table-layout: fixed; width: max-content; min-width: 100%; }
        th { background-color: #f1f5f9; color: #475569; padding: 14px 16px; border-bottom: 2px solid #e2e8f0; text-transform: uppercase; font-size: 11px; white-space: nowrap; position: sticky; top: 0; z-index: 20; width: 150px; }
        
        th:nth-child(2) { width: 200px; } 
        th:nth-child(4) { width: 200px; } 
        th:nth-child(8) { width: 280px; } 
        th:nth-child(16) { width: 350px; } 
        
        td { padding: 12px 16px; border-bottom: 1px solid #e2e8f0; vertical-align: top; overflow: hidden; word-wrap: break-word; }
        tr:hover td { background-color: #f8fafc; }
        tr.row-offline td { background-color: #fafafa; color: #94a3b8; }
        
        /* RESIZER */
        .resizer { position: absolute; top: 0; right: 0; width: 6px; cursor: col-resize; user-select: none; height: 100%; background-color: #cbd5e1; border-left: 1px solid #ffffff; transition: all 0.2s ease; z-index: 30; }
        .resizer:hover, .resizer.resizing { background-color: #3b82f6; width: 8px; }
        
        /* Badges e Status */
        .badge { display: inline-block; padding: 4px 8px; font-size: 10px; font-weight: 700; border-radius: 6px; }
        .badge-success { background-color: #dcfce7; color: #15803d; }
        .badge-warning { background-color: #fef3c7; color: #b45309; }
        .badge-danger { background-color: #fee2e2; color: #b91c1c; }
        
        .disk-block { margin-bottom: 8px; font-size: 11px; }
        .progress-bar-bg { background-color: #e2e8f0; border-radius: 4px; height: 6px; width: 100%; margin: 3px 0; }
        .progress-bar-fill { height: 100%; border-radius: 4px; }
        
        .software-container { max-height: 90px; overflow-y: auto; width: 100%; background: #ffffff; border: 1px solid #f1f5f9; border-radius: 4px; padding: 5px; box-sizing: border-box; }
        .software-item { font-size: 11px; color: #475569; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        
        ::-webkit-scrollbar { width: 12px; height: 12px; }
        ::-webkit-scrollbar-track { background: #f1f5f9; border-radius: 8px; }
        ::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 8px; border: 2px solid #f1f5f9; }
        ::-webkit-scrollbar-thumb:hover { background: #94a3b8; }
        
        /* MODO DE IMPRESSÃO OTIMIZADO PARA O PDF (Caso o utilizador use Ctrl+P nativamente) */
        @media print {
            @page { size: landscape; margin: 10mm; }
            * { -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }
            .top-nav .action-buttons, .search-box, .resizer { display: none !important; }
            body, .wrapper, .table-layer { height: auto !important; overflow: visible !important; display: block !important; padding: 0 !important; background: white !important; }
            .dashboard-header { background: white; color: black; box-shadow: none; border: 1px solid #ccc; break-inside: avoid; }
            .table-layer { box-shadow: none; border: 1px solid #ccc; }
            table { width: 100% !important; table-layout: auto !important; min-width: 0 !important; }
            th, td { font-size: 9px !important; padding: 4px !important; white-space: normal !important; word-wrap: break-word !important; }
            th { position: static !important; box-shadow: none !important; }
            th:nth-child(2), th:nth-child(4), th:nth-child(8), th:nth-child(16) { width: auto !important; }
            .software-container { max-height: none !important; overflow: visible !important; border: none !important; padding: 0 !important; }
        }
    </style>
</head>
<body>

<div class="wrapper">
    <div class="top-nav">
        <div class="brand-logo">
            <img src="https://uploads-tiflux.s3.sa-east-1.amazonaws.com/production/organizations/logos/502/original/Logo_Raidbr.png" alt="Logotipo">
        </div>
        <div class="action-buttons">
            <button class="btn btn-excel" onclick="exportTableToCSV('Inventario_$DataColeta.csv')">
                <svg width="16" height="16" fill="currentColor" viewBox="0 0 16 16"><path d="M5.884 6.68a.5.5 0 1 0-.768.64L7.349 10l-2.233 2.68a.5.5 0 0 0 .768.64L8 10.781l2.116 2.54a.5.5 0 0 0 .768-.641L8.651 10l2.233-2.68a.5.5 0 0 0-.768-.64L8 9.219l-2.116-2.54z"/><path d="M14 14V4.5L9.5 0H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2zM9.5 3A1.5 1.5 0 0 0 11 4.5h2V14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V2a1 1 0 0 1 1-1h5.5v2z"/></svg>
                Salvar em Excel
            </button>
        </div>
    </div>

    <div class="dashboard-header">
        <h1>Invent&aacute;rio Geral de Dispositivos Windows</h1>
        <p>Extra&ccedil;&atilde;o: $DataColeta</p>
    </div>

    <div class="cards-summary">
        <div class="card">
            <div class="card-title">Total de Computadores (AD)</div>
            <div class="card-value">$TotalComputadores</div>
        </div>
        <div class="card card-online">
            <div class="card-title">Dispositivos Online</div>
            <div class="card-value">$TotalOnline</div>
        </div>
        <div class="card card-offline">
            <div class="card-title">Desconectados / Bloqueados</div>
            <div class="card-value">$TotalOffline</div>
        </div>
    </div>

    <div class="search-box">
        <input type="text" id="searchInput" onkeyup="filterTable()" placeholder="Filtrar tabela..." class="search-input">
    </div>

    <div class="table-layer">
        <table id="inventoryTable">
            <thead>
                <tr>
                    <th>Status</th>
                    <th>Dispositivo</th>
                    <th>Usu&aacute;rio</th>
                    <th>Fabricante/Modelo</th>
                    <th>Part Number</th>
                    <th>Processador</th>
                    <th>Mem&oacute;ria</th>
                    <th>Discos</th>
                    <th>IP</th>
                    <th>MAC Address</th>
                    <th>SO</th>
                    <th>Licen&ccedil;a Win</th>
                    <th>Office</th>
                    <th>Licen&ccedil;a Office</th>
                    <th>Antiv&iacute;rus</th>
                    <th>Programas Instalados</th>
                    <th>Data do Scanner</th>
                </tr>
            </thead>
            <tbody>
                $RowsHTMLFinal
            </tbody>
        </table>
    </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', function() {
    const table = document.getElementById('inventoryTable');
    const cols = table.querySelectorAll('th');
    
    [].forEach.call(cols, function(col) {
        const resizer = document.createElement('div');
        resizer.classList.add('resizer');
        col.appendChild(resizer);
        
        let x = 0;
        let w = 0;
        
        const mouseDownHandler = function(e) {
            e.preventDefault(); 
            x = e.clientX;
            w = col.getBoundingClientRect().width; 
            
            document.addEventListener('mousemove', mouseMoveHandler);
            document.addEventListener('mouseup', mouseUpHandler);
            resizer.classList.add('resizing');
            document.body.style.cursor = 'col-resize';
            document.body.style.userSelect = 'none'; 
        };
        
        const mouseMoveHandler = function(e) {
            const dx = e.clientX - x;
            const newWidth = w + dx;
            
            col.style.width = newWidth + 'px';
            col.style.minWidth = newWidth + 'px';
            col.style.maxWidth = newWidth + 'px';
        };
        
        const mouseUpHandler = function() {
            resizer.classList.remove('resizing');
            document.body.style.cursor = 'default';
            document.body.style.userSelect = '';
            document.removeEventListener('mousemove', mouseMoveHandler);
            document.removeEventListener('mouseup', mouseUpHandler);
        };
        
        resizer.addEventListener('mousedown', mouseDownHandler);
    });
});

function filterTable() {
    var input = document.getElementById('searchInput');
    var filter = input.value.toUpperCase();
    var table = document.getElementById('inventoryTable');
    var tr = table.getElementsByTagName('tr');

    for (var i = 1; i < tr.length; i++) {
        var textContent = tr[i].textContent || tr[i].innerText;
        if (textContent.toUpperCase().indexOf(filter) > -1) { tr[i].style.display = ""; } 
        else { tr[i].style.display = "none"; }
    }
}

function exportTableToCSV(filename) {
    var csv = [];
    var rows = document.querySelectorAll("table tr");
    
    for (var i = 0; i < rows.length; i++) {
        if (rows[i].style.display === "none") continue;
        
        var row = [], cols = rows[i].querySelectorAll("td, th");
        
        for (var j = 0; j < cols.length; j++) {
            var data = cols[j].innerText.replace(/(\r\n|\n|\r)/gm, " | ").replace(/"/g, '""');
            row.push('"' + data + '"');
        }
        csv.push(row.join(";"));
    }

    var csvFile = new Blob(["\uFEFF" + csv.join("\n")], {type: "text/csv;charset=utf-8;"});
    
    var downloadLink = document.createElement("a");
    downloadLink.download = filename;
    downloadLink.href = window.URL.createObjectURL(csvFile);
    downloadLink.style.display = "none";
    document.body.appendChild(downloadLink);
    downloadLink.click();
    document.body.removeChild(downloadLink);
}
</script>

</body>
</html>
"@

# Exportação e Gravação do Arquivo HTML Final
$Dir = Split-Path $CaminhoExportacao
if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir | Out-Null }
$HtmlTemplate | Out-File -FilePath $CaminhoExportacao -Encoding UTF8

Write-Host "`n[CONCLUÍDO] Dashboard atualizado com sucesso!" -ForegroundColor Cyan