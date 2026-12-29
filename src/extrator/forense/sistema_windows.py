# -*- coding: utf-8 -*-
import ctypes
from ctypes import wintypes
import json
import os
import re
import shutil
import struct
import subprocess

from ..caminhos import obter_caminho_io_windows


def listar_discos_fisicos_windows() -> list[dict]:
    """Lista discos físicos (PhysicalDrives) do Windows.

    Caminho primário: PowerShell via ``Get-CimInstance Win32_DiskDrive`` (Windows 10/11 e 24H2+ sem ``wmic``).
    Fallback automático: ``wmic diskdrive`` para máquinas legadas ou PowerShell restrito.
    Retorna lista de dicts ``{"device_id", "numero", "model", "size"}`` sem lançar exceção em falhas.
    """
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    discos: list[dict] = []

    # 1. Caminho primário: PowerShell (Get-CimInstance Win32_DiskDrive -> JSON)
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "Get-CimInstance -ClassName Win32_DiskDrive | "
        "Select-Object DeviceID, Model, Size | "
        "ConvertTo-Json -Compress"
    )
    try:
        resultado = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=creationflags,
        )
        stdout = (resultado.stdout or "").strip()
        if resultado.returncode == 0 and stdout:
            dados = json.loads(stdout)
            itens = [dados] if isinstance(dados, dict) else (dados if isinstance(dados, list) else [])
            for item in itens:
                if not isinstance(item, dict):
                    continue
                device_id = str(item.get("DeviceID") or "").strip()
                if device_id.upper().startswith("\\\\.\\PHYSICALDRIVE"):
                    num = device_id.upper().replace("\\\\.\\PHYSICALDRIVE", "").strip()
                    model = str(item.get("Model") or "").strip()
                    discos.append({
                        "device_id": device_id,
                        "numero": num,
                        "model": model,
                        "size": item.get("Size"),
                    })
    except Exception:
        discos = []

    if discos:
        return discos

    # 2. Fallback automático: WMIC legado (captura FileNotFoundError/OSError no Windows 11 24H2+)
    try:
        resultado = subprocess.run(
            ["wmic", "diskdrive", "get", "deviceid,model,size"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=creationflags,
        )
        if resultado.returncode == 0 and resultado.stdout:
            linhas = resultado.stdout.strip().splitlines()
            for linha in linhas[1:]:  # Pula o cabeçalho (DeviceID, Model, Size)
                linha = linha.strip()
                if not linha:
                    continue
                partes = linha.split()
                if len(partes) >= 3:
                    device_id = partes[0].strip()
                    size_bytes = partes[-1].strip()
                    model = " ".join(partes[1:-1]).strip()
                    if device_id.upper().startswith("\\\\.\\PHYSICALDRIVE"):
                        num = device_id.upper().replace("\\\\.\\PHYSICALDRIVE", "").strip()
                        discos.append({
                            "device_id": device_id,
                            "numero": num,
                            "model": model,
                            "size": size_bytes,
                        })
    except (FileNotFoundError, OSError, subprocess.SubprocessError, Exception):
        pass

    return discos


def obter_info_hardware_por_letra(letra_unidade: str) -> dict:
    """
    Mapeia a letra de unidade para o disco físico e extrai metadados de hardware.
    Não requer privilégios de Administrador.
    """
    letra = letra_unidade.replace(":\\", "").replace(":", "").strip().upper()

    # Script que captura Tipo de Conexão, Nome (Fabricante/Modelo) e Serial
    # Retorna as 3 informações em linhas separadas
    ps_script = (
        f"$disk = Get-Partition -DriveLetter {letra} | Get-Disk; "
        "if ($disk) { "
        "Write-Output $disk.BusType; "
        "Write-Output $disk.FriendlyName; "
        "Write-Output $disk.SerialNumber "
        "}"
    )

    info_hw = {
        "bus_type": "Não detectado",
        "modelo_fabricante": "Não detectado",
        "serial": "Não detectado"
    }

    try:
        resultado = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True, text=True, timeout=10, creationflags=0x08000000
        )

        # Filtra as linhas de saída vazias
        linhas = [linha.strip() for linha in resultado.stdout.splitlines() if linha.strip()]

        if len(linhas) >= 3:
            info_hw["bus_type"] = linhas[0]
            info_hw["modelo_fabricante"] = linhas[1]
            info_hw["serial"] = linhas[2]

    except Exception:
        pass

    return info_hw


def identificar_arquitetura_executavel(caminho_arquivo):
    """Lê os cabeçalhos binários puros para identificar a arquitetura real do executável."""
    try:
        with open(obter_caminho_io_windows(str(caminho_arquivo)), 'rb') as f:
            dos_header = f.read(64)
            # Verifica se começa com 'MZ' (Mark Zbikowski - Assinatura clássica do DOS)
            if len(dos_header) < 64 or dos_header[0:2] != b'MZ':
                return None

            # Lê o offset 'e_lfanew' (posição 0x3C) que aponta para o cabeçalho real
            e_lfanew = struct.unpack('<I', dos_header[60:64])[0]

            f.seek(e_lfanew)
            assinatura = f.read(2)

            if assinatura == b'PE':
                return "PE (32/64-bits Moderno)"
            elif assinatura == b'NE':
                return "NE (16-bits Legado - Windows 3.x)"
            elif assinatura == b'LE' or assinatura == b'LX':
                return "LE/LX (OS/2 ou Virtual Device Driver)"
            else:
                return "Assinatura Desconhecida"
    except Exception:
        return None


def obter_serial_hardware(disk_number) -> str:
    """
    Busca o serial físico do dispositivo.
    Se o SerialNumber padrão for vazio (comum em pendrives USB),
    extrai o serial do PNPDeviceID (Plug and Play).
    """
    # 1. Garante que temos apenas o número do disco (trata tanto "9" quanto "\\.\PHYSICALDRIVE9")
    match = re.search(r'\d+', str(disk_number))
    if not match:
        return "Indisponível (Índice não encontrado)"

    disk_index = match.group(0)

    try:
        creationflags = 0x08000000 if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0

        # 2. Script PowerShell que busca o Serial.
        # Se for vazio, pega o PNPDeviceID, corta a parte final e remove o sufixo "&0" do Windows.
        ps_script = (
            f"$d = Get-CimInstance -ClassName Win32_DiskDrive -Filter 'Index={disk_index}'; "
            f"if ($d.SerialNumber -and $d.SerialNumber.Trim() -ne '') {{ "
            f"    Write-Output $d.SerialNumber.Trim() "
            f"}} elseif ($d.PNPDeviceID) {{ "
            f"    $parts = $d.PNPDeviceID -split '\\\\'; "
            f"    $id = $parts[-1]; "
            f"    if ($id -match '&') {{ $id = ($id -split '&')[0] }}; "
            f"    Write-Output $id "
            f"}}"
        )

        resultado = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True, text=True, timeout=10, creationflags=creationflags
        )

        serial = resultado.stdout.strip()

        # 3. Retorna o serial, ou um aviso claro se tudo falhar (não retorna vazio)
        if serial:
            return serial

    except Exception:
        pass

    return "Não detectado / Indisponível"


def detectar_ads_windows(caminho_arquivo):
    """Detecta a presença de Alternate Data Streams (ADS) em arquivos NTFS."""
    if os.name != 'nt':
        return []

    caminho_seguro = obter_caminho_io_windows(caminho_arquivo)

    streams_ocultos = []

    # Estrutura WIN32_FIND_STREAM_DATA da API do Windows
    class WIN32_FIND_STREAM_DATA(ctypes.Structure):
        _fields_ = [
            ("StreamSize", wintypes.LARGE_INTEGER),
            ("cStreamName", wintypes.WCHAR * 296)
        ]

    kernel32 = ctypes.windll.kernel32

    # --- Definindo explicitamente os tipos de argumentos e retorno ---
    # Isso evita o Access Violation por truncamento de ponteiros em sistemas 64 bits
    kernel32.FindFirstStreamW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,    # STREAM_INFO_LEVELS
        ctypes.c_void_p, # LPVOID lpFindStreamData
        wintypes.DWORD   # DWORD dwFlags
    ]
    kernel32.FindFirstStreamW.restype = ctypes.c_void_p # Retorna um HANDLE (ponteiro)

    kernel32.FindNextStreamW.argtypes = [
        ctypes.c_void_p, # HANDLE
        ctypes.c_void_p  # LPVOID lpFindStreamData
    ]
    kernel32.FindNextStreamW.restype = wintypes.BOOL

    kernel32.FindClose.argtypes = [ctypes.c_void_p]
    kernel32.FindClose.restype = wintypes.BOOL
    # ---------------------------------------------------------------------------

    FindExInfoStandard = 0
    find_data = WIN32_FIND_STREAM_DATA()

    # Inicia a busca por streams no arquivo
    handle = kernel32.FindFirstStreamW(
        wintypes.LPCWSTR(caminho_seguro),
        FindExInfoStandard,
        ctypes.byref(find_data),
        0
    )

    # Captura o valor exato de INVALID_HANDLE_VALUE para a arquitetura atual
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    # Verifica se o handle é válido antes de prosseguir
    if handle and handle != INVALID_HANDLE_VALUE:
        try:
            teve_ads_suspeito = False
            textos_ads = []

            while True:
                nome_stream = find_data.cStreamName

                # Ignora o stream de dados padrão do Windows (::$DATA)
                if nome_stream != "::$DATA":
                    tamanho = find_data.StreamSize
                    explicacao = ""

                    # 1. Identifica os tipos mais comuns de ADS e gera uma explicação
                    if ":Zone.Identifier" in nome_stream:
                        explicacao = " (Mark of the Web: Indica que o arquivo foi baixado da internet/rede externa.)"
                    elif "SmartScreen" in nome_stream:
                        explicacao = " (Dados de verificação de segurança do Windows Defender SmartScreen.)"
                    elif "encryptable" in nome_stream:
                        explicacao = " (Relacionado a criptografia do Windows, como BitLocker ou EFS.)"
                    elif "favicon" in nome_stream.lower():
                        explicacao = " (Metadados de ícone salvos por navegadores de internet.)"
                    else:
                        explicacao = " (⚠️ ORIGEM DESCONHECIDA. Pode ser metadado de software ou payload malicioso oculto.)"
                        # Se não for nenhum dos conhecidos acima, ativa o gatilho de alerta!
                        teve_ads_suspeito = True

                    texto_atual = f"ADS Oculto: {nome_stream} ({tamanho} bytes){explicacao}"

                    # 2. Tenta ler o conteúdo interno do ADS se for pequeno (< 50 KB)
                    if 0 < tamanho < 51200:
                        try:
                            # O caminho do stream é a junção do caminho seguro (suporta MAX_PATH) + o nome do stream
                            caminho_stream = f"{caminho_seguro}{nome_stream}"

                            # Abre em modo texto, ignorando erros se for um arquivo binário
                            with open(caminho_stream, 'r', encoding='utf-8', errors='ignore') as f:
                                # Lê o limite definido (500)
                                texto_lido = f.read(500)

                                # Verifica se o corte REALMENTE ocorreu LOGO APÓS ler (antes de qualquer tradução ou strip)
                                foi_cortado = (len(texto_lido) == 500)

                                conteudo = texto_lido.strip()

                                if conteudo:
                                    # --- TRADUÇÃO DOS CÓDIGOS DE ZONA DO WINDOWS ---
                                    if "ZoneId=" in conteudo:
                                        dicionario_zonas = {
                                            "0": "[Origem: Computador Local]",
                                            "1": "[Origem: Intranet Local]",
                                            "2": "[Origem: Sites Confiáveis]",
                                            "3": "[Origem: Internet / Download Externo]",
                                            "4": "[Origem: Sites Restritos]"
                                        }
                                        for id_zona, descricao in dicionario_zonas.items():
                                            conteudo = conteudo.replace(f"ZoneId={id_zona}",
                                                                        f"ZoneId={id_zona} {descricao}")
                                    # -----------------------------------------------

                                    # Formata a saída para ficar indentada no relatório
                                    conteudo_formatado = conteudo.replace('\n', '\n       ')
                                    texto_atual += f"\n   ↳ Conteúdo extraído:\n       {conteudo_formatado}"

                                    # --- AVISO DE CORTE E COMANDO POWERSHELL ---
                                    if foi_cortado:
                                        # Divide a string ":Zone.Identifier:$DATA" pelos ":" e pega apenas o nome real
                                        partes_nome = nome_stream.split(":")
                                        nome_limpo_ps = partes_nome[1] if len(partes_nome) > 1 else nome_stream
                                        nome_arquivo_isolado = os.path.basename(caminho_arquivo)

                                        texto_atual += f"\n\n   ↳ [AVISO: O conteúdo excedeu o limite de leitura e foi truncado.]"
                                        texto_atual += f"\n   ↳ Para extrair e ver o conteúdo completo no PowerShell, navegue até a pasta do arquivo e use o comando:"
                                        texto_atual += f"\n       Get-Content -Path \"{nome_arquivo_isolado}\" -Stream \"{nome_limpo_ps}\""
                                    # -----------------------------------------------

                                else:
                                    texto_atual += "\n   ↳ [Conteúdo vazio ou formato binário não legível]"
                        except Exception as e:
                            texto_atual += f"\n   ↳ [Erro ao tentar ler conteúdo: {e}]"

                    elif tamanho >= 51200:
                        # Repete a lógica de limpeza do nome do fluxo para o PowerShell
                        partes_nome = nome_stream.split(":")
                        nome_limpo_ps = partes_nome[1] if len(partes_nome) > 1 else nome_stream
                        nome_arquivo_isolado = os.path.basename(caminho_arquivo)

                        texto_atual += "\n   ↳ [Conteúdo muito grande para exibição em texto. Recomenda-se extração manual.]"
                        texto_atual += f"\n   ↳ Para extrair e ver o conteúdo completo no PowerShell, navegue até a pasta do arquivo e use o comando:"
                        texto_atual += f"\n       Get-Content -Path \"{nome_arquivo_isolado}\" -Stream \"{nome_limpo_ps}\""
                        texto_atual += f"\n   ↳ (Dica: Adicione `> arquivo_extraido.bin` no final do comando para salvá-lo em disco)"

                    # Adiciona esse ADS na lista temporária
                    textos_ads.append(texto_atual)

                # Vai para o próximo stream
                if not kernel32.FindNextStreamW(handle, ctypes.byref(find_data)):
                    break
        finally:
            kernel32.FindClose(handle)

        # 3. Monta o bloco final adicionando o alerta geral apenas se necessário
        if textos_ads:
            streams_ocultos.append("⚠️ AVISO NTFS: Fluxos de Dados Ocultos (ADS) detectados!")

            if teve_ads_suspeito:
                streams_ocultos.append(
                    "   ↳ ALERTA PERICIAL: Foi detectado um fluxo anormal. Verifique possível ocultação de dados ou malware.")
            else:
                streams_ocultos.append(
                    "   ↳ Nota: Apenas marcações normais do sistema/navegador foram encontradas neste arquivo.")

            # Junta os textos lidos com o aviso principal
            streams_ocultos.extend(textos_ads)

    return streams_ocultos


def formatar_bytes_dinamico(tamanho_bytes: int) -> str:
    """Converte bytes para a unidade de medida mais adequada (KB, MB, GB, TB)."""
    if not isinstance(tamanho_bytes, (int, float)) or tamanho_bytes == 0:
        return "0 B"

    unidades = ["B", "KB", "MB", "GB", "TB", "PB"]
    indice = 0
    valor = float(tamanho_bytes)

    while valor >= 1024 and indice < len(unidades) - 1:
        valor /= 1024
        indice += 1

    # Retorna formatado com vírgula no padrão brasileiro
    return f"{valor:.2f}".replace(".", ",") + f" {unidades[indice]}"


def estimar_tamanho_dispositivo_sem_uac(
    device_path: str,
    *,
    mapa_tamanhos: dict[str, int] | None = None,
) -> int:
    """Estima o tamanho em bytes de um volume lógico ou PhysicalDrive sem exigir privilégios UAC.

    Utilizado como fallback quando ``obter_tamanho_dispositivo_seguro()`` retorna ``0``
    (Erro 5 em discos fixos/PhysicalDrive sob usuário padrão).
    """
    chave = str(device_path or "").strip().upper()
    if not chave:
        return 0

    if mapa_tamanhos:
        valor_cache = mapa_tamanhos.get(chave, 0)
        if valor_cache and valor_cache > 0:
            return int(valor_cache)

    m_vol = re.match(r"^(?:\\\\\.\\)?([A-Z]):\\?$", chave)
    if m_vol:
        letra = m_vol.group(1)
        try:
            return int(shutil.disk_usage(f"{letra}:\\").total)
        except Exception:
            return 0

    if re.match(r"^\\\\\.\\PHYSICALDRIVE\d+$", chave):
        for disco in listar_discos_fisicos_windows():
            if str(disco.get("device_id", "")).strip().upper() == chave:
                try:
                    return int(disco.get("size", 0))
                except (ValueError, TypeError):
                    return 0

    return 0


def obter_info_volume(caminho):
    """Obtém o rótulo (Label), Serial, Sistema de Arquivos e Capacidade da unidade selecionada."""
    if os.name != 'nt':
        return None

    try:
        # Garante o formato "E:\" que a API do Windows exige
        drive = os.path.splitdrive(caminho)[0] + "\\"

        MAX_PATH = 260
        volume_name_buffer = ctypes.create_unicode_buffer(MAX_PATH + 1)
        file_system_name_buffer = ctypes.create_unicode_buffer(MAX_PATH + 1)
        serial_number = wintypes.DWORD()
        max_component_length = wintypes.DWORD()
        file_system_flags = wintypes.DWORD()

        kernel32 = ctypes.windll.kernel32

        kernel32.GetVolumeInformationW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        kernel32.GetVolumeInformationW.restype = wintypes.BOOL

        kernel32.GetDiskFreeSpaceExW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_ulonglong),
            ctypes.POINTER(ctypes.c_ulonglong),
            ctypes.POINTER(ctypes.c_ulonglong),
        ]
        kernel32.GetDiskFreeSpaceExW.restype = wintypes.BOOL

        kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetDriveTypeW.restype = wintypes.UINT

        # 1. Tenta obter Rótulo, Serial e FS (tamanhos de buffer em WCHARs, não em bytes)
        sucesso = kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(drive),
            volume_name_buffer,
            len(volume_name_buffer),
            ctypes.byref(serial_number),
            ctypes.byref(max_component_length),
            ctypes.byref(file_system_flags),
            file_system_name_buffer,
            len(file_system_name_buffer)
        )

        # 2. Tenta obter o tamanho total da unidade
        total_bytes = ctypes.c_ulonglong(0)
        free_bytes_caller = ctypes.c_ulonglong(0)
        free_bytes_total = ctypes.c_ulonglong(0)

        sucesso_tamanho = kernel32.GetDiskFreeSpaceExW(
            ctypes.c_wchar_p(drive),
            ctypes.byref(free_bytes_caller),
            ctypes.byref(total_bytes),
            ctypes.byref(free_bytes_total)
        )

        # Identifica se é uma mídia óptica (DRIVE_CDROM = 5)
        tipo_unidade = kernel32.GetDriveTypeW(ctypes.c_wchar_p(drive))

        # Formata o texto de capacidade
        if sucesso_tamanho and total_bytes.value > 0:
            tamanho_bytes = total_bytes.value

            # Usa a nova função dinâmica
            tamanho_dinamico = formatar_bytes_dinamico(tamanho_bytes)
            bytes_str = f"{tamanho_bytes:,}".replace(",", ".")

            if tipo_unidade == 5:
                # Tratamento especial forense para mídias ópticas
                str_capacidade = f"{tamanho_dinamico} ({bytes_str} bytes) [Nota: Em mídias ópticas, este é o tamanho da sessão gravada, não a capacidade física do disco]"
            else:
                str_capacidade = f"{tamanho_dinamico} ({bytes_str} bytes)"
        else:
            str_capacidade = "[Indisponível - Mídia vazia, corrompida ou formato inacessível pelo Windows]"

        # 3. Monta o dicionário de retorno
        if sucesso:
            # Formata o serial no padrão clássico hexadecimal do Windows (XXXX-XXXX)
            serial_hex = f"{serial_number.value:08X}"
            serial_formatado = f"{serial_hex[:4]}-{serial_hex[4:]}"

            return {
                'unidade': drive,
                'rotulo': volume_name_buffer.value or "[Sem Rótulo]",
                'serial': serial_formatado,
                'sistema_arquivos': file_system_name_buffer.value,
                'capacidade': str_capacidade
            }
    except Exception:
        pass
    return None
