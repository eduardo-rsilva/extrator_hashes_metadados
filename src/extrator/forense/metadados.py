# -*- coding: utf-8 -*-
import datetime as dt
from email import policy
from email.parser import BytesParser
import json
import math
import mimetypes
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

from ..caminhos import obter_caminho_curto_dos, obter_caminho_exiftool, obter_caminho_io_windows
from ..constantes import (
    FORMATOS_ATALHOS,
    FORMATOS_AUDIO,
    FORMATOS_COMPACTADOS,
    FORMATOS_EMAIL_EML,
    FORMATOS_EMAIL_MSG,
    FORMATOS_EXECUTAVEIS,
    FORMATOS_IMAGEM,
    FORMATOS_KML,
    FORMATOS_OFFICE_LEGADO,
    FORMATOS_OFFICE_XML,
    FORMATOS_PDF,
    FORMATOS_RTF,
    FORMATOS_TORRENT,
    FORMATOS_VIDEO,
)
from .bibliotecas import (
    HAS_CV2,
    HAS_EXTRACT_MSG,
    HAS_LNKPARSE,
    HAS_OLEFILE,
    HAS_PEFILE,
    HAS_PIL,
    HAS_PYMEDIAINFO,
    HAS_PYPDF,
    HAS_TINYTAG,
    Image,
    LnkParse3,
    MediaInfo,
    PdfReader,
    TinyTag,
    cv2,
    extract_msg,
    obter_motor_magic,
    olefile,
    pefile,
)
from .sistema_windows import detectar_ads_windows, identificar_arquitetura_executavel

_EXIFTOOL_FLAGS_PADRAO = (
    "-charset", "filename=utf8",
    "-charset", "utf8",
    "-j", "-G", "-a", "-ee",
    "-api", "largefilesupport=1",
    "-c", "%+.6f",
    "-@", "-",
)


def _executar_exiftool(
    caminho_exiftool: str,
    caminho_arquivo: str,
    *,
    timeout: int = 15,
    args: list[str] | None = None,
) -> dict | None:
    """Executa o ExifTool com as flags forenses padrão (UTF-8 via stdin) e retorna o 1º objeto JSON."""
    flags = list(_EXIFTOOL_FLAGS_PADRAO) if args is None else list(args)
    usa_argfile_stdin = "-@" in flags
    if usa_argfile_stdin:
        cmd = [caminho_exiftool, *flags]
        stdin_payload = f"{caminho_arquivo}\n"
    else:
        cmd = [caminho_exiftool, *flags, caminho_arquivo]
        stdin_payload = None

    processo = subprocess.run(
        cmd,
        input=stdin_payload,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=0x08000000 if os.name == "nt" else 0,
    )
    if processo.returncode == 0 and processo.stdout and processo.stdout.strip():
        dados_json = json.loads(processo.stdout)
        if dados_json:
            return dados_json[0]
    return None


def obter_metadados_avancados(caminho_arquivo, extrair_raw=False, mime_pre_calculado=None, cabecalho_hex_pre_calculado=None):
    """Distribui o arquivo para o extrator correto baseado na extensão."""
    # 1. Salva o caminho/nome originais intactos para extensão, heurísticas, ExifTool UTF-8 e exibição
    caminho_original = caminho_arquivo
    nome_arquivo_original = os.path.basename(caminho_original)
    extensao = os.path.splitext(nome_arquivo_original)[1].lstrip('.').lower()

    # 2. Caminho seguro para I/O Python/Win32 (preserva \\?\ acima de MAX_PATH mesmo sem 8.3)
    caminho_arquivo = obter_caminho_io_windows(caminho_original)
    # 3. Caminho 8.3 dedicado a bibliotecas C/C++ nativas (MediaInfo, OpenCV)
    caminho_curto_c = obter_caminho_curto_dos(caminho_original)
    # 4. Caminho Unicode limpo (sem \\?\) enviado via stdin UTF-8 ao ExifTool
    caminho_exiftool_alvo = (
        os.path.abspath(os.path.normpath(caminho_original))
        if os.name == "nt" and caminho_original
        else caminho_original
    )
    if caminho_exiftool_alvo.startswith("\\\\?\\UNC\\"):
        caminho_exiftool_alvo = "\\\\" + caminho_exiftool_alvo[8:]
    elif caminho_exiftool_alvo.startswith("\\\\?\\"):
        caminho_exiftool_alvo = caminho_exiftool_alvo[4:]

    metadados_extras = []
    raw_dump = []
    extensao_falsa_detectada = None
    flags_video = {
        "teve_fps_geral": False,
        "teve_fps_min_max": False,
    }

    # --- DETECÇÃO DE MAGIC BYTES VIA PYTHON-MAGIC ---
    try:
        # Aproveita a leitura já feita na extração de entropia, evitando I/O duplicado no disco
        if mime_pre_calculado and not mime_pre_calculado.startswith("erro_"):
            mime_verdadeiro = mime_pre_calculado
        else:
            m = obter_motor_magic()
            # Lê os bytes pelo Python para evitar bug de encoding de caminho do libmagic no Windows
            with open(caminho_arquivo, 'rb') as f_magic:
                cabecalho_magic = f_magic.read(2048)
            mime_verdadeiro = m.from_buffer(cabecalho_magic).lower()

        if mime_verdadeiro and mime_verdadeiro not in ("application/octet-stream", "application/x-empty", "inode/x-empty"):
            # Mapeamento robusto entre MIME types e extensões esperadas
            mime_map = {
                'image/jpeg': ['jpg', 'jpeg', 'jpe', 'jfif'],
                'image/png': ['png'],
                'image/gif': ['gif'],
                'image/webp': ['webp'],
                'image/bmp': ['bmp', 'dib'],
                'image/x-ms-bmp': ['bmp', 'dib'],
                'image/heic': ['heic', 'heif'],
                'image/heif': ['heif', 'heic'],
                'image/tiff': ['tif', 'tiff', 'dng', 'cr2', 'nef', 'arw', 'orf', 'rw2', 'pef', 'srw'],
                'video/mp4': ['mp4', 'm4v', 'mov', '3gp'],
                'video/x-m4v': ['m4v', 'mp4'],
                'video/quicktime': ['mov', 'qt', 'mp4'],
                'video/x-msvideo': ['avi'],
                'video/x-matroska': ['mkv', 'mka', 'webm'],
                'video/x-ms-asf': ['wmv', 'wma', 'asf', 'asx'],
                'audio/mpeg': ['mp3', 'mp2', 'mpga'],
                'audio/wav': ['wav'],
                'audio/x-wav': ['wav'],
                'audio/flac': ['flac'],
                'audio/x-flac': ['flac'],
                'audio/ogg': ['ogg', 'oga', 'opus', 'spx'],
                'audio/opus': ['opus', 'ogg'],
                'audio/x-m4a': ['m4a', 'm4b', 'mp4'],
                'audio/mp4': ['m4a', 'm4b', 'aac', 'mp4'],
                'audio/amr': ['amr'],
                'application/pdf': ['pdf'],
                'application/zip': ['zip', 'docx', 'xlsx', 'pptx', 'apk', 'kmz'],
                'application/x-rar': ['rar'],
                'application/vnd.rar': ['rar'],
                'application/x-7z-compressed': ['7z'],
                'application/gzip': ['gz', 'tgz'],
                'application/x-gzip': ['gz', 'tgz'],
                'application/x-dosexec': ['exe', 'dll', 'sys'],
                'application/msword': ['doc', 'xls', 'ppt', 'msi', 'msg'],
                'application/x-ole-storage': ['doc', 'xls', 'ppt', 'msi', 'msg', 'vsd', 'pub'],
                'application/cdfv2': ['doc', 'xls', 'ppt', 'msi', 'msg', 'vsd', 'pub'],
                'application/vnd.ms-outlook': ['msg'],
                'application/x-msi': ['msi'],
                'application/vnd.ms-excel': ['xls'],
                'application/vnd.ms-powerpoint': ['ppt'],
                'application/x-ms-shortcut': ['lnk'],
                'text/rtf': ['rtf'],
                'application/x-rtf': ['rtf'],
                'application/rtf': ['rtf'],
                'text/plain': ['txt', 'csv', 'json', 'py', 'js', 'html', 'log'],
                'text/xml': ['xml', 'kml', 'gpx'],
                'application/xml': ['xml', 'kml', 'gpx'],
                'application/vnd.google-earth.kml+xml': ['kml'],
                'application/vnd.google-earth.kmz': ['kmz'],
                'application/gpx+xml': ['gpx'],
                # Inclusão dos tipos MIME específicos de OpenXML (para versões mais recentes do libmagic)
                'application/vnd.openxmlformats-officedocument.wordprocessingml.document': ['docx'],
                'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': ['xlsx'],
                'application/vnd.openxmlformats-officedocument.presentationml.presentation': ['pptx'],
                'application/vnd.android.package-archive': ['apk']
            }

            # 1. Procura as extensões válidas interceptando famílias de executáveis primeiro
            if 'dosexec' in mime_verdadeiro or 'portable-executable' in mime_verdadeiro:
                # Família Windows (PE)
                extensoes_esperadas = ['exe', 'dll', 'sys', 'ocx', 'scr', 'cpl', '']
            elif 'x-executable' in mime_verdadeiro or 'x-pie-executable' in mime_verdadeiro or 'x-sharedlib' in mime_verdadeiro:
                # Família Linux / Android (ELF)
                extensoes_esperadas = ['elf', 'so', 'ko', '']
            elif 'mach-binary' in mime_verdadeiro:
                # Família macOS / iOS (Mach-O)
                extensoes_esperadas = ['dylib', 'kext', '']
            else:
                # Se não for nenhum executável de sistema, busca no dicionário exato
                extensoes_esperadas = mime_map.get(mime_verdadeiro)

            # 2. Se a assinatura não estiver no mime_map, consulta o arquivo 'mime.types' (banco de dados padronizado)
            if not extensoes_esperadas:
                extensoes_sistema = mimetypes.guess_all_extensions(mime_verdadeiro)
                extensoes_esperadas = [ext.lstrip('.').lower() for ext in
                                       extensoes_sistema] if extensoes_sistema else []

            # =====================================================================
            # Extração Heurística Dinâmica
            # =====================================================================
            # Se o arquivo não estava no mime_map e também falhou no mime.types,
            # o programa deduz a extensão a partir do próprio nome do formato
            if not extensoes_esperadas and '/' in mime_verdadeiro:
                # Pega a parte depois da barra (ex: "audio/x-flac" vira "x-flac")
                subtipo = mime_verdadeiro.split('/')[-1].lower()

                # Remove o prefixo legado "x-" se existir (ex: "x-flac" vira "flac")
                if subtipo.startswith('x-'):
                    subtipo = subtipo[2:]

                # Remove sufixos complexos (ex: "epub+zip" vira "epub")
                subtipo = subtipo.split('+')[0]

                # Salva a dedução para forçar o alerta forense
                extensoes_esperadas = [subtipo]
            # =====================================================================

            # 3. A lógica original continua intacta: Se achou extensões esperadas e a atual não bate
            if extensoes_esperadas and (extensao not in extensoes_esperadas):
                ext_apresentada = f".{extensao}" if extensao else "(sem extensão)"

                # 1. TRATAMENTO ESPECÍFICO PARA ARQUIVOS DE TEXTO (Suavização total)
                if mime_verdadeiro == 'text/plain':
                    whitelist_texto = ['txt', 'csv', 'json', 'py', 'js', 'html', 'log', 'pm', 'pl', 'xml', 'md',
                                       'ini', 'cfg', 'bat', 'sh', 'ps1', 'css', 'sql', 'php', 'rb', 'java', 'c',
                                       'cpp', 'cs', 'h']

                    if extensao in whitelist_texto:
                        metadados_extras.append("")
                        metadados_extras.append(
                            f"ℹ️ INFORMAÇÃO: Extensão de texto/código (.{extensao}) confirmada estruturalmente como {mime_verdadeiro.upper()}.")
                        metadados_extras.append("")
                    else:
                        # Aviso amarelo/moderado para textos com extensões exóticas (ex: .pc, .conf, .yaml)
                        metadados_extras.append("")
                        metadados_extras.append("⚠️ AVISO: EXTENSÃO INCOMUM PARA ARQUIVO DE TEXTO ⚠️")
                        metadados_extras.append(f"   ↳ Extensão Atual: {ext_apresentada}")
                        metadados_extras.append(f"   ↳ Estrutura Real: {mime_verdadeiro.upper()}")
                        metadados_extras.append(
                            "   ↳ Nota: O arquivo possui estrutura de texto puro, mas usa uma extensão não mapeada nos padrões comuns.")
                        metadados_extras.append("")

                    # Não forçamos a troca da extensão para evitar quebrar parsers de texto

                else:
                    # 2. ALERTA FORENSE PARA ADULTERAÇÕES REAIS (Exe, PDF, Zip, Midias, etc.)
                    # Usa os dados que a Thread principal já injetou, sem tocar no disco rígido novamente!
                    cabecalho_hex = cabecalho_hex_pre_calculado if cabecalho_hex_pre_calculado else "VAZIO"
                    metadados_extras.append("")
                    metadados_extras.append(
                        "⚠️ ALERTA FORENSE: POSSÍVEL ADULTERAÇÃO DE EXTENSÃO DETECTADA (Magic Bytes) ⚠️")
                    metadados_extras.append(f"   ↳ Extensão Apresentada: {ext_apresentada}")
                    metadados_extras.append(f"   ↳ Formato Estrutural Detectado: {mime_verdadeiro.upper()}")
                    metadados_extras.append(f"   ↳ Primeiros Bytes (Offset 0): {cabecalho_hex}")
                    metadados_extras.append(
                        f"   ↳ Nota: A extensão do arquivo pode estar mascarando sua verdadeira estrutura ou ser uma variação não mapeada (Assinatura detectada: {mime_verdadeiro.upper()}).")

                    # Preenche a nova variável com o primeiro formato da lista de extensões esperadas (o mais provável)
                    extensao_falsa_detectada = extensoes_esperadas[0].upper()

                    # 3. TRATAMENTO INTELIGENTE DE FAMÍLIAS MULTI-EXTENSÃO
                    if mime_verdadeiro == 'application/zip':
                        formato_detectado = 'zip'
                        try:
                            with zipfile.ZipFile(caminho_arquivo, 'r') as z:
                                arquivos_internos = z.namelist()
                                if 'word/document.xml' in arquivos_internos:
                                    formato_detectado = 'docx'
                                elif 'xl/workbook.xml' in arquivos_internos:
                                    formato_detectado = 'xlsx'
                                elif 'ppt/presentation.xml' in arquivos_internos:
                                    formato_detectado = 'pptx'
                                elif 'AndroidManifest.xml' in arquivos_internos:
                                    formato_detectado = 'apk'
                        except Exception:
                            pass

                        metadados_extras.append(
                            f"   ↳ Diagnóstico Interno: O contêiner ZIP foi identificado compatível com o formato .{formato_detectado.upper()}.")
                        metadados_extras.append("")
                        extensao = formato_detectado
                        extensao_falsa_detectada = formato_detectado.upper()

                    elif mime_verdadeiro in ('application/msword', 'application/x-ole-storage', 'application/cdfv2'):
                        formato_detectado = 'doc'
                        try:
                            if HAS_OLEFILE and olefile.isOleFile(caminho_arquivo):
                                with olefile.OleFileIO(caminho_arquivo) as ole:
                                    if ole.exists('WordDocument'):
                                        formato_detectado = 'doc'
                                    elif ole.exists('Workbook'):
                                        formato_detectado = 'xls'
                                    elif ole.exists('PowerPoint Document'):
                                        formato_detectado = 'ppt'
                                    elif ole.exists('__properties_version1.0'):
                                        formato_detectado = 'msg'
                        except Exception:
                            pass

                        metadados_extras.append(
                            f"   ↳ Diagnóstico Interno: O arquivo OLE Legado foi identificado compatível com o formato .{formato_detectado.upper()}.")
                        metadados_extras.append("")
                        extensao = formato_detectado
                        extensao_falsa_detectada = formato_detectado.upper()

                    else:
                        metadados_extras.append(
                            f"   ↳ Informação: A extração de metadados abaixo refere-se à estrutura real do arquivo (formato {mime_verdadeiro.upper()}).")
                        metadados_extras.append("")

                        # Trava de segurança: Só altera a extensão se a lista não for vazia
                        if extensoes_esperadas:
                            extensao = extensoes_esperadas[0]

    except ImportError as e:
        metadados_extras.append("")
        metadados_extras.append(f"⚠️ AVISO DE SISTEMA: Falha ao carregar motor de Magic Bytes (libmagic).")
        metadados_extras.append(f" ↳ Detalhe Técnico: {e}")
        metadados_extras.append(" ↳ O executável foi compilado sem a DLL necessária ou ela não foi encontrada.")
    except Exception as e:
        metadados_extras.append(f"⚠️ Erro ao verificar Magic Bytes com libmagic: {e}")
    # -----------------------------------------------------------------

    # Flag para controlar o ExifTool Universal no final da função
    exiftool_executado = False

    # --- DETECÇÃO DE ADS (Roda para todos os arquivos) ---
    streams = detectar_ads_windows(caminho_arquivo)
    if streams:
        metadados_extras.extend(streams)
    # -----------------------------------------------------

    # --- ANÁLISE HEURÍSTICA DE NOME DE ARQUIVO (LAVAGEM DE METADADOS) ---
    nome_base = nome_arquivo_original.lower()
    plataforma_detectada = None
    padrao_encontrado = None

    if "whatsapp" in nome_base:
        plataforma_detectada = "WhatsApp"
        padrao_encontrado = "whatsapp"
    elif nome_base.startswith("aud-") and extensao in FORMATOS_AUDIO:
        plataforma_detectada = "WhatsApp"
        padrao_encontrado = "aud-"
    elif nome_base.startswith("ptt-") and extensao in FORMATOS_AUDIO:
        plataforma_detectada = "WhatsApp"
        padrao_encontrado = "ptt-"
    elif "telegram" in nome_base:
        plataforma_detectada = "Telegram"
        padrao_encontrado = "telegram"
    elif "instagram" in nome_base:
        plataforma_detectada = "Instagram"
        padrao_encontrado = "instagram"
    elif "fb_img" in nome_base:
        plataforma_detectada = "Facebook/Messenger"
        padrao_encontrado = "fb_img"
    elif "received_" in nome_base:
        plataforma_detectada = "Facebook/Messenger"
        padrao_encontrado = "received_"
    elif "twimg" in nome_base:
        plataforma_detectada = "Twitter/X"
        padrao_encontrado = "twimg"
    elif "twitter" in nome_base:
        plataforma_detectada = "Twitter/X"
        padrao_encontrado = "twitter"

    if plataforma_detectada:
        metadados_extras.append(
            f"⚠️ ALERTA: Padrão de nomenclatura do {plataforma_detectada} detectado no título: '{padrao_encontrado}'")
        metadados_extras.append(
            f"   ↳ Nota: A plataforma {plataforma_detectada} realiza 'Metadata Stripping' (Lavagem de Metadados).")
        metadados_extras.append(
            f"   ↳ Dados originais como Câmera, GPS e Data de Criação interna são destruídos em envios via {plataforma_detectada}.")
        metadados_extras.append("")
    # --------------------------------------------------------------------

    # 1. IMAGENS (Todos os formatos visuais/imagem suportados pelo ExifTool + fallback do Pillow)
    if extensao in FORMATOS_IMAGEM:
        caminho_exiftool = obter_caminho_exiftool()
        usou_exiftool = False

        max_wait_time = 15

        # --- TENTATIVA 1: ExifTool (Forense e Completo) ---
        if caminho_exiftool:
            try:
                meta = _executar_exiftool(caminho_exiftool, caminho_exiftool_alvo, timeout=max_wait_time)
                if meta:
                    exiftool_executado = True
                    if extrair_raw:
                        raw_dump.append("\n=== EXIFTOOL (RAW) ===")
                        for key_raw, val_raw in meta.items():
                            raw_dump.append(f"{key_raw}: {val_raw}")
                    usou_exiftool = True

                    largura = meta.get('File:ImageWidth') or meta.get('Composite:ImageWidth') or meta.get(
                        'EXIF:ExifImageWidth')
                    altura = meta.get('File:ImageHeight') or meta.get('Composite:ImageHeight') or meta.get(
                        'EXIF:ExifImageHeight')
                    if largura and altura:
                        metadados_extras.append(f"Resolução: {largura}x{altura} pixels")

                    formato = meta.get('File:FileType')
                    if formato:
                        metadados_extras.append(f"Formato: {formato}")

                    dpi_x = meta.get('EXIF:XResolution') or meta.get('IFD0:XResolution')
                    dpi_y = meta.get('EXIF:YResolution') or meta.get('IFD0:YResolution')
                    if dpi_x is not None and dpi_y is not None:
                        try:
                            dpi_x_int = int(round(float(dpi_x)))
                            dpi_y_int = int(round(float(dpi_y)))
                            metadados_extras.append(f"DPI: {dpi_x_int}x{dpi_y_int}")
                        except (ValueError, TypeError):
                            if str(dpi_x).strip().lower() in ("undef", "none", "") or str(dpi_y).strip().lower() in ("undef", "none", ""):
                                metadados_extras.append("DPI: Não especificado (Padrão: 96x96)")
                            else:
                                metadados_extras.append(f"DPI: {dpi_x}x{dpi_y}")
                    else:
                        metadados_extras.append("DPI: Não especificado (Padrão: 96x96)")

                    marca = meta.get('IFD0:Make') or meta.get('EXIF:Make')
                    modelo = meta.get('IFD0:Model') or meta.get('EXIF:Model')
                    if modelo:
                        disp = f"{marca} {modelo}" if marca else modelo
                        metadados_extras.append(f"📷 Dispositivo (EXIF): {disp.strip()}")

                    data_captura = meta.get('EXIF:DateTimeOriginal') or meta.get('IFD0:ModifyDate')
                    if data_captura:
                        fuso = meta.get('EXIF:OffsetTimeOriginal') or meta.get('EXIF:OffsetTime')
                        if fuso:
                            metadados_extras.append(
                                f"⏱️ Data de Captura (EXIF): {data_captura} (Fuso: {fuso})")
                        else:
                            metadados_extras.append(f"⏱️ Data de Captura (EXIF): {data_captura}")

                    software = meta.get('IFD0:Software') or meta.get('EXIF:Software') or meta.get(
                        'XMP:CreatorTool')
                    if software:
                        metadados_extras.append(f"💻 Software/Editor: {software}")

                    gps_lat = meta.get('Composite:GPSLatitude')
                    gps_lon = meta.get('Composite:GPSLongitude')
                    if gps_lat and gps_lon:
                        try:
                            lat_float = float(gps_lat)
                            lon_float = float(gps_lon)
                            link_maps = f"https://www.google.com/maps/search/?api=1&query={lat_float:.6f},{lon_float:.6f}"
                            metadados_extras.append(
                                f"📍 GPS (Latitude, Longitude): {lat_float:.6f}, {lon_float:.6f}")
                            metadados_extras.append(f"   ↳ Visualizar no Mapa: {link_maps}")
                        except ValueError:
                            metadados_extras.append(f"📍 GPS (Bruto): {gps_lat}, {gps_lon}")

                    orientacao = meta.get('EXIF:Orientation') or meta.get('IFD0:Orientation')
                    if orientacao:
                        orientacoes = {
                            '1': 'Normal', '2': 'Espelhado horizontal', '3': 'Rotacionado 180°',
                            '4': 'Espelhado vertical', '5': 'Rotacionado 90° CCW + Espelhado horizontal',
                            '6': 'Rotacionado 90° CW', '7': 'Rotacionado 90° CW + Espelhado horizontal',
                            '8': 'Rotacionado 90° CCW'
                        }
                        desc = orientacoes.get(str(orientacao), f'Código {orientacao}')
                        metadados_extras.append(f"🔄 Orientação (EXIF): {orientacao} — {desc}")


            except subprocess.TimeoutExpired:
                nome_arq = nome_arquivo_original
                metadados_extras.append(f"⚠️ EXIFTOOL ABORTADO: Tempo limite de {max_wait_time}s excedido (Prevenção de travamento).")
                metadados_extras.append("   ↳ O arquivo é muito grande ou complexo para processamento em lote.")
                metadados_extras.append("   ↳ ORIENTAÇÃO PERICIAL: Realize a extração manualmente. Abra o CMD/PowerShell na pasta do arquivo e execute:")
                metadados_extras.append(f"   ↳ Comando: exiftool -j -G \"{nome_arq}\" > dump_metadados.json")
            except Exception as e:
                metadados_extras.append(f"⚠️ Erro ao ler metadados da imagem com ExifTool: {e}")

        else:
            pasta_esperada = "exiftool-13.59_64" if sys.maxsize > 2 ** 32 else "exiftool-13.59_32"
            metadados_extras.append(
                f"⚠️ ExifTool ausente: O programa exige a pasta '{pasta_esperada}' no diretório do executável para extrair GPS e datas reais.")

        # --- TENTATIVA 2: Fallback ou Complementar para o Pillow ---
        if not usou_exiftool or extrair_raw:
            if HAS_PIL:
                try:
                    with Image.open(caminho_arquivo) as img:
                        if not usou_exiftool:
                            metadados_extras.append(f"Resolução (Pillow): {img.width}x{img.height} pixels")
                            metadados_extras.append(f"Formato (Pillow): {img.format}")
                            metadados_extras.append(f"Modo de Cor: {img.mode}")

                        if extrair_raw:
                            raw_dump.append("\n=== PILLOW / PIL (RAW) ===")
                            for k, v in img.info.items():
                                if isinstance(v, (str, int, float, tuple)):
                                    raw_dump.append(f"{k}: {v}")
                                else:
                                    raw_dump.append(f"{k}: [Dados Binários / Estrutura Complexa]")
                except Exception as e:
                    if not usou_exiftool:
                        metadados_extras.append(f"⚠️ Erro ao ler metadados com Pillow (possivelmente não é um arquivo de imagem): {e}")
            else:
                if not usou_exiftool:
                    metadados_extras.append(
                        "⚠️ Biblioteca Pillow (PIL) ausente: Não foi possível realizar a leitura secundária da imagem.")

    # 2. VÍDEOS (Busca Abrangente Universal)
    elif extensao in FORMATOS_VIDEO:

        # --- PARTE 1: MediaInfo (Dados Estruturais e FPS Exato) ---
        if HAS_PYMEDIAINFO:
            try:
                media_info = MediaInfo.parse(caminho_curto_c)

                if extrair_raw:
                    raw_dump.append("\n=== MEDIAINFO (RAW) ===")
                    for track_raw in media_info.tracks:
                        raw_dump.append(f"--- Trilha: {track_raw.track_type} ---")
                        for key_raw, val_raw in track_raw.to_data().items():
                            if val_raw is not None:
                                raw_dump.append(f"{key_raw}: {val_raw}")
                video_track = next((t for t in media_info.tracks if t.track_type == "Video"), None)

                if not video_track:
                    metadados_extras.append("⚠️ MediaInfo não encontrou trilha de vídeo válida neste arquivo.")

                if video_track:
                    if video_track.width and video_track.height:
                        metadados_extras.append(
                            f"Resolução de exibição: {video_track.width}x{video_track.height} pixels")

                    dar = getattr(video_track, "display_aspect_ratio", None) or getattr(video_track,
                                                                                        "other_display_aspect_ratio",
                                                                                        None)
                    par = getattr(video_track, "pixel_aspect_ratio", None) or getattr(video_track,
                                                                                      "other_pixel_aspect_ratio",
                                                                                      None)

                    if isinstance(dar, list):
                        dar = dar[0] if dar else None
                    if isinstance(par, list):
                        par = par[0] if par else None

                    if dar:
                        dar_str = str(dar).strip()
                        if ":" not in dar_str:
                            try:
                                dar_float = float(dar_str)
                                if 1.77 <= dar_float <= 1.78:
                                    dar_str = f"16:9 (Widescreen) — Valor registrado: {dar_str}"
                                elif 1.33 <= dar_float <= 1.34:
                                    dar_str = f"4:3 (Tela clássica) — Valor registrado: {dar_str}"
                                elif 0.56 <= dar_float <= 0.57:
                                    dar_str = f"9:16 (Vertical/Smartphone) — Valor registrado: {dar_str}"
                                elif dar_float == 0.75:
                                    dar_str = f"3:4 (Vertical clássico) — Valor registrado: {dar_str}"
                                elif dar_float == 1.0:
                                    dar_str = f"1:1 (Quadrado) — Valor registrado: {dar_str}"
                                elif 2.33 <= dar_float <= 2.40:
                                    dar_str = f"2.35:1 / 21:9 (Formato Cinema) — Valor registrado: {dar_str}"
                            except ValueError:
                                pass
                        metadados_extras.append(f"Razão de Proporção (Display Aspect Ratio): {dar_str}")

                    if par and str(par).strip() not in ("1", "1.0", "1.00", "1.000"):
                        metadados_extras.append(
                            f"Razão do Pixel (PAR): {par} (Vídeo com pixels anamórficos/esticados)")

                    w_stored = getattr(video_track, 'stored_width', video_track.width) or video_track.width
                    h_stored = getattr(video_track, 'stored_height', video_track.height) or video_track.height

                    if str(w_stored) != str(video_track.width) or str(h_stored) != str(video_track.height):
                        metadados_extras.append(f"Resolução codificada real: {w_stored}x{h_stored} pixels")
                        metadados_extras.append(
                            "  ↳ Nota técnica: alguns decodificadores podem usar alinhamento interno adicional além do tamanho codificado; esse valor depende da ferramenta e não é uma propriedade universal do arquivo.")

                    fps = video_track.frame_rate
                    if fps:
                        metadados_extras.append(f"FPS Média/Base: {fps}")

                    if video_track.frame_rate_nominal:
                        metadados_extras.append(f"FPS Nominal: {video_track.frame_rate_nominal}")
                    if video_track.minimum_frame_rate:
                        metadados_extras.append(f"FPS Mínimo: {video_track.minimum_frame_rate}")
                    if video_track.maximum_frame_rate:
                        metadados_extras.append(f"FPS Máximo: {video_track.maximum_frame_rate}")

                    if video_track.frame_rate_nominal or fps:
                        flags_video["teve_fps_geral"] = True
                    if video_track.minimum_frame_rate or video_track.maximum_frame_rate:
                        flags_video["teve_fps_min_max"] = True

                    total_frames = video_track.frame_count
                    if total_frames:
                        metadados_extras.append(f"Total de Frames: {total_frames}")

                    duracao_ms = video_track.duration
                    if duracao_ms is not None and str(duracao_ms).strip() != "":
                        try:
                            duracao_segundos = float(duracao_ms) / 1000
                        except (ValueError, TypeError):
                            duracao_segundos = 0.0
                        if duracao_segundos > 0:
                            mins, secs = divmod(duracao_segundos, 60)
                            horas, mins = divmod(mins, 60)
                            milisegundos = int(round((duracao_segundos - int(duracao_segundos)) * 1000))
                            metadados_extras.append(
                                f"Duração Extraída (MediaInfo): {int(horas):02d}h{int(mins):02d}min{int(secs):02d},{milisegundos:03d}s")

                            if total_frames:
                                try:
                                    fps_medio_real = int(total_frames) / duracao_segundos
                                    metadados_extras.append(f"FPS Calculado (Frames/Duração): {fps_medio_real:.3f}")
                                except (ValueError, TypeError, ZeroDivisionError):
                                    pass

                    if video_track.format:
                        metadados_extras.append(f"Formato do Codec de Vídeo: {video_track.format}")
                    if video_track.color_space:
                        metadados_extras.append(f"Espaço de Cor: {video_track.color_space}")
                    if video_track.chroma_subsampling:
                        metadados_extras.append(f"Subamostragem Cromática: {video_track.chroma_subsampling}")
                    if video_track.scan_type:
                        metadados_extras.append(f"Tipo de Varredura: {video_track.scan_type}")
                    if video_track.track_id:
                        metadados_extras.append(f"ID da Trilha de Vídeo: {video_track.track_id}")

                general_track = next((t for t in media_info.tracks if t.track_type == "General"), None)
                if general_track:
                    if general_track.format:
                        metadados_extras.append(f"Formato do Container: {general_track.format}")
                    if general_track.overall_bit_rate:
                        metadados_extras.append(f"Taxa de Bits Global: {general_track.overall_bit_rate}bps")
                    if general_track.encoded_date:
                        metadados_extras.append(
                            f"Data de Codificação (MediaInfo): {general_track.encoded_date}")
                    if general_track.recorded_date:
                        metadados_extras.append(f"Data de Gravação (MediaInfo): {general_track.recorded_date}")

                    for attr, valor in general_track.__dict__.items():
                        if valor and isinstance(valor, str) and (
                                attr.startswith('com_') or attr.startswith('com.') or
                                'manufacturer' in attr.lower() or 'model' in attr.lower() or
                                'product' in attr.lower() or 'vendor' in attr.lower() or
                                'brand' in attr.lower() or 'serial' in attr.lower() or 'sn' in attr.lower()
                        ):
                            nome_limpo = attr.replace('_', '.', 1) if attr.startswith('com_') else attr
                            if attr.startswith('com_'):
                                partes = attr.split('_', 2)
                                if len(partes) >= 3:
                                    sub = partes[2].replace('_', '.', 1) if '_' in partes[2] else partes[2]
                                    nome_limpo = f"{partes[0]}.{partes[1]}.{sub}"
                            metadados_extras.append(f"📱 Dispositivo (MediaInfo): {nome_limpo} = {valor}")

                audio_track = next((t for t in media_info.tracks if t.track_type == "Audio"), None)
                if audio_track:
                    if audio_track.format:
                        metadados_extras.append(f"Codec de Áudio (MediaInfo): {audio_track.format}")
                    if audio_track.channels:
                        try:
                            qtd_canais = int(audio_track.channels)
                            canais = "Mono" if qtd_canais == 1 else "Estéreo" if qtd_canais == 2 else f"{qtd_canais} canais"
                        except (ValueError, TypeError):
                            canais = f"{audio_track.channels} canais"
                        metadados_extras.append(f"Canais de Áudio: {canais}")
                    if audio_track.sampling_rate:
                        metadados_extras.append(f"Sample Rate: {audio_track.sampling_rate}Hz")
                    if audio_track.bit_rate:
                        metadados_extras.append(f"Bitrate de Áudio: {audio_track.bit_rate}bps")
                    if audio_track.track_id:
                        metadados_extras.append(f"ID da Trilha de Áudio: {audio_track.track_id}")

                total_trilhas = len(media_info.tracks)
                if total_trilhas > 3:
                    metadados_extras.append(
                        f"⚠️ Múltiplas Trilhas Detectadas: {total_trilhas} trilhas no total(possível gravação com múltiplas fontes)")
            except Exception as e:
                metadados_extras.append(f"⚠️ Erro ao processar estrutura do vídeo com MediaInfo: {e}")

        # --- PARTE 1.5: OpenCV Fallback ou Complementar ---
        if not HAS_PYMEDIAINFO or extrair_raw:
            if HAS_CV2:
                cap = None
                try:
                    cap = cv2.VideoCapture(caminho_curto_c)
                    if cap.isOpened():
                        largura = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
                        altura = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
                        fps = cap.get(cv2.CAP_PROP_FPS)
                        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))

                        if extrair_raw:
                            raw_dump.append("\n=== OPENCV (RAW) ===")
                            raw_dump.append(f"CAP_PROP_FRAME_WIDTH: {largura}")
                            raw_dump.append(f"CAP_PROP_FRAME_HEIGHT: {altura}")
                            raw_dump.append(f"CAP_PROP_FPS: {fps}")
                            raw_dump.append(f"CAP_PROP_FRAME_COUNT: {total_frames}")
                            raw_dump.append(f"CAP_PROP_FORMAT: {cap.get(cv2.CAP_PROP_FORMAT)}")

                        if not HAS_PYMEDIAINFO:
                            if largura > 0 and altura > 0:
                                metadados_extras.append(f"Resolução do Vídeo: {largura}x{altura}")
                                divisor = math.gcd(largura, altura)
                                razao_w = largura // divisor
                                razao_h = altura // divisor
                                metadados_extras.append(f"Razão de Proporção (Calculada): {razao_w}:{razao_h}")

                            if fps > 0:
                                metadados_extras.append(f"FPS (Aproximado/CV2): {fps:.3f}")
                                if total_frames > 0:
                                    metadados_extras.append(f"Total de Frames: {total_frames}")
                                    duracao = total_frames / fps
                                    mins, secs = divmod(duracao, 60)
                                    horas, mins = divmod(mins, 60)
                                    milisegundos = int(round((duracao - int(duracao)) * 1000))
                                    metadados_extras.append(
                                        f"Duração Calculada (via FPS): {int(horas):02d}h{int(mins):02d}min{int(secs):02d},{milisegundos:03d}s")
                    else:
                        if not HAS_PYMEDIAINFO:
                            metadados_extras.append("⚠️ OpenCV falhou ao abrir o vídeo.")
                except Exception as e:
                    if not HAS_PYMEDIAINFO:
                        metadados_extras.append(f"⚠️ Erro ao processar estrutura do vídeo com OpenCV: {e}")
                finally:
                    if cap is not None:
                        try:
                            cap.release()
                        except Exception:
                            pass
            else:
                if not HAS_PYMEDIAINFO:
                    metadados_extras.append(
                        "⚠️ Bibliotecas MediaInfo e OpenCV ausentes: Impossível extrair resolução e duração estimadas.")

        # --- PARTE 2: ExifTool (Metadados Forenses de Vídeo) ---
        caminho_exiftool = obter_caminho_exiftool()
        if caminho_exiftool:
            try:
                meta = _executar_exiftool(caminho_exiftool, caminho_exiftool_alvo, timeout=20)
                if meta:
                    exiftool_executado = True
                    if extrair_raw:
                        raw_dump.append("\n=== EXIFTOOL (RAW) ===")
                        for key_raw, val_raw in meta.items():
                            raw_dump.append(f"{key_raw}: {val_raw}")
                    exif_video_telemetria = False

                    data_criacao = meta.get('QuickTime:CreateDate') or meta.get(
                        'QuickTime:ContentCreateDate')
                    data_modificacao = meta.get('QuickTime:ModifyDate')
                    if data_criacao:
                        fuso = meta.get('QuickTime:LocationInformation') or meta.get('XMP:Timezone')
                        if fuso:
                            metadados_extras.append(
                                f"⏱️ Data de Criação do Vídeo: {data_criacao}(Fuso: {fuso})")
                        else:
                            metadados_extras.append(f"⏱️ Data de Criação do Vídeo: {data_criacao}")
                        exif_video_telemetria = True
                    if data_modificacao and data_modificacao != data_criacao:
                        metadados_extras.append(f"⏱️ Data de Modificação do Vídeo: {data_modificacao}")
                        exif_video_telemetria = True

                    make = meta.get('QuickTime:Make')
                    model = meta.get('QuickTime:Model')
                    if model:
                        disp = f"{make} {model}" if make else model
                        metadados_extras.append(f"📱 Dispositivo (ExifTool):{disp.strip()}")
                        exif_video_telemetria = True

                    software = meta.get('QuickTime:Software') or meta.get('XMP:CreatorTool')
                    if software:
                        metadados_extras.append(f"💻 Software/Editor: {software}")
                        exif_video_telemetria = True

                    video_codec = meta.get('QuickTime:VideoCodec') or meta.get('RIFF:VideoCodec')
                    audio_codec = meta.get('QuickTime:AudioCodec') or meta.get('RIFF:AudioCodec')
                    if video_codec:
                        metadados_extras.append(f"Codec de Vídeo (ExifTool): {video_codec}")
                        exif_video_telemetria = True
                    if audio_codec:
                        metadados_extras.append(f"Codec de Áudio (ExifTool): {audio_codec}")
                        exif_video_telemetria = True

                    avg_bitrate = meta.get('QuickTime:AvgBitrate') or meta.get('RIFF:AvgBitRate')
                    if avg_bitrate:
                        metadados_extras.append(f"Taxa de Bits Média (ExifTool): {avg_bitrate}")
                        exif_video_telemetria = True

                    rotation = (meta.get('Composite:Rotation') or meta.get(
                        'QuickTime:Rotation') or meta.get('Track1:Rotation') or meta.get('RIFF:Rotation'))
                    if rotation:
                        metadados_extras.append(f"🔄 Rotação do Vídeo: {rotation}°")
                        exif_video_telemetria = True

                    matrix = meta.get('QuickTime:MatrixStructure') or meta.get('Track1:MatrixStructure')
                    if matrix:
                        try:
                            if isinstance(matrix, str):
                                valores_matriz = [float(v) for v in matrix.replace(',', ' ').split() if
                                                  v.strip()]
                            elif isinstance(matrix, list):
                                valores_matriz = [float(v) for v in matrix]
                            else:
                                valores_matriz = []

                            if len(valores_matriz) >= 5:
                                escala_x = valores_matriz[0]
                                escala_y = valores_matriz[4]
                                espelhamentos = []
                                if escala_x < 0: espelhamentos.append("Horizontal")
                                if escala_y < 0: espelhamentos.append("Vertical")

                                if espelhamentos:
                                    tipo_espelhamento = " + ".join(espelhamentos)
                                    metadados_extras.append(
                                        f"🪞 Espelhamento Detectado (Vídeo): Sim ({tipo_espelhamento})")
                                else:
                                    metadados_extras.append(
                                        "🪞 Espelhamento Detectado (Vídeo): Não (Orientação nativa/original)")
                                exif_video_telemetria = True
                        except Exception:
                            pass

                    gps_lat = meta.get('Composite:GPSLatitude')
                    gps_lon = meta.get('Composite:GPSLongitude')
                    if gps_lat and gps_lon:
                        try:
                            lat_float = float(gps_lat)
                            lon_float = float(gps_lon)
                            link_maps = f"https://www.google.com/maps/search/?api=1&query={lat_float:.6f},{lon_float:.6f}"
                            metadados_extras.append(
                                f"📍 GPS (Latitude, Longitude): {lat_float:.6f}, {lon_float:.6f}")
                            metadados_extras.append(f" ↳ Visualizar no Mapa: {link_maps}")
                            exif_video_telemetria = True
                        except ValueError:
                            metadados_extras.append(f"📍 GPS (Bruto): {gps_lat}, {gps_lon}")

                    gps_alt = meta.get('QuickTime:GPSAltitude')
                    if gps_alt:
                        metadados_extras.append(f"📏 Altitude GPS: {gps_alt} m")
                        exif_video_telemetria = True

                    gps_speed = meta.get('QuickTime:GPSSpeed')
                    if gps_speed:
                        metadados_extras.append(f"🏎️ Velocidade GPS: {gps_speed}")
                        exif_video_telemetria = True

                    content_id = meta.get('QuickTime:ContentIdentifier')
                    if content_id:
                        metadados_extras.append(f"🆔 Content Identifier (UUID): {content_id}")
                        exif_video_telemetria = True

                    serial = (meta.get('QuickTime:CameraSerialNumber') or meta.get(
                        'XMP:CameraSerialNumber') or meta.get('QuickTime:UniqueID') or meta.get(
                        'DJI:DeviceSerialNumber'))
                    if serial:
                        metadados_extras.append(f"🔢 Número de Série do Dispositivo: {serial}")
                        exif_video_telemetria = True

                    if not data_criacao and not model:
                        metadados_extras.append(
                            "⚠️ Metadados de autoria e data ausentes — possível remoção intencional de metadados(metadata stripping).")
                        exif_video_telemetria = True

                    metadados_str = ' '.join(str(v).lower() for v in meta.values() if v)
                    dvr_keywords = ['hikvision', 'dahua', 'intelbras', 'standalone', 'dvr', 'nvr']
                    dvr_detectado = [kw for kw in dvr_keywords if kw in metadados_str]
                    if dvr_detectado:
                        metadados_extras.append(
                            f"🎥 Indício de Câmera de Vigilância/DVR detectado: {', '.join(dvr_detectado)}")
                        exif_video_telemetria = True

                    for chave, valor in meta.items():
                        chave_lower = chave.lower()
                        if 'drone' in chave_lower or 'gimbal' in chave_lower:
                            metadados_extras.append(
                                f"🚁 Telemetria de Drone: {chave.split(':')[-1]} = {valor}")
                            exif_video_telemetria = True

                    comment = meta.get('QuickTime:Comment') or meta.get('RIFF:Comment')
                    if comment:
                        metadados_extras.append(f"Comentário do Vídeo: {comment}")
                        exif_video_telemetria = True

                    description = meta.get('QuickTime:Description')
                    if description:
                        metadados_extras.append(f"Descrição do Vídeo: {description}")
                        exif_video_telemetria = True

                    producer = meta.get('QuickTime:Producer') or meta.get('XMP:Producer')
                    if producer:
                        metadados_extras.append(f"Produtor do Vídeo: {producer}")
                        exif_video_telemetria = True

                    vendor = meta.get('QuickTime:Vendor')
                    if vendor:
                        metadados_extras.append(f"Fabricante (Vendor): {vendor}")
                        exif_video_telemetria = True

                    riff_software = meta.get('RIFF:Software')
                    if riff_software and not software:
                        metadados_extras.append(f"Software do Container (RIFF): {riff_software}")
                        exif_video_telemetria = True

                    if not exif_video_telemetria:
                        metadados_extras.append(
                            "ℹ️ ExifTool analisou o vídeo, mas não encontrou metadados forenses adicionais(GPS, dispositivo, data de criação).")


            except subprocess.TimeoutExpired:
                nome_arq = nome_arquivo_original
                metadados_extras.append("⚠️ EXIFTOOL ABORTADO: Tempo limite de 20s excedido (Prevenção de travamento).")
                metadados_extras.append("   ↳ O vídeo é muito extenso para processamento em lote.")
                metadados_extras.append("   ↳ ORIENTAÇÃO PERICIAL: Realize a extração manualmente. Abra o CMD/PowerShell na pasta do arquivo e execute:")
                metadados_extras.append(f"   ↳ Comando: exiftool -j -G \"{nome_arq}\" > dump_metadados.json")
            except Exception as e:
                metadados_extras.append(f"⚠️ Erro ao ler metadados forenses do vídeo com ExifTool: {e}")
        else:
            pasta_esperada = "exiftool-13.59_64" if sys.maxsize > 2 ** 32 else "exiftool-13.59_32"
            metadados_extras.append(
                f"⚠️ ExifTool ausente: Não foi possível extrair GPS, dispositivo e data de criação do vídeo.Pasta esperada: '{pasta_esperada}'.")

    # 3. PDFs
    elif extensao in FORMATOS_PDF:
        if HAS_PYPDF:
            try:
                reader = PdfReader(caminho_arquivo)
                metadados_extras.append(f"Total de Páginas: {len(reader.pages)}")
                meta = reader.metadata

                if extrair_raw and meta:
                    raw_dump.append("\n=== PYPDF (RAW) ===")
                    for key_raw, val_raw in meta.items():
                        raw_dump.append(f"{key_raw}: {val_raw}")

                extraiu_algo = False
                if meta:
                    if meta.title:
                        metadados_extras.append(f"Título: {meta.title}")
                        extraiu_algo = True
                    if meta.author:
                        metadados_extras.append(f"Autor: {meta.author}")
                        extraiu_algo = True
                    if meta.creator:
                        metadados_extras.append(f"Criador/Software: {meta.creator}")
                        extraiu_algo = True

                if not extraiu_algo:
                    metadados_extras.append("ℹ️ Metadados de Autoria ou Título não localizados neste PDF.")

            except Exception as e:
                metadados_extras.append(f"⚠️ Erro ao tentar processar PDF com pypdf: {e}")
        else:
            metadados_extras.append(
                "⚠️ Biblioteca pypdf ausente: Não foi possível extrair os metadados do PDF.")

    # 4. PACOTE OFFICE (docx, xlsx, pptx)
    elif extensao in FORMATOS_OFFICE_XML:
        try:
            with zipfile.ZipFile(caminho_arquivo, 'r') as z:
                if 'docProps/core.xml' in z.namelist():
                    conteudo_xml = z.read('docProps/core.xml')
                    root = ET.fromstring(conteudo_xml)
                    extraiu_algo = False

                    ns = {
                        'dc': 'http://purl.org/dc/elements/1.1/',
                        'cp': 'http://schemas.openxmlformats.org/package/2006/metadata/core-properties'
                    }

                    criador = root.find('.//dc:creator', ns)
                    modificador = root.find('.//cp:lastModifiedBy', ns)
                    titulo = root.find('.//dc:title', ns)

                    if criador is not None and criador.text:
                        metadados_extras.append(f"Autor (Office): {criador.text}")
                        extraiu_algo = True
                    if modificador is not None and modificador.text:
                        metadados_extras.append(f"Último a Modificar (Office): {modificador.text}")
                        extraiu_algo = True
                    if titulo is not None and titulo.text:
                        metadados_extras.append(f"Título Interno (Office): {titulo.text}")
                        extraiu_algo = True

                    if extrair_raw:
                        raw_dump.append("\n=== OFFICE CORE.XML (RAW) ===")
                        for elem in root.iter():
                            tag = elem.tag.split('}')[-1] if '}' in elem.tag else elem.tag
                            if elem.text and elem.text.strip():
                                raw_dump.append(f"{tag}: {elem.text.strip()}")

                    if not extraiu_algo:
                        metadados_extras.append(
                            "ℹ️ Metadados de autoria (Office XML) não localizados ou removidos.")
                else:
                    metadados_extras.append(
                        "⚠️ Arquivo Office inválido: A estrutura XML esperada (docProps/core.xml) não foi encontrada.")

        except zipfile.BadZipFile:
            metadados_extras.append(
                "⚠️ Erro ao ler Office: O arquivo está corrompido ou não é um ZIP válido (arquivos .docx/.xlsx/.pptx são ZIPs internamente).")
        except ET.ParseError:
            metadados_extras.append("⚠️ Erro ao ler Office: O XML de metadados está malformado ou corrompido.")
        except Exception as e:
            metadados_extras.append(f"⚠️ Erro ao tentar processar metadados XML do Office: {e}")

    # 5. PACOTE OFFICE LEGADO (doc, xls, ppt)
    elif extensao in FORMATOS_OFFICE_LEGADO:
        if HAS_OLEFILE:
            try:
                if olefile.isOleFile(caminho_arquivo):
                    with olefile.OleFileIO(caminho_arquivo) as ole:
                        meta = ole.get_metadata()
                        extraiu_algo = False

                        def decodificar(valor):
                            if isinstance(valor, bytes):
                                return valor.decode('utf-8', errors='ignore')
                            return str(valor) if valor else None

                        autor = decodificar(getattr(meta, 'author', None))
                        modificador = decodificar(getattr(meta, 'last_saved_by', None))
                        titulo = decodificar(getattr(meta, 'title', None))

                        if autor and autor != "None":
                            metadados_extras.append(f"Autor (Legacy): {autor}")
                            extraiu_algo = True
                        if modificador and modificador != "None":
                            metadados_extras.append(f"Último a Modificar (Legacy): {modificador}")
                            extraiu_algo = True
                        if titulo and titulo != "None":
                            metadados_extras.append(f"Título Interno (Legacy): {titulo}")
                            extraiu_algo = True

                        if extrair_raw:
                            raw_dump.append("\n=== OLEFILE METADATA (RAW) ===")
                            for prop, val in meta.__dict__.items():
                                if val:
                                    raw_dump.append(f"{prop}: {decodificar(val)}")

                        if not extraiu_algo:
                            metadados_extras.append(
                                "ℹ️ Metadados avançados (título, autoria) não localizados ou arquivo lavado.")
                else:
                    metadados_extras.append(
                        "⚠️ O arquivo possui extensão legada, mas não é um formato OLE válido.")
            except Exception as e:
                metadados_extras.append(f"⚠️ Erro ao ler o arquivo Office legado: {e}")
        else:
            metadados_extras.append(
                "⚠️ Biblioteca ausente: O módulo 'olefile' não foi encontrado. Impossível analisar arquivos do Office 97-2003.")

    # 6. ATALHOS DO WINDOWS (.lnk)
    elif extensao in FORMATOS_ATALHOS:
        if HAS_LNKPARSE:
            try:
                with open(caminho_arquivo, 'rb') as indata:
                    lnk = LnkParse3.lnk_file(indata)
                    extraiu_algo = False

                    dados = lnk.get_json()
                    if extrair_raw and dados:
                        raw_dump.append("\n=== LNKPARSE3 (RAW JSON) ===")
                        raw_dump.extend(json.dumps(dados, indent=2, ensure_ascii=False, default=str).splitlines())

                    info_link = dados.get('link_info', {})
                    if info_link:
                        caminho_base = info_link.get('local_base_path')
                        if caminho_base:
                            metadados_extras.append(f"Caminho Alvo (Local): {caminho_base}")
                            extraiu_algo = True

                        loc_info = info_link.get('location_info', {})
                        if loc_info:
                            vol_label = loc_info.get('volume_label')
                            if vol_label:
                                metadados_extras.append(f"Rótulo do Volume: {vol_label}")
                                extraiu_algo = True

                            serial = loc_info.get('drive_serial_number')
                            if serial:
                                if isinstance(serial, int):
                                    serial_fmt = hex(serial).upper().replace('0X', '')
                                else:
                                    serial_fmt = str(serial).upper()
                                metadados_extras.append(f"Serial do Volume (Hex): {serial_fmt}")
                                extraiu_algo = True

                    info_dados = dados.get('data', {})
                    if info_dados:
                        caminho_relativo = info_dados.get('relative_path')
                        if caminho_relativo:
                            metadados_extras.append(f"Caminho Alvo (Relativo): {caminho_relativo}")
                            extraiu_algo = True

                        dir_trab = info_dados.get('working_dir')
                        if dir_trab:
                            metadados_extras.append(f"Diretório de Trabalho: {dir_trab}")
                            extraiu_algo = True

                        args = info_dados.get('command_line_arguments')
                        if args:
                            metadados_extras.append(f"Argumentos (Execução): {args}")
                            extraiu_algo = True

                        desc = info_dados.get('description') or info_dados.get('name_string')
                        if desc:
                            metadados_extras.append(f"Descrição/Nome Interno: {desc}")
                            extraiu_algo = True

                    info_extra = dados.get('extra_data', {})
                    tracker = info_extra.get('TRACKER_DATA_BLOCK', {})
                    mac = tracker.get('mac_address')
                    if mac:
                        metadados_extras.append(f"MAC Address de Origem: {mac}")
                        extraiu_algo = True
                    else:
                        metadados_extras.append("MAC Address de Origem: [Não localizado neste atalho]")

                    if not extraiu_algo:
                        metadados_extras.append(
                            "ℹ️ O alvo deste atalho está ofuscado ou aponta para um item virtual do Windows (Shell Item ID).")
            except Exception as e:
                metadados_extras.append(f"⚠️ Erro ao analisar atalho .lnk: {e}")
        else:
            metadados_extras.append(
                "⚠️ Biblioteca ausente: O módulo 'LnkParse3' não foi encontrado. Análise de atalhos indisponível.")

    # 7. EXECUTÁVEIS E DLLs (.exe, .dll, .sys)
    elif extensao in FORMATOS_EXECUTAVEIS:
        if HAS_PEFILE:
            pe = None
            try:
                pe = pefile.PE(caminho_arquivo)
                if extrair_raw:
                    raw_dump.append("\n=== PEFILE (RAW INFO) ===")
                    try:
                        linhas_limpas = [linha.strip() for linha in pe.dump_info().splitlines() if
                                         linha.strip()]
                        bloco_gigante = "\n".join(linhas_limpas)
                        raw_dump.append(bloco_gigante)
                    except Exception:
                        pass

                timestamp = pe.FILE_HEADER.TimeDateStamp
                data_compilacao = dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).strftime(
                    '%d/%m/%Y %H:%M:%S UTC')
                metadados_extras.append(f"Data de Compilação (TimeDateStamp): {data_compilacao}")

                try:
                    dir_seguranca = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                        pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']]
                    if dir_seguranca.VirtualAddress > 0 and dir_seguranca.Size > 0:
                        metadados_extras.append(
                            "Assinatura Digital: ✅ PRESENTE (Contém certificado Authenticode)")
                    else:
                        metadados_extras.append(
                            "Assinatura Digital: ⚠️ AUSENTE (Arquivo não assinado - Suspeito se disser ser do Windows/Microsoft)")
                except Exception:
                    metadados_extras.append("Assinatura Digital: [Erro ao verificar]")

                if hasattr(pe, 'FileInfo'):
                    for fileinfo in pe.FileInfo:
                        for info in fileinfo:
                            if hasattr(info, 'StringTable'):
                                for st in info.StringTable:
                                    for entrada in st.entries.items():
                                        chave = entrada[0].decode('utf-8', errors='ignore')
                                        valor = entrada[1].decode('utf-8', errors='ignore')
                                        if chave in ['OriginalFilename', 'CompanyName', 'FileDescription']:
                                            metadados_extras.append(f"{chave}: {valor}")

            except Exception as e:
                msg_erro = str(e)

                # Intercepta especificamente o erro de cabeçalho NE do pefile
                if 'Invalid NT Headers signature' in msg_erro:
                    arquitetura = identificar_arquitetura_executavel(caminho_arquivo)

                    if arquitetura == "NE (16-bits Legado - Windows 3.x)":
                        metadados_extras.append(
                            "ℹ️ Executável Legado de 16-bits (Formato NE). Extração de metadados internos não suportada, mas integridade e hashes garantidos.")
                    else:
                        metadados_extras.append(f"⚠️ Erro ao ler metadados do PE: {msg_erro}")
                else:
                    # Se for outro erro de PE, exibe normalmente
                    metadados_extras.append(f"⚠️ Erro ao ler metadados do PE (Executável): {msg_erro}")
            finally:
                if pe is not None:
                    try:
                        pe.close()
                    except Exception:
                        pass
        else:
            metadados_extras.append(
                "⚠️ Biblioteca ausente: O módulo 'pefile' não foi encontrado. Impossível extrair dados do executável.")

    # 8. E-MAILS EXPORTADOS (.eml, .msg)
    elif extensao in FORMATOS_EMAIL_EML:
        try:
            with open(caminho_arquivo, 'rb') as f:
                msg = BytesParser(policy=policy.default).parse(f)
                extraiu_algo = False

                if extrair_raw:
                    raw_dump.append("\n=== EMAIL HEADERS (RAW) ===")
                    for k, v in msg.items():
                        raw_dump.append(f"{k}: {v}")

                if msg['from']:
                    metadados_extras.append(f"Remetente: {msg['from']}")
                    extraiu_algo = True
                if msg['to']:
                    metadados_extras.append(f"Destinatário: {msg['to']}")
                    extraiu_algo = True
                if msg['subject']:
                    metadados_extras.append(f"Assunto: {msg['subject']}")
                    extraiu_algo = True
                if msg['date']:
                    metadados_extras.append(f"Data de Envio: {msg['date']}")
                    extraiu_algo = True

                received = msg.get_all('Received')
                if received:
                    metadados_extras.append(
                        f"1º Servidor de Trânsito (Origem): {received[-1].split(';')[-1].strip()}")
                    extraiu_algo = True

                if not extraiu_algo:
                    metadados_extras.append(
                        "ℹ️ Cabeçalhos de e-mail (Remetente, Destinatário, Assunto) não localizados ou arquivo malformado.")

        except Exception as e:
            metadados_extras.append(f"⚠️ Erro ao analisar estrutura do e-mail (.eml): {e}")

    elif extensao in FORMATOS_EMAIL_MSG:
        if HAS_EXTRACT_MSG:
            msg = None
            try:
                msg = extract_msg.Message(caminho_arquivo)
                extraiu_algo = False

                if extrair_raw:
                    raw_dump.append("\n=== EXTRACT_MSG (RAW) ===")
                    for k, v in msg.header.items():
                        raw_dump.append(f"{k}: {v}")

                if msg.sender:
                    metadados_extras.append(f"Remetente (MSG): {msg.sender}")
                    extraiu_algo = True
                if msg.to:
                    metadados_extras.append(f"Destinatário (MSG): {msg.to}")
                    extraiu_algo = True
                if msg.subject:
                    metadados_extras.append(f"Assunto (MSG): {msg.subject}")
                    extraiu_algo = True
                if msg.date:
                    metadados_extras.append(f"Data de Envio (MSG): {msg.date}")
                    extraiu_algo = True

                if not extraiu_algo:
                    metadados_extras.append(
                        "ℹ️ Propriedades do Outlook (Remetente, Assunto) vazias neste arquivo.")

            except Exception as e:
                metadados_extras.append(f"⚠️ Erro ao ler metadados do Outlook (.msg): {e}")
            finally:
                if msg is not None:
                    try:
                        msg.close()
                    except Exception:
                        pass
        else:
            metadados_extras.append(
                "⚠️ Biblioteca ausente: O módulo 'extract_msg' não foi encontrado. Impossível ler e-mails nativos do Outlook (.msg).")

    # 9. ARQUIVOS DE ÁUDIO (TinyTag primário + ExifTool Complementar/Fallback)
    elif extensao in FORMATOS_AUDIO:
        extraiu_algo = False
        caminho_exiftool = None

        # --- TENTATIVA 1: TinyTag (Extremamente rápido para MP3, WAV, M4A) ---
        if HAS_TINYTAG:
            try:
                tag = TinyTag.get(caminho_arquivo)
                if extrair_raw:
                    raw_dump.append("\n=== TINYTAG (RAW) ===")
                    for k, v in tag.as_dict().items():
                        if v is not None:
                            raw_dump.append(f"{k}: {v}")

                if tag.duration is not None:
                    mins, secs = divmod(tag.duration, 60)
                    horas, mins = divmod(mins, 60)
                    metadados_extras.append(f"Duração Exata: {int(horas):02d}:{int(mins):02d}:{int(secs):02d}")
                    extraiu_algo = True
                if tag.bitrate:
                    metadados_extras.append(f"Bitrate: {int(tag.bitrate)} kbps")
                    extraiu_algo = True
                if tag.artist:
                    metadados_extras.append(f"Artista/Criador: {tag.artist}")
                    extraiu_algo = True
                if tag.comment:
                    metadados_extras.append(f"Comentários: {tag.comment}")
                    extraiu_algo = True
            except Exception:
                pass

        # 2. INTEGRAR O MEDIAINFO NO BLOCO DE ÁUDIO
        if HAS_PYMEDIAINFO:
            try:
                media_info = MediaInfo.parse(caminho_curto_c)

                # --- NOVO: Fazer o RAW Dump se o utilizador pediu ---
                if extrair_raw:
                    raw_dump.append("\n=== MEDIAINFO (RAW) ===")
                    for track_raw in media_info.tracks:
                        raw_dump.append(f"--- Trilha: {track_raw.track_type} ---")
                        for key_raw, val_raw in track_raw.to_data().items():
                            if val_raw is not None:
                                raw_dump.append(f"{key_raw}: {val_raw}")
                # ----------------------------------------------------

                audio_track = next((t for t in media_info.tracks if t.track_type == "Audio"), None)
                if audio_track:
                    if audio_track.format:
                        metadados_extras.append(f"Codec (MediaInfo): {audio_track.format}")
                    if audio_track.channels:
                        metadados_extras.append(f"Canais (MediaInfo): {audio_track.channels}")
                    if audio_track.sampling_rate:
                        metadados_extras.append(
                            f"Taxa de Amostragem (MediaInfo): {audio_track.sampling_rate} Hz")
                    if audio_track.bit_rate:
                        metadados_extras.append(f"Bitrate (MediaInfo): {audio_track.bit_rate} bps")
            except Exception as e:
                metadados_extras.append(f"⚠️ Erro no MediaInfo para áudio: {e}")

        # --- TENTATIVA 2: ExifTool (Formatos exóticos ou Dump complementar) ---
        if not extraiu_algo or extrair_raw:
            caminho_exiftool = obter_caminho_exiftool()
            if caminho_exiftool:
                try:
                    meta = _executar_exiftool(caminho_exiftool, caminho_exiftool_alvo, timeout=15)
                    if meta:
                        exiftool_executado = True
                        if extrair_raw:
                            raw_dump.append("\n=== EXIFTOOL (RAW) ===")
                            for key_raw, val_raw in meta.items():
                                raw_dump.append(f"{key_raw}: {val_raw}")

                        extraiu_pelo_exiftool = False

                        duracao = meta.get('Composite:Duration') or meta.get('System:Duration')
                        if duracao and not extraiu_algo:
                            metadados_extras.append(f"Duração (ExifTool): {duracao}")
                            extraiu_pelo_exiftool = True

                        artista = None
                        for chave, valor in meta.items():
                            if chave.endswith(':Artist') or chave.endswith(':Author') or chave.endswith(
                                    ':Creator'):
                                artista = valor
                                break

                        if artista and not extraiu_algo:
                            metadados_extras.append(f"Autor/Criador (ExifTool): {artista}")
                            extraiu_pelo_exiftool = True

                        if not extraiu_pelo_exiftool and not extraiu_algo:
                            metadados_extras.append(
                                "ℹ️ Formato lido pelo ExifTool, mas nenhum dado de autoria ou duração encontrado.")
                        else:
                            extraiu_algo = True

                except subprocess.TimeoutExpired:
                    nome_arq = nome_arquivo_original
                    metadados_extras.append("⚠️ EXIFTOOL ABORTADO: Tempo limite de 15s excedido (Prevenção de travamento).")
                    metadados_extras.append("   ↳ O áudio possui estrutura complexa para processamento em lote.")
                    metadados_extras.append("   ↳ ORIENTAÇÃO PERICIAL: Realize a extração manualmente. Abra o CMD/PowerShell na pasta do arquivo e execute:")
                    metadados_extras.append(f"   ↳ Comando: exiftool -j -G \"{nome_arq}\" > dump_metadados.json")
                except Exception as e:
                    metadados_extras.append(f"⚠️ Erro no ExifTool para áudio: {e}")
            else:
                if not HAS_TINYTAG:
                    metadados_extras.append(
                        "⚠️ Bibliotecas TinyTag e ExifTool ausentes. Extração de áudio impossível.")
                elif not extraiu_algo:
                    metadados_extras.append(
                        "ℹ️ Formato de áudio não suportado nativamente e ExifTool ausente para tentar leitura secundária.")

        if not extraiu_algo and HAS_TINYTAG and caminho_exiftool:
            metadados_extras.append(
                "ℹ️ O arquivo foi analisado com sucesso, mas não contém metadados de autoria ou duração legíveis.")

    # 10. ARQUIVOS GEOGRÁFICOS (KML, KMZ e GPX)
    elif extensao in FORMATOS_KML:
        try:
            # --- NOVO BLOCO PARA SUPORTE A KMZ ---
            if extensao == 'kmz':
                with zipfile.ZipFile(caminho_arquivo, 'r') as z:
                    # Procura o primeiro arquivo .kml dentro do arquivo zipado
                    kml_interno = next((nome for nome in z.namelist() if nome.lower().endswith('.kml')), None)
                    if kml_interno:
                        with z.open(kml_interno, 'r') as f_kml:
                            tree = ET.parse(f_kml)
                            root = tree.getroot()
                    else:
                        metadados_extras.append(
                            "⚠️ Erro ao ler KMZ: Nenhum arquivo KML válido encontrado dentro do pacote.")
                        root = None
            else:
                tree = ET.parse(caminho_arquivo)
                root = tree.getroot()
            # -------------------------------------

            if root is not None:
                pontos_encontrados = 0
                pontos_vistos = set()  # Controle para ignorar pontos repetidos

                def _registrar_ponto_geo(lat_val: float, lon_val: float) -> None:
                    nonlocal pontos_encontrados
                    if not (-90.0 <= lat_val <= 90.0 and -180.0 <= lon_val <= 180.0):
                        return
                    str_ponto = f"{lat_val:.6f},{lon_val:.6f}"
                    if str_ponto not in pontos_vistos:
                        pontos_vistos.add(str_ponto)
                        pontos_encontrados += 1
                        metadados_extras.append(
                            f"📍 GPS (Latitude, Longitude): {lat_val:.6f}, {lon_val:.6f}")
                        link_maps = f"https://www.google.com/maps/search/?api=1&query={lat_val:.6f},{lon_val:.6f}"
                        metadados_extras.append(f"   ↳ Visualizar no Mapa: {link_maps}")

                # Itera ignorando namespaces dinâmicos (que variam em KML e GPX)
                for elem in root.iter():
                    tag_name = (elem.tag.split('}')[-1] if '}' in elem.tag else elem.tag).lower()

                    if tag_name == 'coordinates' and elem.text:
                        # Em KML, múltiplas coordenadas num polígono são separadas por espaço (lon,lat[,alt])
                        coords = elem.text.strip().split()
                        for coord in coords:
                            partes = coord.split(',')
                            if len(partes) >= 2:
                                try:
                                    lon = float(partes[0])
                                    lat = float(partes[1])
                                    _registrar_ponto_geo(lat, lon)
                                except ValueError:
                                    pass
                    elif tag_name in ('wpt', 'trkpt', 'rtept'):
                        # Em GPX, coordenadas ficam nos atributos lat/lon das tags wpt, trkpt e rtept
                        lat_attr = elem.attrib.get('lat')
                        lon_attr = elem.attrib.get('lon')
                        if lat_attr is not None and lon_attr is not None:
                            try:
                                _registrar_ponto_geo(float(lat_attr), float(lon_attr))
                            except ValueError:
                                pass

                if pontos_encontrados == 0:
                    metadados_extras.append(
                        "ℹ️ Nenhuma coordenada geográfica (Point/coordinates ou GPX wpt/trkpt/rtept) encontrada na estrutura deste arquivo.")
                else:
                    # Um aviso amigável indicando quantos vértices compõem a área geométrica
                    metadados_extras.append(
                        f"\n🗺️ Total exato de vértices/pontos únicos mapeados: {pontos_encontrados}")

                if extrair_raw:
                    raw_dump.append("\n=== KML/KMZ/GPX (RAW) ===")
                    raw_dump.append(f"Total de coordenadas únicas extraídas: {pontos_encontrados}")

        except zipfile.BadZipFile:
            metadados_extras.append(
                "⚠️ Erro ao ler KMZ: O arquivo está corrompido ou não é um pacote ZIP válido.")
        except ET.ParseError:
            metadados_extras.append(
                "⚠️ Erro ao ler KML/KMZ/GPX: A estrutura XML do arquivo está malformada ou corrompida.")
        except Exception as e:
            metadados_extras.append(f"⚠️ Erro ao extrair dados do arquivo geográfico: {e}")

    # 11. COMPACTADOS, TORRENTS E RTF (Lidos via ExifTool)
    elif extensao in (FORMATOS_COMPACTADOS + FORMATOS_TORRENT + FORMATOS_RTF):
        caminho_exiftool = obter_caminho_exiftool()
        if caminho_exiftool:
            try:
                meta = _executar_exiftool(caminho_exiftool, caminho_exiftool_alvo, timeout=15)
                if meta:
                    exiftool_executado = True
                    if extrair_raw:
                        raw_dump.append("\n=== EXIFTOOL (RAW) ===")
                        for key_raw, val_raw in meta.items():
                            raw_dump.append(f"{key_raw}: {val_raw}")
                    extraiu_algo = False

                    comentario = meta.get('ZIP:Comment') or meta.get('Bencode:Comment')
                    if comentario:
                        metadados_extras.append(f"Comentário Embutido: {comentario}")
                        extraiu_algo = True

                    criador = meta.get('RTF:Author') or meta.get('Bencode:CreatedBy')
                    if criador:
                        metadados_extras.append(f"Autor/Criador: {criador}")
                        extraiu_algo = True

                    data_criacao = meta.get('Bencode:CreationDate')
                    if data_criacao:
                        metadados_extras.append(f"Data de Criação (Interna): {data_criacao}")
                        extraiu_algo = True

                    if not extraiu_algo:
                        metadados_extras.append("ℹ️ Metadados avançados não localizados.")
                        metadados_extras.append(
                            "   ↳ O ExifTool analisou o arquivo, mas não encontrou informações de autoria ou comentários suportados para este formato. A estrutura interna permanece preservada.")


            except subprocess.TimeoutExpired:
                nome_arq = nome_arquivo_original
                metadados_extras.append("⚠️ EXIFTOOL ABORTADO: Tempo limite de 15s excedido (Prevenção de travamento).")
                metadados_extras.append("   ↳ O arquivo compactado/documento é muito grande para processamento em lote.")
                metadados_extras.append("   ↳ ORIENTAÇÃO PERICIAL: Realize a extração manualmente. Abra o CMD/PowerShell na pasta do arquivo e execute:")
                metadados_extras.append(f"   ↳ Comando: exiftool -j -G \"{nome_arq}\" > dump_metadados.json")
            except Exception as e:
                metadados_extras.append(
                    f"⚠️ Erro inesperado ao processar arquivo compactado/documento com ExifTool: {e}")
        else:
            pasta_esperada = "exiftool-13.59_64" if sys.maxsize > 2 ** 32 else "exiftool-13.59_32"
            metadados_extras.append(
                f"⚠️ ExifTool ausente: Não foi possível extrair metadados estruturais, criadores ou comentários do arquivo compactado/documento. Pasta esperada: '{pasta_esperada}'.")

    # =====================================================================
    # EXIFTOOL UNIVERSAL COMPLEMENTAR (Rede de Captura Final)
    # Se extrair_raw estiver ligado e o ExifTool ainda não tiver rodado neste arquivo, roda agora.
    # =====================================================================
    if extrair_raw and not exiftool_executado:
        caminho_exiftool_complementar = obter_caminho_exiftool()
        if caminho_exiftool_complementar:
            try:
                meta_comp = _executar_exiftool(caminho_exiftool_complementar, caminho_exiftool_alvo, timeout=15)
                if meta_comp:
                    raw_dump.append("\n=== EXIFTOOL (RAW DUMP COMPLEMENTAR) ===")
                    for k_raw, v_raw in meta_comp.items():
                        raw_dump.append(f"{k_raw}: {v_raw}")

            except subprocess.TimeoutExpired:
                nome_arq = nome_arquivo_original
                raw_dump.append("\n=== EXIFTOOL (FALHA) ===")
                raw_dump.append("⚠️ TEMPO LIMITE EXCEDIDO (>15s).")
                raw_dump.append("↳ ORIENTAÇÃO PERICIAL: O arquivo causou timeout. Para forçar a extração bruta, use o PowerShell:")
                raw_dump.append(f"↳ Comando: exiftool -j -G \"{nome_arq}\" > dump_metadados.json")
            except Exception:
                # Falha silenciosa para outros erros genéricos da rede de captura
                pass

    # --- MONTAGEM DO RAW DUMP NO FINAL DO RELATÓRIO DO ARQUIVO ---
    if extrair_raw and raw_dump:
        metadados_extras.append("")
        metadados_extras.append("=== TODOS OS METADADOS (RAW DUMP) ===")
        metadados_extras.extend(raw_dump)

    return metadados_extras, extensao_falsa_detectada, flags_video
