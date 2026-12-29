# -*- coding: utf-8 -*-
"""Thread assíncrona de extração de hashes, entropia, metadados, NF-e e validação de custódia."""

from collections import Counter
import datetime
import hashlib
import math
import msvcrt
import os
import re
import stat
import threading
from typing import Any
import zlib

from PySide6.QtCore import QThread, Signal

from ..aquisicao.win32_raw import DRIVE_CDROM, get_drive_type
from ..atualizacoes import executar_atualizacao_automatica
from ..caminhos import normalizar_caminho_exibicao, obter_caminho_io_windows
from ..constantes import MAPA_MODELO_DETALHADO, MAPA_TIPO_EMISSAO, MAPA_UF
from ..forense.bibliotecas import obter_motor_magic
from ..forense.hashing import detectar_arquivo_vazio
from ..forense.metadados import obter_metadados_avancados
from ..forense.sistema_windows import obter_info_hardware_por_letra, obter_info_volume
from ..validacao.custodia import ValidadorCustodia
from ..validacao.nfe import extrair_dados_nfe, validar_chave_nfe, validar_cnpj


class WorkerExtracao(QThread):
    sig_texto_append = Signal(str)
    sig_progresso_arquivo = Signal(object)
    sig_progresso_total = Signal(object)
    sig_lbl_arquivo = Signal(str)
    sig_lbl_total = Signal(str)
    sig_sync_bytes = Signal(object)
    sig_apagar_ultima_linha = Signal()
    sig_perguntar_nuvem = Signal(dict)
    sig_conclusao = Signal(dict)

    def __init__(self, lista_arquivos, info_drive, texto_custodia, veio_de_pdf, algos_selecionados, extrair_meta,
                 extrair_raw, extrair_nfe):
        super().__init__()
        self.lista_arquivos = lista_arquivos
        self.info_drive = info_drive
        self.texto_custodia = texto_custodia
        self.veio_de_pdf = veio_de_pdf
        self.algos_selecionados = algos_selecionados
        self.extrair_meta = extrair_meta
        self.extrair_raw = extrair_raw
        self.extrair_nfe = extrair_nfe

        self.cancelar_operacao = False
        self.ignorar_google_drive = None
        self.ignorar_nuvem_nativa = None

        self.nuvem_resposta = None
        self.nuvem_event = threading.Event()

        # Armazena os dados das Notas Fiscais
        self.notas_fiscais_encontradas = []

        self.bytes_processados_total = 0
        self.arquivos_processados_qtd = 0
        self.contagem_extensoes = {}
        self.contagem_extensoes_falsas = {}
        self.arquivos_por_hash = {}
        self.coordenadas_gps_encontradas = []
        self._hashes_com_gps = set()

        self.video_teve_fps_geral = False
        self.video_teve_fps_min_max = False

    def responder_nuvem(self, permitir: bool) -> None:
        """Registra a decisão do perito para leitura de nuvem e libera a thread do worker."""
        self.nuvem_resposta = bool(permitir)
        self.nuvem_event.set()

    def solicitar_cancelamento(self) -> None:
        """Sinaliza o cancelamento da extração em andamento e destrava eventual espera de nuvem."""
        self.cancelar_operacao = True
        if not self.nuvem_event.is_set():
            self.nuvem_resposta = False
            self.nuvem_event.set()

    # noinspection PyTypeChecker
    def _obter_metadados_e_hashes_worker(self, caminho_arquivo, algos_selecionados, extrair_metadados=False, extrair_nfe=False) -> dict[str, Any]:
        caminho_seguro = obter_caminho_io_windows(caminho_arquivo)

        try:
            stat_info = os.lstat(caminho_seguro)
            if stat.S_ISLNK(stat_info.st_mode):
                return {
                    'sucesso': False,
                    'erro': 'LINK SIMBÓLICO DETECTADO: Ponteiro ignorado por segurança forense (não seguido).',
                }
            if os.name == 'nt':
                # 1. BLOQUEIO NUVEM MICROSOFT
                if hasattr(stat_info, 'st_file_attributes'):
                    atributos = stat_info.st_file_attributes
                    if (atributos & 0x400000) or (atributos & 0x1000) or (atributos & 0x100000) or (
                            atributos & 0x40000):
                        if self.ignorar_nuvem_nativa is False:
                            return {'sucesso': False,
                                    'erro': 'ARQUIVO EM NUVEM DETECTADO: Proteção mantida pelo perito.'}
                        elif self.ignorar_nuvem_nativa is None:
                            payload = {
                                "titulo": "Aviso Forense - Atributos de Nuvem",
                                "texto": "<b>Foi detectado um arquivo com atributos de 'Nuvem / Apenas Online'.</b>",
                                "info": "O Windows informou que este arquivo pertence a um serviço de nuvem (OneDrive, Dropbox, etc.).\n\nVocê garante que o arquivo é local e deseja ignorar essa proteção para forçar a extração deste e de TODOS os demais arquivos na mesma situação neste lote?"
                            }
                            self.sig_perguntar_nuvem.emit(payload)
                            self.nuvem_event.wait()  # Trava a Thread até o usuário responder na GUI
                            self.nuvem_event.clear()
                            if self.cancelar_operacao:
                                return {'sucesso': False, 'erro': 'OPERAÇÃO CANCELADA PELO USUÁRIO'}
                            self.ignorar_nuvem_nativa = self.nuvem_resposta
                            if not self.ignorar_nuvem_nativa:
                                return {'sucesso': False,
                                        'erro': 'ARQUIVO EM NUVEM DETECTADO: Proteção mantida pelo perito.'}

                # 2. BLOQUEIO GOOGLE DRIVE
                try:
                    drive = os.path.splitdrive(caminho_arquivo)[0] + "\\"
                    if len(drive) >= 3:
                        info_vol = obter_info_volume(drive)
                        if info_vol:
                            rotulo = info_vol.get('rotulo', '').lower()
                            fs = info_vol.get('sistema_arquivos', '').upper()
                            if 'google drive' in rotulo or 'cbfs' in fs:
                                if self.ignorar_google_drive is False:
                                    return {'sucesso': False,
                                            'erro': f'DISCO VIRTUAL EM NUVEM DETECTADO ({rotulo.upper()}): Leitura bloqueada.'}
                                elif self.ignorar_google_drive is None:
                                    payload = {
                                        "titulo": "Risco Forense - Google Drive Detectado",
                                        "texto": "<b>Foi detectada uma origem de disco virtual do Google Drive.</b>",
                                        "info": "Como Perito, deseja ignorar a proteção de nuvem e extrair os hashes assim mesmo (assumindo o risco de download da internet)?"
                                    }
                                    self.sig_perguntar_nuvem.emit(payload)
                                    self.nuvem_event.wait()
                                    self.nuvem_event.clear()
                                    if self.cancelar_operacao:
                                        return {'sucesso': False, 'erro': 'OPERAÇÃO CANCELADA PELO USUÁRIO'}
                                    self.ignorar_google_drive = self.nuvem_resposta
                                    if not self.ignorar_google_drive:
                                        return {'sucesso': False,
                                                'erro': f'DISCO VIRTUAL EM NUVEM DETECTADO ({rotulo.upper()}): Leitura bloqueada.'}
                except Exception:
                    pass

            tamanho_bytes = stat_info.st_size
            tamanho_mb = tamanho_bytes / (1024 * 1024)
            data_modificacao = datetime.datetime.fromtimestamp(stat_info.st_mtime).strftime('%d/%m/%Y %H:%M:%S')

            objetos_hash = {}
            if "CRC32" in algos_selecionados: objetos_hash["CRC32"] = 0
            if "MD5" in algos_selecionados: objetos_hash["MD5"] = hashlib.md5()
            if "SHA-1" in algos_selecionados: objetos_hash["SHA-1"] = hashlib.sha1()
            if "SHA-256" in algos_selecionados: objetos_hash["SHA-256"] = hashlib.sha256()
            if "SHA-384" in algos_selecionados: objetos_hash["SHA-384"] = hashlib.sha384()
            if "SHA-512" in algos_selecionados: objetos_hash["SHA-512"] = hashlib.sha512()

            contagem_bytes = Counter() if extrair_metadados else None

            self.sig_progresso_arquivo.emit(0)
            bytes_processados = 0
            tamanho_chunk = 65536

            # Variável nativa para carregar o header
            cabecalho_hex_pre_calculado = "VAZIO"

            try:
                with open(caminho_seguro, 'rb') as f:
                    if os.name == 'nt' and tamanho_bytes > 0:
                        try:
                            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                        except OSError:
                            return {'sucesso': False, 'erro': 'ARQUIVO EM USO: Modificação ativa detectada.'}
                    try:
                        while True:
                            chunk = f.read(tamanho_chunk)
                            if not chunk: break
                            if self.cancelar_operacao:
                                return {'sucesso': False, 'erro': 'OPERAÇÃO CANCELADA PELO USUÁRIO'}

                            # ---> CAPTURA ZERO-COST DOS MAGIC BYTES <---
                            # Se for o primeiro bloco sendo lido, guarda os 8 primeiros bytes para o cache.
                            if bytes_processados == 0 and len(chunk) > 0:
                                bytes_iniciais = chunk[:16]
                                hex_formatado = ' '.join([f"{b:02X}" for b in bytes_iniciais])
                                cabecalho_hex_pre_calculado = f"{hex_formatado} (Hex)"
                            # ---------------------------------------------

                            for algo in algos_selecionados:
                                if algo == "CRC32":
                                    objetos_hash["CRC32"] = zlib.crc32(chunk, objetos_hash["CRC32"])
                                else:
                                    objetos_hash[algo].update(chunk)

                            if extrair_metadados:
                                contagem_bytes.update(chunk)

                            bytes_processados += len(chunk)
                            self.bytes_processados_total += len(chunk)

                            if bytes_processados % (tamanho_chunk * 16) == 0:
                                percentual = int(
                                    (bytes_processados / tamanho_bytes) * 100) if tamanho_bytes > 0 else 100
                                self.sig_progresso_arquivo.emit(percentual)
                                self.sig_sync_bytes.emit(
                                    self.bytes_processados_total)  # Sincroniza a barra ETA da tela principal
                    finally:
                        if os.name == 'nt' and tamanho_bytes > 0:
                            try:
                                f.seek(0)
                                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                            except Exception:
                                pass
            except PermissionError:
                return {'sucesso': False,
                        'erro': 'ACESSO NEGADO / ARQUIVO EM USO (Sistema Operacional bloqueou a leitura).'}
            except OSError as e:
                return {'sucesso': False,
                        'erro': f'ERRO DE DISCO/CORRUPÇÃO/TIMEOUT (Código {e.errno}): Falha na controladora ou Hardware.'}
            except Exception as e:
                return {'sucesso': False, 'erro': repr(e)}

            self.sig_progresso_arquivo.emit(100)
            self.sig_sync_bytes.emit(self.bytes_processados_total)

            resultado_entropia = None
            mime_real = None

            # Descola a verificação de Magic Bytes para ocorrer também se a NFe estiver ativa
            if extrair_metadados or extrair_nfe:
                # Identifica a VERDADEIRA natureza do arquivo via Magic Bytes (MIME Type)
                try:
                    motor_magic = obter_motor_magic()
                    # Lê os bytes pelo Python para evitar bug de encoding de caminho do libmagic no Windows
                    with open(caminho_seguro, 'rb') as f_magic:
                        cabecalho_magic = f_magic.read(2048)
                    mime_real = motor_magic.from_buffer(cabecalho_magic).lower()
                except Exception as e:
                    mime_real = f"erro_leitura_{e}"

            if extrair_metadados:
                entropia = 0.0
                if tamanho_bytes > 0:
                    for contagem in contagem_bytes.values():
                        probabilidade = contagem / tamanho_bytes
                        entropia -= probabilidade * math.log2(probabilidade)

                # Prefixos e tipos MIME genéricos que são naturalmente comprimidos (alta entropia)
                mimes_comprimidos = [
                    'image/', 'video/', 'audio/',
                    'application/zip', 'application/x-7z-compressed', 'application/x-rar',
                    'application/gzip', 'application/pdf',
                    'application/vnd.openxmlformats'
                ]

                is_comprimido_real = any(mime_real.startswith(p) for p in mimes_comprimidos) if mime_real else False

                status_entropia = ""
                if entropia > 7.9:
                    if is_comprimido_real:
                        status_entropia = f" (Normal para o formato real detectado: {mime_real})"
                    else:
                        status_entropia = f" (⚠️ ALERTA: Alta entropia - Possível Criptografia. Debug Mime: '{mime_real}')"
                elif entropia < 1.0:
                    status_entropia = " (Baixa entropia - Arquivo altamente repetitivo ou vazio)"
                else:
                    status_entropia = " (Entropia normal - Sem indícios de ofuscação ou criptografia)"
                resultado_entropia = f"{entropia:.4f}{status_entropia}"

            resultados_hash = {}
            for algo in algos_selecionados:
                if algo == "CRC32":
                    resultados_hash["CRC32"] = f"{objetos_hash['CRC32'] & 0xFFFFFFFF:08X}"
                else:
                    resultados_hash[algo] = objetos_hash[algo].hexdigest().upper()

            arquivo_vazio_detectado = detectar_arquivo_vazio(tamanho_bytes, resultados_hash)

            return {'sucesso': True, 'hashes': resultados_hash, 'bytes': tamanho_bytes, 'mb': tamanho_mb,
                    'data': data_modificacao, 'entropia': resultado_entropia, 'arquivo_vazio': arquivo_vazio_detectado,
                    'mime_real': mime_real, 'cabecalho_hex': cabecalho_hex_pre_calculado}
        except Exception as e:
            return {'sucesso': False, 'erro': repr(e)}

    def _extrair_dados_nfe(self, caminho_arquivo, mime_real=None):
        return extrair_dados_nfe(caminho_arquivo, mime_real)

    def _validar_chave_nfe(self, chave_completa: str) -> bool:
        return validar_chave_nfe(chave_completa)

    def _validar_cnpj(self, cnpj: str) -> bool:
        return validar_cnpj(cnpj)

    def run(self):
        # Garante exibição limpa sem prefixo \\?\ e só consulta GetLongPathNameW se houver indício de 8.3
        self.lista_arquivos = [normalizar_caminho_exibicao(arq) for arq in self.lista_arquivos]

        total_arquivos = len(self.lista_arquivos)
        validador = None
        qtd_validados = qtd_nao_validados = qtd_alertas_parciais = 0

        if self.texto_custodia:
            validador = ValidadorCustodia(self.texto_custodia, is_pdf=self.veio_de_pdf)

        if self.info_drive:
            self.sig_texto_append.emit("💿 INFORMAÇÕES DA UNIDADE DE ORIGEM (Extração de Unidade Lógica):")
            self.sig_texto_append.emit(f" ↳ Letra: {self.info_drive.get('unidade', 'N/A')}")
            self.sig_texto_append.emit(f" ↳ Rótulo (Label): {self.info_drive.get('rotulo', '[Sem Rótulo]')}")
            self.sig_texto_append.emit(
                f" ↳ Serial do Volume (Lógico): {self.info_drive.get('serial', 'Não detectado')}")
            self.sig_texto_append.emit(f" ↳ Formato (FS): {self.info_drive.get('sistema_arquivos', 'Desconhecido')}")
            self.sig_texto_append.emit(
                f" ↳ Capacidade Total: {self.info_drive.get('capacidade', 'Não identificada')}\n")

            letra_limpa = self.info_drive['unidade']
            # Supre o bloco de hardware se a unidade for uma mídia óptica (CD/DVD)
            if get_drive_type(letra_limpa) != DRIVE_CDROM:
                hw_info = obter_info_hardware_por_letra(letra_limpa)
                self.sig_texto_append.emit("⚙️  INFORMAÇÕES DE HARDWARE FÍSICO (Device Information):")
                self.sig_texto_append.emit(f" ↳ Tipo de Conexão (Bus Type): {hw_info['bus_type']}")
                self.sig_texto_append.emit(f" ↳ Dispositivo (Fabricante/Modelo): {hw_info['modelo_fabricante']}")
                self.sig_texto_append.emit(f" ↳ Serial de Fábrica (Hardware): {hw_info['serial']}")

                # Validação: Sempre exibe a nota técnica se o barramento físico for USB
                if "USB" in str(hw_info.get('bus_type', '')).upper():
                    self.sig_texto_append.emit(
                        "   ↳ Nota: Caso a mídia analisada (como um cartão SD/MicroSD) esteja conectada através de um adaptador ou leitor USB, o número de série exibido acima pode pertencer ao próprio adaptador e não à unidade física de armazenamento.")
                self.sig_texto_append.emit("\n")

        self.sig_texto_append.emit("-" * 60 + "\n")

        for indice, arquivo in enumerate(self.lista_arquivos):
            if self.cancelar_operacao:
                self.sig_texto_append.emit("\n[!] PROCESSO INTERROMPIDO PELO USUÁRIO.\n")
                self.sig_lbl_arquivo.emit("Progresso do Arquivo Atual: Cancelado")
                break

            nome_arquivo = os.path.basename(arquivo)
            self.sig_lbl_arquivo.emit(f"Progresso do Arquivo Atual: {nome_arquivo}")
            self.sig_texto_append.emit(f"===== ARQUIVO #{indice + 1}/{total_arquivos} =====")
            self.sig_texto_append.emit(f"Arquivo: {arquivo}")

            resultado = self._obter_metadados_e_hashes_worker(
                arquivo,
                self.algos_selecionados,
                extrair_metadados=(self.extrair_meta or self.extrair_raw),
                extrair_nfe=self.extrair_nfe
            )

            if resultado['sucesso']:
                self.arquivos_processados_qtd += 1
                _, extensao = os.path.splitext(arquivo)
                extensao = extensao.upper()[1:] if extensao else "SEM EXTENSÃO"
                self.contagem_extensoes[extensao] = self.contagem_extensoes.get(extensao, 0) + 1

                hashes_calculados = resultado.get('hashes', {})
                chave_agrupamento = tuple(sorted((k, v) for k, v in hashes_calculados.items() if k != "CRC32"))
                if not chave_agrupamento:
                    chave_agrupamento = tuple(sorted(hashes_calculados.items()))

                if chave_agrupamento not in self.arquivos_por_hash:
                    self.arquivos_por_hash[chave_agrupamento] = []
                self.arquivos_por_hash[chave_agrupamento].append(arquivo)

                self.sig_texto_append.emit(f"Tamanho: {resultado['bytes']} bytes ({resultado['mb']:.2f} MB)")

                # Exibe a data de modificação apenas se alguma opção de metadados estiver selecionada
                if self.extrair_meta or self.extrair_raw:
                    self.sig_texto_append.emit(f"Data de Modificação (mtime/SO): {resultado['data']}")

                for algo in self.algos_selecionados:
                    hash_val = resultado.get('hashes', {}).get(algo, "Indisponível")
                    self.sig_texto_append.emit(f"{algo}: {hash_val}")

                # --- PROCESSAMENTO E AVISO INDIVIDUAL DA NOTA FISCAL ---
                if self.extrair_nfe:
                    mime_real = resultado.get('mime_real', '')
                    mimes_fiscais = ['application/pdf', 'wordprocessingml', 'spreadsheetml', 'text/',
                                     'message/rfc822', 'application/xml', 'application/json']
                    extensoes_fiscais = ('xml', 'pdf', 'docx', 'xlsx', 'txt', 'csv', 'json', 'log', 'eml')
                    ext_arquivo = os.path.splitext(os.path.basename(arquivo))[1].lstrip('.').lower()

                    # Verifica se o Magic Byte aponta para um formato extraível OU se a extensão bate (fallback)
                    is_fiscal = (
                        any(m in mime_real for m in mimes_fiscais) if mime_real else False
                    ) or (ext_arquivo in extensoes_fiscais)

                    if is_fiscal:
                        # --- DETECÇÃO DE EXTENSÃO DISFARÇADA EXCLUSIVA PARA NFE ---
                        # Só exibe se os metadados estiverem desligados (para não gerar aviso duplicado na tela)
                        if not (self.extrair_meta or self.extrair_raw) and mime_real:
                            ext_orig = ext_arquivo
                            ext_real = ext_orig

                            # Traduz o MIME para a extensão correta
                            if 'application/pdf' in mime_real:
                                ext_real = 'pdf'
                            elif 'wordprocessingml' in mime_real:
                                ext_real = 'docx'
                            elif 'spreadsheetml' in mime_real:
                                ext_real = 'xlsx'
                            elif 'message/rfc822' in mime_real:
                                ext_real = 'eml'

                            if ext_orig != ext_real and ext_real in extensoes_fiscais:
                                cabecalho_hex = resultado.get('cabecalho_hex', 'VAZIO')
                                mime_upper = mime_real.upper()
                                ext_apresentada = f".{ext_orig}" if ext_orig else "(sem extensão)"
                                rotulo_ext_orig = ext_orig.upper() if ext_orig else "(SEM EXTENSÃO)"

                                self.sig_texto_append.emit("")
                                self.sig_texto_append.emit(
                                    "⚠️ ALERTA FORENSE: POSSÍVEL ADULTERAÇÃO DE EXTENSÃO DETECTADA (Magic Bytes) ⚠️")
                                self.sig_texto_append.emit(f" ↳ Extensão Apresentada: {ext_apresentada}")
                                self.sig_texto_append.emit(f" ↳ Formato Estrutural Detectado: {mime_upper}")
                                self.sig_texto_append.emit(f" ↳ Primeiros Bytes (Offset 0): {cabecalho_hex}")
                                self.sig_texto_append.emit(
                                    f" ↳ Nota: A extensão do arquivo pode estar mascarando sua verdadeira estrutura ou ser uma variação não mapeada (Assinatura detectada: {mime_upper}).")
                                self.sig_texto_append.emit(
                                    f" ↳ Informação: A varredura de Notas Fiscais abaixo refere-se à estrutura real do arquivo (formato {mime_upper}).")

                                # Alimenta a estatística de formatos falsos no resumo final do laudo no mesmo padrão do extrator avançado
                                alerta_falso = f"{rotulo_ext_orig} (Possível formato real: {mime_upper})"
                                self.contagem_extensoes_falsas[alerta_falso] = self.contagem_extensoes_falsas.get(
                                    alerta_falso, 0) + 1
                        # --- FIM DA DETECÇÃO ---

                        lista_dados_nfe = self._extrair_dados_nfe(arquivo, mime_real)
                        if lista_dados_nfe:
                            self.sig_texto_append.emit("")
                            for dados_nfe in lista_dados_nfe:

                                # Tratamento para PDFs Escaneados (sem camada de texto digital)
                                if dados_nfe.get("erro_pdf_imagem"):
                                    self.sig_texto_append.emit("⚠️ AVISO FORENSE: PDF ESCANEADO (SEM TEXTO DIGITAL)")
                                    self.sig_texto_append.emit(" ↳ O documento parece ser composto apenas por imagens.")
                                    self.sig_texto_append.emit(
                                        " ↳ A varredura automática de notas fiscais não pôde ser realizada neste arquivo.")
                                    self.sig_texto_append.emit("")
                                    continue

                                chave = dados_nfe.get('chave')
                                valida = dados_nfe.get('valida')

                                # 2) Se for inválida
                                if chave and valida is False:
                                    self.sig_texto_append.emit("⚠️ AVISO: NENHUMA NOTA FISCAL VÁLIDA ENCONTRADA")
                                    self.sig_texto_append.emit(f" ↳ Bloco contínuo verificado: {chave}")
                                    self.sig_texto_append.emit(
                                        " ↳ Não foi encontrada nenhuma nota fiscal válida nesse bloco contínuo de caracteres numéricos.")
                                    self.sig_texto_append.emit("")

                                # 1) Se for válida (ou se for NFS-e sem chave nacional)
                                else:
                                    self.notas_fiscais_encontradas.append({
                                        'arquivo': nome_arquivo,
                                        'chave': chave,
                                        'numero': dados_nfe.get('numero')
                                    })
                                    self.sig_texto_append.emit("📄 NOTA FISCAL DETECTADA:")
                                    if chave and valida:
                                        self.sig_texto_append.emit(" ↳ Status: CÓDIGO DA NOTA FISCAL VÁLIDO ✅")
                                    if dados_nfe.get('numero'): self.sig_texto_append.emit(
                                        f" ↳ Número: {dados_nfe['numero']}")
                                    if chave: self.sig_texto_append.emit(f" ↳ Chave de Acesso: {chave}")
                                    self.sig_texto_append.emit("")
                # -------------------------------------------------------------

                self.sig_texto_append.emit("")

                if resultado.get('entropia'):
                    self.sig_texto_append.emit(f"Entropia (Shannon): {resultado['entropia']}")

                if resultado.get('arquivo_vazio', False):
                    self.sig_texto_append.emit(
                        "ℹ️ ARQUIVO VAZIO: Hash universalmente conhecido (0 bytes - Criado pelo sistema mas nunca utilizado)")

                if self.extrair_meta or self.extrair_raw:
                    if self.extrair_raw:
                        self.sig_texto_append.emit(
                            "⏳ AVISO: Renderizando Raw Dump massivo... A interface pode pausar por alguns instantes...")

                    # Chamada 100% segura, a lógica dele roda na Thread e não altera a GUI
                    mime_reaproveitado = resultado.get('mime_real')  # Resgata a leitura prévia
                    cabecalho_reaproveitado = resultado.get('cabecalho_hex',
                                                            'VAZIO')  # Resgata os bytes sem ler de novo
                    metadados_midia, formato_real_se_falso, flags_video = obter_metadados_avancados(
                        arquivo,
                        extrair_raw=self.extrair_raw,
                        mime_pre_calculado=mime_reaproveitado,
                        cabecalho_hex_pre_calculado=cabecalho_reaproveitado,
                    )
                    if flags_video["teve_fps_geral"]:
                        self.video_teve_fps_geral = True
                    if flags_video["teve_fps_min_max"]:
                        self.video_teve_fps_min_max = True

                    if formato_real_se_falso:
                        # Pega a extensão atual para criar a label "TXT (Possível formato real: JPG)"
                        _, ext_atual = os.path.splitext(arquivo)
                        ext_atual = ext_atual.upper()[1:] if ext_atual else "SEM EXTENSÃO"
                        alerta_falso = f"{ext_atual} (Possível formato real: {formato_real_se_falso})"
                        self.contagem_extensoes_falsas[alerta_falso] = self.contagem_extensoes_falsas.get(
                            alerta_falso, 0) + 1

                    if self.extrair_raw:
                        self.sig_apagar_ultima_linha.emit()

                    if metadados_midia:
                        self.sig_texto_append.emit("\n".join(metadados_midia))

                        for linha in metadados_midia:
                            match = re.search(r"📍 GPS \(Latitude, Longitude\):\s*(-?\d+\.\d+),\s*(-?\d+\.\d+)", linha)
                            if match:
                                lat, lon = match.groups()
                                tem_hash_forte = any(algo != "CRC32" for algo in self.algos_selecionados)
                                if not tem_hash_forte:
                                    self.coordenadas_gps_encontradas.append((arquivo, lat, lon))
                                else:
                                    chave_coordenada = (chave_agrupamento, lat, lon)
                                    if chave_coordenada not in self._hashes_com_gps:
                                        self.coordenadas_gps_encontradas.append((arquivo, lat, lon))
                                        self._hashes_com_gps.add(chave_coordenada)

                if validador:
                    status, msg_custodia = validador.validar(arquivo, hashes_calculados)
                    self.sig_texto_append.emit("")
                    self.sig_texto_append.emit(msg_custodia)

                    if status == 1:
                        qtd_validados += 1
                    elif status == 4:
                        qtd_alertas_parciais += 1
                    else:
                        qtd_nao_validados += 1

            else:
                self.sig_texto_append.emit(f"Erro: {resultado['erro']}")

            self.sig_texto_append.emit("-" * 60 + "\n")
            self.sig_progresso_total.emit(indice + 1)

        # --- LISTAGEM FINAL DAS NOTAS ANTES DO RESUMO ---
        if self.notas_fiscais_encontradas:
            self.sig_texto_append.emit("=" * 60)
            self.sig_texto_append.emit("📊 RELATÓRIO DE NOTAS FISCAIS IDENTIFICADAS")
            self.sig_texto_append.emit("=" * 60)

            for nf in self.notas_fiscais_encontradas:
                self.sig_texto_append.emit(f" ↳ Arquivo: {nf['arquivo']}")

                chave = nf.get('chave')
                numero = nf.get('numero')

                # Se for uma chave nacional (44 dígitos), destrincha os dados
                if chave and len(chave) == 44:
                    cnpj = f"{chave[6:8]}.{chave[8:11]}.{chave[11:14]}/{chave[14:18]}-{chave[18:20]}"
                    mes_ano = f"{chave[4:6]}/20{chave[2:4]}"
                    serie = str(int(chave[22:25]))

                    cod_uf = chave[0:2]
                    uf_traduzida = MAPA_UF.get(cod_uf, "UF Desconhecida")

                    cod_modelo = chave[20:22]
                    modelo_traduzido = MAPA_MODELO_DETALHADO.get(cod_modelo, "Modelo Desconhecido")

                    cod_tp_emis = chave[34:35]
                    tp_emis_traduzido = MAPA_TIPO_EMISSAO.get(cod_tp_emis, "Tipo Desconhecido")

                    self.sig_texto_append.emit(f"    ▪ Chave de Acesso : {chave}")
                    self.sig_texto_append.emit(f"    ▪ UF do Emitente  : {cod_uf} - {uf_traduzida}")
                    self.sig_texto_append.emit(f"    ▪ Mês/Ano Emissão : {mes_ano}")
                    self.sig_texto_append.emit(f"    ▪ CNPJ Emitente   : {cnpj}")
                    self.sig_texto_append.emit(f"    ▪ Modelo da Nota  : {cod_modelo} - {modelo_traduzido}")
                    self.sig_texto_append.emit(f"    ▪ Série           : {serie}")
                    self.sig_texto_append.emit(f"    ▪ Número da Nota  : {numero}")
                    self.sig_texto_append.emit(f"    ▪ Tipo de Emissão : {cod_tp_emis} - {tp_emis_traduzido}")
                    self.sig_texto_append.emit(f"    ▪ Código Numérico : {chave[35:43]}")
                    self.sig_texto_append.emit(f"    ▪ Díg. Verificador: {chave[43:44]}")

                # Fallback: Se for nota municipal/serviço sem chave de 44, imprime o que tiver
                else:
                    if numero: self.sig_texto_append.emit(f"    ▪ Número da Nota  : {numero}")
                    if chave:  self.sig_texto_append.emit(f"    ▪ Chave de Acesso : {chave}")

                self.sig_texto_append.emit("-" * 60)  # Linha separadora entre notas
            self.sig_texto_append.emit("\n")
        # ------------------------------------------------------

        payload_final = {
            "cancelar_operacao": self.cancelar_operacao,
            "contagem_extensoes": self.contagem_extensoes,
            "contagem_extensoes_falsas": self.contagem_extensoes_falsas,
            "arquivos_processados_qtd": self.arquivos_processados_qtd,
            "arquivos_por_hash": self.arquivos_por_hash,
            "qtd_validados": qtd_validados,
            "qtd_alertas_parciais": qtd_alertas_parciais,
            "qtd_nao_validados": qtd_nao_validados,
            "lista_referencia": validador.obter_lista_limpa() if validador else None,
            "coordenadas_gps_encontradas": self.coordenadas_gps_encontradas,
            "notas_fiscais": self.notas_fiscais_encontradas,
            "video_teve_fps_geral": self.video_teve_fps_geral,
            "video_teve_fps_min_max": self.video_teve_fps_min_max,
        }
        self.sig_conclusao.emit(payload_final)


class WorkerAtualizacao(QThread):
    """Thread dedicada para baixar e extrair a atualização automática sem congelar a GUI."""

    sig_progresso = Signal(str)
    sig_concluido = Signal(dict)

    def __init__(self, url_download_zip: str, nova_versao: str, parent=None):
        super().__init__(parent)
        self.url_download_zip = url_download_zip
        self.nova_versao = nova_versao

    def run(self):
        def _emitir_progresso(mensagem: str, _processar_eventos: bool = False):
            self.sig_progresso.emit(mensagem)

        resultado = executar_atualizacao_automatica(
            self.url_download_zip,
            self.nova_versao,
            on_progresso=_emitir_progresso,
        )
        self.sig_concluido.emit(resultado)
