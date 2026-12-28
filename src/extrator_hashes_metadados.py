#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# ====================================================================
# EXTRATOR DE HASHES E METADADOS (ERS-IC/SP-NIC)
# Copyright (c) 2026 Eduardo Silva. Todos os direitos reservados.
# ====================================================================
# AVISO DE LICENÇA E TERMOS DE USO
#
# Este software e seu código fonte são propriedade intelectual exclusiva
# do autor. O uso deste software é concedido "no estado em que se encontra"
# ("as is"), sem qualquer tipo de garantia, expressa ou implícita.
#
# 1. USO PERMITIDO:
# É concedido o direito de uso gratuito, não-exclusivo e intransferível
# deste software EXCLUSIVAMENTE para:
# a) Uso acadêmico, pesquisa e estudo;
# b) Uso institucional por órgãos de segurança pública, forças policiais,
#    órgãos do poder judiciário e instituições governamentais;
# c) Uso em investigações forenses e elaboração de laudos periciais
#    (incluindo o uso por peritos criminais e assistentes técnicos
#    particulares no exercício de suas funções processuais).
#
# 2. USO PROIBIDO (USO COMERCIAL):
# É terminantemente proibido, sem a autorização prévia e por escrito
# do autor:
# a) Integrar este código ou suas partes em softwares comerciais,
#    produtos pagos ou plataformas como serviço (SaaS);
# b) Vender, revender, alugar ou licenciar este software;
# c) Distribuir versões modificadas deste software ao público sem a
#    manutenção destes avisos de direitos autorais originais.
#
# 3. ISENÇÃO DE RESPONSABILIDADE:
# O autor não se responsabiliza por quaisquer danos diretos, indiretos,
# incidentais ou lucros cessantes resultantes do uso ou da incapacidade
# de uso deste software. A validação da integridade da evidência digital
# é de inteira responsabilidade do usuário final.
# ====================================================================

"""
Extrator de Hashes e Metadados (ERS-IC/SP-NIC)
Versão: 7.3.1
Desenvolvedor: Eduardo Rodrigues da Silva
Contato: rodrigues.ers@policiacientifica.sp.gov.br

Descrição:
    Ferramenta pericial para extração de hashes criptográficos (CRC32, MD5, SHA-1, SHA-256, SHA-384, SHA-512)
    e metadados avançados de uma vasta gama de arquivos (imagens, vídeos, áudios, documentos, executáveis,
    e-mails, atalhos, etc.). Inclui detecção de fluxos de dados ocultos (ADS NTFS), cálculo de entropia de Shannon,
    aquisição forense bit-a-bit de unidades (RAW) com geração de imagem .dd e log de auditoria.

    O programa é desenvolvido para auxiliar a perícia digital, garantindo a integridade das evidências por meio
    de técnicas de leitura somente-leitura, bloqueio de arquivos em uso e detecção de artefatos de nuvem.

    Código aberto para auditoria. Distribuição livre para fins forenses, conforme os termos de licença acima.
"""

import sys
import ctypes
from pathlib import Path

# Garante que 'src/' esteja no sys.path em modo script/dev (inclui import via build.py na raiz)
if not (getattr(sys, "frozen", False) or "__compiled__" in globals() or hasattr(__builtins__, "__compiled__")):
    _src_dir = str(Path(__file__).resolve().parent)
    if _src_dir not in sys.path:
        sys.path.insert(0, _src_dir)

from extrator.constantes import (
    NOME_APP,
    VERSAO_APP,
    DESENVOLVEDOR,
    EMAIL_CONTATO,
    USUARIO,
    REPOSITORIO,
    LINK_GITHUB,
    DEBUG_MESSAGES,
    INTERVALO_ATUALIZACAO_BARRA_PREVISAO_PROGRESSO_TOTAL,
    TEXTO_LICENCA,
    MENSAGEM_INICIAL,
    MENSAGEM_VISUAL,
    FORMATOS_IMAGEM,
    FORMATOS_VIDEO,
    FORMATOS_AUDIO,
    FORMATOS_PDF,
    FORMATOS_OFFICE_XML,
    FORMATOS_OFFICE_LEGADO,
    FORMATOS_ATALHOS,
    FORMATOS_EXECUTAVEIS,
    FORMATOS_EMAIL_EML,
    FORMATOS_EMAIL_MSG,
    FORMATOS_COMPACTADOS,
    FORMATOS_TORRENT,
    FORMATOS_RTF,
    FORMATOS_KML,
    FORMATOS_GERAIS,
)

# --- VALIDAÇÃO DE ARQUITETURA ---
if sys.maxsize <= 2**32:
    # Cria uma caixa de mensagem de erro nativa do Windows antes do PySide6 carregar
    import ctypes
    mensagem = (
        "ERRO FATAL: ARQUITETURA INCOMPATÍVEL\n\n"
        f"O {NOME_APP} requer um sistema e interpretador de 64 bits (x64).\n"
        "A execução atual foi detectada como 32 bits (x86).\n\n"
        "Por favor, execute o programa em um ambiente Windows 64-bits."
    )
    # 0x10 = MB_ICONHAND (Ícone de Erro / X Vermelho)
    ctypes.windll.user32.MessageBoxW(0, mensagem, "Erro de Arquitetura", 0x10)
    sys.exit(1)

# ==============================================================================
# IMPORTAÇÃO DAS DEMAIS BIBLIOTECAS (Só ocorre se passou pelo teste de 64-bits acima)
# ==============================================================================

import hashlib
import shutil
import math # Para o cálculo de logaritmo da Entropia
from collections import Counter
import datetime
import json
import msvcrt
from ctypes import wintypes
import os
import winreg
import re
from typing import Any
import subprocess
import traceback
import threading
from cryptography.fernet import Fernet
import zlib
import zipfile
import xml.etree.ElementTree as ET
from email import policy
from email.parser import BytesParser
import datetime as dt # Importado como dt para não conflitar com o datetime existente
from pathlib import Path
from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QSplitter,
                               QPushButton, QCheckBox, QTextEdit, QFileDialog,
                               QProgressBar, QLabel, QMessageBox, QToolTip, QDialog, QComboBox,
                               QTabWidget, QFrame, QGroupBox, QLineEdit, QStackedWidget,
                               QMenuBar, QMenu, QWidgetAction)
from PySide6.QtGui import QIcon, QTextCursor, QAction
from PySide6.QtCore import QTimer, QEvent, QThread, Signal, Qt

# imports para hash bit a bit
import argparse
import tempfile
import uuid
import time

try:
    from hash_fonte import HASH_DO_CODIGO_FONTE
except ImportError:
    # Caso esteja rodando sem compilar (no PyCharm), o arquivo ainda pode não existir
    HASH_DO_CODIGO_FONTE = "Hash indisponível (Execução em modo IDE/Desenvolvimento)"

from extrator.caminhos import (
    get_base_dir,
    obter_caminho_exe,
    is_running_compiled,
    BASE_DIR,
    REPO_ROOT,
    ICON_PATH,
    obter_caminho_curto_dos,
    obter_caminho_longo,
    obter_caminho_exiftool,
    obter_caminho_ewfacquire,
    obter_caminho_ewfverify,
    obter_entrypoint_script,
    limpar_arquivos_temporarios as _limpar_arquivos_temporarios,
)
from extrator.config import (
    CONFIG_FILE,
    KEY,
    cipher,
    salvar_config,
    carregar_config,
    gravar_crash_log,
)
from extrator.forense.bibliotecas import (
    Image,
    GPSTAGS,
    TAGS,
    HAS_PIL,
    cv2,
    HAS_CV2,
    PdfReader,
    HAS_PYPDF,
    olefile,
    HAS_OLEFILE,
    LnkParse3,
    HAS_LNKPARSE,
    pefile,
    HAS_PEFILE,
    extract_msg,
    HAS_EXTRACT_MSG,
    TinyTag,
    HAS_TINYTAG,
    MediaInfo,
    HAS_PYMEDIAINFO,
    inicializar_mimetypes,
    obter_motor_magic,
)
from extrator.forense.sistema_windows import (
    obter_info_hardware_por_letra,
    identificar_arquitetura_executavel,
    obter_serial_hardware,
    detectar_ads_windows,
    formatar_bytes_dinamico,
    obter_info_volume,
)
from extrator.forense.hashing import (
    parse_algos_csv,
    init_hash_objects,
    finalize_hashes,
)
from extrator.validacao.custodia import (
    _reunir_hashes_quebrados_pdf,
    ValidadorCustodia,
    extrair_texto_arquivo_referencia,
)
from extrator.validacao.nfe import (
    extrair_dados_nfe,
    validar_chave_nfe,
    validar_cnpj,
)

from extrator.aquisicao.win32_raw import (
    kernel32,
    shell32,
    INVALID_HANDLE_VALUE,
    GENERIC_READ,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    OPEN_EXISTING,
    FILE_ATTRIBUTE_NORMAL,
    DRIVE_UNKNOWN,
    DRIVE_NO_ROOT_DIR,
    DRIVE_REMOVABLE,
    DRIVE_FIXED,
    DRIVE_REMOTE,
    DRIVE_CDROM,
    DRIVE_RAMDISK,
    FILE_DEVICE_DISK,
    FILE_DEVICE_VOLUME,
    METHOD_BUFFERED,
    FILE_ANY_ACCESS,
    IOCTL_DISK_GET_LENGTH_INFO,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
    GET_LENGTH_INFORMATION,
    DISK_EXTENT,
    VOLUME_DISK_EXTENTS,
    CreateFileW,
    ReadFile,
    CloseHandle,
    DeviceIoControl,
    GetDriveTypeW,
    is_elevated,
    traduzir_erro_windows,
    open_device_readonly,
    device_get_length_bytes,
    volume_to_physical_drives,
    normalize_drive_root,
    drive_root_to_volume_device,
    get_drive_type,
    is_device_cdrom,
    _raw_lock_key_from_device,
    try_acquire_raw_device_lock,
    release_raw_device_lock,
)
from extrator.aquisicao.raw_engine import (
    raw_hash_device,
    _build_runas_command_args,
    relancar_elevado,
    run_raw_helper_elevated,
    cli_raw_mode_main,
)
from extrator.aquisicao.ewf_engine import (
    verificar_integridade_automatica,
    executar_aquisicao_e01_ewf,
)
from extrator.aquisicao.write_blocker import (
    verificar_status_wb,
    definir_write_blocker_registro,
)
from extrator.exportacao.csv_nfe import exportar_notas_fiscais_csv
from extrator.exportacao.kml import (
    extrair_pontos_unicos,
    salvar_kml_poligono,
    salvar_kml_pontos,
)
from extrator.atualizacoes import (
    executar_atualizacao_automatica,
    iniciar_checagem_atualizacoes,
    iniciar_checagem_notas_desenvolvedor,
)
from extrator.ui.worker import WorkerExtracao
from extrator.ui.widgets_custodia import TextEditCustodia
from extrator.ui.temas import (
    ESTILO_BTN_ALERTA_DOURADO_CLARO,
    ESTILO_BTN_ALERTA_DOURADO_ESCURO,
    ESTILO_BTN_UNIDADE_RAW_CLARO,
    ESTILO_BTN_UNIDADE_RAW_ESCURO,
    ESTILO_CAIXAS_CLARO,
    ESTILO_CAIXAS_ESCURO,
    ESTILO_CUSTODIA_MODERNO_ESCURO,
    ESTILO_GLOBAL_ESCURO,
    ESTILO_MODO_ADMIN,
    ESTILO_TEXTO_REFERENCIA_ESCURO,
    ESTILO_TEXTO_SAIDA_ADMIN,
    ESTILO_TEXTO_SAIDA_CLARO,
    ESTILO_TEXTO_SAIDA_ESCURO,
    ESTILO_TOOLTIP_CLARO,
    ESTILO_TOOLTIP_ESCURO,
    ESTILO_WB_ATIVO_CLASSICO,
    ESTILO_WB_ATIVO_MODERNO,
    gerar_tooltip_crc32,
    gerar_tooltip_wb,
    obter_estilo_menu_wb_desabilitado,
    obter_estilo_wb_inativo_classico,
    obter_estilo_wb_inativo_moderno,
    obter_estilos_botoes_gps,
)
from extrator.ui.dialogos import (
    DialogoMetadadosKML,
    JanelaNovidades,
    confirmar_custodia_sem_hashes,
    criar_janela_alerta_gps,
    exibir_dialogo_ajuste_hashes_custodia,
    exibir_dialogo_formatos,
    exibir_dialogo_sobre,
    exibir_instrucoes_kml,
    exibir_menu_exportacao_kml,
)

import mimetypes


class JanelaHashes(QWidget):
    sinal_atualizacao = Signal(str, str, str, str)
    sinal_atualizacao_manual = Signal(bool, str)
    sinal_nota_desenvolvedor = Signal(str, str)

    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{NOME_APP} - v.{VERSAO_APP}")
        self.resize(900, 730)

        if os.path.exists(ICON_PATH):
            self.setWindowIcon(QIcon(ICON_PATH))

        self.setAcceptDrops(True)
        self.cancelar_operacao = False
        self.processando = False

        self.setup_ui()

        # --- LIMPEZA PREVENTIVA DE RASTROS DE EXECUÇÕES ANTERIORES ---
        self.limpar_arquivos_temporarios()

        # --- CONTROLE DE TEMPO DECORRIDO E DE TEMPO RESTANTE ---
        self.timer_tempo = QTimer(self)
        self.timer_tempo.timeout.connect(self.atualizar_tempo_total)
        self.bytes_processados_total = 0
        self.total_bytes_processar = 0
        self.tempo_inicio_total = 0

        self.video_teve_fps_min_max = False
        self.video_teve_fps_geral = False

        # Conecta o sinal emitido pela thread à função que altera a interface
        self.sinal_atualizacao.connect(self._exibir_alerta_atualizacao)
        self.sinal_nota_desenvolvedor.connect(self._exibir_nota_desenvolvedor)

        # --- CHAMA A ROTINA DE CHECAGEM DE NOVA ATUALIZAÇÃO DE VERSÃO ---
        self.checar_atualizacoes()

        # --- CHAMA A ROTINA DE NOTAS DO DESENVOLVEDOR ---
        self.checar_notas_desenvolvedor()

        QTimer.singleShot(3000, self.verificar_exibicao_novidades)

    def verificar_exibicao_novidades(self):
        """Verifica as configurações e exibe o popup não-modal se for uma versão nova."""
        config = carregar_config()
        versao_silenciada = config.get('versao_novidades_oculta', '')

        # Só exibe se a versão atual for diferente da versão que o usuário mandou ocultar
        if versao_silenciada != VERSAO_APP:
            self.janela_novidades = JanelaNovidades(self)
            self.janela_novidades.show()

    def setup_ui(self):
        # Layout raiz da janela inteira
        layout_raiz = QVBoxLayout(self)
        layout_raiz.setContentsMargins(0, 0, 0, 0)  # Remove margens globais para maximizar espaço
        layout_raiz.setSpacing(0)  # Remove o espaço vertical separando o botão do resto do programa

        # Cria o botão de alternar visual
        self.btn_alternar_visual = QPushButton("Alternar para Visual Moderno")
        self.btn_alternar_visual.setStyleSheet(
            "background-color: #0078D7; color: white; font-weight: bold; padding: 5px; border: none;")
        self.btn_alternar_visual.clicked.connect(self.alternar_visual)

        # Cria o "Baralho" de telas e adiciona-o PRIMEIRO (Ficará em cima)
        self.stacked_widget = QStackedWidget()
        layout_raiz.addWidget(self.stacked_widget)

        # Adiciona o botão POR ÚLTIMO (Ficará colado na base ocupando toda a linha)
        layout_raiz.addWidget(self.btn_alternar_visual)

        # ---------------------------------------------------------
        # TELA 0: VISUAL CLÁSSICO
        # ---------------------------------------------------------
        self.container_classico = QWidget()
        self.setup_ui_classico(self.container_classico)
        self.stacked_widget.addWidget(self.container_classico)

        # ---------------------------------------------------------
        # TELA 1: VISUAL NOVO
        # ---------------------------------------------------------
        self.container_moderno = QWidget()
        self.setup_ui_moderno(self.container_moderno)
        self.stacked_widget.addWidget(self.container_moderno)

        # ---------------------------------------------------------
        # APLICAR VISUAL SALVO (Agora que ambas as telas foram construídas)
        # ---------------------------------------------------------
        config = carregar_config()
        if config:
            visual_salvo = config.get('visual_index', 1)
            # Como a janela é construída no modo Clássico (índice 0),
            # se a preferência for 1 (Moderno), realizamos a troca
            if visual_salvo == 1:
                self.alternar_visual()
        else:
            # Primeira execução (sem config.dat): Padrão é Modo Moderno
            self.alternar_visual()
            self.salvar_estado_atual()

        # =========================================================
        # SINCRONIZAÇÃO REVERSA (CLÁSSICO -> MODERNO)
        # Garante que a interface moderna se atualize se o backend mudar
        # =========================================================

        # 1. Sincroniza os Metadados
        self.chk_metadados.toggled.connect(
            lambda checked: self.chk_meta_basico_moderno.setChecked(checked) if hasattr(self,
                                                                                        'chk_meta_basico_moderno') else None
        )
        self.chk_metadados_raw.toggled.connect(
            lambda checked: self.chk_meta_raw_moderno.setChecked(checked) if hasattr(self,
                                                                                     'chk_meta_raw_moderno') else None
        )

        # 2. Sincroniza os Hashes
        for algo, chk_classico in self.chk_hashes.items():
            chk_classico.toggled.connect(
                lambda checked, a=algo: self.acoes_hashes_moderno[a].setChecked(checked) if hasattr(self,
                                                                                                    'acoes_hashes_moderno') else None
            )

    def setup_ui_classico(self, parent_widget):
        # A única alteração na sua lógica original é passar o parent_widget aqui:
        layout_principal = QVBoxLayout(parent_widget)
        layout_principal.setContentsMargins(10, 10, 10, 10)

        # ==============================================================
        # --- BLOCO 0: Linha Superior (Write-Blocker + Utilidades) ---
        # ==============================================================
        layout_linha_superior = QHBoxLayout()

        # 1. CAIXA DO WRITE-BLOCKER (Esquerda)
        self.grupo_wb = QGroupBox("Proteção Forense (Write-Blocker)")
        self.grupo_wb.setStyleSheet("""
                            QGroupBox { border: 1px solid #cccccc; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                            QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #111111; }
                        """)
        layout_wb = QHBoxLayout()

        self.btn_write_blocker = QPushButton("BLOQUEAR ESCRITA EM USB")
        self.btn_write_blocker.setMinimumHeight(28)
        self.btn_write_blocker.setMinimumWidth(240)
        self.btn_write_blocker.clicked.connect(self.alternar_write_blocker)
        layout_wb.addWidget(self.btn_write_blocker)
        self.grupo_wb.setLayout(layout_wb)

        layout_linha_superior.addWidget(self.grupo_wb)

        # 2. CAIXA DE CONFIGURAÇÕES E UTILIDADES (Direita)
        self.grupo_topo = QGroupBox("Configurações e Utilidades")
        self.grupo_topo.setStyleSheet("""
                            QGroupBox { border: 1px solid #cccccc; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                            QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #111111; }
                        """)
        layout_opcoes_topo = QHBoxLayout()

        self.btn_formatos = QPushButton("Formatos Suportados")
        self.btn_formatos.setMinimumWidth(150)
        self.btn_formatos.setMinimumHeight(28)
        self.btn_formatos.clicked.connect(self.mostrar_formatos)
        layout_opcoes_topo.addWidget(self.btn_formatos)

        self.btn_manual_online = QPushButton("Manual Online")
        self.btn_manual_online.setMinimumWidth(120)
        self.btn_manual_online.setMinimumHeight(28)
        self.btn_manual_online.setToolTip("Guia de Operação e Instruções.")
        self.btn_manual_online.clicked.connect(self.abrir_manual_online)
        layout_opcoes_topo.addWidget(self.btn_manual_online)

        self.btn_sobre = QPushButton("Sobre")
        self.btn_sobre.setMinimumWidth(90)
        self.btn_sobre.setMinimumHeight(28)
        self.btn_sobre.clicked.connect(self.mostrar_sobre)
        layout_opcoes_topo.addWidget(self.btn_sobre)

        layout_opcoes_topo.addStretch()

        self.chk_modo_escuro = QCheckBox("🌙 Modo Escuro")
        self.chk_modo_escuro.setStyleSheet("font-weight: bold; padding: 2px;")
        self.chk_modo_escuro.toggled.connect(self.alternar_modo_escuro)
        layout_opcoes_topo.addWidget(self.chk_modo_escuro)

        self.grupo_topo.setLayout(layout_opcoes_topo)
        layout_linha_superior.addWidget(self.grupo_topo)

        # Adiciona a linha superior combinada à janela
        layout_principal.addLayout(layout_linha_superior)

        # ==============================================================
        # --- BLOCO 1: Caixa de Operações Forenses (Controles + Hashes) ---
        # ==============================================================
        self.grupo_controles = QGroupBox("Controles de Extração de Evidências")
        # Força o alinhamento e o padding idênticos desde o primeiro milissegundo de criação
        self.grupo_controles.setStyleSheet("""
                    QGroupBox { border: 1px solid #cccccc; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                    QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #111111; }
                """)
        layout_grupo_controles = QVBoxLayout()

        # --- Sub-linha A: Botões de Origem ---
        layout_botoes_origem = QHBoxLayout()

        self.btn_arquivo = QPushButton("Selecionar Arquivo(s)")
        self.btn_arquivo.clicked.connect(self.selecionar_arquivo)
        layout_botoes_origem.addWidget(self.btn_arquivo)

        self.btn_diretorio = QPushButton("Selecionar Diretório")
        self.btn_diretorio.clicked.connect(self.selecionar_diretorio)
        layout_botoes_origem.addWidget(self.btn_diretorio)

        self.chk_subdiretorios = QCheckBox("Incluir Subdiretórios")
        self.chk_subdiretorios.setChecked(True)
        layout_botoes_origem.addWidget(self.chk_subdiretorios)

        layout_botoes_origem.addSpacing(25)

        self.btn_unidade_raw = QPushButton("Selecionar Unidade (RAW)")
        self.btn_unidade_raw.setToolTip(
            "<p><b>Aquisição Forense e Hash RAW (Bit-a-Bit)</b></p>"
            "<p>Realiza a extração de baixo nível (setor por setor) de mídias físicas ou lógicas (HDs, SSDs, Pendrives, CDs e DVDs).</p>"
            "<ul>"
            "<li>Gera um <b>HASH único</b> que atesta matematicamente o estado integral da evidência.</li>"
            "<li>Permite salvar uma cópia idêntica através de <b>Imagem Forense (.E01 ou .dd)</b>.</li>"
            "</ul>"
        )
        self.btn_unidade_raw.clicked.connect(self.selecionar_unidade_raw)
        self.btn_unidade_raw.installEventFilter(self)
        self.btn_unidade_raw.setStyleSheet("""
                            QPushButton {
                                font-weight: bold; 
                                color: #800000; 
                                background-color: #e6e6e6;
                                border: 1px solid #cccccc;
                                border-radius: 4px;
                                padding: 4px;
                            }
                            QPushButton:hover { background-color: #d4d4d4; border: 1px solid #b3b3b3; }
                            QPushButton:pressed { background-color: #c5c5c5; border: 1px solid #999999; }
                            QPushButton:disabled { color: #999999; background-color: #f0f0f0; border: 1px solid #cccccc; }
                        """)
        layout_botoes_origem.addWidget(self.btn_unidade_raw)

        # Adiciona a primeira linha dentro da caixa
        layout_grupo_controles.addLayout(layout_botoes_origem)

        # --- Sub-linha B: Algoritmos e Metadados ---
        layout_hashes = QHBoxLayout()
        layout_hashes.addWidget(QLabel("Algoritmos:"))

        self.chk_hashes = {}
        lista_algoritmos = ["CRC32", "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"]

        tooltips_hashes = {
            "CRC32": "<p><b>CRC32:</b> Verificação de redundância (Não Criptográfico).</p>"
                     "<ul><li><b>Segurança:</b> Nula.</li>"
                     "<li><b>Colisão:</b> Altíssima.</li>"
                     "<li><b>Uso:</b> Inseguro para evidências. Útil apenas para detecção rápida de corrupção. <br><br>"
                     "<span style='color: #990000;'><b>⚠️ Nota Pericial:</b> Para evitar falsos positivos, o CRC32 é "
                     "intencionalmente ignorado na conferência automática da Cadeia de Custódia.</span></li></ul>",

            "MD5": "<p><b>MD5:</b> Hash criptográfico legado.</p>"
                   "<ul><li><b>Segurança:</b> Quebrada.</li>"
                   "<li><b>Colisão:</b> Muito Alta (facilmente forjada).</li>"
                   "<li><b>Uso:</b> Utilizado historicamente, mas hoje serve apenas para conferência de integridade simples, não para validação de evidência contra adulteração intencional.</li></ul>",

            "SHA-1": "<p><b>SHA-1:</b> Hash criptográfico obsoleto.</p>"
                     "<ul><li><b>Segurança:</b> Comprometida (Ataque SHAttered).</li>"
                     "<li><b>Colisão:</b> Comprovada na prática, mas exige vastos recursos computacionais e financeiros (ex: ataques de nível estatal).</li>"
                     "<li><b>Uso:</b> Ainda comum em sistemas antigos ou de versionamento (ex: Git), mas substituído pelo SHA-256 no meio pericial.</li></ul>",

            "SHA-256": "<p><b>SHA-256:</b> Padrão atual da indústria forense (Família SHA-2).</p>"
                       "<ul><li><b>Segurança:</b> Criptograficamente Seguro.</li>"
                       "<li><b>Colisão:</b> Praticamente Nula.</li>"
                       "<li><b>Uso:</b> Padrão-ouro aceito em tribunais internacionalmente para garantir a inalterabilidade da evidência.</li></ul>",

            "SHA-384": "<p><b>SHA-384:</b> Variação truncada do SHA-512 (Família SHA-2).</p>"
                       "<ul><li><b>Segurança:</b> Altamente Seguro (Imune a ataques de extensão de comprimento).</li>"
                       "<li><b>Colisão:</b> Nula.</li>"
                       "<li><b>Uso:</b> Exigido em níveis de segurança governamentais muito específicos.</li></ul>",

            "SHA-512": "<p><b>SHA-512:</b> Nível máximo da família SHA-2.</p>"
                       "<ul><li><b>Segurança:</b> Máxima (Nível Militar).</li>"
                       "<li><b>Colisão:</b> Nula.</li>"
                       "<li><b>Uso:</b> Perfeição criptográfica atual. <i>Dica: Geralmente calcula mais rápido que o SHA-256 em processadores modernos de 64-bits.</i></li></ul>"
        }

        for algo in lista_algoritmos:
            chk = QCheckBox(algo)
            if algo in ["SHA-256", "SHA-512"]:
                chk.setChecked(True)

            chk.setToolTip(tooltips_hashes[algo])
            chk.installEventFilter(self)

            layout_hashes.addWidget(chk)
            self.chk_hashes[algo] = chk

        layout_hashes.addSpacing(30)
        layout_hashes.addWidget(QLabel("Análise:"))

        layout_opcoes_metadados = QVBoxLayout()
        layout_opcoes_metadados.setSpacing(2)

        self.chk_metadados = QCheckBox("Incluir Metadados Básicos")
        self.chk_metadados.setChecked(True)
        self.chk_metadados.setToolTip(
            "<p><b>Suporte a extração de metadados avançados:</b></p>"
            "<ul>"
            "<li><b>Imagens (JPG, PNG, TIFF, WEBP...):</b> Resolução, Formato, DPI, Dispositivo (Marca/Modelo), Data de Captura, Software/Editor e Coordenadas GPS (com link para o Google Maps).</li>"
            "<li><b>Vídeos (MP4, AVI, MKV...):</b> Resolução, FPS, Duração, Data de Criação, Dispositivo de Gravação, Software e Coordenadas GPS (com link para o Google Maps).</li>"
            "<li><b>Documentos (PDF e Office):</b> Total de Páginas, Título Interno, Autor, Último a Modificar e Software Criador.</li>"
            "<li><b>Áudio (MP3, WAV, FLAC...):</b> Duração Exata, Taxa de Bits (Bitrate), Artista/Software e Comentários Ocultos.</li>"
            "<li><b>Executáveis (EXE, DLL, SYS):</b> Data de Compilação Exata (UTC), Verificação de Assinatura Digital (Authenticode), Nome Original do Arquivo e Empresa.</li>"
            "<li><b>E-mails (EML, MSG):</b> Remetente Real, Destinatário, Assunto, Data de Envio e 1º Servidor de Trânsito (rastreio de IP).</li>"
            "<li><b>Arquivos Geográficos (KML, KMZ, GPX, XML):</b> Extração de pontos e vértices (com supressão inteligente de coordenadas duplicadas) e leitura do total geográfico exato.</li>"
            "<li><b>Atalhos do Windows (LNK):</b> Caminho Alvo (Local e Relativo), Argumentos de Execução (Payloads), Diretório de Trabalho, Rótulo/Serial do Pendrive/HD (em Hex) e MAC Address de origem.</li>"
            "</ul>"
            "<p><b>Análises Forenses Integradas e Proteções:</b></p>"
            "<ul>"
            "<li><b>Segurança NTFS (ADS):</b> Detecção e leitura parcial de fluxos de dados ocultos, como 'Mark of the Web' ou payloads binários.</li>"
            "<li><b>Preservação de Evidência (Nuvem):</b> Bloqueio automático de leitura de arquivos 'Apenas Online' (OneDrive/Google Drive) para evitar downloads indesejados e alteração do disco.</li>"
            "<li><b>Seleção Literal:</b> Ignora ativamente resoluções nativas do Windows para links simbólicos e junções de diretório.</li>"
            "<li><b>File Lock / Controle de Acesso:</b> Identificação segura de arquivos trancados com acesso exclusivo pelo sistema operacional ou em uso por outros aplicativos (ex: pacote Office).</li>"
            "</ul>"
        )
        self.chk_metadados.installEventFilter(self)
        layout_opcoes_metadados.addWidget(self.chk_metadados)

        self.chk_metadados_raw = QCheckBox("Incluir TODOS os metadados (Raw Dump)")
        self.chk_metadados_raw.setChecked(False)
        self.chk_metadados_raw.setToolTip(
            "Anexa o dicionário completo e bruto de metadados extraídos\npelas bibliotecas ao final do relatório de cada arquivo.")
        self.chk_metadados_raw.installEventFilter(self)
        layout_opcoes_metadados.addWidget(self.chk_metadados_raw)

        self.chk_metadados.clicked.connect(self._garantir_exclusividade_basico)
        self.chk_metadados_raw.clicked.connect(self._garantir_exclusividade_raw)

        layout_hashes.addLayout(layout_opcoes_metadados)
        layout_hashes.addStretch()

        # Adiciona a segunda linha dentro da caixa
        layout_grupo_controles.addLayout(layout_hashes)

        # Finalmente, define o layout empilhado na caixa e coloca a caixa na janela
        self.grupo_controles.setLayout(layout_grupo_controles)
        layout_principal.addWidget(self.grupo_controles)

        # ==============================================================
        # --- BLOCO: Análise de Conteúdo (Notas Fiscais) ---
        # ==============================================================
        self.grupo_analise = QGroupBox("Análise de Conteúdo")
        self.grupo_analise.setStyleSheet("""
                            QGroupBox { border: 1px solid #cccccc; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                            QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #111111; }
                        """)
        layout_analise = QVBoxLayout(self.grupo_analise)

        self.chk_nfe = QCheckBox("Buscar e Validar Notas Fiscais Brasileiras (NF-e/CT-e/MDF-e)")
        self.chk_nfe.setChecked(False)
        self.chk_nfe.setToolTip(
            "<p><b>Busca e validação de chaves de acesso padrão SEFAZ (44 dígitos) via Módulo 11.</b></p>"
            "<p><b>Modelos suportados:</b></p>"
            "<ul>"
            "<li><b>NF-e:</b> Nota Fiscal Eletrônica</li>"
            "<li><b>CT-e:</b> Conhecimento de Transporte Eletrônico</li>"
            "<li><b>MDF-e:</b> Manifesto Eletrônico de Documentos Fiscais</li>"
            "</ul>"
            "<p><b>Formatos analisados:</b> XML, PDF, DOCX, XLSX, TXT, CSV, JSON, LOG e EML.</p>"
        )
        self.chk_nfe.installEventFilter(self)
        layout_analise.addWidget(self.chk_nfe)

        layout_principal.addWidget(self.grupo_analise)

        # ==============================================================
        # CONTAINER MÓVEL DOS RESULTADOS (Será teletransportado)
        # ==============================================================
        self.painel_resultados = QWidget()
        layout_resultados = QVBoxLayout(self.painel_resultados)
        layout_resultados.setContentsMargins(0, 5, 0, 0)

        # --- ALERTA DE ATUALIZAÇÃO (Invisível por padrão) ---
        self.lbl_alerta_versao = QLabel()
        self.lbl_alerta_versao.setOpenExternalLinks(False)  # Para o link funcionar
        self.lbl_alerta_versao.hide()  # Esconde ao iniciar

        self.lbl_alerta_versao.linkActivated.connect(self._tratar_clique_atualizacao)

        layout_resultados.addWidget(self.lbl_alerta_versao)

        # =====================================================================
        # 1. BOTÃO DA SANFONA (Inicia invisível, pois o padrão é o Clássico)
        # =====================================================================
        self.btn_toggle_custodia = QPushButton("▶ Validar Cadeia de Custódia (Opcional - Clique para expandir)")
        self.btn_toggle_custodia.setStyleSheet("""
                    QPushButton {
                        text-align: left;
                        font-weight: bold;
                        padding: 8px;
                        background-color: #e0e0e0;
                        color: #333333;
                        border: 1px solid #cccccc;
                        border-radius: 3px;
                        margin-top: 10px;
                    }
                    QPushButton:hover { background-color: #d5d5d5; }
                """)
        self.btn_toggle_custodia.hide()  # <-- Escondido por padrão!
        layout_resultados.addWidget(self.btn_toggle_custodia)

        # --- DIVISOR AJUSTÁVEL (QSplitter) ---
        splitter = QSplitter(Qt.Orientation.Vertical)

        # =====================================================================
        # 2. CAIXA DE CUSTÓDIA (Volta a ser o QGroupBox Clássico por padrão)
        # =====================================================================
        self.grupo_validacao = QGroupBox("Validar Cadeia de Custódia (Opcional)")

        # Guardamos as duas "roupas" em variáveis da classe
        self.estilo_custodia_classico = """
                    QGroupBox { border: 1px solid #cccccc; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                    QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #111111; }
                """
        self.estilo_custodia_moderno = """
                    QGroupBox { border: 1px solid #cccccc; border-top: none; margin-top: 0px; padding-top: 5px; background-color: #fafafa; }
                """
        # Veste a roupa clássica ao abrir o programa
        self.grupo_validacao.setStyleSheet(self.estilo_custodia_classico)

        layout_validacao = QHBoxLayout(self.grupo_validacao)
        layout_validacao.setContentsMargins(5, 5, 5, 5)

        self.texto_referencia = TextEditCustodia(self)
        self.texto_referencia.setMinimumHeight(100)

        self.btn_limpar_custodia = QPushButton("Limpar\nConteúdo")
        self.btn_limpar_custodia.setFixedWidth(80)
        self.btn_limpar_custodia.setSizePolicy(self.btn_limpar_custodia.sizePolicy().Policy.Fixed,
                                               self.btn_limpar_custodia.sizePolicy().Policy.Expanding)
        self.btn_limpar_custodia.clicked.connect(self.texto_referencia.clear)

        layout_validacao.addWidget(self.texto_referencia)
        layout_validacao.addWidget(self.btn_limpar_custodia)

        # Adiciona a caixa no splitter (Agora ela NÃO recebe mais .hide() aqui, fica sempre visível no clássico)
        splitter.addWidget(self.grupo_validacao)

        # --- Lógica da Sanfona ---
        def alternar_sanfona():
            esta_visivel = self.grupo_validacao.isVisible()
            self.grupo_validacao.setVisible(not esta_visivel)

            if esta_visivel:
                self.btn_toggle_custodia.setText("▶ Validar Cadeia de Custódia (Opcional - Clique para expandir)")
            else:
                self.btn_toggle_custodia.setText("▼ Validar Cadeia de Custódia (Clique para recolher)")
                splitter.setSizes([110, 470])

        self.btn_toggle_custodia.clicked.connect(alternar_sanfona)

        # --- Área de Texto Principal (Envelopada com Título Padronizado) ---
        self.grupo_saida = QGroupBox("Área de Extração Forense (Resultados)")
        self.grupo_saida.setStyleSheet("""
                            QGroupBox { border: 1px solid #cccccc; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                            QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #111111; }
                        """)
        layout_interno_saida = QVBoxLayout()
        layout_interno_saida.setContentsMargins(6, 12, 6, 6)  # Pequeno espaçamento interno para a caixa respirar

        self.texto_saida = QTextEdit()
        self.texto_saida.setReadOnly(True)
        self.texto_saida.setStyleSheet(
            "background-color: #f4f4f4; color: #111111; font-family: Consolas; font-size: 10pt;")

        layout_interno_saida.addWidget(self.texto_saida)
        self.grupo_saida.setLayout(layout_interno_saida)

        # ==========================================================
        # INTERCEPTAÇÃO DE TEXTO PARA PROTEÇÃO DE MEMÓRIA (UI FREEZE)
        # ==========================================================
        self._relatorio_memoria = []
        self._chars_na_tela = 0
        self._limite_tela_atingido = False

        # Guardamos as funções nativas do C++ do PySide6
        self.texto_saida._original_append = self.texto_saida.append
        self.texto_saida._original_clear = self.texto_saida.clear

        def append_seguro(texto):
            # 1. Salva sempre o dado real na lista invisível (super rápido)
            self._relatorio_memoria.append(texto)

            # Se a tela estava bloqueada para seleção, libera para o log real
            if self.texto_saida.textInteractionFlags() == Qt.TextInteractionFlag.NoTextInteraction:
                self.texto_saida.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)

            # 2. Joga para a interface gráfica só se não tiver estourado o limite (500.000 chars)
            if not self._limite_tela_atingido:
                # Protege os caracteres menores/maiores para não quebrarem o HTML do PySide6
                texto_tela = texto.replace('<', '&lt;').replace('>', '&gt;')

                # Converte as quebras de linha puras para tags HTML para não aglutinar o texto na tela
                texto_tela = texto_tela.replace('\n', '<br>')

                self.texto_saida._original_append(texto_tela)
                self._chars_na_tela += len(texto)

                if self._chars_na_tela > 500000:
                    self._limite_tela_atingido = True
                    aviso_corte = (
                        "\n\n====================================================================\n"
                        "⚠️ ATENÇÃO: RELATÓRIO MUITO EXTENSO PARA EXIBIÇÃO VISUAL ⚠️\n"
                        "====================================================================\n"
                        "Para evitar o congelamento da interface, a exibição em tela foi pausada.\n"
                        "A extração dos dados CONTINUA normalmente em segundo plano.\n\n"
                        "👉 COMO ACESSAR O LAUDO COMPLETO:\n"
                        "   1. Aguarde o progresso finalizar (Mensagem de 'Concluído').\n"
                        "   2. Clique em 'Salvar Relatório em TXT' ou 'Copiar Relatório'.\n"
                        "===================================================================="
                    )
                    self.texto_saida._original_append(aviso_corte)

        def clear_seguro():
            # Limpa simultaneamente a tela e a memória
            self._relatorio_memoria.clear()
            self._chars_na_tela = 0
            self._limite_tela_atingido = False
            self.texto_saida._original_clear()

        # Substitui os métodos da caixa de texto pelos métodos seguros
        self.texto_saida.append = append_seguro
        self.texto_saida.clear = clear_seguro
        # ==========================================================

        # Insere o texto plano na memória (para o TXT) e o HTML na tela
        self._relatorio_memoria.append(MENSAGEM_INICIAL + "\n")

        # noinspection PyArgumentList
        self.texto_saida._original_append(MENSAGEM_VISUAL)

        self._chars_na_tela += len(MENSAGEM_VISUAL)

        # Bloqueia a seleção da MENSAGEM_VISUAL inicial
        self.texto_saida.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)

        # Adiciona a saída também no splitter, para ficar embaixo da validação
        splitter.addWidget(self.grupo_saida)

        # =====================================================================
        # AJUSTE DE COMPORTAMENTO DO SPLITTER
        # =====================================================================
        splitter.setStretchFactor(0, 0)  # Caixa de Custódia: Não estica
        splitter.setStretchFactor(1, 1)  # Área de Texto Principal: Absorve o crescimento
        # =====================================================================

        # Define as proporções iniciais de altura
        splitter.setSizes([110, 470])

        # Finalmente, coloca o splitter inteiro na tela principal
        layout_resultados.addWidget(splitter, stretch=1)

        # --- Barras de Progresso ---
        self.container_progresso = QWidget()
        layout_progresso = QVBoxLayout(self.container_progresso)
        layout_progresso.setContentsMargins(0, 0, 0, 0)

        # Estilo padrão para as barras
        self.estilo_barra_padrao = """
                    QProgressBar {
                        border: 1px solid #990000;
                        border-radius: 4px;
                        text-align: center;
                        background-color: #333333;
                        color: #ffffff;
                        font-weight: bold;
                    }
                    QProgressBar::chunk {
                        background-color: #0078d7;
                        border-radius: 2px;
                    }
                """

        # --- BOTÃO DE REABERTURA GPS (Inicia Oculto) ---
        self.btn_reabrir_gps = QPushButton('📍 Reabrir a janela "Coordenadas GPS Encontradas!" (na última extração)')
        self.btn_reabrir_gps.setStyleSheet("""
                                    QPushButton {
                                        background-color: #ffb300; 
                                        color: #4d3300; 
                                        font-weight: bold;
                                        border: 1px solid #cc8f00; 
                                        border-radius: 4px; 
                                        padding: 6px;
                                    }
                                    QPushButton:hover { background-color: #ffcc33; }
                                    QPushButton:pressed { background-color: #e6a100; }
                                """)
        self.btn_reabrir_gps.setVisible(False)
        self.btn_reabrir_gps.clicked.connect(self.reabrir_janela_gps)
        layout_progresso.addWidget(self.btn_reabrir_gps)

        # --- BOTÃO DE EXPORTAÇÃO NFE (Inicia Oculto) ---
        self.btn_exportar_nfe = QPushButton("🧾 EXPORTAR DADOS DAS NOTAS FISCAIS ENCONTRADAS NESTA EXTRAÇÃO")
        self.btn_exportar_nfe.setStyleSheet("""
                                            QPushButton {
                                                background-color: #ffb300; 
                                                color: #4d3300; 
                                                font-weight: bold;
                                                border: 1px solid #cc8f00; 
                                                border-radius: 4px; 
                                                padding: 6px;
                                            }
                                            QPushButton:hover { background-color: #ffcc33; }
                                            QPushButton:pressed { background-color: #e6a100; }
                                        """)
        self.btn_exportar_nfe.setVisible(False)
        self.btn_exportar_nfe.clicked.connect(self.exportar_notas_fiscais_excel)
        layout_progresso.addWidget(self.btn_exportar_nfe)

        # 1. Progresso do Arquivo Atual
        self.lbl_progresso_arquivo = QLabel("Progresso do Arquivo Atual:")
        layout_progresso.addWidget(self.lbl_progresso_arquivo)

        self.barra_arquivo = QProgressBar()
        self.barra_arquivo.setValue(0)
        self.barra_arquivo.setStyleSheet(self.estilo_barra_padrao)
        layout_progresso.addWidget(self.barra_arquivo)

        layout_progresso.addSpacing(5)

        # 2. Progresso Total (Arquivos)
        self.lbl_progresso_total = QLabel("Progresso Total (Arquivos):")
        layout_progresso.addWidget(self.lbl_progresso_total)

        self.barra_total = QProgressBar()
        self.barra_total.setValue(0)
        self.barra_total.setStyleSheet(self.estilo_barra_padrao)
        layout_progresso.addWidget(self.barra_total)

        layout_progresso.addSpacing(10)

        # 3. Botão Cancelar
        self.btn_cancelar = QPushButton("CANCELAR PROCESSAMENTO")
        self.btn_cancelar.setMinimumWidth(280)
        self.btn_cancelar.setMinimumHeight(40)
        self.btn_cancelar.setStyleSheet("""
                    QPushButton {
                        background-color: #ffcccc; 
                        color: #990000; 
                        font-weight: bold;
                        border: 1px solid #cc9999;
                        border-radius: 5px;
                    }
                    QPushButton:hover { background-color: #ffb3b3; border: 1px solid #b30000; }
                    QPushButton:pressed { background-color: #ff9999; }
                    QPushButton:disabled { background-color: #e0e0e0; color: #888888; border: 1px solid #cccccc; }
                """)
        self.btn_cancelar.setEnabled(False)
        self.btn_cancelar.clicked.connect(self.acao_cancelar)
        layout_progresso.addWidget(self.btn_cancelar)

        # Adiciona o contêiner inteiro no painel de resultados
        layout_resultados.addWidget(self.container_progresso)

        # --- Barra Inferior ---
        layout_inferior = QHBoxLayout()

        self.btn_copiar = QPushButton("Copiar Relatório (Ctrl+C)")
        self.btn_copiar.clicked.connect(self.copiar_para_area_transferencia)
        layout_inferior.addWidget(self.btn_copiar)

        self.btn_salvar = QPushButton("Salvar Relatório em TXT")
        self.btn_salvar.clicked.connect(self.salvar_relatorio)
        layout_inferior.addWidget(self.btn_salvar)

        self.btn_limpar = QPushButton("Limpar Tela")
        self.btn_limpar.clicked.connect(self.limpar_tela)
        layout_inferior.addWidget(self.btn_limpar)

        layout_resultados.addLayout(layout_inferior)

        # Sincroniza a cor e o nome do botão do Write-Blocker com o status real do Windows ao abrir
        self.atualizar_ui_write_blocker()

        # --- Monitoramento Contínuo do Registro (A cada 2 segundos) ---
        self.timer_wb = QTimer(self)
        self.timer_wb.timeout.connect(self.atualizar_ui_write_blocker)
        self.timer_wb.start(2000)  # 2000 milissegundos = 2 segundos

        # Carregar configurações salvas
        config = carregar_config()

        # Gera a tooltip do Write-Blocker com a cor correta do tema carregado
        self.atualizar_tooltip_wb()

        if config:
            # JÁ EXISTE CONFIGURAÇÃO SALVA: Respeita a escolha anterior do usuário
            # Restaura o Modo Escuro primeiro para não piscar a tela clara
            self.chk_modo_escuro.setChecked(config.get('chk_modo_escuro', False))

            # Restaura estado do checkbox de metadados
            self.chk_metadados.setChecked(config.get('chk_metadados', True))

            # Restaura o Raw Dump (Padrão: False)
            self.chk_metadados_raw.setChecked(config.get('chk_metadados_raw', False))

            # Restaura estado das Notas Fiscais (Padrão: False)
            self.chk_nfe.setChecked(config.get('chk_nfe', False))

            # Garante que não iniciem ambas marcadas pelo cache antigo
            if self.chk_metadados.isChecked() and self.chk_metadados_raw.isChecked():
                self.chk_metadados_raw.setChecked(False)

            # Restaura estado do checkbox de subdiretórios
            self.chk_subdiretorios.setChecked(config.get('chk_subdiretorios', True))

            # Restaura estados dos algoritmos
            hash_states = config.get('hashes', {})
            for algo, chk in self.chk_hashes.items():
                chk.setChecked(hash_states.get(algo, algo in ["SHA-256", "SHA-512"]))

        else:
            # PRIMEIRA EXECUÇÃO (config.dat não existe): Detecta o tema do Windows
            esquema_cor = QApplication.styleHints().colorScheme()

            # Se o Windows estiver configurado para o Modo Escuro, ativa o checkbox
            if esquema_cor == Qt.ColorScheme.Dark:
                self.chk_modo_escuro.setChecked(True)

        # --- Salvar em tempo real ---
        self.chk_modo_escuro.toggled.connect(self.salvar_estado_atual)
        self.chk_metadados.toggled.connect(self.salvar_estado_atual)
        self.chk_metadados_raw.toggled.connect(self.salvar_estado_atual)
        self.chk_subdiretorios.toggled.connect(self.salvar_estado_atual)
        self.chk_nfe.toggled.connect(self.salvar_estado_atual)
        for chk in self.chk_hashes.values():
            chk.toggled.connect(self.salvar_estado_atual)

        # ==============================================================
        # Adiciona o contêiner móvel ao layout clássico para ele nascer lá
        layout_principal.addWidget(self.painel_resultados, stretch=1)

        # Salva uma referência deste layout para usarmos no teletransporte
        self.layout_classico = layout_principal

    def exportar_notas_fiscais_excel(self):
        """Gera uma planilha compatível com Excel (CSV UTF-8 BOM) contendo as notas extraídas."""
        if not hasattr(self, 'notas_fiscais_extraidas') or not self.notas_fiscais_extraidas:
            QMessageBox.warning(self, "Aviso Forense", "Nenhuma nota fiscal disponível para exportação nesta extração.")
            return

        # Padrão de nomeação idêntico ao usado na função salvar_relatorio
        agora = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        nome_padrao = f"Relatorio_Notas_Fiscais_{agora}.csv"

        opcoes_salvar = QFileDialog.Option.DontUseNativeDialog
        caminho_arquivo, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar Dados das Notas Fiscais",
            nome_padrao,
            "Planilha do Excel (CSV) (*.csv)",
            options=opcoes_salvar
        )

        if caminho_arquivo:
            try:
                exportar_notas_fiscais_csv(caminho_arquivo, self.notas_fiscais_extraidas)

                QMessageBox.information(self, "Sucesso",
                                        "Dados exportados com sucesso para planilha compatível com Excel!")
            except Exception as e:
                QMessageBox.critical(self, "Erro de I/O", f"Falha ao exportar os dados das notas fiscais: {e}")

    def aplicar_tema_botoes_gps(self):
        """Atualiza dinamicamente as cores dos botões da janela GPS de acordo com o tema."""
        if not hasattr(self, 'janela_gps') or self.janela_gps is None:
            return

        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
        estilos = obter_estilos_botoes_gps(is_dark)

        # 1. Cores do Botão Maps (Amarelo)
        if hasattr(self.janela_gps, 'btn_maps'):
            self.janela_gps.btn_maps.setStyleSheet(estilos["maps"])

        # 2. Cores do Botão Copiar (Verde)
        if hasattr(self.janela_gps, 'btn_copiar'):
            self.janela_gps.btn_copiar.setStyleSheet(estilos["copiar"])

        # 3. Cores do Botão KML (Azul)
        if hasattr(self.janela_gps, 'btn_kml'):
            self.janela_gps.btn_kml.setStyleSheet(estilos["kml"])

    def reabrir_janela_gps(self):
        """Reabre a janela de GPS e oculta o botão."""
        if hasattr(self, 'janela_gps') and self.janela_gps is not None:
            # --- ATUALIZA O TEMA ---
            # Copia novamente o estilo da interface principal caso o usuário tenha mudado o tema
            self.janela_gps.setStyleSheet(self.styleSheet())
            self.aplicar_tema_botoes_gps()

            self.janela_gps.show()
            self.janela_gps.raise_()
            self.janela_gps.activateWindow()
            self.btn_reabrir_gps.setVisible(False)

    def setup_ui_moderno(self, parent_widget):
        layout_moderno = QVBoxLayout(parent_widget)
        layout_moderno.setContentsMargins(0, 0, 0, 0)
        layout_moderno.setSpacing(0)

        # ==============================================================
        # 1. LINHA SUPERIOR (BOTÃO FORENSE + BARRA DE MENUS LADO A LADO)
        # ==============================================================
        layout_linha_topo = QHBoxLayout()
        layout_linha_topo.setContentsMargins(5, 0, 0, 0)  # Margem leve para não grudar na parede
        layout_linha_topo.setSpacing(0)
        # Força a linha inteira a se alinhar pelo centro vertical
        layout_linha_topo.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        # --- BOTÃO 1: ESCRITA USB (Fora do QMenuBar para garantir que não vai sumir) ---
        self.btn_menu_protecao = QPushButton("🔒 USB: Verificando...")
        self.btn_menu_protecao.setCursor(Qt.CursorShape.PointingHandCursor)

        menu_drop_protecao = QMenu(self)
        self.action_bloquear_usb = QAction("⛔ Bloquear Escrita em USB (Somente Leitura)", self)
        self.action_bloquear_usb.triggered.connect(self.alternar_write_blocker)
        menu_drop_protecao.addAction(self.action_bloquear_usb)

        self.action_desbloquear_usb = QAction("✅ Desbloquear Escrita em USB (Leitura/Escrita)", self)
        self.action_desbloquear_usb.triggered.connect(self.alternar_write_blocker)
        menu_drop_protecao.addAction(self.action_desbloquear_usb)

        self.btn_menu_protecao.setMenu(menu_drop_protecao)

        # Injeta a chamada da tooltip aqui, pois agora o botão moderno já foi instanciado.
        self.atualizar_tooltip_wb()

        # Adiciona o botão no começo (à esquerda) forçando o alinhamento central
        layout_linha_topo.addWidget(self.btn_menu_protecao, alignment=Qt.AlignmentFlag.AlignVCenter)

        # --- BARRA DE MENUS (Restante das opções) ---
        barra_menus = QMenuBar()
        self.barra_menus = barra_menus

        # --- MENU 2: SELEÇÃO MANUAL ---
        menu_selecao = barra_menus.addMenu("📂 Seleção Manual")
        menu_selecao.setToolTipsVisible(True)  # <-- Habilita os balões de dica neste menu

        action_arquivo = QAction("Selecionar Arquivo(s)", self)
        action_arquivo.triggered.connect(self.selecionar_arquivo)
        menu_selecao.addAction(action_arquivo)

        action_diretorio = QAction("Selecionar Diretório", self)
        action_diretorio.triggered.connect(self.selecionar_diretorio)
        menu_selecao.addAction(action_diretorio)

        action_raw = QAction("Selecionar Unidade (RAW)", self)
        action_raw.setToolTip(
            self.btn_unidade_raw.toolTip())  # <-- Clona a tooltip do Visual Clássico
        action_raw.triggered.connect(self.selecionar_unidade_raw)
        menu_selecao.addAction(action_raw)

        # --- MENU 3: ALGORITMOS DE HASH ---
        menu_hashes = barra_menus.addMenu("🔢 Algoritmos de Hash")
        self.acoes_hashes_moderno = {}

        for algo in ["CRC32", "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"]:
            # Cria a ação especial que permite embutir widgets
            acao_widget = QWidgetAction(self)

            # Cria um CheckBox real (com um espacinho para ficar alinhado no menu)
            chk_box = QCheckBox(f"  {algo}")

            # Deixa ele um pouco mais espaçado e bonito para o menu
            chk_box.setStyleSheet("padding: 5px; margin-left: 10px;")

            # Herda o estado do modo clássico
            chk_box.setChecked(self.chk_hashes[algo].isChecked())

            # Clona a tooltip correspondente do modo clássico
            chk_box.setToolTip(self.chk_hashes[algo].toolTip())

            # Sincroniza com o modo clássico (Backend) quando for clicado.
            # NOTA: O "a=algo" é um truque do Python para o lambda não se perder no loop!
            chk_box.toggled.connect(lambda checked, a=algo: self.chk_hashes[a].setChecked(checked))

            # Embute o Checkbox na ação e a ação no menu
            acao_widget.setDefaultWidget(chk_box)
            menu_hashes.addAction(acao_widget)

            # Guarda a referência caso precise acessar depois
            self.acoes_hashes_moderno[algo] = chk_box

        # --- MENU 4: METADADOS ---
        menu_meta = barra_menus.addMenu("🏷️ Metadados")

        # 1. Cria a ação especial e o CheckBox para Metadados Básicos
        acao_meta_basico = QWidgetAction(self)
        self.chk_meta_basico_moderno = QCheckBox("  Incluir Metadados Básicos")
        self.chk_meta_basico_moderno.setStyleSheet("padding: 5px; margin-left: 10px;")
        self.chk_meta_basico_moderno.setChecked(self.chk_metadados.isChecked())
        self.chk_meta_basico_moderno.setToolTip(self.chk_metadados.toolTip())  # Clonando tooltip
        acao_meta_basico.setDefaultWidget(self.chk_meta_basico_moderno)
        menu_meta.addAction(acao_meta_basico)

        # 2. Cria a ação especial e o CheckBox para Metadados Raw
        acao_meta_raw = QWidgetAction(self)
        self.chk_meta_raw_moderno = QCheckBox("  Incluir TODOS os metadados (Raw Dump)")
        self.chk_meta_raw_moderno.setStyleSheet("padding: 5px; margin-left: 10px;")
        self.chk_meta_raw_moderno.setChecked(self.chk_metadados_raw.isChecked())
        self.chk_meta_raw_moderno.setToolTip(self.chk_metadados_raw.toolTip())  # Clonando tooltip
        acao_meta_raw.setDefaultWidget(self.chk_meta_raw_moderno)
        menu_meta.addAction(acao_meta_raw)

        # --- MENU: ANÁLISE DE CONTEÚDO ---
        menu_analise = barra_menus.addMenu("🔎 Análise de Conteúdo")

        acao_nfe = QWidgetAction(self)
        self.chk_nfe_moderno = QCheckBox("  Buscar e Validar Notas Fiscais Brasileiras (NF-e/CT-e/MDF-e)")
        self.chk_nfe_moderno.setStyleSheet("padding: 5px; margin-left: 10px;")
        self.chk_nfe_moderno.setChecked(self.chk_nfe.isChecked())
        self.chk_nfe_moderno.setToolTip(self.chk_nfe.toolTip())

        # Sincroniza com o modo clássico (Backend) de forma bidirecional
        self.chk_nfe_moderno.toggled.connect(self.chk_nfe.setChecked)
        self.chk_nfe.toggled.connect(self.chk_nfe_moderno.setChecked)

        acao_nfe.setDefaultWidget(self.chk_nfe_moderno)
        menu_analise.addAction(acao_nfe)

        # Lógica de Exclusividade (Um ou Nenhum) + Sincronização com o Backend
        def alternar_meta_basico(checked):
            if checked:
                # Bloqueia temporariamente a emissão de sinais do outro checkbox
                # para que ele seja desmarcado silenciosamente, sem disparar outro evento
                self.chk_meta_raw_moderno.blockSignals(True)
                self.chk_meta_raw_moderno.setChecked(False)
                self.chk_metadados_raw.setChecked(False)  # Sincroniza backend
                self.chk_meta_raw_moderno.blockSignals(False)

            # Atualiza o backend com o estado atual do checkbox clicado
            self.chk_metadados.setChecked(checked)

        def alternar_meta_raw(checked):
            if checked:
                # Bloqueia temporariamente a emissão de sinais do outro checkbox
                self.chk_meta_basico_moderno.blockSignals(True)
                self.chk_meta_basico_moderno.setChecked(False)
                self.chk_metadados.setChecked(False)  # Sincroniza backend
                self.chk_meta_basico_moderno.blockSignals(False)

            # Atualiza o backend com o estado atual do checkbox clicado
            self.chk_metadados_raw.setChecked(checked)

        # Conectando as funções aos cliques nos novos checkboxes modernos
        self.chk_meta_basico_moderno.toggled.connect(alternar_meta_basico)
        self.chk_meta_raw_moderno.toggled.connect(alternar_meta_raw)

        # ==============================================================
        # ITENS DIRETOS NA BARRA DE MENUS (Agem como botões)
        # ==============================================================

        # Adiciona um espaço visual (apenas estético, se o estilo permitir)
        barra_menus.addSeparator()

        # 1. Formatos Suportados (diretamente na barra de menus)
        action_formatos = QAction("📚 Formatos Suportados", self)
        action_formatos.triggered.connect(self.mostrar_formatos)
        barra_menus.addAction(action_formatos)

        # 2. Menu Ajuda (exclusivo para o Manual Online exibir a tooltip)
        menu_ajuda = barra_menus.addMenu("❓ Ajuda")
        menu_ajuda.setToolTipsVisible(True)  # Permite que a tooltip apareça no menu suspenso

        action_manual = QAction("📖 Manual Online", self)
        action_manual.setToolTip(self.btn_manual_online.toolTip())  # Clona a tooltip com sucesso
        action_manual.triggered.connect(self.abrir_manual_online)
        menu_ajuda.addAction(action_manual)

        # 3. Sobre (diretamente na barra de menus)
        action_sobre = QAction("ℹ️ Sobre", self)
        action_sobre.triggered.connect(self.mostrar_sobre)
        barra_menus.addAction(action_sobre)

        # --- LÓGICA DO MODO ESCURO / CLARO ---
        # Define o estado inicial baseado no checkbox do modo clássico
        estado_inicial_escuro = self.chk_modo_escuro.isChecked()
        texto_tema_inicial = "☀️ Modo Claro" if estado_inicial_escuro else "🌙 Modo Escuro"

        self.action_tema = QAction(texto_tema_inicial, self)
        self.action_tema.setCheckable(True)
        self.action_tema.setChecked(estado_inicial_escuro)

        # Função interna rápida para trocar o texto e sincronizar com o backend
        def alternar_tema_wrapper(checked):
            self.chk_modo_escuro.setChecked(checked)

        self.action_tema.toggled.connect(alternar_tema_wrapper)
        barra_menus.addAction(self.action_tema)

        # Adiciona a barra de menus à direita, preenchendo o espaço (stretch=1) e forçando centro
        layout_linha_topo.addWidget(barra_menus, stretch=1, alignment=Qt.AlignmentFlag.AlignVCenter)

        # Adiciona a linha inteira no topo da tela moderna
        layout_moderno.addLayout(layout_linha_topo)

        self.layout_moderno = layout_moderno

    def alternar_visual(self):
        # Verifica se o modo escuro está ativo no momento da troca
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()

        if self.stacked_widget.currentIndex() == 0:
            # ==============================================================
            # INDO PARA O MODO MODERNO
            # ==============================================================
            self.stacked_widget.setCurrentIndex(1)
            self.btn_alternar_visual.setText("Alternar para Visual Clássico")

            self.layout_moderno.addWidget(self.painel_resultados, stretch=1)
            self.painel_resultados.layout().setContentsMargins(10, 10, 10, 10)

            # --- Transforma a Custódia em Sanfona ---
            self.grupo_validacao.setTitle("")
            if is_dark:
                self.grupo_validacao.setStyleSheet(
                    "QGroupBox { border: 1px solid #555555; border-top: none; margin-top: 0px; padding-top: 5px; background-color: #2b2b2b; }")
            else:
                self.grupo_validacao.setStyleSheet(self.estilo_custodia_moderno)

            self.btn_toggle_custodia.show()
            self.grupo_validacao.hide()
            self.btn_toggle_custodia.setText("▶ Validar Cadeia de Custódia (Opcional - Clique para expandir)")

            # --- Controle Dinâmico das Barras de Progresso ---
            if not self._chars_na_tela or self._chars_na_tela <= len(MENSAGEM_VISUAL):
                self.container_progresso.hide()

        else:
            # ==============================================================
            # VOLTANDO PARA O MODO CLÁSSICO
            # ==============================================================
            self.stacked_widget.setCurrentIndex(0)
            self.btn_alternar_visual.setText("Alternar para Visual Moderno")

            self.layout_classico.addWidget(self.painel_resultados, stretch=1)
            self.painel_resultados.layout().setContentsMargins(0, 5, 0, 0)

            # --- Restaura a Custódia Clássica ---
            self.grupo_validacao.setTitle("Validar Cadeia de Custódia (Opcional)")
            if is_dark:
                self.grupo_validacao.setStyleSheet(
                    "QGroupBox { border: 1px solid #555555; margin-top: 10px; border-radius: 3px; padding-top: 5px; } QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #f0f0f0; }")
            else:
                self.grupo_validacao.setStyleSheet(self.estilo_custodia_classico)

            self.btn_toggle_custodia.hide()
            self.grupo_validacao.show()

            # --- Restaura as Barras no Modo Clássico (Sempre Visíveis) ---
            self.container_progresso.show()

        # Salva o novo modo visual selecionado na configuração criptografada
        self.salvar_estado_atual()

    def _verificar_status_wb(self):
        """Verifica de forma silenciosa se o bloqueio de escrita USB está ativo no registro."""
        return verificar_status_wb()

    def atualizar_ui_write_blocker(self):
        """Muda o texto e a cor do botão baseando-se no registro, garantindo contraste invertido para destaque."""
        ativo = self._verificar_status_wb()
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()

        # --- 1. APLICAÇÃO DOS ESTILOS NO MODO CLÁSSICO ---
        if hasattr(self, 'btn_write_blocker'):
            if ativo:
                self.btn_write_blocker.setText("DESBLOQUEAR ESCRITA EM USB")
                self.btn_write_blocker.setStyleSheet(ESTILO_WB_ATIVO_CLASSICO)
            else:
                self.btn_write_blocker.setText("BLOQUEAR ESCRITA EM USB")
                # Aplica o estilo de alto contraste baseado no tema
                self.btn_write_blocker.setStyleSheet(obter_estilo_wb_inativo_classico(is_dark))

        # --- 2. ATUALIZAÇÃO DA INTERFACE MODERNA (Menu) ---
        if hasattr(self, 'btn_menu_protecao'):
            if ativo:
                # Estado BLOQUEADO (Seguro) - Estilo Vermelho Vivo Alerta
                self.btn_menu_protecao.setText("🔒 USB: ESCRITA BLOQUEADA")
                self.btn_menu_protecao.setStyleSheet(ESTILO_WB_ATIVO_MODERNO)
                self.action_bloquear_usb.setEnabled(False)
                self.action_desbloquear_usb.setEnabled(True)
            else:
                # Estado PERMITIDO (Atenção) - Estilo Neutro Invertido
                self.btn_menu_protecao.setText("⚠️ USB: ESCRITA PERMITIDA")
                self.btn_menu_protecao.setStyleSheet(obter_estilo_wb_inativo_moderno(is_dark))
                self.action_bloquear_usb.setEnabled(True)
                self.action_desbloquear_usb.setEnabled(False)

            # 🔥 FORÇA O ESTILO APAGADO/ESMAECIDO NO MODO ESCURO PARA O ITEM DESABILITADO
            css_menu_desabilitado = obter_estilo_menu_wb_desabilitado(is_dark)
            if hasattr(self.btn_menu_protecao, 'menu') and self.btn_menu_protecao.menu():
                self.btn_menu_protecao.menu().setStyleSheet(css_menu_desabilitado)

    def atualizar_tooltip_wb(self):
        """Atualiza a cor de alerta da tooltip baseando-se no tema claro/escuro."""
        # Verifica se o modo escuro está ativado
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
        texto_tooltip_wb = gerar_tooltip_wb(is_dark)

        # Aplica a tooltip no botão do modo Clássico
        self.btn_write_blocker.setToolTip(texto_tooltip_wb)

        # Aplica a tooltip no botão do modo Moderno (com checagem de segurança de existência)
        if hasattr(self, 'btn_menu_protecao'):
            self.btn_menu_protecao.setToolTip(texto_tooltip_wb)

    def alternar_write_blocker(self):
        """Dispara a janela do UAC apenas para a alteração de registro, sem elevar o aplicativo inteiro."""
        ativo = self._verificar_status_wb()
        novo_valor = 0 if ativo else 1
        acao_nome = "Desbloqueio" if ativo else "Bloqueio"

        try:
            definir_write_blocker_registro(novo_valor)

            # Atualiza o botão visualmente
            self.atualizar_ui_write_blocker()

            # Verifica se a alteração realmente surtiu efeito no registro
            status_atualizado = self._verificar_status_wb()
            esperado_ativo = (novo_valor == 1)

            if status_atualizado == esperado_ativo:
                msg = QMessageBox(self)
                msg.setWindowTitle("Status do Software Write-Blocker")

                # --- Verifica o tema atual e define as cores ideais ---
                is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
                cor_vermelha = "#ff5555" if is_dark else "#cc0000"  # Vermelho claro no escuro, escuro no claro
                cor_verde = "#55cc55" if is_dark else "#007700"  # Verde claro no escuro, escuro no claro

                # Se estamos ATIVANDO o bloqueio (novo_valor == 1)
                if esperado_ativo:
                    msg.setIcon(QMessageBox.Icon.Warning)
                    # Usa f-string (f"...") para injetar a cor verde dinâmica
                    msg.setText(
                        f"<h3 style='margin: 0;'>Bloqueio de Escrita USB <span style='color: {cor_verde};'>ATIVADO</span>!</h3>")
                    # Usa f-string para injetar a cor vermelha dinâmica nos alertas
                    msg.setInformativeText(
                        f"<div style='font-size: 11pt;'>"
                        f"<p><b style='color: {cor_vermelha}; font-size: 13pt;'>⚠️ ATENÇÃO EXTREMA:</b></p>"
                        f"<p>Qualquer pendrive ou HD que <b>JÁ ESTIVESSE PLUGADO</b> antes de você clicar neste botão "
                        f"<b style='color: {cor_vermelha}; font-size: 13pt;'><u>NÃO ESTÁ PROTEGIDO</u></b> contra gravação pelo Windows!</p>"
                        f"<p>Para garantir a inalterabilidade da evidência, você deve conectá-la na porta USB <b>SOMENTE AGORA</b>.</p>"
                        f"<p><i>(Se a unidade a ser periciada já estava conectada, ejete-a e reconecte-a novamente para protegê-la.)</i></p>"
                        f"</div>"
                    )
                # Se estamos DESATIVANDO o bloqueio (novo_valor == 0)
                else:
                    msg.setIcon(QMessageBox.Icon.Information)
                    msg.setText(
                        f"<h3 style='margin: 0;'>Bloqueio de Escrita USB <span style='color: {cor_vermelha};'>DESATIVADO</span>!</h3>")
                    msg.setInformativeText(
                        "<div style='font-size: 11pt;'>"
                        "<p>As portas USB voltaram ao comportamento padrão do sistema.</p>"
                        "<p>Qualquer dispositivo inserido a partir de agora poderá sofrer alterações, indexações ou gravação de arquivos pelo Windows.</p>"
                        "</div>"
                    )

                msg.exec()
            else:
                msg_erro = QMessageBox(self)
                msg_erro.setWindowTitle("Aviso - Alteração Cancelada")
                msg_erro.setIcon(QMessageBox.Icon.Warning)
                msg_erro.setText("<h3 style='margin: 0; color: #cc6600;'>O registro NÃO foi alterado.</h3>")
                msg_erro.setInformativeText(
                    "<div style='font-size: 11pt;'>"
                    "<p>A operação falhou. Os motivos mais comuns são:</p>"
                    "<ul>"
                    "<li>Você <b>cancelou</b> a autorização na tela do Windows (UAC).</li>"
                    "<li>As credenciais de Administrador inseridas estão incorretas.</li>"
                    "<li><b>Bloqueio de TI (GPO):</b> O computador possui políticas corporativas que negam silenciosamente a elevação de privilégios para usuários padrão.</li>"
                    "</ul>"
                    "<p>Nenhuma modificação foi feita no sistema. <b>O status das portas USB permanece inalterado.</b></p>"
                    "</div>"
                )
                msg_erro.exec()

        except Exception as e:
            QMessageBox.critical(self, "Erro Forense", f"Falha ao tentar modificar as políticas de USB: {e}")

    def _verificar_pre_extracao_custodia(self, texto_custodia):
        """
        Checagem de segurança antes da extração.
        Retorna o 'texto_custodia' se puder prosseguir (ou "" para desativar a validação),
        e retorna None se o usuário abortar a operação.
        """
        if not texto_custodia:
            return texto_custodia

        padroes = {
            "MD5": r'\b[a-fA-F0-9]{32}\b',
            "SHA-1": r'\b[a-fA-F0-9]{40}\b',
            "SHA-256": r'\b[a-fA-F0-9]{64}\b',
            "SHA-384": r'\b[a-fA-F0-9]{96}\b',
            "SHA-512": r'\b[a-fA-F0-9]{128}\b'
        }

        algos_detectados = []
        texto_limpo = re.sub(r'[\u200b\u200e\u200f\x00]', '', texto_custodia)
        for algo, padrao in padroes.items():
            if re.search(padrao, texto_limpo):
                algos_detectados.append(algo)

        # =========================================================================
        # CAIXA PREENCHIDA, MAS NENHUM HASH DETECTADO
        # =========================================================================
        if not algos_detectados:
            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
            if confirmar_custodia_sem_hashes(self, is_dark=is_dark):
                self.texto_referencia.clear()  # Limpa a caixa visualmente para não confundir o usuário
                return ""  # Retorna vazio para que o processo ignore a custódia
            else:
                return None  # Cancela a operação

        # =========================================================================
        # FALTA SELECIONAR ALGUM HASH NA INTERFACE
        # =========================================================================
        if algos_detectados:
            marcados_atualmente = [algo for algo, chk in self.chk_hashes.items() if chk.isChecked() and algo != "CRC32"]
            # Converte para list ordenado para respeitar a ordem original do padroes (MD5 -> SHA512)
            faltando = [algo for algo in algos_detectados if algo not in marcados_atualmente]

            if faltando:
                is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
                acao, selecionados = exibir_dialogo_ajuste_hashes_custodia(
                    self,
                    algos_detectados=algos_detectados,
                    faltando=faltando,
                    is_dark=is_dark,
                )
                if acao == "aplicar":
                    # Salva as escolhas originais para eventual restauração (recurso do Cancelar pós-erro)
                    self._hashes_anteriores = {algo: chk.isChecked() for algo, chk in self.chk_hashes.items()}

                    # Ativa SOMENTE os hashes que o usuário deixou marcados na nova janela
                    for algo in selecionados:
                        if algo in self.chk_hashes:
                            self.chk_hashes[algo].setChecked(True)

                    # Remove o CRC32 do escopo para evitar falso positivo na custódia
                    if "CRC32" in self.chk_hashes:
                        self.chk_hashes["CRC32"].setChecked(False)

                    self.salvar_estado_atual()
                    return texto_custodia

                elif acao == "ignorar":
                    return texto_custodia
                else:
                    return None

        return texto_custodia

    def _restaurar_hashes_anteriores(self):
        """Restaura as escolhas de hashes feitas pelo usuário antes do ajuste automático da custódia."""
        if hasattr(self, '_hashes_anteriores') and self._hashes_anteriores:
            for algo, estado in self._hashes_anteriores.items():
                if algo in self.chk_hashes:
                    self.chk_hashes[algo].setChecked(estado)
            self._hashes_anteriores = None
            self.salvar_estado_atual()

    def alternar_modo_escuro(self, ativado):
        app = QApplication.instance()  # Captura a instância global do aplicativo

        # Sincroniza a QAction da barra moderna se ela já tiver sido criada
        if hasattr(self, 'action_tema'):
            self.action_tema.blockSignals(True)
            self.action_tema.setChecked(ativado)
            self.action_tema.setText("☀️ Modo Claro" if ativado else "🌙 Modo Escuro")
            self.action_tema.blockSignals(False)

        if ativado:
            # --- ESTILO MODO ESCURO ---
            self.setStyleSheet(ESTILO_GLOBAL_ESCURO)

            if hasattr(self, 'janela_gps') and self.janela_gps is not None:
                self.janela_gps.setStyleSheet(ESTILO_GLOBAL_ESCURO)
                self.aplicar_tema_botoes_gps()

            if hasattr(self, 'janela_novidades') and self.janela_novidades is not None:
                self.janela_novidades.setStyleSheet(ESTILO_GLOBAL_ESCURO)  # Passa o fundo cinza para o dialog e checkbox
                self.janela_novidades.aplicar_tema(True)

            # Atualiza o estilo individual de cada QGroupBox para a cor cinza-clara do Modo Escuro
            if hasattr(self, 'grupo_wb'):
                self.grupo_wb.setStyleSheet(ESTILO_CAIXAS_ESCURO)

            self.grupo_topo.setStyleSheet(ESTILO_CAIXAS_ESCURO)
            self.grupo_controles.setStyleSheet(ESTILO_CAIXAS_ESCURO)
            if hasattr(self, 'grupo_analise'):
                self.grupo_analise.setStyleSheet(ESTILO_CAIXAS_ESCURO)

            # Revalida o botão do Write-Blocker para manter o aviso vermelho ou adotar a cor tema correta
            if hasattr(self, 'atualizar_ui_write_blocker'):
                self.atualizar_ui_write_blocker()
            if hasattr(self, 'grupo_validacao'):
                # Aplica o escuro respeitando se a sanfona moderna está ativa
                if hasattr(self, 'stacked_widget') and self.stacked_widget.currentIndex() == 1:
                    self.grupo_validacao.setStyleSheet(ESTILO_CUSTODIA_MODERNO_ESCURO)
                else:
                    self.grupo_validacao.setStyleSheet(ESTILO_CAIXAS_ESCURO)

            if hasattr(self, 'grupo_saida'):
                self.grupo_saida.setStyleSheet(ESTILO_CAIXAS_ESCURO)

            # Altera a folha de estilos das Tooltips globais para o modo escuro
            if isinstance(app, QApplication):
                app.setStyleSheet(ESTILO_TOOLTIP_ESCURO)

            # Substituindo os componentes que tinham cores hardcoded
            self.texto_saida.setStyleSheet(ESTILO_TEXTO_SAIDA_ESCURO)
            self.btn_unidade_raw.setStyleSheet(ESTILO_BTN_UNIDADE_RAW_ESCURO)
            self.texto_referencia.setStyleSheet(ESTILO_TEXTO_REFERENCIA_ESCURO)

            if hasattr(self, 'btn_reabrir_gps'):
                self.btn_reabrir_gps.setStyleSheet(ESTILO_BTN_ALERTA_DOURADO_ESCURO)
            if hasattr(self, 'btn_exportar_nfe'):
                self.btn_exportar_nfe.setStyleSheet(ESTILO_BTN_ALERTA_DOURADO_ESCURO)

        else:
            # --- ESTILO MODO CLARO (Padrão) ---
            self.setStyleSheet("")

            if hasattr(self, 'janela_gps') and self.janela_gps is not None:
                self.janela_gps.setStyleSheet("")
                self.aplicar_tema_botoes_gps()

            if hasattr(self, 'janela_novidades') and self.janela_novidades is not None:
                self.janela_novidades.setStyleSheet("")  # Restaura o fundo padrão
                self.janela_novidades.aplicar_tema(False)

            # Restaura o estilo individual de cada QGroupBox para a cor preta do Modo Claro
            if hasattr(self, 'grupo_wb'):
                self.grupo_wb.setStyleSheet(ESTILO_CAIXAS_CLARO)
            self.grupo_topo.setStyleSheet(ESTILO_CAIXAS_CLARO)
            self.grupo_controles.setStyleSheet(ESTILO_CAIXAS_CLARO)

            if hasattr(self, 'grupo_analise'):
                self.grupo_analise.setStyleSheet(ESTILO_CAIXAS_CLARO)
            if hasattr(self, 'atualizar_ui_write_blocker'):
                self.atualizar_ui_write_blocker()
            if hasattr(self, 'grupo_validacao'):
                # Aplica o claro respeitando se a sanfona moderna está ativa
                if hasattr(self, 'stacked_widget') and self.stacked_widget.currentIndex() == 1:
                    self.grupo_validacao.setStyleSheet(self.estilo_custodia_moderno)
                else:
                    self.grupo_validacao.setStyleSheet(ESTILO_CAIXAS_CLARO)

            if hasattr(self, 'grupo_saida'):
                self.grupo_saida.setStyleSheet(ESTILO_CAIXAS_CLARO)

            # Restaura a folha de estilos das Tooltips globais para o modo claro
            if isinstance(app, QApplication):
                app.setStyleSheet(ESTILO_TOOLTIP_CLARO)

            # Restaurando os componentes que tinham cores hardcoded originais
            self.texto_saida.setStyleSheet(ESTILO_TEXTO_SAIDA_CLARO)
            self.btn_unidade_raw.setStyleSheet(ESTILO_BTN_UNIDADE_RAW_CLARO)
            self.texto_referencia.setStyleSheet("")

            if hasattr(self, 'btn_reabrir_gps'):
                self.btn_reabrir_gps.setStyleSheet(ESTILO_BTN_ALERTA_DOURADO_CLARO)
            if hasattr(self, 'btn_exportar_nfe'):
                self.btn_exportar_nfe.setStyleSheet(ESTILO_BTN_ALERTA_DOURADO_CLARO)

        # --- Atualiza dinamicamente o aviso em vermelho da Tooltip do CRC32 ---
        if hasattr(self, "chk_hashes") and "CRC32" in self.chk_hashes:
            self.chk_hashes["CRC32"].setToolTip(gerar_tooltip_crc32(ativado))

        if hasattr(self, 'atualizar_tooltip_wb'):
            self.atualizar_tooltip_wb()

    def _garantir_exclusividade_basico(self, checked):
        if checked:
            self.chk_metadados_raw.setChecked(False)

    def _garantir_exclusividade_raw(self, checked):
        if checked:
            self.chk_metadados.setChecked(False)

    def checar_notas_desenvolvedor(self):
        """Busca o arquivo notas_desenvolvimento.md no GitHub (ou localmente em modo teste) de forma assíncrona."""
        iniciar_checagem_notas_desenvolvedor(
            on_nota_encontrada=self.sinal_nota_desenvolvedor.emit,
        )

    def _exibir_nota_desenvolvedor(self, conteudo, hash_conteudo):
        """Exibe o popup e lida com a escolha do usuário baseada no hash do aviso."""
        config = carregar_config()

        # Verifica no config.dat se esta nota (por seu hash) já foi silenciada
        if config.get("nota_oculta_hash") == hash_conteudo:
            return

        msg_box = QMessageBox(self)
        msg_box.setWindowTitle("Nota do Desenvolvedor")
        msg_box.setIcon(QMessageBox.Icon.Information)

        fonte = msg_box.font()
        fonte.setPointSize(11)
        msg_box.setFont(fonte)

        # Transforma Markdown básico em tags HTML suportadas pelo PySide6
        import html
        import re

        # 1. Escapa caracteres de segurança primeiro (como < e >)
        texto_html = html.escape(conteudo)

        # 2. Converte as formatações Markdown para HTML
        texto_html = re.sub(r'\*\*(.*?)\*\*', r'<b>\1</b>', texto_html)  # **Negrito**
        texto_html = re.sub(r'\*(.*?)\*', r'<i>\1</i>', texto_html)  # *Itálico*
        texto_html = re.sub(r'^#+ (.*)', r'<b>\1</b>', texto_html, flags=re.MULTILINE)  # Títulos viram negrito
        texto_html = re.sub(r'^- (.*)', r'• \1', texto_html, flags=re.MULTILINE)  # Listas com traço (-)

        # 3. Transforma quebras de linha em <br> no final
        texto_html = texto_html.replace('\n', '<br>')

        msg_box.setText("<b>Foi publicado um novo aviso para você:</b>")
        msg_box.setInformativeText(f"<div style='font-size: 11pt; line-height: 1.4;'><br>{texto_html}</div>")

        btn_ok = msg_box.addButton("OK, entendi", QMessageBox.ButtonRole.AcceptRole)
        btn_nao_mostrar = msg_box.addButton("OK, não mostrar novamente", QMessageBox.ButtonRole.ActionRole)

        # Mantém o padrão de cores dinâmicas (Dark/Light mode) das outras caixas de mensagem
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
        if is_dark:
            btn_ok.setStyleSheet(
                "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #3c3f41; border: 1px solid #555555; border-radius: 4px; color: #ffffff; } QPushButton:hover { background-color: #505355; border: 1px solid #777777; }")
            btn_nao_mostrar.setStyleSheet(
                "QPushButton { padding: 6px 12px; background-color: #2b2b2b; border: 1px solid #444444; border-radius: 4px; color: #ffffff; } QPushButton:hover { background-color: #3b3b3b; border: 1px solid #666666; }")
        else:
            btn_ok.setStyleSheet(
                "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #e0e0e0; border: 1px solid #cccccc; border-radius: 4px; color: #000000; } QPushButton:hover { background-color: #d0d0d0; border: 1px solid #aaaaaa; }")
            btn_nao_mostrar.setStyleSheet(
                "QPushButton { padding: 6px 12px; background-color: #ffffff; border: 1px solid #cccccc; border-radius: 4px; color: #000000; } QPushButton:hover { background-color: #eeeeee; border: 1px solid #bbbbbb; }")

        msg_box.exec()

        if msg_box.clickedButton() == btn_nao_mostrar:
            # Salva o hash criptografado no config.dat. Isso vincula a regra do "não mostrar" estritamente a este texto.
            config["nota_oculta_hash"] = hash_conteudo
            salvar_config(config)

    def checar_atualizacoes(self, manual=False):
        """Checa na API do GitHub se há uma nova Release publicada e obtém o link do ZIP."""
        iniciar_checagem_atualizacoes(
            manual=manual,
            on_atualizacao=self.sinal_atualizacao.emit,
            on_resultado_manual=self.sinal_atualizacao_manual.emit,
        )

    def _exibir_alerta_atualizacao(self, nova_versao, link_pagina, notas_lancamento, url_zip):
        # Salva o link e a versão para usarmos depois que o usuário clicar no botão
        self.url_atualizacao_pendente = url_zip if url_zip else link_pagina
        self.versao_atualizacao_pendente = nova_versao
        self.tem_atualizacao_zip = bool(url_zip)

        # Adicionado o botão de ler as notas ao lado da atualização
        if self.tem_atualizacao_zip:
            botao_acao = (
                f"<a href='atualizar_agora' style='color: #0056b3; text-decoration: none; font-weight: bold; font-size: 11pt;'>"
                f"✨ CLIQUE AQUI PARA ATUALIZAR AUTOMATICAMENTE"
                f"</a>"
                f"&nbsp;&nbsp;&nbsp;|&nbsp;&nbsp;&nbsp;"
                f"<a href='{link_pagina}' style='color: #333333; text-decoration: underline; font-size: 11pt;'>"
                f"📄 Ler notas de lançamento no GitHub"
                f"</a>"
            )
        else:
            botao_acao = (
                f"<a href='{link_pagina}' style='color: #0056b3; text-decoration: none; font-weight: bold; font-size: 11pt;'>"
                f"📥 BAIXAR ATUALIZAÇÃO MANUALMENTE (e ler notas da versão)"
                f"</a>"
            )

        alerta_html = (
            f"<div style='background-color: #fff3cd; border: 1px solid #ffeeba; padding: 12px; border-radius: 5px; margin-bottom: 5px;'>"
            f"<span style='color: #856404; font-size: 11pt;'>"
            f"<b>⚠️ Nova atualização disponível!</b> A versão <b>{nova_versao}</b> foi lançada! "
            f"(Você está usando a v.{VERSAO_APP}).<br><br>"
            f"{botao_acao}"
            f"</span>"
            f"</div>"
        )

        import html
        notas = html.escape(notas_lancamento).replace('\r\n', '\n')
        while '\n\n\n' in notas:
            notas = notas.replace('\n\n\n', '\n\n')

        notas = re.sub(r'\*\*(.*?)\*\*', r'<b>\1</b>', notas)
        notas = re.sub(r'^- (.*)', r'• \1', notas, flags=re.MULTILINE)
        notas = re.sub(r'^#+ (.*)', r'<b>\1</b>', notas, flags=re.MULTILINE)

        # NOVIDADE: Ajustamos o texto caso a nota seja muito grande
        if len(notas) > 1200:
            notas = notas[:1200] + "\n\n... (Texto longo: Clique em 'Ler notas de lançamento' na barra amarela para ver na íntegra no GitHub)."

        notas_formatadas = notas.replace('\n', '<br>')

        # Removidas as variáveis estáticas de cor que causavam quebra de contraste ao alternar o tema.
        # Sem as cores fixas no estilo inline, o HTML herdará dinamicamente o esquema ativo do QToolTip.
        tooltip_html = (
            f"<div style='width: 650px; font-size: 10pt; line-height: 1.2; font-family: Consolas, monospace; padding: 5px;'>"
            f"<span style='font-size: 11pt;'><b>O que há de novo na versão {nova_versao}:</b></span><hr>"
            f"{notas_formatadas}"
            f"</div>"
        )

        self.lbl_alerta_versao.setText(alerta_html)
        self.lbl_alerta_versao.show()

        # Guarda o texto da tooltip na própria label
        self.lbl_alerta_versao.custom_tooltip_text = tooltip_html
        self.lbl_alerta_versao.installEventFilter(self)

    def atualizar_tempo_total(self):
        if not self.processando or self.total_bytes_processar == 0:
            return

        decorrido = time.time() - self.tempo_inicio_total

        # Formatação do tempo decorrido
        horas_d, rem_d = divmod(decorrido, 3600)
        mins_d, segs_d = divmod(rem_d, 60)
        str_decorrido = f"{int(horas_d):02d}:{int(mins_d):02d}:{int(segs_d):02d}"

        # Cálculo do tempo restante baseado nos BYTES processados (alta precisão)
        if self.bytes_processados_total > 0:
            bytes_por_segundo = self.bytes_processados_total / decorrido
            bytes_restantes = self.total_bytes_processar - self.bytes_processados_total

            # Evita divisão por zero caso a leitura trave
            restante = bytes_restantes / bytes_por_segundo if bytes_por_segundo > 0 else 0

            horas_r, rem_r = divmod(restante, 3600)
            mins_r, segs_r = divmod(rem_r, 60)
            str_restante = f"{int(horas_r):02d}:{int(mins_r):02d}:{int(segs_r):02d}"
        else:
            str_restante = "Calculando..."

        fmt_processados = formatar_bytes_dinamico(self.bytes_processados_total)
        fmt_total = formatar_bytes_dinamico(self.total_bytes_processar)

        self.lbl_progresso_total.setText(
            f"Progresso Total ({fmt_processados} / {fmt_total}) - Decorrido: {str_decorrido} | Restante: {str_restante}"
        )

    def _tratar_clique_atualizacao(self, link):
        """Intercepta o clique na barra amarela. Se for o comando de atualizar, roda a rotina."""
        if link == "atualizar_agora" and hasattr(self, 'url_atualizacao_pendente'):

            msg_box = QMessageBox(self)
            msg_box.setWindowTitle("Confirmar Atualização")

            fonte = msg_box.font()
            fonte.setPointSize(11)
            msg_box.setFont(fonte)

            msg_box.setText("<b>Deseja preparar a atualização automática agora?</b>")
            msg_box.setInformativeText(
                "O programa baixará a nova versão e criará uma nova pasta ao lado da atual, "
                "para evitar bloqueios de antivírus.\n\n"
                "⚠️ ATENÇÃO: Quaisquer resultados de extração que estiverem na tela serão apagados. "
                "Certifique-se de ter salvo seu relatório antes de prosseguir.\n\n"
                "Deseja continuar?"
            )
            msg_box.setIcon(QMessageBox.Icon.Warning)

            btn_sim = msg_box.addButton("Sim, atualizar", QMessageBox.ButtonRole.AcceptRole)
            btn_nao = msg_box.addButton("Não, cancelar", QMessageBox.ButtonRole.RejectRole)

            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
            if is_dark:
                btn_sim.setStyleSheet(
                    "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #3c3f41; border: 1px solid #555555; border-radius: 4px; color: #ffffff; } QPushButton:hover { background-color: #505355; border: 1px solid #777777; }")
                btn_nao.setStyleSheet(
                    "QPushButton { padding: 6px 12px; background-color: #2b2b2b; border: 1px solid #444444; border-radius: 4px; color: #ffffff; } QPushButton:hover { background-color: #3b3b3b; border: 1px solid #666666; }")
            else:
                btn_sim.setStyleSheet(
                    "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #e0e0e0; border: 1px solid #cccccc; border-radius: 4px; color: #000000; } QPushButton:hover { background-color: #d0d0d0; border: 1px solid #aaaaaa; }")
                btn_nao.setStyleSheet(
                    "QPushButton { padding: 6px 12px; background-color: #ffffff; border: 1px solid #cccccc; border-radius: 4px; color: #000000; } QPushButton:hover { background-color: #eeeeee; border: 1px solid #bbbbbb; }")

            msg_box.exec()

            if msg_box.clickedButton() == btn_sim:
                # Aqui está a mágica: usamos a variável que salvamos no Passo 1
                self.atualizar_programa_automaticamente(
                    self.url_atualizacao_pendente,
                    self.versao_atualizacao_pendente
                )

        else:
            import webbrowser
            webbrowser.open(link)

    def atualizar_programa_automaticamente(self, url_download_zip, nova_versao):
        """Baixa o ZIP da release e extrai em uma nova pasta ao lado da atual (Side-by-Side)."""
        self.texto_saida.clear()
        self.travar_interface()

        self.texto_saida.append("=======================================================")
        self.texto_saida.append("⏳ PREPARANDO NOVA VERSÃO... POR FAVOR, AGUARDE.")
        self.texto_saida.append("=======================================================\n")

        def _ao_progresso(mensagem, processar_eventos=False):
            self.texto_saida.append(mensagem)
            if processar_eventos:
                QApplication.processEvents()

        resultado = executar_atualizacao_automatica(
            url_download_zip,
            nova_versao,
            on_progresso=_ao_progresso,
        )

        status = resultado["status"]
        pasta_extracao = resultado["pasta_extracao"]
        erro = resultado["erro"]

        if status == "erro_preparar_dir":
            # Se falhar (ex: pasta aberta no Explorer, arquivo em uso), alerta e aborta
            msg_erro = QMessageBox(self)
            msg_erro.setWindowTitle("Erro na Atualização")
            msg_erro.setIcon(QMessageBox.Icon.Critical)
            msg_erro.setText(
                "<span style='font-size: 11pt;'><b>Falha ao preparar o diretório de destino.</b></span>")
            msg_erro.setInformativeText(
                f"<p style='line-height: 1.4;'>"
                f"Não foi possível limpar a pasta de atualização anterior:<br><i>{pasta_extracao}</i><br><br>"
                "<b>Motivo Provável:</b> A pasta está aberta no Windows Explorer ou o novo extrator já está em execução em segundo plano.<br><br>"
                "<b>Solução:</b> Feche todas as janelas do Windows Explorer, certifique-se de que a nova versão não está rodando e clique em Atualizar novamente.<br><br>"
                f"<span style='font-size: 9pt; color: #888888;'>Detalhe Técnico: {erro}</span>"
                f"</p>"
            )

            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
            if is_dark:
                msg_erro.setStyleSheet(
                    "QMessageBox { background-color: #2b2b2b; color: #f0f0f0; } QLabel { color: #f0f0f0; } QPushButton { background-color: #3c3f41; color: #f0f0f0; padding: 6px 15px; }")

            msg_erro.exec()
            self.texto_saida.append(
                "\n❌ Atualização abortada: Diretório de destino bloqueado pelo Windows.")
            self.destravar_interface()  # Destrava a tela para o usuário
            return  # 🛑 ABORTA A FUNÇÃO AQUI

        if status == "erro_extracao":
            # Se a extração falhar (ex: falta de permissão, bloqueio de antivírus), alerta e aborta
            msg_erro = QMessageBox(self)
            msg_erro.setWindowTitle("Erro na Descompactação")
            msg_erro.setIcon(QMessageBox.Icon.Critical)
            msg_erro.setText(
                "<span style='font-size: 11pt;'><b>Falha ao descompactar os arquivos da atualização.</b></span>")
            msg_erro.setInformativeText(
                f"<p style='line-height: 1.4;'>"
                f"Ocorreu um erro ao tentar salvar a nova versão na pasta:<br><i>{pasta_extracao}</i><br><br>"
                "<b>Motivo Provável:</b> Bloqueio de permissão de escrita pelo Windows, falta de espaço em disco ou interferência do Antivírus.<br><br>"
                "<b>Solução:</b> Verifique as permissões da pasta onde o extrator está instalado e tente novamente.<br><br>"
                f"<span style='font-size: 9pt; color: #888888;'>Detalhe Técnico: {erro}</span>"
                f"</p>"
            )

            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
            if is_dark:
                msg_erro.setStyleSheet(
                    "QMessageBox { background-color: #2b2b2b; color: #f0f0f0; } QLabel { color: #f0f0f0; } QPushButton { background-color: #3c3f41; color: #f0f0f0; padding: 6px 15px; }")

            msg_erro.exec()
            self.texto_saida.append("\n❌ Atualização abortada: Falha na gravação/descompactação dos arquivos.")
            self.destravar_interface()  # Destrava a tela para o usuário
            return  # 🛑 ABORTA A FUNÇÃO AQUI

        if status == "erro_geral":
            self.texto_saida.append(f"\n❌ ERRO DURANTE A ATUALIZAÇÃO: {erro}")
            self.texto_saida.append("   ↳ A operação foi cancelada. O programa atual não foi afetado.")
            self.texto_saida.append("   ↳ Tente usar o botão de [BAIXAR ATUALIZAÇÃO MANUALMENTE].")

            # Devolve o controle para o perito
            self.destravar_interface()
            return

        # --- AVISO BLOQUEANTE ANTES DE FECHAR COM ORIENTAÇÃO DE ATALHOS ---
        msg_conclusao = QMessageBox(self)
        msg_conclusao.setWindowTitle("Atualização Concluída")

        # Título levemente maior
        msg_conclusao.setText("<span style='font-size: 13pt;'><b>O extrator foi atualizado com sucesso!</b></span>")

        msg_conclusao.setInformativeText(
            "<p style='font-size: 11pt; line-height: 1.4;'>"
            "A nova versão foi salva em uma pasta separada ao lado da atual, preservando sua segurança.<br><br>"
            "Ao clicar em 'OK', o Windows Explorer será aberto mostrando o diretório com o novo <b>extrator_hashes_metadados.exe</b>. "
            "Para evitar confusão e liberar espaço no disco, recomendamos que você apague a pasta da versão antiga manualmente.<br><br>"
            "⚠️ <b>IMPORTANTE:</b> Como o caminho do programa mudou, lembre-se de <b>refazer seus atalhos</b> na Área de Trabalho e/ou "
            "<b>vincular novamente o ícone do extrator</b> na Barra de Tarefas do Windows se costuma utilizá-lo fixado lá.<br><br>"
            "O extrator antigo será encerrado agora."
            "</p>"
        )
        msg_conclusao.setIcon(QMessageBox.Icon.Information)

        # Estilos CSS para forçar a largura mínima da janela (min-width) e formatar o botão
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
        if is_dark:
            msg_conclusao.setStyleSheet(
                "QMessageBox { background-color: #2b2b2b; color: #f0f0f0; min-width: 550px; } "
                "QLabel { color: #f0f0f0; } "
                "QPushButton { background-color: #3c3f41; color: #f0f0f0; padding: 6px 25px; font-weight: bold; font-size: 11pt; border: 1px solid #555555; border-radius: 4px; }"
            )
        else:
            msg_conclusao.setStyleSheet(
                "QMessageBox { min-width: 550px; } "
                "QLabel { color: #111111; } "
                "QPushButton { background-color: #f0f0f0; color: #111111; padding: 6px 25px; font-weight: bold; font-size: 11pt; border: 1px solid #cccccc; border-radius: 4px; }"
            )

        msg_conclusao.exec()  # 🛑 Pausa a execução aqui até o usuário clicar em "OK"
        # -----------------------------------------------------------------

        # Abre a pasta nova na cara do usuário para ele ver o arquivo
        if os.name == 'nt':
            os.startfile(pasta_extracao)

        # Fecha a versão velha
        QApplication.quit()

    def exportar_codigo_fonte(self):
        """Permite que o usuário salve uma cópia do script para auditoria forense"""
        try:
            # Se estiver rodando como .py, usa o __file__
            if sys.argv[0].endswith('.py'):
                caminho_origem = os.path.abspath(__file__)
            else:
                # No Nuitka Standalone, o arquivo .py estará na raiz da pasta do .exe
                diretorio_exe = os.path.dirname(os.path.abspath(sys.executable))
                caminho_origem = os.path.join(diretorio_exe, "extrator_hashes_metadados.py")

            if not os.path.exists(caminho_origem):
                QMessageBox.warning(self, "Aviso de Auditoria",
                    "O arquivo de código-fonte não foi localizado no pacote.\n"
                    "Certifique-se de que o arquivo 'extrator_hashes_metadados.py' está na pasta do programa.")
                return

            opcoes_salvar = QFileDialog.Option.DontUseNativeDialog
            caminho_destino, _ = QFileDialog.getSaveFileName(
                self, "Exportar Código Fonte para Auditoria",
                "extrator_hashes_metadados_auditoria.py", "Python Script (*.py)",
                options=opcoes_salvar
            )

            if caminho_destino:
                import shutil
                shutil.copy(caminho_origem, caminho_destino)
                QMessageBox.information(self, "Sucesso", "Código-fonte exportado com sucesso para auditoria.")
        except Exception as e:
            QMessageBox.critical(self, "Erro", f"Falha ao exportar código: {e}")

    def _ativar_modo_admin_visual(self):
        self._titulo_original = self.windowTitle()
        self.setWindowTitle(self._titulo_original + "  |  MODO ADMINISTRADOR ATIVADO")

        # Define um ObjectName para a janela principal se ela ainda não tiver
        self.setObjectName("MainWindow")

        # Estilo geral da janela (Fundo vermelho e letras brancas para textos soltos)
        self.setStyleSheet(ESTILO_MODO_ADMIN)

        # Trata a caixa de texto grande (QTextEdit) individualmente para evitar conflito de prioridade de CSS
        self._estilo_texto_original = self.texto_saida.styleSheet()
        self.texto_saida.setStyleSheet(ESTILO_TEXTO_SAIDA_ADMIN)

    def _desativar_modo_admin_visual(self):
        if hasattr(self, "_titulo_original"):
            self.setWindowTitle(self._titulo_original)

        # SE O MODO ESCURO ESTIVER ATIVADO, VOLTA PRA ELE. SENÃO, VOLTA PRO CLARO.
        if hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked():
            self.alternar_modo_escuro(True)
        else:
            self.setStyleSheet("")
            if hasattr(self, "_estilo_texto_original"):
                self.texto_saida.setStyleSheet(self._estilo_texto_original)

        # Re-aplica o estilo padronizado com texto centralizado nas barras
        if hasattr(self, "estilo_barra_padrao"):
            self.barra_arquivo.setStyleSheet(self.estilo_barra_padrao)
            self.barra_total.setStyleSheet(self.estilo_barra_padrao)

        if hasattr(self, "_estilo_texto_original"):
            self.texto_saida.setStyleSheet(self._estilo_texto_original)

    def _temp_paths_raw(self):
        base = os.path.join(tempfile.gettempdir(), "ERS_IC_NIC_RAW_" + uuid.uuid4().hex)
        os.makedirs(base, exist_ok=True)
        out_json = os.path.join(base, "resultado.json")
        progress_json = os.path.join(base, "progresso.json")
        cancel_flag = os.path.join(base, "CANCELAR.flag")
        return out_json, progress_json, cancel_flag

    def _listar_unidades_windows(self):
        import shutil  # Certifique-se de que o import shutil está no topo do seu script

        def formatar_bytes(tamanho_em_bytes):
            try:
                tamanho = float(tamanho_em_bytes)
                for unidade in ['B', 'KB', 'MB', 'GB', 'TB']:
                    if tamanho < 1024.0:
                        return f"{tamanho:.1f} {unidade}"
                    tamanho /= 1024.0
                return f"{tamanho:.1f} PB"
            except (ValueError, TypeError):
                return "Tamanho Desconhecido"

        # 1. Lista A:\ a Z:\ presentes (Volumes Lógicos Montados)
        drives_mask = kernel32.GetLogicalDrives()
        out = []
        for i in range(26):
            if drives_mask & (1 << i):
                letter = chr(ord("A") + i)
                root = f"{letter}:\\"
                dtype = get_drive_type(root)

                # Tenta obter a capacidade, falha silenciosamente se for formato RAW/Inacessível
                capacidade_str = "Tamanho Desconhecido"
                try:
                    uso = shutil.disk_usage(root)
                    capacidade_str = formatar_bytes(uso.total)
                except Exception:
                    pass

                out.append((letter, root, dtype, "LOGICO", "", capacidade_str))

        # 2. Lista os Discos Físicos (PhysicalDrives) via WMIC
        try:
            # Usamos o formato de tabela padrão pois é mais fácil isolar a última coluna (Size)
            resultado = subprocess.run(
                ["wmic", "diskdrive", "get", "deviceid,model,size"],
                capture_output=True, text=True, creationflags=0x08000000
            )
            linhas = resultado.stdout.strip().splitlines()

            for linha in linhas[1:]:  # Pula o cabeçalho (DeviceID, Model, Size)
                linha = linha.strip()
                if not linha: continue

                partes = linha.split()
                if len(partes) >= 3:
                    device_id = partes[0].strip()  # Primeiro elemento é o DeviceID
                    size_bytes = partes[-1].strip()  # Último elemento é o Size
                    model = " ".join(partes[1:-1]).strip()  # Tudo no meio é o Modelo

                    if device_id.upper().startswith("\\\\.\\PHYSICALDRIVE"):
                        num = device_id.upper().replace("\\\\.\\PHYSICALDRIVE", "")
                        capacidade_str = formatar_bytes(size_bytes)
                        out.append((f"Disco {num}", device_id, DRIVE_FIXED, "FISICO", model, capacidade_str))
        except Exception:
            pass

        return out

    def _tipo_unidade_texto(self, dtype: int) -> str:
        return {
            DRIVE_REMOVABLE: "Removível (Pendrive/SD)",
            DRIVE_FIXED: "Fixo (HD/SSD)",
            DRIVE_CDROM: "CD/DVD",
            DRIVE_REMOTE: "Rede",
        }.get(dtype, "Desconhecido")

    def selecionar_unidade_raw(self, unidade_pre_selecionada=None):
        if self.processando:
            return

        if os.name != "nt":
            QMessageBox.warning(self, "Indisponível", "Hash RAW só está disponível no Windows.")
            return

        unidades = self._listar_unidades_windows()
        # filtra coisas inúteis
        unidades = [u for u in unidades if u[2] in (DRIVE_REMOVABLE, DRIVE_FIXED, DRIVE_CDROM)]

        # ======================================================================
        # FILTRAR APENAS A UNIDADE ARRASTADA E SEU HARDWARE
        # ======================================================================
        if unidade_pre_selecionada:
            unidades_filtradas = []
            fisicos_associados = []

            # 1. Tenta descobrir quais discos físicos (PhysicalDrives) pertencem a esta letra lógica
            try:
                # Transforma "D:\" em "\\.\D:" para a API de baixo nível do Windows
                volume_dev = drive_root_to_volume_device(unidade_pre_selecionada)
                indices_fisicos = volume_to_physical_drives(volume_dev)
                # Monta a string no formato exato que a lista do Windows devolve
                fisicos_associados = [f"\\\\.\\PHYSICALDRIVE{idx}".upper() for idx in indices_fisicos]
            except Exception:
                pass  # Se falhar (ex: Mídia Óptica), mantém vazio e exibirá apenas o volume lógico

            # 2. Filtra a lista original para manter apenas o Alvo e seu Hardware correspondente
            for u in unidades:
                nome_curto, root, dtype, nivel, modelo, capacidade = u

                # Mantém se for o volume lógico arrastado
                if nivel == "LOGICO" and root.upper() == unidade_pre_selecionada.upper():
                    unidades_filtradas.append(u)
                # Mantém se for o disco físico (hardware) que contém aquele volume
                elif nivel == "FISICO" and root.upper() in fisicos_associados:
                    unidades_filtradas.append(u)

            unidades = unidades_filtradas
        # ======================================================================

        if not unidades:
            QMessageBox.information(self, "Unidades", "Nenhuma unidade removível/fixa/CD detectada.")
            return

        # Dialog simples com combo configurado com o novo padrão visual
        dialog = QDialog(self)
        dialog.setWindowTitle("Selecionar unidade para HASH RAW")
        dialog.setMinimumWidth(800)  # Janela mais larga para melhor leitura das mídias

        layout = QVBoxLayout()
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)

        lbl_unidade = QLabel("Escolha a unidade para análise:")
        lbl_unidade.setStyleSheet("font-size: 12pt; font-weight: bold;")
        layout.addWidget(lbl_unidade)

        # Importações injetadas localmente para evitar erros
        from PySide6.QtWidgets import QListWidget, QListWidgetItem
        from PySide6.QtCore import Qt

        lista_unidades = QListWidget()

        # O QListWidget respeita perfeitamente o CSS e adiciona a barra de rolagem sozinho
        lista_unidades.setStyleSheet("""
                    QListWidget {
                        font-size: 11pt; 
                        padding: 5px; 
                        border: 1px solid #cccccc; 
                        border-radius: 4px;
                        outline: none; /* Remove a linha pontilhada nativa de foco */
                    }
                    QListWidget::item {
                        padding: 10px; /* Itens bem espaçados para clique fácil */
                        border-bottom: 1px solid #eeeeee;
                    }
                    QListWidget::item:selected {
                        background-color: #0078d7; /* Azul do Windows */
                        color: white;
                        font-weight: bold;
                    }
                """)

        # Define uma altura mínima para acomodar cerca de 6 a 7 itens,
        # mas permite que a lista expanda livremente caso o usuário redimensione a janela.
        lista_unidades.setMinimumHeight(260)

        # Preenche a lista com as unidades
        for indice, (nome_curto, root, dtype, nivel, modelo, capacidade) in enumerate(unidades):
            if nivel == "FISICO":
                texto_exibicao = f"HARDWARE DIRETO: {root} [{capacidade}]  -  {modelo}"
            else:
                texto_exibicao = f"VOLUME LÓGICO: {root} [{capacidade}]  -  {self._tipo_unidade_texto(dtype)}"

            # Cria o item visual
            item = QListWidgetItem(texto_exibicao)

            # Esconde os dados em background na variável "UserRole" do item
            item.setData(Qt.ItemDataRole.UserRole, (nome_curto, root, dtype, nivel))
            lista_unidades.addItem(item)

            # Lógica para Drag & Drop (Pré-seleção)
            if unidade_pre_selecionada and root.upper() == unidade_pre_selecionada.upper():
                item.setSelected(True)
                lista_unidades.setCurrentItem(item)

        # Se nada foi pré-selecionado, força a seleção no primeiro item por padrão
        if not lista_unidades.currentItem() and lista_unidades.count() > 0:
            lista_unidades.setCurrentRow(0)

        layout.addWidget(lista_unidades)

        layout.addSpacing(5)

        btns = QHBoxLayout()
        btn_ok = QPushButton("OK")
        btn_cancel = QPushButton("Cancelar")

        estilo_botoes_unidade = "font-size: 11pt; font-weight: bold; padding: 6px;"
        btn_ok.setStyleSheet(estilo_botoes_unidade)
        btn_cancel.setStyleSheet(estilo_botoes_unidade)
        btn_ok.setMinimumWidth(110)
        btn_cancel.setMinimumWidth(110)

        # Permite dar duplo clique direto na lista para prosseguir rapidamente
        lista_unidades.itemDoubleClicked.connect(dialog.accept)

        btn_ok.clicked.connect(dialog.accept)
        btn_cancel.clicked.connect(dialog.reject)

        btns.addStretch()
        btns.addWidget(btn_ok)
        btns.addWidget(btn_cancel)
        layout.addLayout(btns)

        dialog.setLayout(layout)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        # Captura o item selecionado no QListWidget
        item_selecionado = lista_unidades.currentItem()
        if not item_selecionado:
            return

        # Recupera os dados que guardamos no Qt.UserRole
        nome_curto, root, dtype, nivel = item_selecionado.data(Qt.ItemDataRole.UserRole)

        # ---> VALIDAÇÃO DE SEGURANÇA 1: TENTATIVA DE CÓPIA DO "DISCO VIVO" (SISTEMA OPERACIONAL) <---
        so_drive = os.environ.get("SystemDrive", "C:")
        so_vol_dev = drive_root_to_volume_device(so_drive + "\\")
        try:
            so_fisicos = volume_to_physical_drives(so_vol_dev)
        except Exception:
            so_fisicos = []

        is_os_drive = False
        if nivel == "LOGICO":
            # Se for a mesma letra ou pertencer ao mesmo disco físico
            if root.upper().startswith(so_drive.upper()):
                is_os_drive = True
            else:
                try:
                    alvo_fisicos = volume_to_physical_drives(drive_root_to_volume_device(root))
                    if any(f in so_fisicos for f in alvo_fisicos):
                        is_os_drive = True
                except Exception:
                    pass
        elif nivel == "FISICO":
            # Extrai o número do disco (ex: "Disco 0" ou "\\.\PHYSICALDRIVE0") e compara
            match = re.search(r'\d+', root)
            if match and int(match.group()) in so_fisicos:
                is_os_drive = True

        if is_os_drive:
            msg_os = QMessageBox(self)
            msg_os.setWindowTitle("Alerta Crítico - Disco do Sistema (Vivo)")
            msg_os.setIcon(QMessageBox.Icon.Critical)

            fonte = msg_os.font()
            fonte.setPointSize(11)
            msg_os.setFont(fonte)

            msg_os.setText(
                f"<b>Você selecionou a unidade onde o Sistema Operacional atual ({so_drive}) está rodando!</b>")
            msg_os.setInformativeText(
                "A extração de um 'Disco Vivo' (em execução) gera hashes divergentes, pois o Windows altera os dados em segundo plano ininterruptamente.\n\n"
                "A aquisição resultante NÃO manterá a integridade matemática ponta-a-ponta e não servirá como evidência forense irrefutável.\n\n"
                "Você está ciente dos riscos e deseja continuar a extração mesmo assim?"
            )

            btn_continuar_os = msg_os.addButton("Continuar mesmo assim", QMessageBox.ButtonRole.DestructiveRole)
            btn_cancelar_os = msg_os.addButton("Cancelar operação", QMessageBox.ButtonRole.RejectRole)

            # Formatação adaptável ao Modo Escuro nativo do extrator
            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
            if is_dark:
                btn_continuar_os.setStyleSheet(
                    "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #990000; color: #ffffff; border: 1px solid #770000; border-radius: 4px; } QPushButton:hover { background-color: #cc0000; }")
                btn_cancelar_os.setStyleSheet(
                    "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #3c3f41; color: #f0f0f0; border: 1px solid #555555; border-radius: 4px; } QPushButton:hover { background-color: #4b4d4f; }")
            else:
                btn_continuar_os.setStyleSheet(
                    "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #cc0000; color: #ffffff; border: 1px solid #990000; border-radius: 4px; } QPushButton:hover { background-color: #ff3333; }")
                btn_cancelar_os.setStyleSheet(
                    "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #e0e0e0; color: #111111; border: 1px solid #cccccc; border-radius: 4px; } QPushButton:hover { background-color: #d4d4d4; }")

            msg_os.exec()
            if msg_os.clickedButton() == btn_cancelar_os:
                return
        # ---------------------------------------------------------------------------------------------

        # obter_info_volume só funciona em volumes lógicos (Ex: "E:\")
        info = obter_info_volume(root) if nivel == "LOGICO" else {}
        if info is None:
            info = {}

        serial_hardware = "Não detectado"
        try:
            if nivel == "LOGICO" and info.get('unidade'):
                letra = info['unidade'].replace(":\\", "").strip()
                ps_script = f"Get-Partition -DriveLetter {letra} | Get-Disk | Select-Object -ExpandProperty SerialNumber"
                resultado = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_script],
                    capture_output=True, text=True, creationflags=0x08000000
                )
                saida = resultado.stdout.strip()
                if saida:
                    serial_hardware = saida
            elif nivel == "FISICO":
                # Se for físico, extrai o índice numérico e usa a função robusta
                num_disco = nome_curto.replace("Disco ", "").strip()
                serial_hardware = obter_serial_hardware(num_disco)
        except Exception:
            pass

        info['serial_hardware'] = serial_hardware

        # --- VERIFICAÇÃO DE RESULTADOS ANTERIORES ---
        # Checa se há dados de extração na memória (se for > 1, já tem resultados)
        if len(self._relatorio_memoria) > 1:
            msg_box = QMessageBox(self)
            msg_box.setWindowTitle("Resultados Anteriores Encontrados")

            # Padronização de Fonte tamanho 11
            fonte = msg_box.font()
            fonte.setPointSize(11)
            msg_box.setFont(fonte)

            msg_box.setText("Já existem resultados de extrações anteriores na tela.")
            msg_box.setInformativeText(
                "Deseja adicionar os resultados da unidade RAW à lista atual ou limpar a tela antes de começar?")
            msg_box.setIcon(QMessageBox.Icon.Question)

            btn_adicionar = msg_box.addButton("Adicionar (Manter histórico)", QMessageBox.ButtonRole.AcceptRole)
            btn_limpar = msg_box.addButton("Limpar tela e substituir", QMessageBox.ButtonRole.DestructiveRole)
            btn_cancelar = msg_box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)

            msg_box.exec()

            if msg_box.clickedButton() == btn_cancelar:
                return  # Aborta a aquisição RAW antes de pedir elevação de privilégio
            elif msg_box.clickedButton() == btn_limpar:
                self.texto_saida.clear()
        else:
            self.texto_saida.clear()
        # --------------------------------------------------

        self.texto_saida.append(f"{NOME_APP} - versão {VERSAO_APP}")
        self.texto_saida.append("Processando aquisição de unidade RAW...\n")

        self.texto_saida.append("=== UNIDADE SELECIONADA (RAW) ===")

        if nivel == "LOGICO":
            self.texto_saida.append(f"Letra: {info.get('unidade', 'Desconhecida')}")
            self.texto_saida.append(f"Rótulo: {info.get('rotulo', 'Sem Rótulo')}")
            self.texto_saida.append(f"Serial do Volume (Lógico): {info.get('serial', 'Não detectado')}")
            self.texto_saida.append(f"FS: {info.get('sistema_arquivos', 'RAW')}")
            if 'capacidade' in info:
                self.texto_saida.append(f"Capacidade do Volume Lógico (Partição): {info['capacidade']}")

            # Só exibe o bloco de hardware se NÃO for uma mídia óptica (CD/DVD)
            if get_drive_type(root) != DRIVE_CDROM:
                self.texto_saida.append("\n⚙️  INFORMAÇÕES DE HARDWARE FÍSICO (Device Information):")
                letra_limpa = info.get('unidade', '')
                if letra_limpa:
                    hw_info = obter_info_hardware_por_letra(letra_limpa)
                    self.texto_saida.append(f"Tipo de Conexão (Bus Type): {hw_info['bus_type']}")
                    self.texto_saida.append(f"Dispositivo (Fabricante/Modelo): {hw_info['modelo_fabricante']}")
                    self.texto_saida.append(f"Serial de Fábrica (Hardware): {hw_info['serial']}")

                    # Validação: Sempre exibe a nota técnica se o barramento físico for USB
                    if "USB" in str(hw_info.get('bus_type', '')).upper():
                        self.texto_saida.append(
                            "   ↳ Nota: Caso a mídia analisada (como um cartão SD/MicroSD) esteja conectada através de um adaptador ou leitor USB, o número de série exibido acima pode pertencer ao próprio adaptador e não à unidade física de armazenamento.")
                else:
                    self.texto_saida.append("Hardware físico: Não foi possível mapear a letra da unidade.")
        else:
            # Exibição limpa para Discos Físicos puros
            self.texto_saida.append(f"Caminho Físico: {root}")
            self.texto_saida.append("Tipo: Hardware Direto (Sem Sistema de Arquivos Montado)")
            self.texto_saida.append("\n⚙️  INFORMAÇÕES DE HARDWARE FÍSICO (Device Information):")

            # Agora lê do item_selecionado da lista em vez do combo extinto
            texto_lista = item_selecionado.text()
            # Limpa o texto da interface ("HARDWARE DIRETO: \\.\PhysicalDrive0 [X GB]  -  ") para sobrar só o modelo
            modelo_limpo = texto_lista.split("  -  ")[-1] if "  -  " in texto_lista else texto_lista

            self.texto_saida.append(f"Dispositivo (ID/Modelo): {modelo_limpo}")
            self.texto_saida.append(
                f"Serial de Fábrica (Hardware): {info.get('serial_hardware', 'Não detectado')}")

            # Validação: Para discos físicos brutos, avalia se o modelo reporta conexão USB
            if "USB" in modelo_limpo.upper():
                self.texto_saida.append(
                    "   ↳ Nota: Caso a mídia analisada (como um cartão SD/MicroSD) esteja conectada através de um adaptador ou leitor USB, o número de série exibido acima pode pertencer ao próprio adaptador e não à unidade física de armazenamento.")

        self.texto_saida.append("")

        # --- Diálogo customizado de UAC (Botões Centralizados) ---
        dialog_uac = QDialog(self)
        dialog_uac.setWindowTitle("Elevação de Privilégios")
        dialog_uac.setMinimumWidth(450)

        layout_uac = QVBoxLayout()

        # Texto de aviso
        lbl_aviso = QLabel(
            "A extração RAW requer acesso de baixo nível ao hardware da unidade.<br><br>"
            "<b>ATENÇÃO: será necessário solicitar elevação (UAC).</b><br><br>"
            "O modo administrador será desativado automaticamente ao final do processo."
        )
        lbl_aviso.setWordWrap(True)
        lbl_aviso.setStyleSheet("font-size: 10pt;")
        layout_uac.addWidget(lbl_aviso)

        layout_uac.addSpacing(15)

        # Layout dos botões com stretches nas laterais para centralizar
        layout_botoes = QHBoxLayout()
        btn_autorizar = QPushButton("Autorizar")
        btn_nao_autorizar = QPushButton("Não Autorizar")

        # Deixa os botões com um tamanho padrão mais bonito
        btn_autorizar.setMinimumWidth(120)
        btn_nao_autorizar.setMinimumWidth(120)

        # Adiciona uma cor leve ao botão de autorizar para destacá-lo e implementa os efeitos de interação
        if hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked():
            btn_autorizar.setStyleSheet("""
                        QPushButton {
                            font-weight: bold; 
                            background-color: #3c3f41; 
                            border: 1px solid #555555; 
                            color: #f0f0f0;
                            border-radius: 4px;
                            padding: 6px;
                        }
                        QPushButton:hover { background-color: #4b4d4f; }
                        QPushButton:pressed { background-color: #2b2b2b; }
                    """)
        else:
            btn_autorizar.setStyleSheet("""
                        QPushButton {
                            font-weight: bold; 
                            background-color: #e0e0e0;
                            border: 1px solid #cccccc;
                            color: #111111;
                            border-radius: 4px;
                            padding: 6px;
                        }
                        QPushButton:hover { background-color: #d4d4d4; }
                        QPushButton:pressed { background-color: #c5c5c5; }
                    """)

        # Conecta os botões às ações de aceitar/rejeitar o diálogo
        btn_autorizar.clicked.connect(dialog_uac.accept)
        btn_nao_autorizar.clicked.connect(dialog_uac.reject)

        layout_botoes.addStretch()
        layout_botoes.addWidget(btn_autorizar)
        layout_botoes.addWidget(btn_nao_autorizar)
        layout_botoes.addStretch()

        layout_uac.addLayout(layout_botoes)
        dialog_uac.setLayout(layout_uac)

        # Se o usuário clicar em "Não Autorizar" ou fechar no "X" da janela
        if dialog_uac.exec() != QDialog.DialogCode.Accepted:
            return
        # ---------------------------------------------------------

        # Decide alvo (volume vs physical drive)
        if nivel == "FISICO":
            volume_dev = root  # Já é o PhysicalDrive bruto
            device_path = root
        else:
            volume_dev = drive_root_to_volume_device(root)  # Ex: \\.\I:
            device_path = volume_dev

        if dtype in (DRIVE_REMOVABLE, DRIVE_FIXED, DRIVE_CDROM) or nivel == "FISICO":
            # Cria um diálogo customizado para escolha clara do escopo
            dialog_escopo = QDialog(self)
            dialog_escopo.setWindowTitle("Escopo do Hash RAW (Perícia Forense)")
            dialog_escopo.resize(650, 350)
            layout_escopo = QVBoxLayout()

            lbl_info = QLabel("Escolha a metodologia de extração bit-a-bit:")
            lbl_info.setStyleSheet("font-weight: bold; font-size: 12pt; margin-bottom: 10px;")
            layout_escopo.addWidget(lbl_info)

            # --- Controle de Cores Dinâmicas e Efeitos Táteis para o Escopo RAW ---
            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
            cor_texto = "#d4d4d4" if is_dark else "#333"

            # Variáveis para os botões (Normal, Hover e Pressed)
            bg_normal = "#3c3f41" if is_dark else "#e0e0e0"
            bg_hover = "#4b4d4f" if is_dark else "#d4d4d4"
            bg_pressed = "#2b2b2b" if is_dark else "#cccccc"
            borda = "1px solid #555555" if is_dark else "1px solid #bfbfbf"
            cor_txt = "#f0f0f0" if is_dark else "#000000"

            # Cores para o estado desativado (disabled) da Abordagem Didática
            bg_dis = "#2b2b2b" if is_dark else "#f0f0f0"
            fg_dis = "#666666" if is_dark else "#a0a0a0"
            bd_dis = "#444444" if is_dark else "#cccccc"

            estilo_botoes_escopo = f"""
                                QPushButton {{
                                    padding: 8px;
                                    font-weight: bold;
                                    font-size: 11pt;
                                    background-color: {bg_normal};
                                    color: {cor_txt};
                                    border: {borda};
                                    border-radius: 4px;
                                }}
                                QPushButton:hover {{ background-color: {bg_hover}; }}
                                QPushButton:pressed {{ background-color: {bg_pressed}; }}
                                QPushButton:disabled {{
                                    background-color: {bg_dis}; 
                                    color: {fg_dis}; 
                                    border: 1px solid {bd_dis}; 
                                    font-weight: normal;
                                }}
                            """

            # --- DEFINIÇÃO DINÂMICA DO TEXTO DA OPÇÃO 1 ---
            texto_opcao1 = "OPÇÃO 1: Disco Físico Inteiro"
            if dtype != DRIVE_CDROM:
                if nivel == "FISICO":
                    texto_opcao1 += f" ({root})"
                else:
                    try:
                        # Identifica o PhysicalDrive real por trás da letra lógica
                        disks = volume_to_physical_drives(volume_dev)
                        if disks:
                            drives_str = ", ".join([f"\\\\.\\PhysicalDrive{d}" for d in disks])
                            texto_opcao1 += f" ({drives_str})"
                    except Exception:
                        pass  # Falha silenciosa, mantém apenas o texto padrão

            # TEXTO OPÇÃO 1
            lbl_titulo_disco = QLabel(f"<b><span style='font-size: 12pt;'>{texto_opcao1}</span></b>")
            lbl_desc_disco = QLabel(
                "<b>O que faz:</b> Acesso irrestrito em nível de hardware. Lê a mídia de ponta a ponta, do primeiro ao último setor físico disponível.<br>"
                "<b>O que captura:</b> Tabelas de inicialização (MBR/GPT), todas as partições (visíveis, ocultas ou com sistemas desconhecidos), espaço não alocado e resíduos entre partições.<br>"
                "<b>Uso Forense:</b> Padrão-ouro para espelhamento pericial completo. Essencial para <i>Data Carving</i> e garantia de que nenhum byte foi deixado para trás."
            )
            lbl_desc_disco.setWordWrap(True)
            lbl_desc_disco.setStyleSheet(f"color: {cor_texto}; font-size: 11pt; margin-bottom: 10px;")

            btn_disco = QPushButton("Selecionar Opção 1 (Hardware Completo)")
            btn_disco.setStyleSheet(estilo_botoes_escopo)

            if dtype == DRIVE_CDROM:
                btn_disco.setEnabled(False)
                btn_disco.setToolTip(
                    "Indisponível: A extração física de hardware (ponta a ponta) não é suportada nativamente para mídias ópticas (CD/DVD).\n"
                    "A operação deverá ser realizada obrigatoriamente através da opção de Volume Lógico."
                )

            # --- DEFINIÇÃO DINÂMICA DO TEXTO DA OPÇÃO 2 ---
            texto_opcao2 = "OPÇÃO 2: Apenas o Volume Lógico"
            if nivel != "FISICO":
                texto_opcao2 += f" ({volume_dev})"

            # TEXTO OPÇÃO 2
            lbl_titulo_volume = QLabel(f"<br><b><span style='font-size: 12pt;'>{texto_opcao2}</span></b>")

            if dtype == DRIVE_CDROM:
                texto_desc_volume = (
                    "<b>O que faz:</b> Acesso lógico delimitado. Lê bit-a-bit exclusivamente a sessão de dados montada pelo sistema operacional.<br>"
                    "<b>O que captura:</b> O sistema de arquivos óptico (ISO9660/UDF/CDFS) e todos os dados e artefatos gravados na mídia.<br>"
                    "<b>Uso Forense:</b> <b>OBRIGATÓRIO PARA MÍDIAS ÓPTICAS (CD/DVD).</b> A arquitetura do Windows exige que o espelhamento forense deste tipo de mídia seja feito através do volume lógico."
                )
            else:
                texto_desc_volume = (
                    "<b>O que faz:</b> Acesso lógico delimitado. Lê bit a bit exclusivamente dentro dos limites da partição selecionada pelo Windows.<br>"
                    "<b>O que captura:</b> O sistema de arquivos (MFT/FAT), arquivos ativos, deletados recuperáveis, <i>File Slack</i> e espaço livre. <b>Ignora</b> o resto do disco.<br>"
                    "<b>Uso Forense:</b> Ideal para triagem rápida. Metodologia recomendada para extrair o conteúdo 'em claro' de partições BitLocker após desbloqueio."
                )

            lbl_desc_volume = QLabel(texto_desc_volume)
            lbl_desc_volume.setWordWrap(True)
            lbl_desc_volume.setStyleSheet(f"color: {cor_texto}; font-size: 11pt; margin-bottom: 10px;")

            btn_volume = QPushButton("Selecionar Opção 2 (Apenas Partição)")
            btn_volume.setStyleSheet(estilo_botoes_escopo)

            if nivel == "FISICO":
                btn_volume.setEnabled(False)
                btn_volume.setToolTip(
                    "Indisponível: O hardware selecionado é o disco físico bruto.\nNão há partição lógica isolada mapeada nesta seleção.")

            # Lógica de seleção
            escolha = {"tipo": "volume"}

            def set_disco():
                escolha["tipo"] = "disco"
                dialog_escopo.accept()

            def set_volume():
                escolha["tipo"] = "volume"
                dialog_escopo.accept()

            btn_disco.clicked.connect(set_disco)
            btn_volume.clicked.connect(set_volume)

            # Montagem do Layout
            layout_escopo.addWidget(lbl_titulo_disco)
            layout_escopo.addWidget(lbl_desc_disco)
            layout_escopo.addWidget(btn_disco)

            layout_escopo.addWidget(lbl_titulo_volume)
            layout_escopo.addWidget(lbl_desc_volume)
            layout_escopo.addWidget(btn_volume)

            layout_escopo.addStretch()

            btn_cancelar_escopo = QPushButton("Cancelar Operação")
            btn_cancelar_escopo.clicked.connect(dialog_escopo.reject)
            layout_escopo.addWidget(btn_cancelar_escopo)

            dialog_escopo.setLayout(layout_escopo)

            if dialog_escopo.exec() != QDialog.DialogCode.Accepted:
                return

            if escolha["tipo"] == "disco":
                if nivel == "FISICO":
                    # Evita o erro de tentar converter o que já é PhysicalDrive em PhysicalDrive
                    device_path = root
                    self._raw_metodo_escolhido = "Disco Físico Inteiro (Acesso direto ao Hardware)"
                else:
                    try:
                        disks = volume_to_physical_drives(volume_dev)
                        if not disks:
                            raise RuntimeError("Não foi possível mapear volume -> PhysicalDrive")
                        if len(disks) > 1:
                            QMessageBox.warning(self, "Aviso",
                                                f"Volume mapeado para múltiplos discos físicos: {disks}. Usando o primeiro.")
                        # noinspection PyUnusedLocal
                        device_path = r"\\.\PhysicalDrive{}".format(disks[0])
                        self._raw_metodo_escolhido = "Disco Físico Inteiro (Acesso direto ao Hardware)"

                    except Exception as e:
                        QMessageBox.critical(self, "Erro Mapeamento",
                                             f"Falha ao obter PhysicalDrive (Erro: {e}).\n\nUsando o volume ({volume_dev}) como alternativa.")
                        device_path = volume_dev
                        # SALVA A ESCOLHA (FALLBACK)
                        self._raw_metodo_escolhido = "Volume Lógico (Fallback por falha no mapeamento físico)"
            else:
                device_path = volume_dev
                # SALVA A ESCOLHA (OPÇÃO 2)
                self._raw_metodo_escolhido = "Apenas Volume Lógico (Delimitado pelo S.O.)"

        # --- DIÁLOGO CUSTOMIZADO: AQUISIÇÃO DE IMAGEM FORENSE ---
        caminho_imagem = ""
        dialog_imagem = QDialog(self)
        dialog_imagem.setWindowTitle("Aquisição de Imagem Forense")
        dialog_imagem.setMinimumWidth(800)  # Aumentado levemente para acomodar a explicação

        layout_img = QVBoxLayout()

        # Texto de aviso principal atualizado para abranger a compactação do E01
        lbl_aviso_img = QLabel(
            "Deseja também salvar uma cópia bit-a-bit (imagem .dd ou .E01) desta unidade durante a extração do Hash?\n\n"
            "⚠️ ATENÇÃO AOS REQUISITOS DE ESPAÇO:\n"
            " • Formato RAW (.dd): Requer espaço livre no destino RIGOROSAMENTE IGUAL ao tamanho total da unidade de origem.\n"
            " • Formato Expert Witness (.E01): O arquivo gerado é COMPACTADO, o que pode requerer significativamente menos espaço em disco do que o tamanho físico total da mídia periciada.\n\n"
            "🚨 NUNCA salve a imagem dentro da própria unidade que está sendo analisada."
        )
        lbl_aviso_img.setWordWrap(True)
        lbl_aviso_img.setStyleSheet("font-size: 13pt; font-weight: bold;")
        layout_img.addWidget(lbl_aviso_img)

        layout_img.addSpacing(15)

        # Layout dos botões centralizados
        layout_botoes_img = QHBoxLayout()
        btn_sim = QPushButton("SIM.\nGere o HASH e a cópia bit-a-bit.")
        btn_nao = QPushButton("NÃO.\nGere apenas o HASH.")

        btn_sim.setMinimumWidth(250)
        btn_nao.setMinimumWidth(200)

        # --- AUMENTANDO O TAMANHO DO TEXTO DOS BOTÕES ---
        btn_sim.setStyleSheet("font-size: 11pt; font-weight: bold; padding: 6px;")
        btn_nao.setStyleSheet("font-size: 11pt; font-weight: bold; padding: 6px;")

        # Conexões explícitas com inteiros
        btn_sim.clicked.connect(lambda: dialog_imagem.done(1))  # 1 = SIM
        btn_nao.clicked.connect(lambda: dialog_imagem.done(2))  # 2 = NÃO

        layout_botoes_img.addStretch()
        layout_botoes_img.addWidget(btn_sim)
        layout_botoes_img.addWidget(btn_nao)
        layout_botoes_img.addStretch()

        layout_img.addLayout(layout_botoes_img)

        # --- LINHA DE SEPARAÇÃO ---
        layout_img.addSpacing(10)  # Espaço antes da linha

        linha_divisoria = QFrame()
        linha_divisoria.setFrameShape(QFrame.Shape.HLine)
        linha_divisoria.setFrameShadow(QFrame.Shadow.Sunken)
        layout_img.addWidget(linha_divisoria)

        layout_img.addSpacing(10)  # Espaço depois da linha

        # --- Cores dinâmicas para a Nota Técnica ---
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
        bg_nota = "#2b2b2b" if is_dark else "#f9f9f9"
        borda_nota = "#555555" if is_dark else "#ddd"
        cor_nota = "#d4d4d4" if is_dark else "#333"
        cor_link = "#66b2ff" if is_dark else "#0056b3"

        # --- BOTÃO EXPANSÍVEL (TOGGLE) ---
        btn_toggle_nota = QPushButton("▶ Mostrar Nota Técnica sobre Montagem de Imagens RAW")
        btn_toggle_nota.setCheckable(True)
        btn_toggle_nota.setCursor(Qt.CursorShape.PointingHandCursor)  # Muda o cursor para "mãozinha"
        btn_toggle_nota.setStyleSheet(f"""
                    QPushButton {{
                        text-align: left;
                        border: none;
                        background: transparent;
                        font-weight: bold;
                        font-size: 11pt;
                        color: {cor_link};
                        padding: 5px 0px;
                    }}
                    QPushButton:hover {{
                        text-decoration: underline;
                    }}
                """)

        # --- NOTA TÉCNICA SOBRE ABERTURA DE ARQUIVOS .DD ---
        # Removi o título em negrito de dentro da caixa HTML, pois o botão já faz esse papel
        lbl_nota_tecnica = QLabel(
            f"<div style='background-color: {bg_nota}; border: 1px solid {borda_nota}; padding: 12px; border-radius: 5px; color: {cor_nota};'>"
            "O uso de softwares como <b>Daemon Tools não é recomendado</b> para perícia. Ele foi projetado para "
            "emular mídias ópticas (ISO, MDS) e não interpreta corretamente tabelas de partição (MBR/GPT) ou sistemas "
            "de arquivos (NTFS, exFAT) embutidos em imagens de discos rígidos e pendrives.<br><br>"
            "Para preservar a integridade da evidência, utilize ferramentas que forcem o modo <b>Somente-Leitura (Read-Only)</b> "
            "e emulem o disco físico real. Sugestões:<br><br>"
            "• <b>Arsenal Image Mounter (AIM):</b> O padrão-ouro atual. A versão gratuita suporta emulação SCSI, ideal para volumes complexos e BitLocker.<br>"
            "• <b>FTK Imager:</b> Ferramenta totalmente gratuita e consolidada na comunidade forense que possui a opção 'Mount Image' nativa.<br>"
            "• <b>OSFMount:</b> Leve e versátil, permite montar a imagem RAW rapidamente, inclusive alocando-a em RAM "
            "se necessário para maior performance. É totalmente gratuita e consolidada na comunidade forense.<br>"
            "</div>"
        )
        lbl_nota_tecnica.setWordWrap(True)
        lbl_nota_tecnica.setStyleSheet("font-size: 11pt;")
        lbl_nota_tecnica.setVisible(False)  # <-- O SEGREDO: Começa invisível

        # Função para alternar a visibilidade da caixa e o texto da setinha do botão
        def alternar_nota(checked):
            lbl_nota_tecnica.setVisible(checked)
            if checked:
                btn_toggle_nota.setText("▼ Ocultar Nota Técnica sobre Montagem de Imagens RAW")
            else:
                btn_toggle_nota.setText("▶ Mostrar Nota Técnica sobre Montagem de Imagens RAW")

            # Força a janela a recalcular seu tamanho para não deixar espaços em branco
            dialog_imagem.adjustSize()

        # Conecta o clique do botão à função acima
        btn_toggle_nota.toggled.connect(alternar_nota)

        # Adiciona os novos widgets ao layout da janela
        layout_img.addWidget(btn_toggle_nota)
        layout_img.addWidget(lbl_nota_tecnica)

        dialog_imagem.setLayout(layout_img)

        # --- AVALIAÇÃO DA RESPOSTA DO USUÁRIO ---
        resultado_imagem = dialog_imagem.exec()

        # Se o usuário fechou a janela no 'X' (ausência de escolha)
        if resultado_imagem == 0:
            # 0 é o retorno padrão do PySide6 quando o usuário fecha a janela no "X"
            self.texto_saida.append("\n[!] Operação cancelada pelo usuário (Janela fechada).")
            return  # Aborta tudo e mantém no modo não-admin

        if resultado_imagem == 1:
            # --- 1. JANELA DE SELEÇÃO: DD vs E01 ---
            dialog_formato = QDialog(self)
            dialog_formato.setWindowTitle("Selecionar Formato da Imagem")
            dialog_formato.setMinimumWidth(550)  # Aumentada um pouco para acomodar os novos textos
            layout_formato = QVBoxLayout(dialog_formato)

            lbl_f = QLabel("Escolha o formato de saída para a cópia bit-a-bit:")
            lbl_f.setStyleSheet("font-size: 12pt; font-weight: bold; margin-bottom: 10px;")
            layout_formato.addWidget(lbl_f)

            # --- INSTÂNCIA DOS BOTÕES (E01 ganha precedência na tela) ---
            btn_e01 = QPushButton("Formato Expert Witness (.E01) - RECOMENDADO")
            btn_dd = QPushButton("Formato RAW / Bruto (.dd)")

            # --- TOOLTIPS FORENSES (Explicando as vantagens) ---
            btn_e01.setToolTip(
                "<table width='350'><tr><td style='padding: 5px; font-size: 11pt; line-height: 1.3;'>"
                "<p><b>Padrão-Ouro da Perícia Digital</b></p>"
                "<ul>"
                "<li><b>Espaço:</b> Utiliza compactação de dados avançada, economizando gigabytes no seu HD de destino.</li>"
                "<li><b>Integridade:</b> Embute hashes (MD5) bloco a bloco dentro do contêiner para blindar a prova contra corrupção parcial.</li>"
                "<li><b>Metadados:</b> Salva o nome do perito, laudo e descrição selados junto com a imagem.</li>"
                "</ul></td></tr></table>"
            )

            btn_dd.setToolTip(
                "<table width='350'><tr><td style='padding: 5px; font-size: 11pt; line-height: 1.3;'>"
                "<p><b>Cópia Bruta (1:1)</b></p>"
                "<ul>"
                "<li><b>Espaço:</b> Ocupará EXATAMENTE o mesmo tamanho físico da mídia original (Ex: Pendrive de 64GB = Arquivo de 64GB), mesmo se o disco estiver completamente vazio.</li>"
                "<li><b>Integridade:</b> Não possui compressão, nem cabeçalhos, nem hashes embutidos.</li>"
                "<li><b>Uso:</b> Recomendado apenas se o software de análise posterior não suportar contêineres modernos.</li>"
                "</ul></td></tr></table>"
            )

            # --- CORES DINÂMICAS PARA DAR ÊNFASE AO E01 ---
            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()

            # Estilo de Destaque para o E01 (Azul Suave/Profundo)
            bg_e01 = "#004080" if is_dark else "#e6f2ff"
            fg_e01 = "#ffffff" if is_dark else "#005a9e"
            bd_e01 = "#003366" if is_dark else "#b3d4ff"
            hv_e01 = "#0059b3" if is_dark else "#cce5ff"
            pr_e01 = "#002b5e" if is_dark else "#99ccff"

            btn_e01.setStyleSheet(f"""
                            QPushButton {{
                                font-size: 11pt; font-weight: bold; padding: 12px;
                                background-color: {bg_e01}; color: {fg_e01}; 
                                border: 2px solid {bd_e01}; border-radius: 5px;
                            }}
                            QPushButton:hover {{ background-color: {hv_e01}; }}
                            QPushButton:pressed {{ background-color: {pr_e01}; }}
                        """)

            # Estilo Neutro para o DD (Cinza Padrão)
            bg_dd = "#3c3f41" if is_dark else "#f4f4f4"
            fg_dd = "#d4d4d4" if is_dark else "#555555"
            bd_dd = "#555555" if is_dark else "#cccccc"
            hv_dd = "#4b4d4f" if is_dark else "#e0e0e0"
            pr_dd = "#2b2b2b" if is_dark else "#d0d0d0"

            btn_dd.setStyleSheet(f"""
                            QPushButton {{
                                font-size: 11pt; font-weight: normal; padding: 8px;
                                background-color: {bg_dd}; color: {fg_dd}; 
                                border: 1px solid {bd_dd}; border-radius: 4px;
                            }}
                            QPushButton:hover {{ background-color: {hv_dd}; }}
                            QPushButton:pressed {{ background-color: {pr_dd}; }}
                        """)

            # --- INVERSÃO NA TELA: Adiciona o E01 Primeiro ---
            layout_formato.addWidget(btn_e01)
            layout_formato.addWidget(btn_dd)

            formato_escolhido = {"ext": ".dd", "meta": {}}

            btn_dd.clicked.connect(lambda: dialog_formato.done(1))
            btn_e01.clicked.connect(lambda: dialog_formato.done(2))

            res_formato = dialog_formato.exec()
            if res_formato == 0:
                self.texto_saida.append("\n[!] Operação cancelada pelo usuário (Seleção de formato).")
                return

            if res_formato == 2:
                # --- 2. TRAVA DE SEGURANÇA: VERIFICA SE O EWFACQUIRE EXISTE ---
                if obter_caminho_ewfacquire() is None:
                    mensagem_aviso = (
                        "O utilitário 'ewfacquire.exe' não foi encontrado!\n\n"
                        "Para gerar imagens .E01, você precisa baixar o 'libewf-msvscpp' "
                        "(binários para Windows) e colocar o arquivo 'ewfacquire.exe' "
                        "dentro de uma pasta chamada 'ewf' ao lado deste programa."
                    )
                    QMessageBox.critical(self, "ewfacquire Ausente", mensagem_aviso)
                    self.texto_saida.append("\n[!] Operação cancelada: ewfacquire.exe não encontrado.")
                    return

                # --- 3. COLETAR METADADOS (Pode vir vazio, o Passo 1 já lida com isso) ---
                dialogo_meta = DialogoMetadadosKML(self, texto_botao="Continuar e Gerar Imagem .E01", modo_e01=True)
                dialogo_meta.setWindowTitle("Cabeçalho Forense do Arquivo E01")
                if dialogo_meta.exec() != QDialog.DialogCode.Accepted:
                    self.texto_saida.append("\n[!] Operação cancelada pelo usuário na tela de metadados.")
                    return
                formato_escolhido["ext"] = ".e01"
                formato_escolhido["meta"] = dialogo_meta.obter_dados()

            # --- 4. SELEÇÃO DE DESTINO DA IMAGEM ---
            nome_da_imagem = f"imagem_forense_{info.get('serial') or 'raw'}"

            # ---> PREPARAÇÃO: CAPTURA DO TAMANHO DA ORIGEM PARA VALIDAÇÃO DE ESPAÇO <---
            tamanho_origem_bytes = 0
            try:
                # Usa lógica nativa de baixo-nível que ignora partições e lê os limites físicos
                h_origem = open_device_readonly(device_path)
                tamanho_origem_bytes = device_get_length_bytes(h_origem)
                CloseHandle(h_origem)
            except Exception:
                pass

            while True:
                # noinspection PyTypeChecker
                opcoes_dir = QFileDialog.Option.ShowDirsOnly | QFileDialog.Option.DontUseNativeDialog
                diretorio_escolhido = QFileDialog.getExistingDirectory(self, "Selecione o local para salvar",
                                                                       options=opcoes_dir)

                if diretorio_escolhido:
                    # Normaliza a barra invertida (\) do Windows logo na saída do Qt
                    diretorio_escolhido = os.path.normpath(diretorio_escolhido)

                    # ---> VALIDAÇÃO DE SEGURANÇA 2: ESPAÇO INSUFICIENTE NO DESTINO <---
                    if tamanho_origem_bytes > 0:
                        try:
                            uso_destino = shutil.disk_usage(diretorio_escolhido)
                            espaco_livre = uso_destino.free

                            # Adiciona uma pequena folga de segurança de 100 MB (para relatórios, metadados E01, ewf log)
                            folga_seguranca = 100 * 1024 * 1024
                            espaco_necessario = tamanho_origem_bytes + folga_seguranca

                            if espaco_livre < espaco_necessario:
                                msg_espaco = QMessageBox(self)
                                msg_espaco.setWindowTitle("Aviso Forense - Espaço Insuficiente")
                                msg_espaco.setIcon(QMessageBox.Icon.Warning)

                                fonte = msg_espaco.font()
                                fonte.setPointSize(11)
                                msg_espaco.setFont(fonte)

                                # Aproveita a função que gera KBs/MBs/GBs no padrão brasileiro
                                str_necessario = formatar_bytes_dinamico(espaco_necessario)
                                str_livre = formatar_bytes_dinamico(espaco_livre)

                                msg_espaco.setText(
                                    "<b>O local selecionado não possui espaço livre suficiente para armazenar a imagem forense!</b>")
                                msg_espaco.setInformativeText(
                                    f"Espaço mínimo estimado (Origem + Folga): <b>{str_necessario}</b><br>"
                                    f"Espaço livre na pasta de destino: <b>{str_livre}</b><br><br>"
                                    "A geração da imagem poderá falhar no meio do processo corrompendo a evidência.<br>"
                                    "O que deseja fazer?"
                                )

                                btn_continuar_espaco = msg_espaco.addButton("Continuar mesmo assim",
                                                                            QMessageBox.ButtonRole.DestructiveRole)
                                btn_novo_local = msg_espaco.addButton("Escolher um novo local",
                                                                      QMessageBox.ButtonRole.ActionRole)
                                btn_cancelar_espaco = msg_espaco.addButton("Cancelar extração",
                                                                           QMessageBox.ButtonRole.RejectRole)

                                is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
                                if is_dark:
                                    btn_continuar_espaco.setStyleSheet(
                                        "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #990000; color: #ffffff; border: 1px solid #770000; border-radius: 4px; } QPushButton:hover { background-color: #cc0000; }")
                                    btn_novo_local.setStyleSheet(
                                        "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #3c3f41; color: #f0f0f0; border: 1px solid #555555; border-radius: 4px; } QPushButton:hover { background-color: #4b4d4f; }")
                                    btn_cancelar_espaco.setStyleSheet(
                                        "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #2b2b2b; color: #ffffff; border: 1px solid #444444; border-radius: 4px; } QPushButton:hover { background-color: #3b3b3b; }")
                                else:
                                    btn_continuar_espaco.setStyleSheet(
                                        "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #cc0000; color: #ffffff; border: 1px solid #990000; border-radius: 4px; } QPushButton:hover { background-color: #ff3333; }")
                                    btn_novo_local.setStyleSheet(
                                        "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #e0e0e0; color: #111111; border: 1px solid #cccccc; border-radius: 4px; } QPushButton:hover { background-color: #d0d0d0; }")
                                    btn_cancelar_espaco.setStyleSheet(
                                        "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #ffffff; color: #111111; border: 1px solid #cccccc; border-radius: 4px; } QPushButton:hover { background-color: #eeeeee; }")

                                msg_espaco.exec()

                                if msg_espaco.clickedButton() == btn_novo_local:
                                    continue  # Volta o loop while para abrir o QFileDialog de novo
                                elif msg_espaco.clickedButton() == btn_cancelar_espaco:
                                    self.texto_saida.append(
                                        "\n[!] Operação cancelada pelo usuário (Espaço insuficiente no destino).")
                                    return
                        except Exception:
                            pass
                    # -------------------------------------------------------------------------

                    pasta_evidencia = os.path.join(diretorio_escolhido, f"{nome_da_imagem}_evidencia")
                    os.makedirs(pasta_evidencia, exist_ok=True)

                    caminho_imagem = os.path.join(pasta_evidencia, f"{nome_da_imagem}{formato_escolhido['ext']}")
                    self._caminho_audit_log = os.path.join(pasta_evidencia, f"{nome_da_imagem}_auditoria.txt")

                    self._raw_caminho_relatorio_auto = os.path.join(pasta_evidencia,
                                                                    f"{nome_da_imagem}_relatorio_completo.txt")

                    self._raw_metodo_escolhido += f" + Geração de Imagem ({formato_escolhido['ext'].upper()})"
                    break
                else:
                    self.texto_saida.append("\n[!] Operação cancelada (Destino não selecionado).")
                    return

            # Chama a função de processamento (Note o novo parâmetro metadados adicionado!)
            self._iniciar_raw_hash_elevado(device_path, caminho_imagem, formato_escolhido["meta"])



        elif resultado_imagem == 2:
            # O usuário quer APENAS extrair o hash RAW, sem gerar arquivo .dd ou .E01

            self._caminho_audit_log = None  # Limpa o registro da extração anterior
            # --- Pergunta sobre o Auto-Salvamento ---
            msg_auto = QMessageBox(self)
            msg_auto.setWindowTitle("Auto-salvar Relatório (Recomendado)")

            # Aplica o padrão de fonte maior
            fonte = msg_auto.font()
            fonte.setPointSize(11)
            msg_auto.setFont(fonte)

            # Coloca o texto principal em negrito para manter a consistência
            msg_auto.setText("<b>A extração RAW pode demorar horas.</b>")
            msg_auto.setInformativeText(
                "Deseja selecionar uma pasta para o programa salvar o relatório final (.txt) automaticamente ao término da operação (evitando perda de dados em caso de queda de energia)?"
            )
            msg_auto.setIcon(QMessageBox.Icon.Question)

            btn_sim = msg_auto.addButton("Sim, escolher pasta", QMessageBox.ButtonRole.AcceptRole)
            btn_nao = msg_auto.addButton("Não, exibir apenas na tela", QMessageBox.ButtonRole.RejectRole)

            # Aplica o padrão visual dos botões (Modo Escuro / Claro) do resto do app
            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
            if is_dark:
                btn_sim.setStyleSheet("""
                                QPushButton { padding: 6px 12px; font-weight: bold; background-color: #3c3f41; border: 1px solid #555555; border-radius: 4px; color: #ffffff; }
                                QPushButton:hover { background-color: #505355; border: 1px solid #777777; }
                                QPushButton:pressed { background-color: #2b2d2e; border: 1px solid #999999; }
                            """)
                btn_nao.setStyleSheet("""
                                QPushButton { padding: 6px 12px; background-color: #2b2b2b; border: 1px solid #444444; border-radius: 4px; color: #ffffff; }
                                QPushButton:hover { background-color: #3b3b3b; border: 1px solid #666666; }
                                QPushButton:pressed { background-color: #1a1a1a; border: 1px solid #888888; }
                            """)
            else:
                btn_sim.setStyleSheet("""
                                QPushButton { padding: 6px 12px; font-weight: bold; background-color: #e0e0e0; border: 1px solid #cccccc; border-radius: 4px; color: #000000; }
                                QPushButton:hover { background-color: #d0d0d0; border: 1px solid #aaaaaa; }
                                QPushButton:pressed { background-color: #c0c0c0; border: 1px solid #888888; }
                            """)
                btn_nao.setStyleSheet("""
                                QPushButton { padding: 6px 12px; background-color: #ffffff; border: 1px solid #cccccc; border-radius: 4px; color: #000000; }
                                QPushButton:hover { background-color: #eeeeee; border: 1px solid #bbbbbb; }
                                QPushButton:pressed { background-color: #dddddd; border: 1px solid #999999; }
                            """)

            msg_auto.exec()

            if msg_auto.clickedButton() == btn_sim:
                # noinspection PyTypeChecker
                opcoes_dir = QFileDialog.Option.ShowDirsOnly | QFileDialog.Option.DontUseNativeDialog
                dir_escolhido = QFileDialog.getExistingDirectory(self, "Selecione a pasta para auto-salvar o relatório",
                                                                 options=opcoes_dir)
                if dir_escolhido:
                    agora = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                    nome_arq = f"Relatorio_Extracao_RAW_{agora}.txt"
                    self._raw_caminho_relatorio_auto = os.path.join(os.path.normpath(dir_escolhido), nome_arq)
                else:
                    self.texto_saida.append("\n[!] Operação cancelada (Destino do relatório não selecionado).")
                    return
            else:
                self._raw_caminho_relatorio_auto = None

            self._iniciar_raw_hash_elevado(device_path)


    def _iniciar_raw_hash_elevado(self, device_path: str, caminho_imagem: str = "", metadados_e01: dict = None):
        lf, _ = try_acquire_raw_device_lock(device_path)
        if lf is None:
            QMessageBox.warning(self, "RAW em andamento",
                                f"Já existe uma aquisição RAW em andamento para: {device_path}")
            return
        release_raw_device_lock(lf)

        # ---> REDE DE SEGURANÇA PARA VALIDAR CADEIA DE CUSTÓDIA DE UNIDADES RAW <---
        # Lê o texto que estiver na caixa de custódia e faz a verificação
        texto_custodia = self.texto_referencia.toPlainText().strip()
        texto_custodia = self._verificar_pre_extracao_custodia(texto_custodia)
        if texto_custodia is None:
            return
        # ---------------------------------------------------------------------------

        algos = [algo for algo, chk in self.chk_hashes.items() if chk.isChecked()]
        if not algos:
            QMessageBox.warning(self, "Algoritmos", "Selecione ao menos um algoritmo de hash.")
            return

        # =========================================================
        # DESVIO: SE FOR E01, PASSA O COMANDO PARA O EWFACQUIRE
        # =========================================================
        if caminho_imagem.lower().endswith('.e01'):

            # --- AVISO SOBRE VALIDAÇÃO DE CADEIA DE CUSTÓDIA NO E01 ---
            if texto_custodia:
                msg_box = QMessageBox(self)
                msg_box.setWindowTitle("Aviso Forense - E01 e Cadeia de Custódia")

                fonte = msg_box.font()
                fonte.setPointSize(11)
                msg_box.setFont(fonte)

                msg_box.setText(
                    "<b>A extração no formato .E01 não permite validação de cadeia de custódia simultânea.</b>")
                msg_box.setInformativeText(
                    "O formato E01 possui uma validação automática pós-extração, mas ela serve exclusivamente "
                    "para validar o próprio processo de aquisição (garantindo que o espelhamento ocorreu sem corromper os dados).\n\n"
                    "Essa validação não cruzará dados com os hashes da cadeia de custódia que você inseriu na tela principal.\n\n"
                    "Deseja prosseguir com a geração da imagem .E01 assim mesmo?"
                )
                msg_box.setIcon(QMessageBox.Icon.Information)

                btn_prosseguir = msg_box.addButton("Prosseguir", QMessageBox.ButtonRole.AcceptRole)
                btn_cancelar = msg_box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)

                is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
                if is_dark:
                    btn_prosseguir.setStyleSheet("""
                            QPushButton { padding: 6px 12px; font-weight: bold; background-color: #3c3f41; border: 1px solid #555555; border-radius: 4px; color: #ffffff; }
                            QPushButton:hover { background-color: #505355; border: 1px solid #777777; }
                            QPushButton:pressed { background-color: #2b2d2e; border: 1px solid #999999; }
                        """)
                    btn_cancelar.setStyleSheet("""
                            QPushButton { padding: 6px 12px; background-color: #2b2b2b; border: 1px solid #444444; border-radius: 4px; color: #ffffff; }
                            QPushButton:hover { background-color: #3b3b3b; border: 1px solid #666666; }
                            QPushButton:pressed { background-color: #1a1a1a; border: 1px solid #888888; }
                        """)
                else:
                    btn_prosseguir.setStyleSheet("""
                            QPushButton { padding: 6px 12px; font-weight: bold; background-color: #e0e0e0; border: 1px solid #cccccc; border-radius: 4px; color: #000000; }
                            QPushButton:hover { background-color: #d0d0d0; border: 1px solid #aaaaaa; }
                            QPushButton:pressed { background-color: #c0c0c0; border: 1px solid #888888; }
                        """)
                    btn_cancelar.setStyleSheet("""
                            QPushButton { padding: 6px 12px; background-color: #ffffff; border: 1px solid #cccccc; border-radius: 4px; color: #000000; }
                            QPushButton:hover { background-color: #eeeeee; border: 1px solid #bbbbbb; }
                            QPushButton:pressed { background-color: #dddddd; border: 1px solid #999999; }
                        """)

                msg_box.exec()

                if msg_box.clickedButton() == btn_cancelar:
                    return

                # Registra o aviso rapidamente no painel traseiro
                self.texto_saida.append(
                    "⚠️ AVISO: Validação de Custódia ignorada (Formato E01 não suporta validação simultânea).")
            # -----------------------------------------------

            self.travar_interface()

            if hasattr(self, 'container_progresso'):
                self.container_progresso.show()

            self.texto_saida.append("Processando aquisição de imagem forense (.E01)...\n")
            # -----------------------------------------------

            # --- ATIVA A ANIMAÇÃO DE "VAI E VEM" (MODO INDETERMINADO) ---
            self.barra_arquivo.setMinimum(0)
            self.barra_arquivo.setMaximum(0)
            self.barra_total.setMinimum(0)
            self.barra_total.setMaximum(0)
            # ------------------------------------------------------------

            self.lbl_progresso_arquivo.setText("Progresso do Arquivo Atual: Gerando imagem .E01 (Aguarde...)")
            self.lbl_progresso_total.setText("Executando aquisição forense via ewfacquire...")
            self._ativar_modo_admin_visual()
            self.cancelar_operacao = False

            def _confirmar_espaco_e01(tamanho_origem_bytes, espaco_livre):
                msg_espaco = QMessageBox()
                msg_espaco.setWindowTitle("Aviso Forense - Espaço Insuficiente")
                msg_espaco.setIcon(QMessageBox.Icon.Warning)

                fonte = msg_espaco.font()
                fonte.setPointSize(11)
                msg_espaco.setFont(fonte)

                msg_espaco.setText("<b>O local de destino não possui espaço livre suficiente!</b>")
                str_origem = formatar_bytes_dinamico(tamanho_origem_bytes)
                str_livre = formatar_bytes_dinamico(espaco_livre)

                msg_espaco.setInformativeText(
                    f"Tamanho bruto da unidade de origem: <b>{str_origem}</b><br>"
                    f"Espaço livre disponível no destino: <b>{str_livre}</b><br><br>"
                    "O E01 realiza compressão nativa (o que pode reduzir o tamanho final), "
                    "no entanto, se o disco de destino encher, a extração falhará no meio e a evidência será corrompida.<br><br>"
                    "O que deseja fazer?"
                )
                btn_continuar = msg_espaco.addButton("Continuar mesmo assim", QMessageBox.ButtonRole.DestructiveRole)
                btn_cancelar = msg_espaco.addButton("Cancelar extração", QMessageBox.ButtonRole.RejectRole)

                msg_espaco.exec()
                return msg_espaco.clickedButton() != btn_cancelar

            try:
                # O Python fica bloqueado aguardando o processo C++ terminar
                executar_aquisicao_e01_ewf(
                    device_path,
                    caminho_imagem,
                    metadados_e01,
                    on_tick=QApplication.processEvents,
                    confirmar_espaco_insuficiente=_confirmar_espaco_e01,
                )

                self.texto_saida.append("\n=== AQUISIÇÃO E01 FINALIZADA COM SUCESSO ===")
                self.texto_saida.append(f"Metodologia: {self._raw_metodo_escolhido}")
                self.texto_saida.append(f"Dispositivo: {device_path}")
                self.texto_saida.append(f"Imagem gerada: {caminho_imagem}")

                # ========================================================
                # NOVA SEÇÃO: CAPTURA DO HASH NATIVO DO EWFACQUIRE
                # ========================================================
                caminho_log_ewf = os.path.splitext(caminho_imagem)[0] + ".ewf.log"
                if os.path.exists(caminho_log_ewf):
                    # Guarda o SHA-256 da coleta para usar na verificação
                    sha256_coleta = None

                    try:
                        with open(caminho_log_ewf, "r", encoding="utf-8", errors="ignore") as f_log_ewf:
                            conteudo_ewf = f_log_ewf.read()

                            matches = re.finditer(r'(MD5|SHA1|SHA256)\s+hash calculated over data:\s+([a-fA-F0-9]+)',
                                                  conteudo_ewf, re.IGNORECASE)

                            teve_hash = False
                            for match in matches:
                                if not teve_hash:
                                    self.texto_saida.append("📄 Hashes Nativos (gerados pelo ewfacquire):")
                                    teve_hash = True

                                algo_nativo = match.group(1).upper()
                                hash_nativo = match.group(2).upper()
                                self.texto_saida.append(f"   {algo_nativo} do Payload: {hash_nativo}")

                                # SE FOR SHA-256, GUARDA NA MEMÓRIA!
                                if algo_nativo == "SHA256":
                                    sha256_coleta = hash_nativo

                            # if teve_hash:
                            #     self.texto_saida.append(
                            #         "   (Nota: Estes valores representam os dados brutos da mídia e podem ser conferidos ao carregar o arquivo .E01 em softwares forenses, como o FTK Imager)\n")
                    except Exception as e:
                        self.texto_saida.append(f"⚠️ Aviso: Não foi possível ler o log do ewfacquire: {e}")

                self.texto_saida.append("\n")
                # ========================================================

                # ========================================================
                # ETAPA: HASHING PÓS-AQUISIÇÃO DO E01 E GERAÇÃO DE LOG
                # ========================================================
                # Removemos o print fixo na tela e usamos apenas a barra de status como "pulmão"
                self.lbl_progresso_total.setText("Verificando integridade pós-aquisição. Aguarde...")
                QApplication.processEvents()

                import glob
                import datetime
                base_name = os.path.splitext(caminho_imagem)[0]

                # Coleta apenas os pedaços da imagem (.e01, .e02...)
                arquivos_imagem = sorted([f for f in glob.glob(f"{base_name}.*") if
                                          f.lower().endswith(('.e01')) or re.match(r'\.e\d{2}$',
                                                                                            os.path.splitext(f)[
                                                                                                1].lower())])
                arquivo_log = f"{base_name}.ewf.log"

                linhas_log_auditoria = []

                if not arquivos_imagem:
                    self.texto_saida.append(
                        "⚠️ Aviso: O arquivo de imagem não foi localizado no disco após a extração.")
                    linhas_log_auditoria.append("FALHA: Arquivos de imagem não localizados após a extração ewfacquire.")
                else:
                    arq_principal = arquivos_imagem[0]
                    nome_arq_principal = os.path.basename(arq_principal)

                    # 1. VALIDAÇÃO CRIPTOGRÁFICA (EWFVERIFY)
                    if sha256_coleta and arq_principal.lower().endswith(('.e01')):

                        # Verifica se o usuário desmarcou a validação
                        if metadados_e01 and not metadados_e01.get("fazer_validacao", True):
                            msg_pulo = f"\n📄 Validação Criptográfica Automática ({nome_arq_principal}): IGNORADA (Desmarcada pelo usuário)."
                            self.texto_saida.append(msg_pulo)
                            linhas_log_auditoria.append(msg_pulo.strip())

                        else:
                            msg_hash_logico = f"\n📄 Validação Criptográfica Automática Pós-extração ({nome_arq_principal}):"
                            self.texto_saida.append(msg_hash_logico)
                            linhas_log_auditoria.append(msg_hash_logico.strip())

                            # noinspection PyUnresolvedReferences
                            self.texto_saida._original_append(
                                "   🔄 Terminal de verificação aberto. Acompanhe o progresso na nova janela...")
                            QApplication.processEvents()

                            sucesso, msg_verificacao = verificar_integridade_automatica(
                                arq_principal,
                                sha256_coleta,
                                on_tick=QApplication.processEvents,
                            )

                            # Apaga o "Aguarde..." da tela
                            cursor = self.texto_saida.textCursor()
                            cursor.movePosition(QTextCursor.MoveOperation.End)
                            cursor.select(QTextCursor.SelectionType.BlockUnderCursor)
                            cursor.removeSelectedText()

                            self.texto_saida.append(msg_verificacao)
                            linhas_log_auditoria.append(msg_verificacao)

                    # 2. HASH DOS ARQUIVOS FÍSICOS DA IMAGEM (.E01, .E02...)
                    for arq_img in arquivos_imagem:
                        nome_arq = os.path.basename(arq_img)
                        msg_hash_fisico = f"\n📄 Hashes do Arquivo Físico ({nome_arq}):"
                        self.texto_saida.append(msg_hash_fisico)
                        linhas_log_auditoria.append(msg_hash_fisico.strip())

                        res_hash = self.obter_metadados_e_hashes(arq_img, algos, extrair_metadados=False)
                        if res_hash.get('sucesso'):
                            for algo in algos:
                                if algo in res_hash['hashes']:
                                    linha_h = f"   {algo}: {res_hash['hashes'][algo]}"
                                    self.texto_saida.append(linha_h)
                                    linhas_log_auditoria.append(linha_h)
                        else:
                            erro_msg = f"   ❌ Erro ao calcular hash físico: {res_hash.get('erro')}"
                            self.texto_saida.append(erro_msg)
                            linhas_log_auditoria.append(erro_msg)

                    # 3. HASH DO ARQUIVO DE LOG DE AUDITORIA (.ewf.log) NO FINAL
                    if os.path.exists(arquivo_log):
                        nome_log = os.path.basename(arquivo_log)
                        msg_hash_log = f"\n📄 Hashes do Arquivo Físico ({nome_log}):"
                        self.texto_saida.append(msg_hash_log)
                        linhas_log_auditoria.append(msg_hash_log.strip())

                        res_hash_log = self.obter_metadados_e_hashes(arquivo_log, algos, extrair_metadados=False)
                        if res_hash_log.get('sucesso'):
                            for algo in algos:
                                if algo in res_hash_log['hashes']:
                                    linha_h = f"   {algo}: {res_hash_log['hashes'][algo]}"
                                    self.texto_saida.append(linha_h)
                                    linhas_log_auditoria.append(linha_h)
                        else:
                            erro_msg = f"   ❌ Erro ao calcular hash físico do log: {res_hash_log.get('erro')}"
                            self.texto_saida.append(erro_msg)
                            linhas_log_auditoria.append(erro_msg)

                self.texto_saida.append("")

                # --- GRAVAÇÃO DO ARQUIVO DE AUDITORIA FÍSICO (.TXT) ---
                if hasattr(self, '_caminho_audit_log') and self._caminho_audit_log:
                    try:
                        with open(self._caminho_audit_log, "w", encoding="utf-8") as f_log:
                            f_log.write("=" * 55 + "\n")
                            f_log.write(f"LOG DE AUDITORIA FORENSE - {NOME_APP} - versão {VERSAO_APP}\n")
                            f_log.write("=" * 55 + "\n\n")

                            f_log.write(
                                f"Data/Hora Conclusão: {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n")
                            if hasattr(self, '_raw_metodo_escolhido'):
                                f_log.write(f"Metodologia: {self._raw_metodo_escolhido}\n")
                            f_log.write(f"Alvo da Extração: {device_path}\n")
                            f_log.write(f"Imagem gerada: {caminho_imagem}\n\n")

                            f_log.write("HASHES DA IMAGEM E01 (PÓS-AQUISIÇÃO):\n")
                            for linha in linhas_log_auditoria:
                                f_log.write(f"{linha}\n")

                            f_log.write("\n" + "=" * 55 + "\n")
                    except Exception as e:
                        self.texto_saida.append(f"\nERRO: Falha ao gerar arquivo de auditoria físico: {e}")
                # ========================================================

            except Exception as e:
                self.texto_saida.append(f"\n ❌ ERRO NA AQUISIÇÃO E01:\n{str(e)}\n")
                self._desativar_modo_admin_visual()
                self.destravar_interface()
                self._restaurar_hashes_anteriores()

                # Restaura as barras parando a animação e zera os valores
                self.barra_arquivo.setMinimum(0)
                self.barra_arquivo.setMaximum(100)
                self.barra_total.setMinimum(0)
                self.barra_total.setMaximum(100)
                self.barra_arquivo.setValue(0)
                self.barra_total.setValue(0)

                self.lbl_progresso_arquivo.setText("Progresso do Arquivo Atual: Cancelado / Erro")
                self.lbl_progresso_total.setText("Progresso RAW - Cancelado / Erro")

                self._salvar_relatorio_automatico()
                return

            # SE DEU TUDO CERTO, RODA A FINALIZAÇÃO NORMAL DE SUCESSO AQUI:
            self._desativar_modo_admin_visual()
            self.destravar_interface()
            self._restaurar_hashes_anteriores()

            # --- RESTAURA AS BARRAS PARA O MODO PORCENTAGEM PADRÃO ---
            self.barra_arquivo.setMinimum(0)
            self.barra_arquivo.setMaximum(100)
            self.barra_total.setMinimum(0)
            self.barra_total.setMaximum(100)
            # ---------------------------------------------------------

            self.barra_arquivo.setValue(100)
            self.barra_total.setValue(100)
            self.lbl_progresso_arquivo.setText("Progresso do Arquivo Atual: Concluído!")
            self.lbl_progresso_total.setText("Progresso RAW - Concluído!")

            self._salvar_relatorio_automatico()
            return

        # =========================================================
        # FLUXO ORIGINAL: SE FOR .DD / RAW
        # =========================================================
        out_json, progress_json, cancel_flag = self._temp_paths_raw()
        self._raw_out_json = out_json
        self._raw_progress_json = progress_json
        self._raw_cancel_flag = cancel_flag
        self._raw_device = device_path
        self._raw_caminho_imagem = caminho_imagem

        self.travar_interface()

        if hasattr(self, 'container_progresso'):
            self.container_progresso.show()

        self.barra_total.setMaximum(100)
        self.barra_total.setValue(0)
        self.lbl_progresso_total.setText("Progresso RAW - Iniciando...")
        self._ativar_modo_admin_visual()

        self.cancelar_operacao = False
        self.btn_cancelar.setText("CANCELAR PROCESSAMENTO")
        self.btn_cancelar.setEnabled(True)

        rc = run_raw_helper_elevated(
            device_path=device_path,
            algos=algos,
            chunk_size=1024 * 1024,
            out_json_path=out_json,
            progress_json_path=progress_json,
            cancel_flag_path=cancel_flag,
            image_out_path=caminho_imagem
        )

        if rc <= 32:
            self._desativar_modo_admin_visual()
            self.destravar_interface()
            if rc == 5:
                QMessageBox.critical(self, "Acesso Negado", "Falta de privilégios de administrador (Código 5).")
            elif rc == 1223 or rc == 0:
                QMessageBox.warning(self, "Cancelado", "A operação foi cancelada no prompt do UAC.")
            else:
                QMessageBox.warning(self, "Erro",
                                    f"Falha ao iniciar o helper RAW como administrador. Código retornado: {rc}")
            return

        self._raw_tempo_inicio = time.time()
        self._raw_timer = QTimer(self)
        self._raw_timer.timeout.connect(self._poll_raw_hash_status)
        self._raw_timer.start(INTERVALO_ATUALIZACAO_BARRA_PREVISAO_PROGRESSO_TOTAL * 1000)


    def _poll_raw_hash_status(self):
        QApplication.processEvents() # Permite que o programa registre o clique no botão "Cancelar"
        # 1) Progresso
        try:
            if hasattr(self, "_raw_progress_json") and os.path.exists(self._raw_progress_json):
                with open(self._raw_progress_json, "r", encoding="utf-8") as f:
                    p = json.load(f)
                pct = int(p.get("percent", 0))
                self.barra_arquivo.setValue(max(0, min(100, pct)))
                self.barra_total.setValue(max(0, min(100, pct)))

                bytes_read = p.get("bytes_read", 0)
                bytes_total = p.get("bytes_total", 0)

                fmt_lidos = formatar_bytes_dinamico(bytes_read)
                fmt_total = formatar_bytes_dinamico(bytes_total)
                self.lbl_progresso_arquivo.setText(f"RAW {pct}% ({fmt_lidos} / {fmt_total}) - {self._raw_device}")

                if hasattr(self, "_raw_tempo_inicio"):
                    import time  # Certifique-se de que time está importado no topo do arquivo
                    decorrido = time.time() - self._raw_tempo_inicio

                    # Formata o tempo decorrido
                    horas_d, rem_d = divmod(decorrido, 3600)
                    mins_d, segs_d = divmod(rem_d, 60)
                    str_decorrido = f"{int(horas_d):02d}:{int(mins_d):02d}:{int(segs_d):02d}"

                    # Calcula o tempo restante
                    if bytes_read > 0 and decorrido > 0:
                        bytes_por_segundo = bytes_read / decorrido
                        bytes_restantes = bytes_total - bytes_read

                        restante = bytes_restantes / bytes_por_segundo if bytes_por_segundo > 0 else 0

                        horas_r, rem_r = divmod(restante, 3600)
                        mins_r, segs_r = divmod(rem_r, 60)
                        str_restante = f"{int(horas_r):02d}:{int(mins_r):02d}:{int(segs_r):02d}"
                    else:
                        str_restante = "Calculando..."

                    self.lbl_progresso_total.setText(
                        f"Progresso RAW ({fmt_lidos} / {fmt_total}) - Decorrido: {str_decorrido} | Restante: {str_restante}"
                    )
        except Exception:
            pass

        # 2) Final
        if os.path.exists(self._raw_out_json):
            try:
                with open(self._raw_out_json, "r", encoding="utf-8") as f:
                    payload = json.load(f)
            except Exception as e:
                payload = {"ok": False, "error": f"Falha ao ler JSON final: {e}"}

            self._raw_timer.stop()

            self.btn_cancelar.setEnabled(False)
            self.btn_cancelar.setText("CANCELAR PROCESSAMENTO")

            self.texto_saida.append("=== HASH RAW (BIT-A-BIT) ===")
            if hasattr(self, '_raw_metodo_escolhido'):
                self.texto_saida.append(f"Metodologia: {self._raw_metodo_escolhido}")
            self.texto_saida.append(f"Dispositivo: {self._raw_device}")

            if hasattr(self, '_raw_caminho_imagem') and self._raw_caminho_imagem:
                self.texto_saida.append(f"Imagem gerada: {self._raw_caminho_imagem}")

            if payload.get("ok"):
                res = payload.get("result", {})
                b_lidos = res.get('bytes_read', 0)
                b_total = res.get('bytes_total', 0)

                # Traduz os bytes usando a nova função
                fmt_lidos = formatar_bytes_dinamico(b_lidos)
                fmt_total = formatar_bytes_dinamico(b_total)

                # Exibe o valor bruto e o formatado ao lado
                str_bytes = f"Bytes lidos: {b_lidos} / {b_total} ({fmt_lidos} / {fmt_total})"
                self.texto_saida.append(str_bytes)

                hashes = res.get("hashes", {})
                texto_hashes = []
                for k, v in hashes.items():
                    texto_hashes.append(f"{k}: {v}")
                    self.texto_saida.append(f"{k}: {v}")

                # --- EXIBIÇÃO DE ERROS DE I/O E ZERO-PADDING ---
                erros_io = res.get("erros_io", [])
                bytes_zerados = res.get("bytes_zerados", 0)
                if erros_io:
                    fmt_zerados = formatar_bytes_dinamico(bytes_zerados)
                    texto_bad_blocks = (
                        f"\n⚠️ ALERTA DE DANO FÍSICO E ZERO-PADDING:\n"
                        f"Foram detectadas {len(erros_io)} falhas de leitura de I/O na unidade de origem.\n"
                        f"Um total de {fmt_zerados} inacessíveis foi substituído por zeros (0x00).\n"
                        f"Esta técnica (Zero-padding) preserva o alinhamento da geometria física da imagem "
                        f"(essencial para a posterior análise estrutural e Data Carving) e permite a conclusão do cálculo de Hash.\n"
                        f"Este procedimento segue os padrões periciais e os hashes gerados refletem a unidade em seu estado atual."
                    )
                    self.texto_saida.append(texto_bad_blocks)
                    texto_hashes.append(texto_bad_blocks)  # Para ser incluído automaticamente no TXT de auditoria

                # --- INTEGRAÇÃO: VALIDAÇÃO DA CADEIA DE CUSTÓDIA PARA RAW ---
                texto_custodia = self.texto_referencia.toPlainText().strip()
                if texto_custodia:
                    validador_raw = ValidadorCustodia(texto_custodia)
                    status, msg_custodia = validador_raw.validar_hash_simples(hashes)

                    self.texto_saida.append("")
                    texto_hashes.append("")

                    # ========================================================
                    # INSERE A LISTA ORIGINAL (Igual ao fluxo de arquivos)
                    # ========================================================
                    nome_ref = getattr(self.texto_referencia, 'nome_arquivo_origem', None)
                    hash_ref = getattr(self.texto_referencia, 'hash_arquivo_origem', None)

                    if nome_ref and hash_ref:
                        cabecalho_ref = f"=== RELAÇÃO ORIGINAL DE HASHES (Extraída de: {nome_ref} - SHA-256: {hash_ref}) ==="
                    elif nome_ref:
                        cabecalho_ref = f"=== RELAÇÃO ORIGINAL DE HASHES (Extraída de: {nome_ref}) ==="
                    else:
                        cabecalho_ref = "=== RELAÇÃO ORIGINAL DE HASHES (CADEIA DE CUSTÓDIA) ==="

                    self.texto_saida.append(cabecalho_ref)
                    texto_hashes.append(cabecalho_ref)

                    lista_referencia = validador_raw.obter_lista_limpa()
                    for item in lista_referencia:
                        self.texto_saida.append(item)
                        texto_hashes.append(item)

                    self.texto_saida.append("-" * 60)
                    texto_hashes.append("-" * 60)
                    # ========================================================

                    self.texto_saida.append("=== RESULTADO DA VALIDAÇÃO ===")
                    self.texto_saida.append(msg_custodia)
                    self.texto_saida.append("")

                    # Adiciona a validação à lista de textos que vão para o Log físico (txt)
                    texto_hashes.append("=== RESULTADO DA VALIDAÇÃO ===")
                    texto_hashes.append(msg_custodia)
                # ------------------------------------------------------------

                # Escreve o arquivo de auditoria físico (.txt)
                if hasattr(self, '_caminho_audit_log') and self._caminho_audit_log:
                    try:
                        with open(self._caminho_audit_log, "w", encoding="utf-8") as f_log:
                            f_log.write("=" * 55 + "\n")
                            f_log.write(f"LOG DE AUDITORIA FORENSE - {NOME_APP} - versão {VERSAO_APP}\n")
                            f_log.write("=" * 55 + "\n\n")
                            f_log.write(
                                f"Data/Hora Conclusão: {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n")

                            if hasattr(self, '_raw_metodo_escolhido'):
                                f_log.write(f"Metodologia: {self._raw_metodo_escolhido}\n")

                            f_log.write(f"Alvo da Extração: {self._raw_device}\n")

                            if hasattr(self, '_raw_caminho_imagem') and self._raw_caminho_imagem:
                                f_log.write(f"Imagem gerada: {self._raw_caminho_imagem}\n")

                            f_log.write(f"{str_bytes}\n\n")
                            f_log.write("CADEIA DE CUSTÓDIA - HASHE(S) DA IMAGEM:\n")
                            for linha in texto_hashes:
                                f_log.write(f" -> {linha}\n")
                            f_log.write("\n" + "=" * 55 + "\n")
                    except Exception as e:
                        self.texto_saida.append(f"\nERRO: Falha ao gerar arquivo de auditoria físico: {e}")
            else:
                self.texto_saida.append(f"ERRO: {payload.get('error')}")

            self.texto_saida.append("")
            self._desativar_modo_admin_visual()
            self.destravar_interface()
            self._restaurar_hashes_anteriores()
            self.barra_arquivo.setValue(100)
            self.barra_total.setValue(100)
            self.lbl_progresso_arquivo.setText("Progresso do Arquivo Atual: Concluído!")
            self.lbl_progresso_total.setText("Progresso RAW - Concluído!")

            self._salvar_relatorio_automatico()

            # --- LIMPEZA DO DIRETÓRIO TEMPORÁRIO ---
            try:
                diretorio_temp = os.path.dirname(self._raw_out_json)
                if os.path.exists(diretorio_temp):
                    shutil.rmtree(diretorio_temp, ignore_errors=True)
                    if DEBUG_MESSAGES:
                        print(f"[DEBUG] Diretório temporário apagado: {diretorio_temp}")
            except Exception as e:
                if DEBUG_MESSAGES:
                    print(f"[DEBUG] Falha ao tentar apagar diretório temporário: {e}")
            # ---------------------------------------------

    def acao_cancelar(self):
        self.cancelar_operacao = True
        self.btn_cancelar.setText("CANCELANDO PROCESSAMENTO...")
        self.btn_cancelar.setEnabled(False)

        # Força o cancelamento imediato dentro da Thread
        if hasattr(self, 'worker') and self.worker.isRunning():
            self.worker.solicitar_cancelamento()

        QApplication.processEvents()

        # Verifica se está em um processo de RAW Hash
        caminho_flag = getattr(self, "_raw_cancel_flag", None)
        if caminho_flag:
            if DEBUG_MESSAGES:
                print(f"[DEBUG] Tentando cancelar o RAW Hash. Caminho da flag: {caminho_flag}")

            try:
                # 1. Garante que o diretório exista
                os.makedirs(os.path.dirname(caminho_flag), exist_ok=True)

                # 2. Cria o arquivo forçando o modo de escrita 'w'
                with open(caminho_flag, "w", encoding="utf-8") as f:
                    f.write("CANCELAR")
                    f.flush()
                    os.fsync(f.fileno())  # Força sincronização de disco

                if DEBUG_MESSAGES:
                    print(f"[DEBUG] Arquivo flag criado fisicamente em: {caminho_flag}")
            except Exception as e:
                print(f"[ERRO CRÍTICO] Falha ao escrever flag de cancelamento: {e}")
                import traceback
                traceback.print_exc()
        else:
            if DEBUG_MESSAGES:
                print("[DEBUG] Nenhuma operação RAW em andamento para cancelar.")

    def salvar_estado_atual(self, *args):
        # 1. Carrega o estado atual do arquivo para não perder as chaves soltas gravadas
        config_atual = carregar_config()

        # 2. Atualiza as configurações da interface gráfica
        config = {
            'visual_index': self.stacked_widget.currentIndex() if hasattr(self, 'stacked_widget') else 1,
            'chk_modo_escuro': self.chk_modo_escuro.isChecked() if hasattr(self, 'chk_modo_escuro') else False,
            'chk_metadados': self.chk_metadados.isChecked() if hasattr(self, 'chk_metadados') else True,
            'chk_metadados_raw': self.chk_metadados_raw.isChecked() if hasattr(self, 'chk_metadados_raw') else False,
            'chk_subdiretorios': self.chk_subdiretorios.isChecked() if hasattr(self, 'chk_subdiretorios') else True,
            'chk_nfe': self.chk_nfe.isChecked() if hasattr(self, 'chk_nfe') else False,
            'hashes': {algo: chk.isChecked() for algo, chk in self.chk_hashes.items()} if hasattr(self,
                                                                                                  'chk_hashes') else {}
        }

        # 3. Preserva a chave de ocultação da nota do desenvolvedor, se ela existir
        if "nota_oculta_hash" in config_atual:
            config["nota_oculta_hash"] = config_atual["nota_oculta_hash"]

        if "versao_novidades_oculta" in config_atual:
            config["versao_novidades_oculta"] = config_atual["versao_novidades_oculta"]

        salvar_config(config)

    def closeEvent(self, event):
        """Intercepta o fechamento, alerta sobre o Write-Blocker, salva as configurações e limpa rastros."""

        # ==========================================================
        # 1. VERIFICAÇÃO DO WRITE-BLOCKER ANTES DE FECHAR
        # ==========================================================
        if hasattr(self, '_verificar_status_wb') and self._verificar_status_wb():
            msg = QMessageBox(self)
            msg.setWindowTitle("Aviso Forense - Bloqueio de USB Ativo")
            msg.setIcon(QMessageBox.Icon.Warning)

            # --- Ajusta a cor do vermelho dinamicamente baseando-se no tema ---
            is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
            cor_alerta = "#ff5555" if is_dark else "#cc0000"

            # Injeta a cor correta na tag HTML
            msg.setText(f"<h3 style='margin: 0; color: {cor_alerta};'>O Bloqueio de Escrita USB ainda está ATIVO!</h3>")

            msg.setInformativeText(
                "<div style='font-size: 11pt;'>"
                "<p>Se você fechar o programa agora, o computador <b>continuará bloqueando</b> a gravação em pendrives e HDs externos.</p>"
                "<p>O que você deseja fazer?</p>"
                "</div>"
            )

            # Cria botões com as opções
            btn_desbloquear = msg.addButton("Desbloquear Escrita em USB\ne fechar o programa",
                                            QMessageBox.ButtonRole.ActionRole)
            btn_manter = msg.addButton("Manter Bloqueio de Escrita em USB\ne fechar o programa",
                                       QMessageBox.ButtonRole.ActionRole)
            btn_cancelar = msg.addButton("Cancelar fechamento\ndo programa",
                                         QMessageBox.ButtonRole.RejectRole)

            msg.exec()

            # --- AVALIA A ESCOLHA DO USUÁRIO ---
            if msg.clickedButton() == btn_cancelar:
                # O usuário desistiu de fechar. Ignoramos o evento e abortamos o processo de fechamento.
                event.ignore()
                return

            elif msg.clickedButton() == btn_desbloquear:
                # O usuário quer desbloquear antes de fechar. Disparamos a rotina via UAC.
                sucesso = self._desbloquear_ao_fechar()
                if not sucesso:
                    # Falhou no UAC, não deixa o programa fechar para não perder o controle do bloqueio
                    event.ignore()
                    return

            # Se ele clicou em "Manter Bloqueado e Fechar", o fluxo simplesmente continua para a etapa 2.

        # ==========================================================
        # 2. ROTINA ORIGINAL DE FECHAMENTO (SÓ RODA SE ELE DECIDIR FECHAR)
        # ==========================================================

        # Usa a função centralizada de salvamento de configurações
        if hasattr(self, 'salvar_estado_atual'):
            self.salvar_estado_atual()

        # --- LIMPEZA DE RASTROS AO FECHAR ---
        if hasattr(self, 'limpar_arquivos_temporarios'):
            self.limpar_arquivos_temporarios()

        # ==============================================================
        # ENCERRAMENTO DE JANELAS SECUNDÁRIAS (GPS)
        # ==============================================================
        if hasattr(self, 'janela_gps') and self.janela_gps is not None:
            # Força o fechamento da janela de GPS se ela estiver instanciada
            self.janela_gps.close()
            # Libera a referência de memória para evitar processo zumbi
            self.janela_gps = None

        event.accept()

    def _desbloquear_ao_fechar(self):
        """Executa a rotina de desbloqueio com UAC focada no encerramento do programa."""
        try:
            # Chama o UAC do Windows para a alteração
            definir_write_blocker_registro(0)

            # Verifica se deu certo
            status_atualizado = self._verificar_status_wb()

            if status_atualizado == False:  # False = 0 (Desbloqueado com sucesso)
                return True
            else:
                msg_erro = QMessageBox(self)
                msg_erro.setWindowTitle("Falha no Desbloqueio")
                msg_erro.setIcon(QMessageBox.Icon.Warning)
                msg_erro.setText("<h3 style='margin: 0; color: #cc6600;'>O registro NÃO foi alterado.</h3>")
                msg_erro.setInformativeText(
                    "<div style='font-size: 11pt;'>"
                    "<p>A autorização do Windows (UAC) foi cancelada, as credenciais estão incorretas ou há um <b>bloqueio silencioso de TI (GPO)</b> para usuários padrão.</p>"
                    "<p><b>O programa não será fechado</b> para que você possa tentar novamente.</p>"
                    "</div>"
                )
                msg_erro.exec()
                return False

        except Exception as e:
            QMessageBox.critical(self, "Erro Forense", f"Falha ao tentar desbloquear durante o fechamento: {e}")
            return False

    def limpar_arquivos_temporarios(self):
        """
        Varre a pasta Temp do Windows, cria flags de cancelamento e remove diretórios órfãos.
        Remove apenas temporários RAW antigos (>24h). NÃO cancela operações ativas.
        """
        _limpar_arquivos_temporarios()

    def eventFilter(self, obj, event):
        eh_alvo = False

        # 1. Verifica de forma segura o componente que disparou o evento
        if hasattr(self, 'lbl_alerta_versao') and obj == self.lbl_alerta_versao:
            eh_alvo = True
        elif hasattr(self, 'chk_metadados') and obj == self.chk_metadados:
            eh_alvo = True
        elif hasattr(self, 'chk_metadados_raw') and obj == self.chk_metadados_raw:
            eh_alvo = True
        elif hasattr(self, 'chk_hashes') and obj in self.chk_hashes.values():
            eh_alvo = True
        elif hasattr(self, 'btn_manual_online') and obj == self.btn_manual_online:
            eh_alvo = True
        elif hasattr(self, 'btn_sobre') and obj == self.btn_sobre:
            eh_alvo = True
        elif hasattr(self, 'btn_unidade_raw') and obj == self.btn_unidade_raw:
            eh_alvo = True

        if eh_alvo:
            # 2. Quando o mouse ENTRA (Ação imediata)
            if event.type() == QEvent.Type.Enter:
                from PySide6.QtGui import QCursor

                pos_mouse = QCursor.pos()

                # A) Se for o Tooltip de Nova Versão, exibe o HTML customizado e empurra MUITO pra esquerda
                if hasattr(self, 'lbl_alerta_versao') and obj == self.lbl_alerta_versao and hasattr(
                        self.lbl_alerta_versao, 'custom_tooltip_text'):
                    pos_mouse.setX(pos_mouse.x() - 500)
                    pos_mouse.setY(pos_mouse.y() + 15)
                    QToolTip.showText(pos_mouse, self.lbl_alerta_versao.custom_tooltip_text, obj)
                    return True

                # B) Se for o tooltip GIGANTE de Metadados (Básico ou RAW), empurra um pouco pra esquerda
                elif (hasattr(self, 'chk_metadados') and obj == self.chk_metadados) or \
                        (hasattr(self, 'chk_metadados_raw') and obj == self.chk_metadados_raw):
                    pos_mouse.setX(pos_mouse.x() - 320)
                    pos_mouse.setY(pos_mouse.y() + 15)
                    QToolTip.showText(pos_mouse, obj.toolTip(), obj)
                    return True

                # C) Se for os de Hashes (menores), deixa perto do mouse e para a direita
                else:
                    pos_mouse.setX(pos_mouse.x() + 15)
                    pos_mouse.setY(pos_mouse.y() + 15)
                    QToolTip.showText(pos_mouse, obj.toolTip(), obj)
                    return True

            # 3. Quando o mouse SAI
            elif event.type() == QEvent.Type.Leave:
                QToolTip.hideText()
                return True

            # 4. Ignora o delay padrão do Windows
            elif event.type() == QEvent.Type.ToolTip:
                return True

        # Para todos os outros botões e eventos de tela, segue o comportamento normal
        return super().eventFilter(obj, event)

    def mostrar_sobre(self):
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
        exibir_dialogo_sobre(
            self,
            is_dark=is_dark,
            hash_codigo_fonte=HASH_DO_CODIGO_FONTE,
            sinal_atualizacao_manual=self.sinal_atualizacao_manual,
            on_verificar_atualizacoes=lambda: self.checar_atualizacoes(manual=True),
            on_exportar_codigo=self.exportar_codigo_fonte,
        )

    def abrir_manual_online(self):
        import webbrowser
        webbrowser.open("https://eduardo-rsilva.github.io/extrator_hashes_metadados/MANUAL.html")

    def mostrar_formatos(self):
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
        exibir_dialogo_formatos(self, is_dark=is_dark)

    def travar_interface(self):
        self.processando = True

        # --- LIMPEZA DE DADOS DO GPS PARA NOVA EXTRAÇÃO ---
        self.coordenadas_gps_encontradas = []
        self.notas_fiscais_extraidas = []
        if hasattr(self, 'janela_gps') and self.janela_gps is not None:
            self.janela_gps.close()
            self.janela_gps.deleteLater()
            self.janela_gps = None

        if hasattr(self, 'btn_reabrir_gps'):
            self.btn_reabrir_gps.setVisible(False)

        if hasattr(self, 'btn_exportar_nfe'):
            self.btn_exportar_nfe.setVisible(False)

        # --- BLOQUEIO DA INTERFACE CLÁSSICA ---
        self.grupo_wb.setEnabled(False)
        self.grupo_topo.setEnabled(False)
        self.grupo_controles.setEnabled(False)
        self.grupo_analise.setEnabled(False)

        # --- BLOQUEIO DA INTERFACE MODERNA ---
        if hasattr(self, 'barra_menus'):
            self.barra_menus.setEnabled(False)
        if hasattr(self, 'btn_menu_protecao'):
            self.btn_menu_protecao.setEnabled(False)

        # --- BLOQUEIO DE ITENS COMUNS (RODAPÉ E CUSTÓDIA) ---
        self.btn_limpar.setEnabled(False)
        self.btn_copiar.setEnabled(False)
        self.btn_salvar.setEnabled(False)

        self.setAcceptDrops(False)
        self.texto_referencia.setEnabled(False)
        self.btn_limpar_custodia.setEnabled(False)

    def destravar_interface(self):
        self.processando = False

        # --- DESBLOQUEIO DA INTERFACE CLÁSSICA ---
        self.grupo_wb.setEnabled(True)
        self.grupo_topo.setEnabled(True)
        self.grupo_controles.setEnabled(True)
        self.grupo_analise.setEnabled(True)

        # --- DESBLOQUEIO DA INTERFACE MODERNA ---
        if hasattr(self, 'barra_menus'):
            self.barra_menus.setEnabled(True)
        if hasattr(self, 'btn_menu_protecao'):
            self.btn_menu_protecao.setEnabled(True)

        # --- DESBLOQUEIO DE ITENS COMUNS (RODAPÉ E CUSTÓDIA) ---
        self.btn_limpar.setEnabled(True)
        self.btn_copiar.setEnabled(True)
        self.btn_salvar.setEnabled(True)

        self.setAcceptDrops(True)
        self.texto_referencia.setEnabled(True)
        self.btn_limpar_custodia.setEnabled(True)

    def obter_metadados_e_hashes(self, caminho_arquivo, algos_selecionados, extrair_metadados=False):
        caminho_seguro = obter_caminho_curto_dos(caminho_arquivo)

        try:
            # --- PROTEÇÃO FORENSE: BLOQUEIO DE ARQUIVOS EM NUVEM E ACESSO ---
            # Usa o lstat seguro no lugar do stat antigo
            stat_info = os.lstat(caminho_seguro)

            if os.name == 'nt':
                try:
                    # 1. BLOQUEIO PADRÃO MICROSOFT (OneDrive, Dropbox, iCloud)
                    if hasattr(stat_info, 'st_file_attributes'):
                        atributos = stat_info.st_file_attributes

                        if (atributos & 0x400000) or (atributos & 0x1000) or (atributos & 0x100000) or (
                                atributos & 0x40000):
                            # Checa se já perguntamos ao usuário nesta sessão
                            if getattr(self, 'ignorar_nuvem_nativa', None) is False:
                                return {
                                    'sucesso': False,
                                    'erro': 'ARQUIVO EM NUVEM DETECTADO: Atributos de "Apenas Online". Proteção mantida pelo perito.'
                                }
                            elif getattr(self, 'ignorar_nuvem_nativa', None) is None:
                                # Pausa a interface para dar o alerta forense
                                msg_box = QMessageBox(self)
                                msg_box.setWindowTitle("Aviso Forense - Atributos de Nuvem")

                                # Padronização de Fonte tamanho 11
                                fonte = msg_box.font()
                                fonte.setPointSize(11)
                                msg_box.setFont(fonte)

                                msg_box.setText(
                                    "<b>Foi detectado um arquivo com atributos de 'Nuvem / Apenas Online'.</b>")
                                msg_box.setInformativeText(
                                    "O Windows informou que este arquivo pertence a um serviço de nuvem (OneDrive, Dropbox, etc.).\n\n"
                                    "Se ele foi copiado de uma nuvem para o disco local, o Windows pode ter mantido essa marcação "
                                    "erroneamente nos atributos (herança NTFS). Mas se ele não estiver offline, a leitura forçará o download.\n\n"
                                    "Você garante que o arquivo é local e deseja ignorar essa proteção para forçar a extração deste e de TODOS os demais arquivos na mesma situação neste lote?"
                                )
                                msg_box.setIcon(QMessageBox.Icon.Warning)

                                btn_sim = msg_box.addButton("Sim, forçar para todos do lote",
                                                            QMessageBox.ButtonRole.AcceptRole)
                                btn_nao = msg_box.addButton("Não, manter bloqueio para todos",
                                                            QMessageBox.ButtonRole.RejectRole)

                                msg_box.exec()

                                if msg_box.clickedButton() == btn_sim:
                                    self.ignorar_nuvem_nativa = True
                                else:
                                    self.ignorar_nuvem_nativa = False
                                    return {
                                        'sucesso': False,
                                        'erro': 'ARQUIVO EM NUVEM DETECTADO: Atributos de "Apenas Online". Proteção mantida pelo perito.'
                                    }
                            # Se self.ignorar_nuvem_nativa for True, ele passa reto aqui e extrai o arquivo
                except OSError as e:
                    return {'sucesso': False, 'erro': f'ACESSO NEGADO PELO S.O.: {e}'}

                # 2. BLOQUEIO DE DISCO VIRTUAL VFS (Google Drive em modo Streaming)
                try:
                    drive = os.path.splitdrive(caminho_arquivo)[0] + "\\"
                    if len(drive) >= 3:
                        info_vol = obter_info_volume(drive)
                        if info_vol:
                            rotulo = info_vol.get('rotulo', '').lower()
                            fs = info_vol.get('sistema_arquivos', '').upper()

                            if 'google drive' in rotulo or 'cbfs' in fs:
                                # Checa se já perguntamos pro usuário nesta sessão
                                if getattr(self, 'ignorar_google_drive', None) is False:
                                    return {
                                        'sucesso': False,
                                        'erro': f'DISCO VIRTUAL EM NUVEM DETECTADO ({rotulo.upper()}): Proteção mantida pelo perito. Leitura bloqueada preventivamente.'
                                    }
                                elif getattr(self, 'ignorar_google_drive', None) is None:
                                    # Pausa a interface para dar o alerta forense ao perito
                                    msg_box = QMessageBox(self)
                                    msg_box.setWindowTitle("Risco Forense - Google Drive Detectado")

                                    # Padronização de Fonte tamanho 11
                                    fonte = msg_box.font()
                                    fonte.setPointSize(11)
                                    msg_box.setFont(fonte)

                                    msg_box.setText("<b>Foi detectada uma origem de disco virtual do Google Drive.</b>")
                                    msg_box.setInformativeText(
                                        "O driver de disco virtual do Google Drive oculta o status real do arquivo. Se a evidência "
                                        "não estiver totalmente baixada no seu cache local, o Extrator forçará o download "
                                        "automático da internet durante a leitura, gerando tráfego de rede indesejado.\n\n"
                                        "Como Perito, deseja ignorar a proteção de nuvem e extrair os hashes assim mesmo "
                                        "(assumindo o risco de download)?"
                                    )
                                    msg_box.setIcon(QMessageBox.Icon.Warning)

                                    btn_sim = msg_box.addButton("Sim, ignorar proteção e extrair",
                                                                QMessageBox.ButtonRole.AcceptRole)
                                    btn_nao = msg_box.addButton("Não, manter bloqueio seguro",
                                                                QMessageBox.ButtonRole.RejectRole)

                                    msg_box.exec()

                                    if msg_box.clickedButton() == btn_sim:
                                        self.ignorar_google_drive = True
                                    else:
                                        self.ignorar_google_drive = False
                                        return {
                                            'sucesso': False,
                                            'erro': f'DISCO VIRTUAL EM NUVEM DETECTADO ({rotulo.upper()}): Proteção mantida pelo perito. Leitura bloqueada preventivamente.'
                                        }
                                # Se self.ignorar_google_drive for True, ele passa reto aqui e extrai o arquivo
                except Exception:
                    pass
            # -------------------------------------------------------------------

            # Reaproveita as informações já extraídas de forma segura com o os.lstat()
            tamanho_bytes = stat_info.st_size
            tamanho_mb = tamanho_bytes / (1024 * 1024)
            data_modificacao_raw = stat_info.st_mtime
            data_modificacao = datetime.datetime.fromtimestamp(data_modificacao_raw).strftime('%d/%m/%Y %H:%M:%S')

            objetos_hash = {}
            if "CRC32" in algos_selecionados: objetos_hash["CRC32"] = 0
            if "MD5" in algos_selecionados: objetos_hash["MD5"] = hashlib.md5()
            if "SHA-1" in algos_selecionados: objetos_hash["SHA-1"] = hashlib.sha1()
            if "SHA-256" in algos_selecionados: objetos_hash["SHA-256"] = hashlib.sha256()
            if "SHA-384" in algos_selecionados: objetos_hash["SHA-384"] = hashlib.sha384()
            if "SHA-512" in algos_selecionados: objetos_hash["SHA-512"] = hashlib.sha512()

            # Inicializa o contador para entropia de Shannon apenas se solicitado
            contagem_bytes = Counter() if extrair_metadados else None

            self.barra_arquivo.setMaximum(100)
            self.barra_arquivo.setValue(0)
            bytes_processados = 0
            tamanho_chunk = 65536

            try:
                with open(caminho_seguro, 'rb') as f:
                    # --- INÍCIO DO FILE LOCK ---
                    if os.name == 'nt' and tamanho_bytes > 0:  # Só tranca se tiver conteúdo
                        try:
                            # Tenta trancar o primeiro 1 byte do arquivo (simbolicamente)
                            # O modo LK_NBLCK (Non-Blocking Lock) falha imediatamente se o arquivo estiver em uso
                            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                        except OSError:
                            return {'sucesso': False,
                                    'erro': 'ARQUIVO EM USO: Modificação ativa detectada. Leitura abortada por segurança pericial.'}
                    # ---------------------------
                    try:
                        while True:
                            chunk = f.read(tamanho_chunk)
                            if not chunk:  # Se retornou vazio (fim do arquivo), quebra o loop
                                break

                            if self.cancelar_operacao:
                                return {'sucesso': False, 'erro': 'OPERAÇÃO CANCELADA PELO USUÁRIO'}

                            for algo in algos_selecionados:
                                if algo == "CRC32":
                                    objetos_hash["CRC32"] = zlib.crc32(chunk, objetos_hash["CRC32"])
                                else:
                                    objetos_hash[algo].update(chunk)

                            # Conta a frequência dos bytes para entropia de Shannon apenas se os metadados foram solicitados
                            if contagem_bytes is not None:
                                contagem_bytes.update(chunk)

                            bytes_processados += len(chunk)

                            self.bytes_processados_total += len(chunk)

                            if bytes_processados % (tamanho_chunk * 16) == 0:
                                percentual = int((bytes_processados / tamanho_bytes) * 100) if tamanho_bytes > 0 else 100
                                self.barra_arquivo.setValue(percentual)
                                QApplication.processEvents()
                    finally:
                        # --- FIM DO FILE LOCK ---
                        if os.name == 'nt' and tamanho_bytes > 0:
                            try:
                                # Destranca o arquivo retornando o ponteiro para o início
                                f.seek(0)
                                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                            except Exception:
                                pass
            except PermissionError:
                # Captura a falha ANTES mesmo do arquivo abrir (ex: aberto no Word/Excel ou falta de privilégios)
                return {'sucesso': False,
                        'erro': 'ACESSO NEGADO / ARQUIVO EM USO: O sistema operacional bloqueou a leitura (arquivo aberto em outro programa ou falta de privilégios de Administrador).'}
            except OSError as e:
                # Tratamento explícito para falhas físicas/corrupção (Erro 22, 23, etc.)
                return {'sucesso': False,
                        'erro': f'ERRO DE DISCO/CORRUPÇÃO (Código {e.errno}): O Windows abortou a leitura. Possível dano físico no setor do disco ou sistema de arquivos corrompido.'}

            except Exception as e:
                return {'sucesso': False, 'erro': repr(e)}

            self.barra_arquivo.setValue(100)

            # --- CÁLCULO DA ENTROPIA DE SHANNON ---
            resultado_entropia = None

            if extrair_metadados:
                entropia = 0.0
                if tamanho_bytes > 0:
                    for contagem in contagem_bytes.values():
                        probabilidade = contagem / tamanho_bytes
                        entropia -= probabilidade * math.log2(probabilidade)

                # Identifica a VERDADEIRA natureza do arquivo via Magic Bytes (MIME Type)
                try:
                    motor_magic = obter_motor_magic()
                    # Lê os bytes pelo Python para evitar bug de encoding de caminho do libmagic no Windows
                    with open(caminho_seguro, 'rb') as f_magic:
                        cabecalho_magic = f_magic.read(2048)
                    mime_real = motor_magic.from_buffer(cabecalho_magic).lower()
                except Exception as e:
                    mime_real = f"erro_leitura_{e}"

                # Prefixos e tipos MIME genéricos que são naturalmente comprimidos (alta entropia)
                mimes_comprimidos = [
                    'image/', 'video/', 'audio/',
                    'application/zip', 'application/x-7z-compressed', 'application/x-rar',
                    'application/gzip', 'application/pdf',
                    'application/vnd.openxmlformats'
                ]

                is_comprimido_real = any(mime_real.startswith(p) for p in mimes_comprimidos)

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
            # --------------------------------------------

            resultados_hash = {}
            for algo in algos_selecionados:
                if algo == "CRC32":
                    # O 'X' maiúsculo no final da formatação já converte para maiúsculas
                    resultados_hash["CRC32"] = f"{objetos_hash['CRC32'] & 0xFFFFFFFF:08X}"
                else:
                    # O .upper() converte o resultado do hexdigest para maiúsculas
                    resultados_hash[algo] = objetos_hash[algo].hexdigest().upper()

            # --- DETECÇÃO DE ARQUIVO VAZIO ATRAVÉS DOS HASHES ---
            hashes_arquivo_vazio = {
                "CRC32": "00000000",
                "MD5": "D41D8CD98F00B204E9800998ECF8427E",
                "SHA-1": "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
                "SHA-256": "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
                "SHA-384": "38B060A751AC96384CD9327EB1B1E36A21FDB71114BE07434C0CC7BF63F6E1DA274EDEBFE76F65FBD51AD2F14898B95B",
                "SHA-512": "CF83E1357EEFB8BDF1542850D66D8007D620E4050B5715DC83F4A921D36CE9CE47D0D13C5D85F2B0FF8318D2877EEC2F63B931BD47417A81A538327AF927DA3E",
            }

            arquivo_vazio_detectado = False
            for algoritmo, hash_esperado in hashes_arquivo_vazio.items():
                if algoritmo in resultados_hash and resultados_hash[algoritmo] == hash_esperado:
                    arquivo_vazio_detectado = True
                    break

            return {
                'sucesso': True,
                'hashes': resultados_hash,
                'bytes': tamanho_bytes,
                'mb': tamanho_mb,
                'data': data_modificacao,
                'entropia': resultado_entropia,
                'arquivo_vazio': arquivo_vazio_detectado
            }
        except Exception as e:
            return {'sucesso': False, 'erro': repr(e)}

    # --- EVENTOS DE DRAG AND DROP ---
    def dragEnterEvent(self, event):
        if self.processando:
            event.ignore()
            return
        if event.mimeData().hasUrls():
            # Salva o estilo original do Grupo de Saída e adiciona o destaque azul
            if not hasattr(self, '_estilo_grupo_saida_anterior'):
                self._estilo_grupo_saida_anterior = self.grupo_saida.styleSheet()

            # Aplica CSS direcionado ao QGroupBox para não bagunçar os elementos internos
            self.grupo_saida.setStyleSheet(
                self._estilo_grupo_saida_anterior + " QGroupBox { border: 2px dashed #0078D7; background-color: rgba(0, 120, 215, 0.05); }")

            event.acceptProposedAction()

    def dragMoveEvent(self, event):
        if self.processando:
            event.ignore()
            return
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dragLeaveEvent(self, event):
        # Se o mouse sair da janela (ou entrar na área de Custódia), removemos o destaque azul
        if hasattr(self, '_estilo_grupo_saida_anterior'):
            self.grupo_saida.setStyleSheet(self._estilo_grupo_saida_anterior)
            del self._estilo_grupo_saida_anterior
        super().dragLeaveEvent(event)

    def perguntar_incluir_subdiretorios(self):
        """Exibe uma caixa de diálogo perguntando se o usuário deseja varrer subdiretórios."""
        msg_box = QMessageBox(self)
        msg_box.setWindowTitle("Escopo da Extração")

        # Aplica o mesmo tamanho de fonte (11) utilizado nas demais janelas de aviso do sistema
        fonte = msg_box.font()
        fonte.setPointSize(11)
        msg_box.setFont(fonte)

        msg_box.setText("Você adicionou um diretório ou unidade na área de extração.")
        msg_box.setInformativeText(
            "Deseja varrer recursivamente todas as pastas internas (subdiretórios) em busca de arquivos?")
        msg_box.setIcon(QMessageBox.Icon.Question)

        btn_sim = msg_box.addButton("Sim, incluir subdiretórios", QMessageBox.ButtonRole.AcceptRole)
        btn_nao = msg_box.addButton("Não, apenas o diretório raiz", QMessageBox.ButtonRole.ActionRole)
        btn_cancelar = msg_box.addButton("Cancelar Extração", QMessageBox.ButtonRole.RejectRole)

        msg_box.exec()

        # Avalia a resposta do usuário
        if msg_box.clickedButton() == btn_sim:
            return True
        elif msg_box.clickedButton() == btn_nao:
            return False
        else:
            # Se clicou em 'Cancelar' ou fechou a janela no 'X'
            return None

    def dropEvent(self, event):
        # Remove o destaque visual da janela logo que a ação for concluída
        if hasattr(self, '_estilo_grupo_saida_anterior'):
            self.grupo_saida.setStyleSheet(self._estilo_grupo_saida_anterior)
            del self._estilo_grupo_saida_anterior

        if self.processando:
            return
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            caminhos = [url.toLocalFile() for url in urls]

            event.acceptProposedAction()

            # --- NOVA LÓGICA DE INTERCEPTAÇÃO DE UNIDADE RAIZ ---
            # Só analisa se o usuário arrastar exatamente 1 item
            if len(caminhos) == 1:
                caminho = caminhos[0]
                drive, tail = os.path.splitdrive(caminho)

                # Verifica se é uma raiz de drive no Windows (ex: "D:/", "E:\")
                if drive and tail in ('/', '\\', ''):
                    caminho_raiz = drive.upper() + "\\"  # Normaliza para o padrão (ex: "D:\")

                    msg_box = QMessageBox(self)
                    msg_box.setWindowTitle("Análise de Unidade Inteira (RAW)")

                    # Padronização de Fonte tamanho 11
                    fonte = msg_box.font()
                    fonte.setPointSize(11)
                    msg_box.setFont(fonte)

                    msg_box.setText(f"Você arrastou a unidade raiz: <b>{caminho_raiz}</b>")
                    msg_box.setInformativeText("Como deseja processar esta evidência?")
                    msg_box.setIcon(QMessageBox.Icon.Question)

                    btn_arquivos = msg_box.addButton("Extrair Hashes dos Arquivos", QMessageBox.ButtonRole.ActionRole)
                    btn_raw = msg_box.addButton("Extrair Hash RAW (Bit-a-bit)", QMessageBox.ButtonRole.ActionRole)
                    btn_cancelar = msg_box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)

                    # --- APLICANDO O ESTILO VISUAL AO BOTÃO RAW ---
                    is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()

                    if is_dark:
                        btn_raw.setStyleSheet("""
                                                QPushButton { 
                                                    font-weight: bold; 
                                                    color: #ff6666; 
                                                    background-color: #3c3f41; 
                                                    border: 1px solid #ff6666;
                                                    border-radius: 4px;
                                                    padding: 6px;
                                                }
                                                QPushButton:hover { background-color: #4b4d4f; }
                                                QPushButton:pressed { background-color: #2b2b2b; }
                                            """)
                    else:
                        btn_raw.setStyleSheet("""
                                                QPushButton {
                                                    font-weight: bold; 
                                                    color: #800000; 
                                                    background-color: #e6e6e6;
                                                    border: 1px solid #cccccc;
                                                    border-radius: 4px;
                                                    padding: 6px;
                                                }
                                                QPushButton:hover { background-color: #d4d4d4; }
                                                QPushButton:pressed { background-color: #c5c5c5; }
                                            """)

                    msg_box.exec()

                    if msg_box.clickedButton() == btn_arquivos:
                        # Pergunta sobre os subdiretórios logo após escolher extrair arquivos
                        incluir_sub = self.perguntar_incluir_subdiretorios()

                        # --- TRAVA DE CANCELAMENTO ---
                        if incluir_sub is None:
                            return

                        QTimer.singleShot(100, lambda: self.coletar_e_processar(caminhos, override_subdirs=incluir_sub))
                    elif msg_box.clickedButton() == btn_raw:
                        # Redireciona para a janela RAW, passando a raiz para pré-seleção
                        QTimer.singleShot(100,
                                          lambda: self.selecionar_unidade_raw(unidade_pre_selecionada=caminho_raiz))

                    return  # Encerra o dropEvent, pois o usuário já tomou a decisão
                    # ----------------------------------------------------

            # Comportamento padrão: Se for arquivo, pasta comum ou múltiplos itens
            # Verifica se pelo menos um dos itens arrastados é um diretório
            tem_diretorio = any(os.path.isdir(c) for c in caminhos)

            if tem_diretorio:
                incluir_sub = self.perguntar_incluir_subdiretorios()

                # --- TRAVA DE CANCELAMENTO ---
                if incluir_sub is None:
                    return

                QTimer.singleShot(100, lambda: self.coletar_e_processar(caminhos, override_subdirs=incluir_sub))
            else:
                QTimer.singleShot(100, lambda: self.coletar_e_processar(caminhos, override_subdirs=None))

    def copiar_para_area_transferencia(self):
        # Em vez de ler da interface (toPlainText), puxamos do array em memória
        conteudo = "\n".join(self._relatorio_memoria)
        if conteudo.strip() and conteudo.strip() != MENSAGEM_INICIAL:
            # Limpa os Null Bytes antes de mandar para o Clipboard
            conteudo_limpo = conteudo.replace('\x00', '')

            QApplication.clipboard().setText(conteudo_limpo)
            self.btn_copiar.setText("Copiado!")
            # Agenda a restauração do texto do botão para daqui a 1000ms (1 segundo)
            QTimer.singleShot(1000, lambda: self.btn_copiar.setText("Copiar Relatório (Ctrl+C)"))

    def salvar_relatorio(self):
        # Em vez de ler da interface (toPlainText), puxamos do array em memória
        conteudo = "\n".join(self._relatorio_memoria)

        if not conteudo.strip() or conteudo.strip() == MENSAGEM_INICIAL:
            QMessageBox.warning(self, "Aviso", "Não há relatório para ser salvo.")
            return

        agora = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

        # Nome padronizado para o relatório exportado
        nome_padrao = f"Relatorio_Extracao_{agora}.txt"

        opcoes_salvar = QFileDialog.Option.DontUseNativeDialog
        caminho_salvar, _ = QFileDialog.getSaveFileName(
            self,
            "Salvar Relatório",
            nome_padrao,
            "Arquivo de Texto (*.txt)",
            options=opcoes_salvar
        )

        if caminho_salvar:
            caminho_salvar_seguro = obter_caminho_curto_dos(caminho_salvar)
            try:
                with open(caminho_salvar_seguro, 'w', encoding='utf-8') as f:
                    f.write(conteudo)

                # Feedback visual rápido de sucesso no botão
                texto_original = self.btn_salvar.text()
                self.btn_salvar.setText("Salvo com sucesso!")

                # Agenda a mudança de volta para o texto original após 1500 milissegundos
                QTimer.singleShot(1500, lambda: self.btn_salvar.setText(texto_original))

            except Exception as e:
                QMessageBox.critical(self, "Erro", f"Ocorreu um erro ao salvar o relatório:\n{e}")

    def _salvar_relatorio_automatico(self):
        """Salva o relatório completo automaticamente no caminho pré-definido, protegendo contra queda de energia."""
        if hasattr(self, '_raw_caminho_relatorio_auto') and self._raw_caminho_relatorio_auto:
            try:
                # Puxa o conteúdo exato que está na memória
                conteudo = "\n".join(self._relatorio_memoria)

                caminho_seguro = obter_caminho_curto_dos(self._raw_caminho_relatorio_auto)

                with open(caminho_seguro, 'w', encoding='utf-8') as f:
                    f.write(conteudo)

                msg = f"\n💾 Relatório completo salvo automaticamente em:\n ↳ {self._raw_caminho_relatorio_auto}"
                # O _original_append joga direto na tela, evitando salvar na memória (e consequentemente no TXT/Ctrl+C)
                # noinspection PyUnresolvedReferences
                self.texto_saida._original_append(msg.replace('<', '&lt;').replace('>', '&gt;').replace('\n', '<br>'))
            except Exception as e:
                msg_erro = f"\n⚠️ Falha ao auto-salvar relatório completo: {e}"
                # noinspection PyUnresolvedReferences
                self.texto_saida._original_append(msg_erro.replace('<', '&lt;').replace('>', '&gt;').replace('\n', '<br>'))
            finally:
                # Limpa a variável para não interferir em outras extrações futuras
                self._raw_caminho_relatorio_auto = None

    def limpar_tela(self):
        # # --- LINHA TEMPORÁRIA PARA TESTAR O CRASH_LOG - FOI USADA APENAS NA FASE DE DESENVOLVIMENTO ---
        # raise RuntimeError("CRASH FORÇADO: Testando o sistema de log de erros!")
        # # ------------------------------------------------------------

        self.texto_saida.clear() # Limpa a tela e a memória
        self._relatorio_memoria.append(MENSAGEM_INICIAL + "\n")
        # noinspection PyUnresolvedReferences
        self.texto_saida._original_append(MENSAGEM_VISUAL)
        self._chars_na_tela += len(MENSAGEM_VISUAL)
        # Re-bloqueia a seleção ao limpar a tela
        self.texto_saida.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        self.barra_arquivo.setValue(0)
        self.barra_total.setValue(0)
        self.lbl_progresso_arquivo.setText("Progresso do Arquivo Atual:")

        # Se estiver na interface moderna, oculta a área de progresso ao limpar a tela
        if hasattr(self, 'stacked_widget') and self.stacked_widget.currentIndex() == 1:
            if hasattr(self, 'container_progresso'):
                self.container_progresso.hide()

        # --- LIMPEZA DOS DADOS DO GPS ---
        self.coordenadas_gps_encontradas = []
        if hasattr(self, 'janela_gps') and self.janela_gps is not None:
            self.janela_gps.close()
            self.janela_gps.deleteLater()
            self.janela_gps = None

        # Oculta o botão de reabertura do GPS, caso ele exista
        if hasattr(self, 'btn_reabrir_gps'):
            self.btn_reabrir_gps.setVisible(False)

    def selecionar_arquivo(self):
        if self.processando: return

        # Combina o bloqueio de atalhos (DontResolveSymlinks) com o bloqueio da janela
        # nativa do Windows (DontUseNativeDialog) para impedir que o clique em "Abrir"
        # faça o download automático de arquivos em nuvem (OneDrive/Google Drive).
        # noinspection PyTypeChecker
        opcoes = QFileDialog.Option.DontResolveSymlinks | QFileDialog.Option.DontUseNativeDialog

        caminhos, _ = QFileDialog.getOpenFileNames(
            self,
            "Seleção Segura (Interface isolada anti-download) - Escolha o(s) arquivo(s)",
            dir=os.environ.get("SystemDrive", "C:") + "\\",
            filter="Todos os Arquivos (*)",
            options=opcoes
        )

        if caminhos:
            self.coletar_e_processar(caminhos)

    def selecionar_diretorio(self):
        if self.processando:
            return

        # Adicionado o DontUseNativeDialog para consistência visual com a seleção de arquivos
        # e para evitar que a navegação do Explorer tente gerar thumbnails de evidências em nuvem.
        # noinspection PyTypeChecker
        opcoes = QFileDialog.Option.ShowDirsOnly | QFileDialog.Option.DontResolveSymlinks | QFileDialog.Option.DontUseNativeDialog
        diretorio = QFileDialog.getExistingDirectory(
            self,
            "Seleção Segura (Interface isolada anti-download) - Escolha o diretório",
            dir=os.environ.get("SystemDrive", "C:") + "\\",
            options=opcoes
        )

        if diretorio:
            incluir_sub = self.perguntar_incluir_subdiretorios()

            # Se o usuário clicar em "Cancelar Extração" ou fechar a janela no X
            if incluir_sub is None:
                return

            self.coletar_e_processar([diretorio], override_subdirs=incluir_sub)

    def coletar_e_processar(self, caminhos_iniciais, override_subdirs=None):
        import stat  # Importado aqui para garantir o uso seguro dos atributos

        arquivos_encontrados = []

        # Se override_subdirs for fornecido (via Drag & Drop), ele sobrepõe a interface.
        # Senão, respeita o comportamento padrão da checkbox "Incluir Subdiretórios".
        if override_subdirs is not None:
            incluir_sub = override_subdirs
        else:
            incluir_sub = self.chk_subdiretorios.isChecked()

        # --- VERIFICAÇÃO: É a raiz de um Pendrive/HD? ---
        info_drive = None
        if len(caminhos_iniciais) == 1:
            # Pega o caminho exato e normaliza
            caminho_origem = os.path.abspath(caminhos_iniciais[0])

            try:
                # 1. Usa o lstat seguro em vez do falho os.path.isdir()
                st_origem = os.lstat(obter_caminho_curto_dos(caminho_origem))
                if stat.S_ISDIR(st_origem.st_mode) and os.path.dirname(caminho_origem) == caminho_origem:
                    info_drive = obter_info_volume(caminho_origem)
            except OSError:
                pass
        # -----------------------------------------------------

        for caminho in caminhos_iniciais:
            # Normaliza o caminho vindo da interface
            caminho = os.path.normpath(caminho)

            try:
                # 2. Lê a "casca" do item SEM engatilhar o download em nuvem
                st_caminho = os.lstat(obter_caminho_curto_dos(caminho))
            except OSError:
                continue  # Pula silenciosamente se não tiver permissão para ler

            # 3. Usa o stat seguro para decidir se é arquivo ou pasta
            if stat.S_ISREG(st_caminho.st_mode):
                arquivos_encontrados.append(caminho)
            elif stat.S_ISDIR(st_caminho.st_mode):
                if incluir_sub:
                    # O os.walk no Python 3 moderno lida bem com caminhos longos sozinho
                    # se o Windows 10 tiver a key de LongPaths ativada, mas para prevenir falhas:
                    for raiz, _, arquivos in os.walk(obter_caminho_curto_dos(caminho)):
                        for arquivo in arquivos:
                            # os.walk já é seguro nativamente ao separar as listas
                            caminho_completo = os.path.normpath(os.path.join(raiz, arquivo))
                            arquivos_encontrados.append(caminho_completo)
                else:
                    for item in os.listdir(obter_caminho_curto_dos(caminho)):
                        caminho_completo = os.path.normpath(os.path.join(caminho, item))
                        try:
                            # 4. Proteção contra download de arquivo em nuvem ao olhar o que tem dentro da pasta raiz
                            st_item = os.lstat(obter_caminho_curto_dos(caminho_completo))
                            if stat.S_ISREG(st_item.st_mode):
                                arquivos_encontrados.append(caminho_completo)
                        except OSError:
                            continue

        # --- Captura o texto colado da Cadeia de Custódia ---
        texto_custodia = ""
        # Verifica se o componente foi criado na UI antes de tentar ler
        if hasattr(self, 'texto_referencia'):
            texto_custodia = self.texto_referencia.toPlainText().strip()
        # ----------------------------------------------------------------------

            # Passa a informação do drive (se existir) para o processamento final
            self.processar_arquivos(arquivos_encontrados, info_drive, texto_custodia, caminhos_iniciais)

    def processar_arquivos(self, lista_arquivos, info_drive=None, texto_custodia="", caminhos_iniciais=None):
        # Carrega a base de mimetypes do disco apenas uma vez antes da extração em lote iniciar
        inicializar_mimetypes(self.texto_saida)

        # Garante que as barras de progresso apareçam ao iniciar o processamento
        if hasattr(self, 'container_progresso'):
            self.container_progresso.show()

        # ---> CHECAGEM DE ALGORITMOS PRESENTES NA LISTA DE VALIDAÇÃO DE CADEIA DE CUSTÓDIA <---
        texto_custodia = self._verificar_pre_extracao_custodia(texto_custodia)
        if texto_custodia is None:
            return

        algos_selecionados = [algo for algo, chk in self.chk_hashes.items() if chk.isChecked()]
        total_arquivos = len(lista_arquivos)
        extrair_meta = self.chk_metadados.isChecked()
        extrair_raw = getattr(self, 'chk_metadados_raw', None) and self.chk_metadados_raw.isChecked()

        # Reseta as flags para o novo relatório (são populadas na obtenção de metadados)
        self.video_teve_fps_geral = False
        self.video_teve_fps_min_max = False

        # =========================================================================
        # PROMPT DE RESULTADOS ANTERIORES (Movido para antes da checagem de zero)
        # =========================================================================
        if len(self._relatorio_memoria) > 1:
            msg_box = QMessageBox(self)
            msg_box.setWindowTitle("Resultados Anteriores Encontrados")
            fonte = msg_box.font()
            fonte.setPointSize(11)
            msg_box.setFont(fonte)
            msg_box.setText("Já existem resultados de extrações anteriores na tela.")
            msg_box.setInformativeText(
                "Deseja adicionar os novos resultados à lista atual ou limpar a tela antes de começar?")
            msg_box.setIcon(QMessageBox.Icon.Question)

            btn_adicionar = msg_box.addButton("Adicionar (Manter histórico)", QMessageBox.ButtonRole.AcceptRole)
            btn_limpar = msg_box.addButton("Limpar tela e substituir", QMessageBox.ButtonRole.DestructiveRole)
            btn_cancelar = msg_box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)

            msg_box.exec()

            if msg_box.clickedButton() == btn_cancelar:
                return
            elif msg_box.clickedButton() == btn_limpar:
                self.texto_saida.clear()
        else:
            self.texto_saida.clear()

        # =========================================================================
        # CHECAGEM DE ARQUIVOS ZERO (E CAMINHO DA PASTA)
        # =========================================================================
        if total_arquivos == 0:
            self.texto_saida.append(
                "⚠️ NENHUM ARQUIVO ENCONTRADO: O diretório (ou seleção) está vazio ou não possui arquivos válidos.")

            if caminhos_iniciais:
                for caminho in caminhos_iniciais:
                    self.texto_saida.append(f"   ↳ {caminho}")

            self.texto_saida.append("")

            scrollbar = self.texto_saida.verticalScrollBar()
            scrollbar.setValue(scrollbar.maximum())
            return

        self.travar_interface()

        self.cancelar_operacao = False
        self.btn_cancelar.setText("CANCELAR PROCESSAMENTO")
        self.btn_cancelar.setEnabled(True)
        self.barra_total.setMaximum(total_arquivos)
        self.barra_total.setValue(0)

        # Atualiza pré-cálculo para o ETA (mantém a checagem segura anti-nuvem via os.lstat)
        self.total_bytes_processar = 0
        for arq in lista_arquivos:
            try:
                self.total_bytes_processar += os.lstat(arq).st_size
            except OSError:
                pass

        self.bytes_processados_total = 0
        self.tempo_inicio_total = time.time()

        palavra_arq_inicio = "arquivo" if total_arquivos == 1 else "arquivos"
        self.texto_saida.append(f"{NOME_APP} - versão {VERSAO_APP}")
        self.texto_saida.append(f"Processando {total_arquivos} {palavra_arq_inicio}...\n")

        # Captura a flag de NFe (pode colocar essa linha lá em cima junto com 'extrair_meta')
        extrair_nfe = self.chk_nfe.isChecked()

        # Verifica as seleções para exibir os avisos adequados
        tem_metadados = extrair_meta or extrair_raw

        if not algos_selecionados and not tem_metadados:
            if not extrair_nfe:
                self.texto_saida.append(
                    "[AVISO] Nenhum algoritmo de hash e nenhuma opção de metadados selecionados. Apenas tamanhos dos arquivos serão mostrados.\n")
            else:
                self.texto_saida.append(
                    "[AVISO] Nenhum algoritmo de hash e nenhuma opção de metadados selecionados. Apenas tamanhos dos arquivos e o resultado da análise de conteúdo serão mostrados.\n")
        elif not algos_selecionados and tem_metadados:
            self.texto_saida.append("[AVISO] Nenhum algoritmo de hash selecionado. Apenas metadados serão extraídos.\n")
        elif algos_selecionados and not tem_metadados:
            self.texto_saida.append(
                "[AVISO] Nenhuma opção de metadados selecionada. Apenas hashes e tamanhos dos arquivos serão mostrados.\n")

        # Exibe a mensagem solicitada independentemente das outras opções se a NFe estiver marcada
        if extrair_nfe:
            self.texto_saida.append("[AVISO] Análise de conteúdo ativada: busca de notas fiscais brasileiras válidas.\n")

        if tem_metadados:
            dependencias_ausentes = []

            if not HAS_PIL:
                dependencias_ausentes.append(
                    "Imagens (Pillow ausente: metadados EXIF e coordenadas GPS serão ignorados)")
            if not HAS_CV2:
                dependencias_ausentes.append(
                    "Vídeos Base (OpenCV ausente: contagem física de quadros e resolução secundária serão ignorados)")
            if not HAS_PYPDF:
                dependencias_ausentes.append(
                    "Documentos PDF (pypdf ausente: autor, título interno e número de páginas serão ignorados)")
            if not HAS_OLEFILE:
                dependencias_ausentes.append(
                    "Office Legado [.doc, .xls, .ppt] (olefile ausente: autoria e modificador originais serão ignorados)")
            if not HAS_LNKPARSE:
                dependencias_ausentes.append(
                    "Atalhos Windows [.lnk] (LnkParse3 ausente: caminho alvo, argumentos e MAC Address do criador serão ignorados)")
            if not HAS_PEFILE:
                dependencias_ausentes.append(
                    "Executáveis [.exe, .dll, .sys] (pefile ausente: assinatura Authenticode e data real de compilação serão ignorados)")
            if not HAS_EXTRACT_MSG:
                dependencias_ausentes.append(
                    "E-mails Outlook [.msg] (extract_msg ausente: propriedades nativas de remetente, destinatário e assunto serão ignorados)")
            if not HAS_TINYTAG:
                dependencias_ausentes.append(
                    "Áudios (tinytag ausente: duração exata, bitrate e artista originais serão ignorados)")
            if not HAS_PYMEDIAINFO:
                dependencias_ausentes.append(
                    "Mídia Avançada (pymediainfo ausente: taxa de quadros (FPS) variável, anamorfismo e telemetria profunda serão ignorados)")
            if obter_caminho_exiftool() is None:
                dependencias_ausentes.append(
                    "ExifTool (Executável ausente/Pasta renomeada: metadados vitais de mídia e GPS serão ignorados)")

            if dependencias_ausentes:
                self.texto_saida.append(
                    "[AVISO] Dependências ausentes detectadas. A extração de metadados avançados falhará para os seguintes formatos (apenas metadados básicos do SO serão coletados):\n")
                for aviso in dependencias_ausentes:
                    self.texto_saida.append(f"  -> {aviso}\n")
                self.texto_saida.append("\n")

        # Verifica se Custódia veio de PDF
        veio_de_pdf = False
        if texto_custodia:
            nome_ref = getattr(self.texto_referencia, 'nome_arquivo_origem', None)
            if nome_ref and nome_ref.lower().endswith('.pdf'): veio_de_pdf = True

        # --- INICIA O WORKER ---
        self.worker = WorkerExtracao(
            lista_arquivos, info_drive, texto_custodia, veio_de_pdf,
            algos_selecionados, extrair_meta, extrair_raw,
            extrair_nfe
        )

        # Conexões Thread-Safe Seguras
        self.worker.sig_texto_append.connect(self.texto_saida.append)
        self.worker.sig_progresso_arquivo.connect(self.barra_arquivo.setValue)
        self.worker.sig_progresso_total.connect(self.barra_total.setValue)
        self.worker.sig_lbl_arquivo.connect(self.lbl_progresso_arquivo.setText)
        self.worker.sig_lbl_total.connect(self.lbl_progresso_total.setText)

        self.worker.sig_sync_bytes.connect(self.sync_bytes_lidos)
        self.worker.sig_apagar_ultima_linha.connect(self.apagar_ultima_linha)
        self.worker.sig_perguntar_nuvem.connect(self.responder_pergunta_nuvem)
        self.worker.sig_conclusao.connect(self.finalizar_processamento)

        self.timer_tempo.start(INTERVALO_ATUALIZACAO_BARRA_PREVISAO_PROGRESSO_TOTAL * 1000)
        self.worker.start()

    def mostrar_alerta_gps(self):
        # Destrói a janela anterior se existir para recriar com os novos dados
        if hasattr(self, 'janela_gps') and self.janela_gps is not None:
            self.janela_gps.deleteLater()

        # Verifica se há algum algoritmo de hash superior ao CRC32 selecionado
        algos_selecionados = [algo for algo, chk in self.chk_hashes.items() if chk.isChecked()]
        tem_hash_forte = any(algo != "CRC32" for algo in algos_selecionados)

        self.janela_gps = criar_janela_alerta_gps(
            self,
            coordenadas_gps=self.coordenadas_gps_encontradas,
            tem_hash_forte=tem_hash_forte,
            estilo_janela=self.styleSheet(),
            on_fechar=lambda: self.btn_reabrir_gps.setVisible(True),
            on_abrir_menu_kml=self.abrir_menu_exportacao_kml,
        )

        # Aplica as cores aos 3 botões simultaneamente
        self.aplicar_tema_botoes_gps()

        # Exibe a janela de forma não-bloqueante
        self.janela_gps.show()

    def abrir_menu_exportacao_kml(self):
        """Abre uma nova janela contendo as opções específicas de exportação KML."""
        is_dark = hasattr(self, "chk_modo_escuro") and self.chk_modo_escuro.isChecked()
        exibir_menu_exportacao_kml(
            self,
            coordenadas_gps=self.coordenadas_gps_encontradas,
            is_dark=is_dark,
            on_exportar_pontos=self.exportar_kml_pontos,
            on_exportar_poligono=self.exportar_kml_poligono,
            on_mostrar_instrucoes=self.mostrar_instrucoes_kml,
        )

    def mostrar_instrucoes_kml(self):
        """Exibe as instruções sobre como abrir os arquivos KML no Google Earth/Maps."""
        exibir_instrucoes_kml(self)

    def exportar_kml_pontos(self):
        if not self.coordenadas_gps_encontradas:
            return

        # 1. CHAMA A NOVA JANELA DE METADADOS
        dialogo = DialogoMetadadosKML(self)
        if dialogo.exec() != QDialog.DialogCode.Accepted:
            return  # Usuário fechou ou clicou em Cancelar

        dados_kml_sujos = dialogo.obter_dados()

        # 2. SEGUIMENTO NORMAL (Escolher onde salvar)
        opcoes_salvar = QFileDialog.Option.DontUseNativeDialog
        caminho_salvar, _ = QFileDialog.getSaveFileName(
            self,
            "Salvar Mapa de Pontos de Evidência",
            "mapa_evidencias_pontos.kml",
            "Google Earth KML (*.kml)",
            options=opcoes_salvar
        )

        if not caminho_salvar:
            return

        try:
            salvar_kml_pontos(caminho_salvar, self.coordenadas_gps_encontradas, dados_kml_sujos)
            QMessageBox.information(self, "Sucesso", "Arquivo KML de pontos gerado com sucesso!")
        except Exception as e:
            QMessageBox.critical(self, "Erro", f"Ocorreu um erro ao salvar o KML:\n{e}")

    def exportar_kml_poligono(self):
        # Extrai apenas as coordenadas únicas logo de cara
        pontos = extrair_pontos_unicos(self.coordenadas_gps_encontradas)

        if len(pontos) < 3:
            QMessageBox.warning(self, "Aviso", "São necessários pelo menos 3 pontos distintos para formar um polígono.")
            return

        # 1. CHAMA A NOVA JANELA DE METADADOS
        dialogo = DialogoMetadadosKML(self)
        if dialogo.exec() != QDialog.DialogCode.Accepted:
            return

        dados_kml = dialogo.obter_dados()

        # 2. SEGUIMENTO NORMAL
        opcoes_salvar = QFileDialog.Option.DontUseNativeDialog
        caminho_salvar, _ = QFileDialog.getSaveFileName(
            self,
            "Salvar Polígono de Área Periciada",
            "mapa_evidencias_poligono.kml",
            "Google Earth KML (*.kml)",
            options=opcoes_salvar
        )

        if not caminho_salvar:
            return

        try:
            salvar_kml_poligono(caminho_salvar, pontos, dados_kml)
            QMessageBox.information(self, "Sucesso", "Arquivo KML de polígono gerado com perímetro organizado!")
        except Exception as e:
            QMessageBox.critical(self, "Erro", f"Ocorreu um erro ao salvar o KML:\n{e}")

    def sync_bytes_lidos(self, valor):
        self.bytes_processados_total = valor

    def apagar_ultima_linha(self):
        """Apaga visualmente a linha de renderização pesada para não poluir a tela."""
        if not self._limite_tela_atingido:
            cursor = self.texto_saida.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.End)
            cursor.select(QTextCursor.SelectionType.BlockUnderCursor)
            cursor.removeSelectedText()
            cursor.deletePreviousChar()
            self.texto_saida.setTextCursor(cursor)
        if self._relatorio_memoria and "Renderizando Raw Dump" in self._relatorio_memoria[-1]:
            self._relatorio_memoria.pop()

    def responder_pergunta_nuvem(self, payload):
        """Abre a caixa de diálogo na Main Thread travando a extração com segurança."""
        msg_box = QMessageBox(self)

        # Padronização de Fonte tamanho 11
        fonte = msg_box.font()
        fonte.setPointSize(11)
        msg_box.setFont(fonte)

        msg_box.setWindowTitle(payload["titulo"])
        msg_box.setText(payload["texto"])
        msg_box.setInformativeText(payload["info"])
        msg_box.setIcon(QMessageBox.Icon.Warning)

        btn_sim = msg_box.addButton("Sim, ignorar proteção e forçar extração", QMessageBox.ButtonRole.AcceptRole)
        btn_nao = msg_box.addButton("Não, manter bloqueio pericial seguro", QMessageBox.ButtonRole.RejectRole)
        msg_box.exec()

        self.worker.responder_nuvem(msg_box.clickedButton() == btn_sim)  # Libera a Thread do Worker para continuar

    def finalizar_processamento(self, payload):
        """Slot chamado automaticamente quando o Worker conclui o laço for principal."""
        cancelado = payload.get("cancelar_operacao", False)
        self.coordenadas_gps_encontradas = payload.get("coordenadas_gps_encontradas", [])

        if payload.get("video_teve_fps_geral"):
            self.video_teve_fps_geral = True
        if payload.get("video_teve_fps_min_max"):
            self.video_teve_fps_min_max = True

        # --- INSERÇÃO DA LÓGICA DE NOTAS FISCAIS ---
        self.notas_fiscais_extraidas = payload.get("notas_fiscais", [])
        if self.notas_fiscais_extraidas and hasattr(self, 'btn_exportar_nfe'):
            self.btn_exportar_nfe.setVisible(True)
        # ---------------------------------------------

        legenda_fps_tela = ""
        if self.video_teve_fps_geral:
            legenda_fps_tela += "\n=== NOTAS SOBRE TAXA DE QUADROS (FPS) ===\n- FPS Média/Base: É o número de quadros por segundo informado pelo reprodutor/cabeçalho oficial do arquivo.\n- FPS Calculado (Frames/Duração): É a média matemática exata obtida ao dividir o número total de quadros pela duração do vídeo.\n"
        if self.video_teve_fps_min_max:
            legenda_fps_tela += "- FPS Mínimo: Indica o menor número de quadros registrados em um segundo (comum em vídeos VFR).\n- FPS Máximo: Indica o maior número de quadros registrados em um segundo (a câmera acelerou a captura).\n"

        if legenda_fps_tela:
            self.texto_saida.append(legenda_fps_tela)

        self.btn_copiar.setEnabled(True)
        self.btn_salvar.setEnabled(True)

        self.texto_saida.append("Resumo do conteúdo:")
        contagem_extensoes = payload.get("contagem_extensoes", {})
        extensoes_ordenadas = sorted(contagem_extensoes.items(), key=lambda item: item[1], reverse=True)
        for ext, qtd in extensoes_ordenadas:
            palavra_arq_ext = "arquivo" if qtd == 1 else "arquivos"
            self.texto_saida.append(f"{qtd} {palavra_arq_ext} {ext}")

        contagem_falsas = payload.get("contagem_extensoes_falsas", {})
        if contagem_falsas:
            self.texto_saida.append("\n⚠️ ALERTA DE POSSÍVEIS FORMATOS MASCARADOS:")
            falsas_ordenadas = sorted(contagem_falsas.items(), key=lambda item: item[1], reverse=True)
            for f_ext, f_qtd in falsas_ordenadas:
                f_palavra = "arquivo" if f_qtd == 1 else "arquivos"
                self.texto_saida.append(f"   ↳ {f_qtd} {f_palavra} com extensão {f_ext}")

            # Novo disclaimer com os links de validação forense
            self.texto_saida.append(
                "\n   ℹ️ NOTA DE VALIDAÇÃO: Extensões menos comuns ou proprietárias não encontradas "
                "na lista interna deste programa podem gerar falsos positivos. Recomenda-se validar "
                "manualmente a relação entre esta extensão e sua assinatura binária:")
            self.texto_saida.append(
                "   🔗 Padrões MIME (IANA): https://www.iana.org/assignments/media-types/media-types.xhtml")
            self.texto_saida.append(
                "   🔗 Magic Bytes (Gary Kessler): https://www.garykessler.net/library/file_sigs.html")
            self.texto_saida.append(
                "   🔗 Magic Bytes (Wikipedia): https://en.wikipedia.org/wiki/List_of_file_signatures")

        arquivos_processados_qtd = payload.get("arquivos_processados_qtd", 0)
        palavra_arq_total = "arquivo" if arquivos_processados_qtd == 1 else "arquivos"
        self.texto_saida.append(
            f"Total de arquivos processados: {arquivos_processados_qtd} {palavra_arq_total}\n")

        # Arquivos Duplicados
        arquivos_por_hash = payload.get("arquivos_por_hash", {})
        if arquivos_processados_qtd > 1:
            self.texto_saida.append(
                "Arquivos idênticos entre si (CRC32 ignorado na comparação se houver outro hash forte):")
            tem_duplicados = False
            for chave_hash, lista_caminhos in arquivos_por_hash.items():
                if len(lista_caminhos) > 1 and chave_hash:
                    tem_duplicados = True
                    algoritmos_coincidentes = " + ".join([item[0] for item in chave_hash])
                    algo_principal, valor_principal = chave_hash[-1]
                    nome_hash = f"Idênticos em {algoritmos_coincidentes} ({algo_principal}: {valor_principal})"
                    self.texto_saida.append(f"\n  [Grupo idêntico - {nome_hash}]")
                    for caminho_dup in lista_caminhos:
                        self.texto_saida.append(f"  ↳ {caminho_dup}")

            if not tem_duplicados: self.texto_saida.append("\n  ↳ não foram encontrados arquivos idênticos entre si")
            self.texto_saida.append("\n" + "-" * 60)

        # Resumo Cadeia de Custódia
        lista_referencia = payload.get("lista_referencia")
        if lista_referencia is not None:
            nome_ref = self.texto_referencia.nome_arquivo_origem
            hash_ref = getattr(self.texto_referencia, 'hash_arquivo_origem', None)

            if nome_ref and hash_ref:
                self.texto_saida.append(
                    f"\n=== RELAÇÃO ORIGINAL DE HASHES (Extraída de: {nome_ref} - SHA-256: {hash_ref}) ===")
            elif nome_ref:
                self.texto_saida.append(f"\n=== RELAÇÃO ORIGINAL DE HASHES (Extraída de: {nome_ref}) ===")
            else:
                self.texto_saida.append("\n=== RELAÇÃO ORIGINAL DE HASHES (CADEIA DE CUSTÓDIA) ===")

            for item in lista_referencia:
                self.texto_saida.append(item)

            self.texto_saida.append("\n" + "-" * 60)
            self.texto_saida.append("\n=== RESUMO DA VALIDAÇÃO DE CUSTÓDIA ===")
            self.texto_saida.append(
                f"✅ Arquivos validados com sucesso (Integridade mantida): {payload.get('qtd_validados', 0)}")
            if payload.get("qtd_alertas_parciais", 0) > 0:
                self.texto_saida.append(
                    f"⚠️ Arquivos com alerta parcial (algum hash com divergência): {payload.get('qtd_alertas_parciais', 0)}")
            self.texto_saida.append(
                f"❌ Arquivos não validados (Hash divergente ou não encontrados): {payload.get('qtd_nao_validados', 0)}")
            self.texto_saida.append("-" * 60)

        # Finalização de Tempo
        self.timer_tempo.stop()
        if not cancelado:
            tempo_total = time.time() - self.tempo_inicio_total
            horas, resto = divmod(tempo_total, 3600)
            minutos, segundos = divmod(resto, 60)
            h, m, s = int(horas), int(minutos), int(segundos)
            if h > 0:
                str_tempo_final = f"{h}h{m}min{s}s"
            elif m > 0:
                str_tempo_final = f"{m}min{s}s"
            else:
                str_tempo_final = f"{s}s" if s > 0 else "< 1s"
            self.lbl_progresso_arquivo.setText("Progresso do Arquivo Atual: Concluído!")
            self.lbl_progresso_total.setText(f"Processamento Concluído! Tempo total: {str_tempo_final}")
            self.texto_saida.append(f"\nTempo total de processamento: {str_tempo_final}")

            # Verifica se alguma extração de metadados ocorreu para exibir a nota técnica
            tem_metadados = self.chk_metadados.isChecked() or self.chk_metadados_raw.isChecked()

            if tem_metadados:
                # --- NOTA TÉCNICA ADICIONADA AO FIM DO RELATÓRIO ---
                self.texto_saida.append("\n" + "=" * 60)
                self.texto_saida.append("NOTA TÉCNICA: SOBRE OS METADADOS DE DATA E HORA")
                self.texto_saida.append("A data exibida no campo 'Data de Modificação (mtime/SO)' refere-se aos metadados do Sistema de Arquivos da mídia analisada. Ela indica a última vez que o conteúdo binário do arquivo sofreu uma alteração registrada pelo Sistema Operacional local (mtime).")
                self.texto_saida.append("Para fins forenses, ressalta-se que esta data NÃO garante o momento da criação original do arquivo. Operações como cópia entre pendrives, descompactação de ZIP/RAR ou downloads podem preservar datas antigas ou registrar datas novas dependendo do comportamento do sistema. Além disso, carimbos de tempo em sistemas de arquivos são passíveis de adulteração intencional por softwares de terceiros (timestomping).")
                self.texto_saida.append("=" * 60)
        else:
            self.lbl_progresso_total.setText("Progresso Total (Arquivos) - Cancelado pelo usuário.")

        self.btn_cancelar.setEnabled(False)
        self.btn_cancelar.setText("CANCELAR PROCESSAMENTO")

        scrollbar = self.texto_saida.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

        self.destravar_interface()

        if self.coordenadas_gps_encontradas:
            self.mostrar_alerta_gps()

        # 🔹 RESTAURA OS HASHES SE SELECIONADOS ANTERIORMENTE PELO USUÁRIO
        self._restaurar_hashes_anteriores()


if __name__ == "__main__":
    def manipulador_excecoes_global(exc_type, exc_value, exc_traceback):
        # 1-5. Formata e grava o arquivo crash_log_*.txt (Camada 0 sem PySide6)
        caminho_log = gravar_crash_log(exc_type, exc_value, exc_traceback)

        # 6. Exibe a caixa de aviso na interface ANTES de fechar o programa
        # Verifica se a QApplication ainda está rodando para podermos desenhar a janela
        app_instancia = QApplication.instance()
        if app_instancia:
            msg_box = QMessageBox()
            msg_box.setIcon(QMessageBox.Icon.Critical)
            msg_box.setWindowTitle("Erro Crítico Inesperado")
            msg_box.setText("Ocorreu um erro fatal e o extrator precisará ser encerrado.")
            msg_box.setInformativeText(
                f"Um relatório de erro foi salvo automaticamente em:<br>"
                f"<b>{caminho_log}</b><br><br>"
                f"Por favor, envie este arquivo gerado para o e-mail:<br>"
                f"<b>{EMAIL_CONTATO}</b><br>"
                f"com um breve relato do que ocorreu.<br><br>"
                f"Isso ajudará a investigar e corrigir o problema nas próximas versões."
            )
            msg_box.exec()

        # 7. Dispara o comportamento padrão do sistema para finalizar o fechamento
        sys.__excepthook__(exc_type, exc_value, exc_traceback)


    # Injeta a função manipulador_excecoes_global como o "para-quedas" oficial do Python para exceções não tratadas
    sys.excepthook = manipulador_excecoes_global

    # Se for modo helper (elevado), roda e sai antes de subir GUI
    try:
        if "--raw-hash" in sys.argv:
            raise SystemExit(cli_raw_mode_main(sys.argv[1:]))
    except SystemExit:
        raise
    except Exception:
        # se falhar no helper, ainda tentamos subir GUI (ou você pode abortar)
        pass

    # Inicialização normal da interface
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    # --- ESTILO GLOBAL PARA TOOLTIPS ---
    app.setStyleSheet("""
            QToolTip {
                background-color: #ffffff;
                color: #000000;
                border: 1px solid #cccccc;
                padding: 2px;
                font-size: 10pt;
            }
        """)
    # -----------------------------------------

    if os.path.exists(ICON_PATH):
        app.setWindowIcon(QIcon(ICON_PATH))

    janela = JanelaHashes()
    janela.show()
    sys.exit(app.exec())