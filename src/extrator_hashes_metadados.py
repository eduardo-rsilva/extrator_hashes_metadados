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
from extrator.ui.janela_principal import JanelaHashes

import mimetypes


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
