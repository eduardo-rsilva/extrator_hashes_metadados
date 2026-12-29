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

import ctypes
import os
import sys
from pathlib import Path

# Garante que 'src/' esteja no sys.path em modo script/dev (inclui import via build.py na raiz)
if not (getattr(sys, "frozen", False) or "__compiled__" in globals() or hasattr(__builtins__, "__compiled__")):
    _src_dir = str(Path(__file__).resolve().parent)
    if _src_dir not in sys.path:
        sys.path.insert(0, _src_dir)

from extrator.constantes import NOME_APP as _NOME_APP, VERSAO_APP

__all__ = ["VERSAO_APP"]

# --- VALIDAÇÃO DE ARQUITETURA ---
if sys.maxsize <= 2**32:
    # Cria uma caixa de mensagem de erro nativa do Windows antes do PySide6 carregar
    mensagem = (
        "ERRO FATAL: ARQUITETURA INCOMPATÍVEL\n\n"
        f"O {_NOME_APP} requer um sistema e interpretador de 64 bits (x64).\n"
        "A execução atual foi detectada como 32 bits (x86).\n\n"
        "Por favor, execute o programa em um ambiente Windows 64-bits."
    )
    # 0x10 = MB_ICONHAND (Ícone de Erro / X Vermelho)
    ctypes.windll.user32.MessageBoxW(0, mensagem, "Erro de Arquitetura", 0x10)
    sys.exit(1)


def _executar_helper_raw_ou_sair(argv: list[str]) -> None:
    """Executa o modo helper elevado (--raw-hash) e encerra sempre sem cair na abertura da GUI."""
    if "--raw-hash" not in argv:
        return

    from extrator.aquisicao.raw_engine import _escrever_json_atomico, cli_raw_mode_main
    from extrator.config import gravar_crash_log

    try:
        raise SystemExit(cli_raw_mode_main(argv))
    except SystemExit:
        raise
    except Exception as exc:
        gravar_crash_log(type(exc), exc, exc.__traceback__)
        out_json = ""
        for idx, arg in enumerate(argv):
            if arg == "--out-json" and idx + 1 < len(argv):
                out_json = argv[idx + 1].strip()
                break
            if arg.startswith("--out-json="):
                out_json = arg.split("=", 1)[1].strip()
                break
        if out_json:
            try:
                _escrever_json_atomico(out_json, {"ok": False, "error": repr(exc)}, indent=2)
            except Exception:
                pass
        raise SystemExit(1)


if __name__ == "__main__":
    from extrator.caminhos import ICON_PATH, obter_caminho_io_windows
    from extrator.config import gravar_crash_log
    from extrator.constantes import EMAIL_CONTATO

    def manipulador_excecoes_global(exc_type, exc_value, exc_traceback):
        # 1-5. Formata e grava o arquivo crash_log_*.txt (Camada 0 sem PySide6)
        caminho_log = gravar_crash_log(exc_type, exc_value, exc_traceback)

        # 6. Exibe a caixa de aviso na interface ANTES de fechar o programa
        # Verifica se a QApplication ainda está rodando para podermos desenhar a janela
        try:
            from PySide6.QtWidgets import QApplication, QMessageBox
            app_instancia = QApplication.instance()
        except Exception:
            app_instancia = None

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

    # Se for modo helper (elevado), roda e sai sempre antes de subir GUI
    _executar_helper_raw_ou_sair(sys.argv[1:])

    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication
    from extrator.ui.janela_principal import JanelaHashes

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

    icon_io = obter_caminho_io_windows(ICON_PATH)
    if os.path.exists(icon_io):
        app.setWindowIcon(QIcon(icon_io))

    janela = JanelaHashes()
    janela.show()
    sys.exit(app.exec())
