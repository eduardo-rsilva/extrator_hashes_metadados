# -*- coding: utf-8 -*-
"""Widget de entrada de Cadeia de Custódia com suporte a Drag & Drop (PDF, DOCX, XLSX, TXT)."""

import hashlib
import os

from PySide6.QtCore import Qt
from PySide6.QtGui import QPainter, QTextDocument
from PySide6.QtWidgets import QMessageBox, QTextEdit

from ..caminhos import obter_caminho_io_windows
from ..validacao.custodia import extrair_texto_arquivo_referencia


class TextEditCustodia(QTextEdit):
    """Caixa de texto customizada que aceita arquivos PDF/DOCX/XLSX/TXT via Drag & Drop."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)

        self.nome_arquivo_origem = None
        self.hash_arquivo_origem = None
        self._carregando_arquivo = False
        self.textChanged.connect(self._ao_alterar_texto_manual)

        # Mensagem visual em HTML adaptada para dimensões menores
        self._texto_fundo = """
        <div style="text-align: center; color: #888888; font-family: sans-serif;">
            <span style="font-size: 12pt; font-weight: bold; color: #0078D7;">VALIDAR CADEIA DE CUSTÓDIA (opcional)</span><br><br>
            <span style="font-size: 9.5pt; line-height: 140%;">
                <b>Arraste e solte AQUI</b> o relatório de hashes encaminhados pela origem (ex. delegacia) em formato <i>PDF, DOCX, XLSX ou TXT</i><br>
                ou <b>copie e cole o texto</b> ou <b>digite</b> livremente neste mesmo espaço para realizar a validação automática da cadeia de custódia.<br>
                <span style="font-size: 8.5pt; color: #a0a0a0;">(Nota: Hashes CRC32 são desconsiderados nesta verificação)</span>
            </span>
        </div>
        """

    def paintEvent(self, event):
        """Sobrescreve a pintura para renderizar o HTML de fundo quando o campo estiver vazio."""
        super().paintEvent(event)

        if not self.toPlainText():
            painter = QPainter(self.viewport())

            # Utiliza o QTextDocument para interpretar e renderizar as tags HTML
            doc = QTextDocument()
            doc.setHtml(self._texto_fundo)

            # Ajusta a largura do documento para que a quebra de linha respeite as bordas do campo
            largura_util = self.viewport().width() - 20
            doc.setTextWidth(largura_util)

            # Cálculos para centralizar o bloco HTML verticalmente com segurança
            altura_texto = doc.size().height()
            altura_campo = self.viewport().height()
            y_offset = max(10, int((altura_campo - altura_texto) / 2))

            painter.save()
            painter.translate(10, y_offset)
            doc.drawContents(painter)
            painter.restore()

    def validar_arrasto(self, event):
        """função auxiliar para checar se o item arrastado é válido."""
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()

            # Regra 1: Deve ser estritamente UM único item
            if len(urls) == 1:
                caminho = urls[0].toLocalFile()

                # Regra 2: Deve ser um arquivo (bloqueia diretórios e unidades lógicas), suportando caminhos > MAX_PATH
                if os.path.isfile(obter_caminho_io_windows(caminho)):
                    return True
        return False

    def dragEnterEvent(self, event):
        if self.validar_arrasto(event):
            # Salva o estilo atual de forma dinâmica (suporta o Modo Escuro/Claro)
            self._estilo_anterior = self.styleSheet()
            # Aplica o feedback visual: Borda verde tracejada indicando validação
            self.setStyleSheet(
                self._estilo_anterior + " border: 2px dashed #28a745; background-color: rgba(40, 167, 69, 0.05);")

            event.acceptProposedAction()
        else:
            # Muda a ação para ignorar (🚫) e aceita o evento para não repassar ao pai
            event.setDropAction(Qt.DropAction.IgnoreAction)
            event.accept()

    def dragMoveEvent(self, event):
        if self.validar_arrasto(event):
            event.acceptProposedAction()
        else:
            # Mantém o cursor de proibido (🚫) enquanto o mouse se move por cima
            event.setDropAction(Qt.DropAction.IgnoreAction)
            event.accept()

    def dragLeaveEvent(self, event):
        # Restaura o estilo original se o usuário tirar o mouse de cima (desistir de soltar)
        if hasattr(self, '_estilo_anterior'):
            self.setStyleSheet(self._estilo_anterior)
        super().dragLeaveEvent(event)

    def dropEvent(self, event):
        # Restaura o estilo original logo após o usuário soltar o arquivo
        if hasattr(self, '_estilo_anterior'):
            self.setStyleSheet(self._estilo_anterior)

        if self.validar_arrasto(event):
            urls = event.mimeData().urls()
            caminho_arquivo = urls[0].toLocalFile()
            event.acceptProposedAction()
            self.carregar_arquivo(caminho_arquivo)
        else:
            event.setDropAction(Qt.DropAction.IgnoreAction)
            event.accept()

            # Fallback amigável caso o sistema operacional force a soltura
            if event.mimeData().hasUrls():
                QMessageBox.warning(
                    self,
                    "Aviso Forense",
                    "A área de Cadeia de Custódia aceita apenas UM arquivo por vez.\n\nMúltiplos arquivos, diretórios ou unidades não são suportados neste campo. Por favor, arraste o arquivo do laudo isoladamente."
                )

    def _ao_alterar_texto_manual(self):
        """Invalida a origem registrada caso o usuário edite, apague ou substitua o texto manualmente."""
        if not self._carregando_arquivo:
            self.nome_arquivo_origem = None
            self.hash_arquivo_origem = None

    def carregar_arquivo(self, caminho):
        """Lê o arquivo arrastado e extrai o texto de forma nativa e segura."""
        nome_origem = os.path.basename(caminho)

        # --- CÁLCULO DO HASH (SHA-256) DO ARQUIVO DE REFERÊNCIA ---
        try:
            sha256_ref = hashlib.sha256()
            with open(obter_caminho_io_windows(caminho), 'rb') as f_hash:
                while chunk := f_hash.read(65536):
                    sha256_ref.update(chunk)
            hash_origem = sha256_ref.hexdigest().upper()
        except Exception:
            hash_origem = "[Erro ao calcular hash]"

        self._carregando_arquivo = True
        try:
            texto_extraido = extrair_texto_arquivo_referencia(caminho)
            self.nome_arquivo_origem = nome_origem
            self.hash_arquivo_origem = hash_origem
            self.setPlainText(texto_extraido)
            # Imprime no console (se aberto) que o carregamento foi bem sucedido
            print(f"Relatório carregado: {nome_origem}")
        except Exception as e:
            self.nome_arquivo_origem = None
            self.hash_arquivo_origem = None
            self.setPlainText(f"Erro inesperado ao ler o arquivo de referência: {str(e)}")
        finally:
            self._carregando_arquivo = False

    def clear(self):
        """Sobrescreve a limpeza para esquecer o nome e o hash do arquivo quando o botão Limpar for clicado."""
        self.nome_arquivo_origem = None
        self.hash_arquivo_origem = None
        super().clear()
