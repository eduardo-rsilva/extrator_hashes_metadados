# -*- coding: utf-8 -*-
"""Diálogos e janelas auxiliares da interface (Novidades, KML/E01, Sobre, Formatos, GPS e Custódia)."""

import html
import math
import os
import webbrowser

from PySide6.QtCore import QEvent, QObject, QTimer, Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTextBrowser,
    QTextEdit,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from ..caminhos import ICON_PATH, obter_caminho_io_windows
from ..config import carregar_config, salvar_config
from ..constantes import (
    DESENVOLVEDOR,
    EMAIL_CONTATO,
    FORMATOS_AUDIO,
    FORMATOS_GERAIS,
    FORMATOS_IMAGEM,
    FORMATOS_VIDEO,
    LINK_GITHUB,
    NOME_APP,
    TEXTO_LICENCA,
    VERSAO_APP,
)
from .temas import (
    ESTILO_BTN_OK_DIALOGO_CLARO,
    ESTILO_BTN_OK_DIALOGO_ESCURO,
    obter_estilo_btn_verificar_atualizacao,
    obter_estilo_novidades,
    obter_estilo_texto_leitura,
    obter_estilo_texto_licenca,
    obter_estilos_menu_kml,
)


class JanelaNovidades(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Novidades da Versão")
        self.resize(750, 600)

        self.setWindowModality(Qt.WindowModality.NonModal)

        layout = QVBoxLayout(self)

        self.texto_novidades = QTextEdit()
        self.texto_novidades.setReadOnly(True)
        layout.addWidget(self.texto_novidades)

        self.chk_nao_mostrar = QCheckBox("Não mostrar esta janela novamente")
        self.chk_nao_mostrar.setStyleSheet("font-weight: bold; padding-top: 10px;")
        layout.addWidget(self.chk_nao_mostrar)

        self.btn_fechar = QPushButton("Fechar")
        self.btn_fechar.setMinimumHeight(35)
        self.btn_fechar.clicked.connect(self.close)
        layout.addWidget(self.btn_fechar)

        # Detecta o tema inicial e aplica a pintura
        is_dark = False
        if parent and hasattr(parent, "chk_modo_escuro"):
            is_dark = parent.chk_modo_escuro.isChecked()
        self.aplicar_tema(is_dark)

    def aplicar_tema(self, is_dark):
        """Redesenha os componentes internos e o HTML de acordo com o tema."""
        qss_texto, cor_titulo, qss_btn = obter_estilo_novidades(is_dark)
        self.texto_novidades.setStyleSheet(qss_texto)
        self.btn_fechar.setStyleSheet(qss_btn)

        # Re-injeta o HTML com a nova cor do título
        self.texto_novidades.setHtml(f"""
            <h2 style='color: {cor_titulo};'>O que há de novo na v.{VERSAO_APP}!</h2>

            <p style='font-size: 11pt;'>Grande atualização de arquitetura, estabilidade, compatibilidade com Windows 11 24H2+ e segurança forense.</p>

            <ul style='line-height: 1.4;'>
                <li><b>Compatibilidade com Windows 11 24H2+ (Substituição do <code>wmic</code>):</b> A listagem de discos físicos (<code>PhysicalDrive</code>) foi migrada para PowerShell nativo (<code>Get-CimInstance</code>), restaurando a detecção de unidades conectadas mesmo quando o Windows não as monta com letra (mídias RAW, corrompidas ou de outros sistemas).</li>
                <br>
                <li><b>Aquisição Forense (.dd e .E01) Mais Segura:</b> Interrupção imediata em caso de desconexão física do cabo USB durante a aquisição <code>.dd</code> (evitando gerar imagem zerada), correção na aquisição <code>.E01</code> para perfis com espaços em <code>%TEMP%</code>, alertas de <i>"Disco Vivo"</i> e espaço livre funcionando sem UAC prévio e destravamento automático da interface caso o processo auxiliar elevado seja encerrado externamente.</li>
                <br>
                <li><b>Menos Falsos Positivos e Proteção Contra Links Simbólicos:</b> Matriz de <i>Magic Bytes</i> ampliada para eliminar falsos alertas em <code>.doc</code>/<code>.msg</code>, <code>.rar</code>, <code>.gz</code>, <code>.rtf</code>, <code>.flac</code>, <code>.opus</code>, <code>.m4a</code>, <code>.wmv</code>, fotos RAW (<code>.dng</code>, <code>.cr2</code>, <code>.nef</code>, <code>.arw</code>) e arquivos vazios, além de bloqueio explícito contra seguir <i>symlinks</i> e junções NTFS (preservando atalhos <code>.lnk</code>).</li>
                <br>
                <li><b>Interface Mais Estável:</b> Atualização automática executada em segundo plano sem congelar a janela, fim do vazamento de entidades HTML na tela (como <code>-&amp;gt;</code>), melhorias de contraste no Modo Escuro/Admin e proteções contra ações acidentais do usuário durante extrações.</li>
                <br>
                <li><b>Código Modular e Mais de 160 Testes Automatizados:</b> Reestruturação completa do projeto em módulos com uma suíte abrangente de testes automatizados, garantindo maior consistência e confiabilidade a cada versão.</li>
            </ul>
        """)

    def showEvent(self, event):
        """Calcula o centro exato da janela pai e se posiciona sobre ele."""
        super().showEvent(event)
        if self.parentWidget():
            geometria_pai = self.parentWidget().geometry()
            centro_x = geometria_pai.x() + (geometria_pai.width() // 2)
            centro_y = geometria_pai.y() + (geometria_pai.height() // 2)
            nova_pos_x = centro_x - (self.width() // 2)
            nova_pos_y = centro_y - (self.height() // 2)
            self.move(nova_pos_x, nova_pos_y)

    def closeEvent(self, event):
        if self.chk_nao_mostrar.isChecked():
            config = carregar_config()
            config['versao_novidades_oculta'] = VERSAO_APP
            salvar_config(config)
        event.accept()


class DialogoMetadadosKML(QDialog):
    def __init__(self, parent=None, texto_botao="Continuar e Salvar KML", modo_e01=False):
        super().__init__(parent)
        self.setWindowTitle("Identificação Forense do KML")
        self.setMinimumWidth(450)
        self.modo_e01 = modo_e01

        layout = QVBoxLayout(self)

        # Texto instrutivo
        lbl_info = QLabel(
            "Preencha os dados forenses abaixo para a identificação do arquivo gerado.<br><i>(Deixe em branco o que não quiser preencher)</i>")
        layout.addWidget(lbl_info)
        layout.addSpacing(10)

        # Campos de entrada
        self.inp_caso = QLineEdit()
        self.inp_caso.setMaxLength(255)
        self.inp_caso.setPlaceholderText("Ex: Operação X / Inquérito 123/2026 (Máx: 255 caracteres)")
        self.inp_caso.setToolTip("Limite de segurança: 255 caracteres.")

        self.inp_laudo = QLineEdit()
        self.inp_laudo.setMaxLength(255)
        self.inp_laudo.setPlaceholderText("Ex: Laudo Pericial nº 4567/2026 (Máx: 255 caracteres)")
        self.inp_laudo.setToolTip("Limite de segurança: 255 caracteres.")

        self.inp_perito = QLineEdit()
        self.inp_perito.setMaxLength(255)
        self.inp_perito.setPlaceholderText("Ex: Perito Criminal Fulano de Tal (Máx: 255 caracteres)")
        self.inp_perito.setToolTip("Limite de segurança: 255 caracteres.")

        self.inp_desc = QTextEdit()
        self.inp_desc.setMaximumHeight(80)
        self.inp_desc.setPlaceholderText("Descrição adicional ou observações relevantes... (Máx: 1500 caracteres)")

        # Ajusta dinamicamente a informação do Tooltip
        desc_tooltip = "Limite de segurança: 1500 caracteres."
        if self.modo_e01:
            desc_tooltip += " Quebras de linha serão convertidas em traços no E01 final."
        self.inp_desc.setToolTip(desc_tooltip)

        # --- Combo box para definir o limite de fragmentação do E01 ---
        self.combo_split = QComboBox()
        self.combo_split.setStyleSheet("padding: 4px; font-size: 10pt;")
        # O segundo valor é o argumento exato que vai pro ewfacquire
        self.combo_split.addItem("Padrão (1.4 GB) - ewfacquire nativo", "")
        self.combo_split.addItem("640 MB (Tamanho de CD)", "640M")
        self.combo_split.addItem("4.3 GB (Tamanho de DVD)", "4.3G")
        self.combo_split.addItem("1 GB", "1G")
        self.combo_split.addItem("2 GB", "2G")
        self.combo_split.addItem("4 GB (Compatível com discos FAT32)", "4G")
        self.combo_split.addItem("8 GB", "8G")
        self.combo_split.addItem("16 GB", "16G")
        self.combo_split.addItem("Arquivo Único (Não dividir)", "7.9E")

        self.chk_validacao = QCheckBox("Fazer validação criptográfica automática pós-extração")
        self.chk_validacao.setChecked(True)
        self.chk_validacao.setStyleSheet("font-size: 10pt; font-weight: bold; margin-top: 10px;")

        # Adicionando os campos ao layout com rótulos
        layout.addWidget(QLabel("<b>Nome da Operação / Caso:</b>"))
        layout.addWidget(self.inp_caso)

        layout.addWidget(QLabel("<b>Número do Laudo / Procedimento:</b>"))
        layout.addWidget(self.inp_laudo)

        layout.addWidget(QLabel("<b>Nome do Perito / Analista:</b>"))
        layout.addWidget(self.inp_perito)

        # Adiciona o seletor de tamanho apenas se for o modo E01
        if self.modo_e01:
            layout.addWidget(QLabel("<b>Tamanho Máximo da Imagem (Fragmentação):</b>"))
            layout.addWidget(self.combo_split)

        layout.addWidget(QLabel("<b>Descrição (Opcional):</b>"))
        layout.addWidget(self.inp_desc)

        # Adiciona a checagem de validação apenas se for o modo E01
        if self.modo_e01:
            layout.addWidget(self.chk_validacao)

        layout.addSpacing(15)

        # Botões de Ação
        btn_layout = QHBoxLayout()
        btn_ok = QPushButton(texto_botao)
        is_dark = bool(parent is not None and hasattr(parent, "chk_modo_escuro") and parent.chk_modo_escuro.isChecked())
        btn_ok.setStyleSheet(ESTILO_BTN_OK_DIALOGO_ESCURO if is_dark else ESTILO_BTN_OK_DIALOGO_CLARO)
        self.btn_ok = btn_ok
        btn_cancelar = QPushButton("Cancelar")

        btn_ok.clicked.connect(self.accept)
        btn_cancelar.clicked.connect(self.reject)

        btn_layout.addStretch()
        btn_layout.addWidget(btn_ok)
        btn_layout.addWidget(btn_cancelar)

        layout.addLayout(btn_layout)

    def obter_dados(self):
        """Retorna um dicionário com os dados preenchidos ou 'Não informado'."""
        return {
            "caso": self.inp_caso.text().strip() or "Não informado",
            "laudo": self.inp_laudo.text().strip() or "Não informado",
            "perito": self.inp_perito.text().strip() or "Não informado",
            "descricao": self.inp_desc.toPlainText().strip() or "Sem descrição adicional.",
            "split": self.combo_split.currentData() if self.modo_e01 else None,
            "fazer_validacao": self.chk_validacao.isChecked() if self.modo_e01 else True
        }


class FiltroTooltipCentro(QObject):
    """Força exibição imediata e centralizada de tooltips abaixo de botões."""

    def eventFilter(self, obj, event):
        # Quando o mouse entra no botão
        if event.type() == QEvent.Type.Enter:
            centro = obj.rect().center()
            # Desloca levemente para baixo para não tampar o texto do botão
            centro.setY(centro.y() + 20)
            pos_global = obj.mapToGlobal(centro)
            # Força a exibição da tooltip nessa coordenada exata
            QToolTip.showText(pos_global, obj.toolTip(), obj)
            return True
        # Bloqueia o delay padrão e a posição da tooltip do sistema operacional
        elif event.type() == QEvent.Type.ToolTip:
            return True
        # Apaga a tooltip quando o mouse sai
        elif event.type() == QEvent.Type.Leave:
            QToolTip.hideText()
        return False


def exibir_dialogo_sobre(
    parent,
    *,
    is_dark: bool,
    hash_codigo_fonte: str,
    sinal_atualizacao_manual,
    on_verificar_atualizacoes,
    on_exportar_codigo,
) -> None:
    """Constrói e exibe a janela Sobre (Funcionalidades, Licença, Como Citar e Agradecimentos)."""
    dialog = QDialog(parent)
    dialog.setWindowTitle(F"Funcionalidades Forenses, Licença e Termos de Uso - {NOME_APP} - v.{VERSAO_APP}")
    dialog.resize(800, 680)

    layout_principal = QVBoxLayout()

    # --- CABEÇALHO: ÍCONE + INFOS BÁSICAS (Fora das abas, visível sempre) ---
    layout_cabecalho = QHBoxLayout()

    # 1. Ícone do App - Usando QIcon para evitar desfoque
    lbl_icone = QLabel()
    icon_io = obter_caminho_io_windows(ICON_PATH)
    if os.path.exists(icon_io):
        # QIcon.pixmap busca a maior resolução no .ico para reduzir com qualidade
        pixmap = QIcon(icon_io).pixmap(80, 80)
        lbl_icone.setPixmap(pixmap)
    layout_cabecalho.addWidget(lbl_icone)
    layout_cabecalho.addSpacing(20)

    # --- Cor dinâmica para os links ---
    cor_link = "#66b2ff" if is_dark else "#0056b3"

    # 2. Informações principais: Nome, Versão, Desenvolvedor e Contato
    lbl_infos_topo = QLabel(
        f"<div style='line-height: 140%;'>"
        f"<h2 style='margin-bottom: 2px;'>{NOME_APP}</h2>"
        f"<b>Versão:</b> {VERSAO_APP}<br>"
        f"<b>Desenvolvedor:</b> {DESENVOLVEDOR}<br>"
        f"<b>Contato / Reportar Bugs:</b> <a href='mailto:{EMAIL_CONTATO}' style='color: {cor_link};'>{EMAIL_CONTATO}</a><br>"
        f"<b>Projeto e Atualizações:</b> <a href='{LINK_GITHUB}' style='color: {cor_link};'>Repositório no GitHub</a>"
        f"</div>"
    )
    lbl_infos_topo.setOpenExternalLinks(True)
    # Alinha a label ao centro-verticalmente para não ficar "caindo" em relação ao botão
    lbl_infos_topo.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    layout_cabecalho.addWidget(lbl_infos_topo)

    layout_cabecalho.addStretch()  # Empurra o que vier a seguir (o botão) lá para a direita

    # --- NOVO BOTÃO: Verificar Atualização ---
    layout_botoes_topo = QVBoxLayout()
    layout_botoes_topo.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight)

    btn_verificar_atualizacao = QPushButton("🔄 Verificar Atualizações")
    btn_verificar_atualizacao.setMinimumHeight(35)
    btn_verificar_atualizacao.setCursor(Qt.CursorShape.PointingHandCursor)
    btn_verificar_atualizacao.setStyleSheet(obter_estilo_btn_verificar_atualizacao(is_dark))

    def acao_verificar():
        btn_verificar_atualizacao.setText("⏳ Verificando...")
        btn_verificar_atualizacao.setEnabled(False)
        on_verificar_atualizacoes()

    btn_verificar_atualizacao.clicked.connect(acao_verificar)
    layout_botoes_topo.addWidget(btn_verificar_atualizacao)
    layout_cabecalho.addLayout(layout_botoes_topo)

    dialogo_ativo = [True]

    def tratar_resultado_manual(tem_atualizacao, mensagem):
        if not dialogo_ativo[0]:
            return

        # Restaura o botão caso a janela não tenha sido fechada
        try:
            btn_verificar_atualizacao.setText("🔄 Verificar Atualizações")
            btn_verificar_atualizacao.setEnabled(True)
        except Exception:
            pass

        if tem_atualizacao:
            QMessageBox.information(
                dialog,
                "Nova Atualização!",
                "Uma nova versão foi encontrada!\n\nFeche esta janela para ver as novidades e iniciar a atualização na tela principal.",
            )
            dialog.accept()  # Fecha a janela SOBRE para o usuário ver o aviso amarelo principal
        else:
            QMessageBox.information(dialog, "Verificação de Atualização", mensagem)

    sinal_atualizacao_manual.connect(tratar_resultado_manual)
    # ---------------------------------------------------------

    layout_principal.addLayout(layout_cabecalho)

    # Linha Divisória
    linha = QFrame()
    linha.setFrameShape(QFrame.Shape.HLine)
    linha.setFrameShadow(QFrame.Shadow.Sunken)
    layout_principal.addWidget(linha)

    # --- SISTEMA DE ABAS ---
    abas = QTabWidget()
    layout_principal.addWidget(abas)

    # ==============================================================
    # ABA 1: FUNCIONALIDADES E SEGURANÇA FORENSE (O SEU CÓDIGO ORIGINAL)
    # ==============================================================
    aba_sobre = QWidget()
    layout_sobre = QVBoxLayout(aba_sobre)
    layout_sobre.setContentsMargins(0, 0, 0, 0)  # Tira as bordas internas duplas

    # CORPO: TEXTO TÉCNICO COM ROLAGEM
    texto_sobre = QTextEdit()
    texto_sobre.setReadOnly(True)
    texto_sobre.setStyleSheet(obter_estilo_texto_leitura(is_dark))

    # Descrição geral das funcionalidades da versão
    conteudo_html = (
        "<p>Ferramenta pericial desenvolvida para extração rápida de hashes criptográficos e metadados de uma vasta gama de arquivos, "
        "além de permitir a <b>Aquisição Forense (Bit-a-bit)</b> de unidades lógicas e físicas, incluindo:</p>"
        "<ul>"
        "<li>Imagens, Áudios e Vídeos (Nativos e RAW)</li>"
        "<li>Documentos (PDF, Pacote Office, RTF)</li>"
        "<li>Executáveis e Atalhos do Windows (LNK)</li>"
        "<li>E-mails Exportados (EML, MSG)</li>"
        "<li>Arquivos Compactados (ZIP, RAR, 7Z) e Torrents</li>"
        "<li>Arquivos Geográficos / Mapas (KML, KMZ, GPX, XML)</li>"
        "</ul>"
        "<p><i>Dica: Para visualizar a lista exata de todas as extensões analisadas, clique no botão <b>'Formatos Suportados'</b> na tela inicial.</i></p>"

        "<h3>🛡️ Segurança e Integridade Forense (Software Read-Only):</h3>"
        "<ul>"
        "<li><b>Acesso em Nível de Kernel:</b> Nas operações RAW, o software utiliza a flag <i>GENERIC_READ</i> da API do Windows, solicitando ao sistema operacional acesso estrito de leitura.</li>"
        "<li><b>Escrita Zero:</b> O software opera de forma estritamente unidirecional, sem enviar comandos de gravação ao dispositivo. Ressalta-se que esta proteção lógica padrão <b>não substitui</b> o bloqueio de escrita (ver seção <i>Software Write-Blocker</i> abaixo) para assegurar a integridade da prova contra alterações do sistema operacional.</li>"
        "<li><b>File Lock:</b> Arquivos individuais são travados durante a leitura (MSVCRT Locking) para evitar corrupção ou alteração do hash por processos paralelos.</li>"
        "<li><b>Detecção de Arquivos em Uso:</b> Tratamento seguro de exceções de permissão e travas do sistema, diferenciando arquivos abertos para leitura daqueles trancados exclusivamente pelo S.O.</li>"
        "<li><b>Isolamento de Nuvem (Anti-Download):</b> Detecta e bloqueia a leitura de arquivos 'Apenas Online' (OneDrive/Google Drive) marcados com <i>Recall on Data Access</i>, evitando alteração da evidência local e tráfego de rede.</li>"
        "<li><b>Seleção Literal (Anti-Redirecionamento):</b> A interface recusa seguir Links Simbólicos e Junções NTFS (registrando aviso forense explícito no laudo), preservando o processamento normal de atalhos <code>.lnk</code> e garantindo o hash estrito do item selecionado.</li>"
        "<li><b>Blindagem de Caminhos Longos (&gt; MAX_PATH) e Unicode:</b> Suporte nativo a caminhos acima de 260 caracteres e nomes com acentuação ou símbolos Unicode (via prefixo estendido Win32 e ExifTool em UTF-8), mantendo os caminhos completos legíveis nos laudos exportados.</li>"
        "<li><b>Detecção de Arquivos Vazios:</b> Reconhecimento automático de hashes universalmente conhecidos (0 bytes) para todos os algoritmos.</li>"
        "<li><b>Tratamento Transparente de Erros:</b> Diferencia claramente bibliotecas ausentes, arquivos corrompidos e metadados intencionalmente removidos.</li>"
        "</ul>"
        
        "<h3>🕵️‍♂️ Identificação Estrutural e Detecção de Adulterações (Magic Bytes):</h3>"
        "<p>Para combater técnicas de ocultação de dados e ofuscação (<i>Anti-Forensics</i>), a ferramenta não confia na extensão declarada no nome do arquivo. Em vez disso, realiza a análise estrutural direta no cabeçalho binário:</p>"
        "<ul>"
        "<li><b>Leitura de Magic Bytes:</b> Utiliza o motor <i>libmagic</i> (através de um cache em memória otimizado em <i>Singleton</i> para máxima velocidade durante extrações em lote) para ler os primeiros bytes do arquivo e determinar seu verdadeiro formato (<i>MIME Type</i>).</li>"
        "<li><b>Matriz de Validação Forense:</b> O formato autêntico descoberto na leitura binária é cruzado com uma matriz rigorosa de extensões permitidas.</li>"
        "<li><b>Inspeção Profunda de Famílias (Deep Inspection):</b> O sistema não para na assinatura superficial. Para arquivos que compartilham o mesmo contêiner base (como <i>application/zip</i> ou antigos pacotes Microsoft <i>OLE</i>), a ferramenta vasculha a estrutura interna silenciosamente para diferenciar com precisão um arquivo .zip genérico de um documento .docx, .xlsx ou até mesmo de um pacote de aplicativo Android .apk.</li>"
        "<li><b>Gatilhos de Alerta Forense:</b> Se a extensão autêntica for incompatível com a extensão disfarçada no nome do arquivo (ex: um executável ou script malicioso camuflado de .pdf ou imagem), o extrator injeta automaticamente no laudo a tag <b>\"⚠️ ALERTA FORENSE: POSSÍVEL ADULTERAÇÃO DE EXTENSÃO DETECTADA (Magic Bytes) ⚠️\"</b>, expondo a verdadeira natureza estrutural do arquivo. <i>(Nota: O sistema possui uma whitelist inteligente para extensões atípicas baseadas em texto plano, aplicando um aviso brando para evitar falsos positivos na triagem).</i></li>"
        "</ul>"
        
        "<h3>🛑 Software Write-Blocker (Proteção de Escrita USB):</h3>"
        "<ul>"
        "<li><b>Bloqueio via Registro do Windows:</b> Altera as políticas de armazenamento do sistema operacional (<i>StorageDevicePolicies</i>) para impedir a gravação de dados, indexação indesejada ou criação de arquivos ocultos (como o <i>System Volume Information</i>) em mídias USB.</li>"
        "<li><b>Protocolo de Ativação:</b> Para garantir a inalterabilidade da evidência, o bloqueio deve ser ativado rigorosamente <b>antes</b> da conexão do pendrive ou HD externo à máquina. Dispositivos que já estiverem plugados durante a ativação não estarão protegidos.</li>"
        "<li><b>Elevação de Privilégio Sob Demanda (UAC):</b> A alteração da política exige direitos de Administrador. O programa solicita essa elevação de forma isolada e segura apenas para a execução do comando no registro (via <i>reg.exe</i>), mantendo a interface principal rodando no escopo do usuário padrão.</li>"
        "<li><b>Aviso Pericial (Valor Probatório vs. Padrão-Ouro):</b> O bloqueio lógico via software é um método seguro e com <b>pleno valor probatório</b> para a preservação de evidências, desde que o protocolo de ativação seja rigorosamente seguido. Contudo, as diretrizes forenses internacionais mantêm o <b>Hardware Write-Blocker (Bloqueador Físico)</b> como o verdadeiro <b>Padrão-Ouro</b>, pois, ao atuar na camada física, ele elimina os riscos de eventuais falhas de procedimento e/ou instabilidades do Sistema Operacional.</li>"
        "</ul>"

        "<h3>💾 Aquisição RAW e Imagem Forense (.dd ou .e01):</h3>"
        "<ul>"
        "<li><b>Extração Setor-por-Setor:</b> Realiza a leitura sequencial completa da mídia, capturando dados ativos, remanescentes em espaços não alocados (Unallocated Space) e artefatos de arquivos deletados.</li>"
        "<li><b>Integridade On-the-Fly:</b> O cálculo dos hashes selecionados ocorre simultaneamente à leitura e gravação, garantindo a autenticidade da evidência sem a necessidade de reprocessamento da imagem gerada.</li>"
        "<li><b>Mapeamento de Hardware e Proteção Preventiva:</b> Capacidade de aquisição de discos físicos inteiros (incluindo tabelas MBR/GPT) ou volumes lógicos específicos, com detecção nativa via PowerShell CIM compatível com Windows 11 24H2+ (sem depender do legado <i>wmic</i>), alerta preventivo contra aquisição de <i>Disco Vivo</i> e verificação de espaço livre no destino antes mesmo da elevação UAC.</li>"
        "<li><b>Documentação de Custódia:</b> Registro automático de metadados do hardware de origem e logs de auditoria detalhados para fundamentar a preservação da evidência em relatórios oficiais.</li>"
        "<li><b>Resiliência e Diagnóstico de Baixo Nível:</b> Tradução clara de códigos de erro do Windows, tratamento de <i>bad blocks</i> físicos com <i>zero-padding</i> controlado, interrupção imediata em caso de desconexão física USB durante a aquisição (.dd) para evitar imagens zeradas e monitoramento ativo do processo auxiliar elevado (destravando a interface se houver encerramento externo ou bloqueio por EDR).</li>"
        "</ul>"

        "<h3>🔍 Análises Forenses Integradas:</h3>"
        "<ul>"
        "<li><b>Extração Profunda de Mídia:</b> Usa múltiplas engines em cascata (pymediainfo, ExifTool, OpenCV, TinyTag) para vasculhar dados de geolocalização com links para mapas, resoluções internas e indícios de edição via software (iMovie, Adobe Premiere etc.). Especial destaque para a Análise Avançada de FPS em vídeos, que identifica vídeos gravados com Taxa de Quadros Variável (VFR), extraindo as taxas nominal, mínima e máxima direto dos cabeçalhos, além de cruzar a contagem de quadros físicos com a duração em milissegundos para obter a taxa média real do arquivo. Para vídeos, o ExifTool extrai adicionalmente GPS embutido, data/hora de criação real, fuso horário, marca e modelo do dispositivo, software de edição, rotação, UUID de gravação (ContentIdentifier), número de série de câmeras profissionais e drones, telemetria de drone, indícios de câmeras de vigilância/DVR e detecção de remoção intencional de metadados (metadata stripping). O MediaInfo complementa com trilha General (container, bitrate global, data de codificação/gravação), trilha de áudio (codec, canais, sample rate, bitrate), formato do codec de vídeo, colorimetria, tipo de varredura e campos customizados de fabricante (Android, Xiaomi, DJI, Hikvision, Dahua etc.).</li>"
        "<li><b>Perícia Avançada em Vídeos:</b> Além da Análise de FPS Variável (VFR), a ferramenta agora extrai as Razões de Proporção (DAR/PAR) traduzidas para formatos visuais (16:9, 4:3, Vertical), identifica pixels anamórficos, evidencia discrepâncias entre a resolução de exibição e a resolução armazenada (codificada) e detecta se o vídeo possui espelhamento horizontal ou vertical via matriz de transformação.</li>"
        "<li><b>Extração Completa (Raw Dump):</b> Opção avançada na interface gráfica que permite exportar e anexar o dicionário bruto e integral de todas as bibliotecas de análise subjacentes ao final de cada arquivo, garantindo que o perito tenha acesso a metadados exóticos ou proprietários não listados no resumo básico.</li>"
        "<li><b>Detecção de Lavagem de Metadados (Metadata Stripping):</b> Análise heurística que identifica padrões de nomes de arquivos gerados pelo WhatsApp, Telegram, Instagram, Facebook e Twitter, emitindo alertas sobre metadados originais destruídos pela plataforma.</li>"
        "<li><b>Detecção NTFS ADS:</b> Varredura automática e em profundidade por Alternate Data Streams (dados ocultos em partições NTFS), identificando <i>Mark of the Web</i> e gerando comandos de extração para o PowerShell caso payloads maliciosos grandes sejam detectados.</li>"
        "<li><b>Entropia de Shannon:</b> Cálculo de aleatoriedade para detecção de arquivos criptografados, compactados ou ofuscados (Packed).</li>"
        "<li><b>Detecção de Arquivos Duplicados (Triagem Otimizada):</b> Identifica e agrupa automaticamente arquivos idênticos processados em lote. O motor de comparação prioriza o cruzamento de algoritmos criptográficos robustos (como SHA-256 e SHA-512), utilizando o CRC32 apenas como recurso final na ausência destes, o que garante alta precisão técnica e mitiga o risco de falsos positivos por colisão.</li>"
        "<li><b>Metadados Avançados e Dados Espaciais:</b> Extração de coordenadas GPS (com links para mapas), datas internas de criação, marcas de dispositivos e rastreios de autoria/edição. Inclui botões para geração de arquivos KML com exportação de perímetros geográficos (Polígonos e Pontos).</li>"
        "<li><b>Validação de Assinatura e Binários:</b> Checagem de certificados Authenticode em executáveis (EXE/DLL/SYS) e extração do Data/Hora exata de compilação registrada no cabeçalho PE.</li>"
        "</ul>"
        
        "<h3>🧾 Extração e Validação de Notas Fiscais Brasileiras (NF-e / CT-e / MDF-e):</h3>"
        "<ul>"
        "<li><b>Identificação Universal:</b> Varredura automática e profunda no conteúdo textual dos arquivos em busca de Chaves de Acesso Padrão SEFAZ (44 dígitos).</li>"
        "<li><b>Validação Matemática (Módulo 11):</b> O extrator não confia apenas no comprimento da string. Ele aplica o algoritmo oficial da SEFAZ para atestar a autenticidade do Dígito Verificador, blindando o relatório contra falsos positivos (como códigos de barras de boletos ou sequências aleatórias).</li>"
        "<li><b>Decodificação Estruturada:</b> Chaves válidas são fatiadas e traduzidas automaticamente no laudo final, exibindo: UF de Origem (Estado), Mês e Ano da Emissão, CNPJ do Emitente formatado, Modelo do Documento (NF-e, NFC-e, CT-e, etc.), Série, Número da Nota, Tipo de Emissão, Código Numérico e Dígito Verificador.</li>"
        "<li><b>Exportação para Excel (CSV):</b> Os documentos fiscais identificados podem ser exportados com um clique para planilha CSV (UTF-8 com BOM e delimitador ';'), pronta para abertura direta no Microsoft Excel.</li>"
        "<li><b>Formatos Suportados:</b> A varredura de chaves funciona perfeitamente em PDFs (DANFEs), XMLs de notas e lotes, DOCX, XLSX e formatos de texto puro (TXT, CSV, JSON, LOG, EML).</li>"
        "<li><b>Alerta de PDF Escaneado:</b> O sistema identifica e emite um alerta forense caso o documento PDF analisado seja composto apenas por imagens (sem camada OCR de texto digital), informando ao analista o motivo da não extração da chave.</li>"
        "<li><b>Exceção Técnica (Formatos Legados):</b> Arquivos antigos do Microsoft Office (<b>.doc</b> e <b>.xls</b>) são intencionalmente ignorados nesta busca por possuírem arquitetura binária fechada (OLE Legado). Para extrair notas destes arquivos, converta-os previamente para PDF ou DOCX/XLSX.</li>"
        "</ul>"
        
        "<h3>🔗 Validação Automática da Cadeia de Custódia:</h3>"
        "<ul>"
        "<li><b>Conferência de Listagens de Hashes:</b> Permite o <i>Drag & Drop</i> (arrastar e soltar) de laudos e listagens de hashes de origem (nos formatos PDF, DOCX, XLSX, TXT) ou inserção de texto livre, para auditar a extração feita pelo responsável pela coleta original dos dados e preservar intacta a Cadeia de Custódia.</li>"
        "<li><b>Limpeza Forense de Texto:</b> Motor de extração blindado contra sujeiras de formatação e artefatos visuais de PDFs (como espaços invisíveis e quebras de linha fantasmas), garantindo a leitura exata do nome e do hash.</li>"
        "<li><b>Busca Heurística Inteligente:</b> O algoritmo rastreia o texto (na mesma linha ou em linhas anteriores) para associar o hash ao nome correto do arquivo. Exclusivamente para laudos em PDF, a ferramenta aciona uma busca bidirecional (progressiva) para compensar quebras irregulares de página, sempre utilizando 'barreiras de algoritmo' para evitar falsos positivos.</li>"
        "<li><b>Rastreabilidade (A Prova da Prova):</b> Ao arrastar um arquivo de referência, a ferramenta calcula e registra no relatório final o hash SHA-256 do próprio documento utilizado para a conferência, amarrando a auditoria.</li>"
        "<li><b>Alerta de CRC32:</b> Hashes CRC32 eventualmente presentes nos laudos de referência são intencionalmente ignorados no cruzamento de dados para evitar falsos positivos (por colidirem com datas ou números sequenciais em texto plano).</li>"
        "</ul>"

        "<h3>🔓 Transparência, Velocidade e Auditoria:</h3>"
        "<ul>"
        "<li><b>Compilação em Código Nativo:</b> Graças ao backend em C, os tempos de leitura em lote e cálculo de hashes simultâneos são rigorosamente mais rápidos que aplicações comuns.</li>"
        "<li><b>Atualizações Seguras (Side-by-Side):</b> Conta com checagem assíncrona via API do GitHub e atualização automática em <i>thread</i> dedicada que baixa e extrai a nova versão em uma pasta paralela, migrando o <code>config.dat</code> sem sobrescrever a instalação atual nem congelar a interface.</li>"
        "<li><b>Código Aberto:</b> Em conformidade com as boas práticas forenses, todo o código-fonte modularizado (.py) é aberto para auditoria através do botão 'Baixar Código Fonte para Auditoria (.zip)' abaixo, acompanhado do manifesto criptográfico <code>manifesto_fontes.sha256</code> e das instruções em <code>LEIA-ME_AUDITORIA.txt</code>.</li>"
        f"<li><b>Assinatura Digital do Código (SHA-256 do Manifesto):</b> Este hash corresponde ao SHA-256 do arquivo <code>manifesto_fontes.sha256</code> incluído no pacote ZIP exportado (que lista individualmente todos os arquivos <code>.py</code> usados na compilação desta versão {VERSAO_APP}), e não ao hash do arquivo <code>.zip</code> em si.<br>"
        f"<code style='color: #d9534f; background-color: #f9f2f4; padding: 2px 4px; border-radius: 4px; font-family: Consolas;'>{hash_codigo_fonte}</code></li>"
        "</ul>"

        "<h3>💻 Comandos Internos (Under the Hood):</h3>"
        "<p>Para fins de reprodutibilidade e auditoria pericial, abaixo estão as chamadas exatas de linha de comando (CLI) executadas pelo sistema em segundo plano:</p>"
        
        "<b>1. Extração de Metadados via ExifTool:</b>"
        "<div style='background-color: #2b2b2b; color: #f0f0f0; padding: 6px; border-radius: 4px; font-family: Consolas, monospace; margin-top: 5px; margin-bottom: 5px;'>"
        "exiftool -charset filename=utf8 -charset utf8 -j -G -a -ee -api largefilesupport=1 -c \"%+.6f\" -@ -  (caminho enviado via stdin UTF-8)"
        "</div>"
        "<ul>"
        "<li><b>-charset filename=utf8 e -@ -:</b> Recebe o caminho completo em UTF-8 via stdin, garantindo suporte total a caminhos longos, acentos e símbolos Unicode (emojis, travessões e outros alfabetos) mesmo em volumes sem nomes curtos 8.3.</li>"
        "<li><b>-j:</b> Retorna a saída formatada nativamente em JSON para análise segura.</li>"
        "<li><b>-G:</b> Imprime o grupo estrutural ao qual o metadado pertence.</li>"
        "<li><b>-a:</b> Permite a extração de tags duplicadas (ex: trilhas de vídeo múltiplas).</li>"
        "<li><b>-ee:</b> Extrai informações embutidas (vital para geolocalização dinâmica de drones/GoPros).</li>"
        "<li><b>-api largefilesupport=1:</b> Habilita suporte a arquivos maiores que 4 GB.</li>"
        "<li><b>-c \"%+.6f\":</b> Padroniza as coordenadas geográficas em graus decimais.</li>"
        "</ul>"

        "<b>2. Aquisição de Imagem Forense (.E01) via libewf (ewfacquire):</b>"
        "<div style='background-color: #2b2b2b; color: #f0f0f0; padding: 6px; border-radius: 4px; font-family: Consolas, monospace; margin-top: 5px; margin-bottom: 5px;'>"
        "ewfacquire -u -c fast -t \"destino\" -l \"destino.ewf.log\" -d sha256 -w -S 4G -C \"Operação\" -E \"Laudo\" \"\\\\.\\PhysicalDrive0\""
        "</div>"
        "<ul>"
        "<li><b>-u:</b> Modo não-interativo (unattended).</li>"
        "<li><b>-c fast:</b> Define o nível de compressão do contêiner EWF.</li>"
        "<li><b>-t / -l:</b> Caminho alvo e caminho exato para a escrita espelhada do log de auditoria.</li>"
        "<li><b>-d sha256:</b> Força a injeção do hash SHA-256 no cabeçalho interno dos blocos.</li>"
        "<li><b>-w:</b> Ativa o preenchimento por zeros (zero-fill) em setores ilegíveis (bad blocks) para preservar a geometria da imagem.</li>"
        "<li><b>-S / -C / -E:</b> Argumentos dinâmicos preenchidos através da janela 'Cabeçalho Forense'.</li>"
        "</ul>"

        "<b>3. Verificação de Integridade Criptográfica (ewfverify):</b>"
        "<div style='background-color: #2b2b2b; color: #f0f0f0; padding: 6px; border-radius: 4px; font-family: Consolas, monospace; margin-top: 5px; margin-bottom: 10px;'>"
        "ewfverify -d md5,sha256 \"caminho_destino.e01\""
        "</div>"
        "<p>Valida os hashes gravados dentro do contêiner para atestar que a imagem não sofreu corrupção durante a operação de cópia do sistema operacional.</p>"

        "<h3>⚙️ Requisitos de Sistema:</h3>"
        "<ul>"
        "<li><b>Arquitetura:</b> Exclusivo para Windows 64-bits (x64). Sistemas 32-bits (x86) não são suportados devido a limitações de endereçamento de memória na aquisição forense RAW.</li>"
        "<li><b>Privilégios:</b> Execução padrão como Usuário Comum. Privilégios de Administrador (UAC) são solicitados sob demanda apenas durante a extração de discos físicos.</li>"
        "<li><b>Compatibilidade do Sistema Operacional (Limitação Crítica):</b> As funcionalidades gerais de extração de hashes e metadados operam normalmente em versões mais antigas do Windows (como o Windows 7 e 8.1), desde que suportadas pelo ambiente gráfico. Contudo, as ferramentas avançadas de <b>Aquisição de Imagem Forense (.E01)</b>, listagem moderna de discos físicos via <i>PowerShell CIM (Get-CimInstance)</i> — totalmente compatível com <b>Windows 11 24H2+</b> mesmo após a remoção do <code>wmic</code> — e ativação do <b>Software Write-Blocker</b> dependem de recursos exclusivos do <i>PowerShell 5.1</i>. Por conta disso, <b>estas funções específicas exigem rigorosamente o Windows 10 ou superior</b>, sob risco de falha (código de erro 4294770688) em versões anteriores do sistema.</li>"
        "</ul>"
    )

    texto_sobre.setHtml(conteudo_html)
    layout_sobre.addWidget(texto_sobre)
    abas.addTab(aba_sobre, "Funcionalidades Forenses")

    # ==============================================================
    # ABA 2: TERMOS DE USO E LICENÇA
    # ==============================================================
    aba_licenca = QWidget()
    layout_licenca = QVBoxLayout(aba_licenca)
    layout_licenca.setContentsMargins(0, 0, 0, 0)

    texto_licenca_ui = QTextEdit()
    texto_licenca_ui.setPlainText(TEXTO_LICENCA)  # A variável global criada antes
    texto_licenca_ui.setReadOnly(True)

    # Um fundo ligeiramente diferente para destacar que é um documento legal
    texto_licenca_ui.setStyleSheet(obter_estilo_texto_licenca(is_dark))

    layout_licenca.addWidget(texto_licenca_ui)
    abas.addTab(aba_licenca, "Licença e Termos de Uso")

    # ==============================================================
    # ABA 3: COMO CITAR (ABNT)
    # ==============================================================
    aba_citar = QWidget()
    layout_citar = QVBoxLayout(aba_citar)
    layout_citar.setContentsMargins(20, 20, 20, 20)  # Margens para o texto não colar no bordo

    texto_citar_ui = QTextEdit()
    texto_citar_ui.setReadOnly(True)
    texto_citar_ui.setStyleSheet("background-color: transparent; border: none; font-size: 10pt;")

    # Variáveis dinâmicas para o bloco de citação ABNT acompanhar o tema
    bg_bloco = "#3c3f41" if is_dark else "#f4f4f4"
    cor_bloco = "#f0f0f0" if is_dark else "#333333"

    conteudo_citar_html = (
        "<h3>📝 Como citar este software (ABNT)</h3>"
        "<p>Se utilizar o <b>Extrator de Hashes e Metadados (ERS-IC/SP-NIC)</b> em trabalhos acadêmicos, laudos periciais ou pesquisas, por favor, utilize a seguinte referência:</p>"
        "<br>"
        f"<div style='background-color: {bg_bloco}; border-left: 5px solid #005a9e; padding: 15px; font-family: Consolas, monospace; color: {cor_bloco}; line-height: 140%;'>"
        f"SILVA, Eduardo R. <b>Extrator de Hashes e Metadados (ERS-IC/SP-NIC)</b>. Versão {VERSAO_APP}. "
        f"São Paulo, SP: GitHub, 2026. Disponível em: &lt;<a href='{LINK_GITHUB}/releases' style='color: {cor_bloco}; text-decoration: none;'>{LINK_GITHUB}/releases</a>&gt;. "
        f"Acesso em: [Data de Acesso]."
        f"</div>"
        "<br><br>"
    )

    texto_citar_ui.setHtml(conteudo_citar_html)
    layout_citar.addWidget(texto_citar_ui)
    abas.addTab(aba_citar, "Como Citar")

    # ==============================================================
    # ABA 4: AGRADECIMENTOS
    # ==============================================================
    aba_agradecimentos = QWidget()
    layout_agradecimentos = QVBoxLayout(aba_agradecimentos)
    layout_agradecimentos.setContentsMargins(20, 20, 20, 20)

    texto_agradecimentos_ui = QTextEdit()
    texto_agradecimentos_ui.setReadOnly(True)
    texto_agradecimentos_ui.setStyleSheet("background-color: transparent; border: none; font-size: 10pt;")

    # Conteúdo em HTML padronizado com o restante do menu Sobre
    conteudo_agradecimentos_html = (
        "<h3>🤝 Agradecimentos</h3>"
        "<p>O desenvolvimento do <b>Extrator de Hashes e Metadados (ERS-IC/SP-NIC)</b> foi tornado possível graças ao "
        "apoio de colaboradores da área pericial e à robusta comunidade global de software livre.</p>"
        "<br>"
        "<b>Reconhecimentos Especiais:</b>"
        "<ul>"
        "<li><b>Apoio Institucional e Colegas:</b> Ao Perito Criminal Doutor Yuri Ojevan Presto, "
        "cuja gestão no Núcleo de Identificação Criminal fomentou um ambiente de trabalho propício à inovação e à criação deste programa, "
        "e aos Peritos Criminais Doutor Marco Aurélio Santoro, Doutora Luana Maria Garcia de Lima e "
        "Doutora Susel Coneglian, que voluntariaram seu tempo realizando testes de estresse em lotes massivos, "
        "validação de metodologias e sugestões de interface e funcionalidades.</li>"
        "<li><b>Comunidade de Software Livre (Open-Source):</b> Aos criadores e mantenedores das ferramentas de base "
        "que compõem este ecossistema, com especial destaque para <i>Joachim Metz (projeto libewf e ewfacquire)</i>, "
        "<i>Phil Harvey (ExifTool)</i>, a equipe do <i>MediaInfo</i>, os mantenedores do projeto <i>file (libmagic)</i>, "
        "e os desenvolvedores do <i>PySide6/Qt</i>, <i>Pillow</i>, <i>pypdf</i>, <i>LnkParse3</i>, <i>pefile</i> e <i>python-magic</i>. "
        "Um agradecimento adicional à comunidade da <i>Alpine Security</i> por disponibilizar os binários compilados do ewf-tools para Windows, "
        "e ao projeto <i>MSYS2 / MinGW-w64</i> pelo fornecimento do ambiente de bibliotecas nativas essenciais para a análise profunda.</li>"
        "</ul>"
        "<p>Este projeto reforça o compromisso da comunidade pericial com a transparência e auditabilidade das "
        "ferramentas de extração de prova digital.</p>"
    )

    texto_agradecimentos_ui.setHtml(conteudo_agradecimentos_html)
    layout_agradecimentos.addWidget(texto_agradecimentos_ui)
    abas.addTab(aba_agradecimentos, "Agradecimentos")

    # --- RODAPÉ ---
    layout_botoes = QHBoxLayout()
    btn_audit = QPushButton("📂 Baixar Código Fonte para Auditoria (.zip)")
    btn_audit.setMinimumHeight(35)
    cor_btn_audit = "#66b2ff" if is_dark else "#005a9e"
    btn_audit.setStyleSheet(f"font-weight: bold; color: {cor_btn_audit};")
    btn_audit.clicked.connect(on_exportar_codigo)

    # Botão para fechar
    btn_fechar = QPushButton("Fechar")
    btn_fechar.setMinimumHeight(35)
    btn_fechar.clicked.connect(dialog.accept)

    layout_botoes.addWidget(btn_audit)
    layout_botoes.addStretch()
    layout_botoes.addWidget(btn_fechar)
    layout_principal.addLayout(layout_botoes)

    dialog.setLayout(layout_principal)
    try:
        dialog.exec()
    finally:
        dialogo_ativo[0] = False
        try:
            sinal_atualizacao_manual.disconnect(tratar_resultado_manual)
        except Exception:
            pass


def exibir_dialogo_formatos(parent, *, is_dark: bool) -> None:
    """Exibe o diálogo com a lista de formatos suportados para Metadados Básicos."""
    dialog = QDialog(parent)
    dialog.setWindowTitle("Formatos Suportados para Metadados Básicos")
    dialog.resize(600, 550)

    layout = QVBoxLayout()

    texto_formatos = QTextEdit()
    texto_formatos.setReadOnly(True)
    texto_formatos.setStyleSheet(obter_estilo_texto_leitura(is_dark))

    conteudo_html = f"""
            <h2>Formatos Suportados para Extração de Metadados Básicos</h2>
            <p>A ferramenta utiliza o <b>ExifTool</b> e bibliotecas nativas para analisar os seguintes arquivos:</p>

            <h3>📷 Imagens</h3>
            <p>{', '.join([ext.upper() for ext in FORMATOS_IMAGEM])}</p>
            
            <h3>🎬 Vídeos</h3>
            <p>{', '.join([ext.upper() for ext in FORMATOS_VIDEO])}</p>
            
            <h3>🎵 Áudios</h3>
            <p>{', '.join([ext.upper() for ext in FORMATOS_AUDIO])}</p>
            
            <h3>📄 Documentos e Outros (Análise Nativa/Heurística)</h3>
            <p>{', '.join([ext.upper() for ext in FORMATOS_GERAIS])}</p>
        """

    texto_formatos.setHtml(conteudo_html)
    layout.addWidget(texto_formatos)

    btn_fechar = QPushButton("Fechar")
    btn_fechar.clicked.connect(dialog.accept)
    layout.addWidget(btn_fechar)

    dialog.setLayout(layout)
    dialog.exec()


def criar_janela_alerta_gps(
    parent,
    *,
    coordenadas_gps,
    tem_hash_forte: bool,
    estilo_janela: str,
    on_fechar,
    on_abrir_menu_kml,
    is_dark: bool = False,
) -> QDialog:
    """Constrói a janela independente e não-modal de coordenadas GPS encontradas."""
    # --- ALTERAÇÃO: Remover o 'parent' para desvincular a hierarquia de janelas ---
    janela_gps = QDialog(None)

    # --- CORREÇÃO DO TEMA: Aplica manualmente o estilo da janela principal ---
    janela_gps.setStyleSheet(estilo_janela)

    janela_gps.setWindowTitle("📍 Coordenadas GPS Encontradas!")
    janela_gps.resize(850, 600)

    # Mantemos as flags para garantir que tem os botões de minimizar e maximizar
    janela_gps.setWindowFlags(
        Qt.WindowType.Window |
        Qt.WindowType.WindowMinMaxButtonsHint |
        Qt.WindowType.WindowCloseButtonHint
    )

    # Garante que seja não-bloqueante (NonModal)
    janela_gps.setModal(False)

    # Intercepta o evento de fechar a janela para mostrar o botão de reabertura
    def ao_fechar_gps(event):
        if on_fechar is not None:
            on_fechar()
        event.accept()

    janela_gps.closeEvent = ao_fechar_gps

    # --- Força a centralização exata da janela em relação à interface principal ---
    if parent is not None:
        centro_pai = parent.geometry().center()
        janela_gps.move(
            centro_pai.x() - janela_gps.width() // 2,
            centro_pai.y() - janela_gps.height() // 2,
        )
    layout = QVBoxLayout(janela_gps)

    texto_ignorados = " (arquivos idênticos são ignorados)" if tem_hash_forte else ""

    # Conta quantos arquivos únicos possuem coordenadas
    arquivos_unicos = len(set(arquivo for arquivo, lat, lon in coordenadas_gps))
    total_coordenadas = len(coordenadas_gps)

    # Define o plural ou singular das palavras
    verbo = "Foi encontrada" if total_coordenadas == 1 else "Foram encontradas"
    str_coord = "coordenada" if total_coordenadas == 1 else "coordenadas"
    str_arq = "arquivo" if arquivos_unicos == 1 else "arquivos"

    lbl_info = QLabel(
        f"{verbo} <b>{total_coordenadas}</b> {str_coord} GPS em <b>{arquivos_unicos}</b> {str_arq} "
        f"nesta extração{texto_ignorados}.<br>Abaixo estão os links individuais gerados (os links também estão no texto da extração):"
    )
    layout.addWidget(lbl_info)

    # Caixa de texto com links individuais HTML
    texto_links = QTextBrowser()
    texto_links.setReadOnly(True)
    texto_links.setOpenExternalLinks(True)

    def _renderizar_links(modo_escuro: bool) -> None:
        cor_link = "#66b2ff" if modo_escuro else "#0056b3"
        html_links = "<ul style='line-height: 1.5;'>"
        for nome, lat, lon in coordenadas_gps:
            lat_float = float(lat)
            lon_float = float(lon)
            link = f"https://www.google.com/maps/search/?api=1&query={lat_float:.6f},{lon_float:.6f}"
            nome_seguro = html.escape(str(nome))
            html_links += (
                f"<li><b>{nome_seguro}</b>: "
                f"<a href='{link}' style='color: {cor_link}; text-decoration: none;'>"
                f"Abrir Localização no Google Maps</a></li>"
            )
        html_links += "</ul>"
        texto_links.setHtml(html_links)

    _renderizar_links(is_dark)
    janela_gps.texto_links = texto_links
    janela_gps.atualizar_tema_links = _renderizar_links
    layout.addWidget(texto_links)

    # Filtra coordenadas únicas mantendo a ordem de aparição para a rota do Google Maps
    pontos_unicos = []
    coords_vistas = set()
    for item in coordenadas_gps:
        coord = (float(item[1]), float(item[2]))
        if coord not in coords_vistas:
            coords_vistas.add(coord)
            pontos_unicos.append(item)

    # Link com "Todos os pontos"
    if len(pontos_unicos) > 1:
        layout.addSpacing(10)

        # 1. Limita a 10 pontos porque a URL de rotas do Google Maps começa a falhar com excessos
        pontos_limite = pontos_unicos[:10]

        # 2. Calcula o centróide exclusivamente desses pontos selecionados
        centro_lat = sum(float(lat) for _, lat, _ in pontos_limite) / len(pontos_limite)
        centro_lon = sum(float(lon) for _, _, lon in pontos_limite) / len(pontos_limite)

        # 3. Define a lógica de ordenação angular (Arco Tangente)
        def calcular_angulo(item):
            _, lat, lon = item
            return math.atan2(float(lat) - centro_lat, float(lon) - centro_lon)

        # 4. Ordena os pontos formando o perímetro ao redor do centro
        pontos_ordenados = sorted(pontos_limite, key=calcular_angulo)

        # 5. Gera a string de rota usando a nova ordem
        pontos_rota = "/".join([f"{lat},{lon}" for _, lat, lon in pontos_ordenados])

        # URL OFICIAL DO GOOGLE MAPS PARA ROTAS (MÚLTIPLOS PONTOS)
        link_todos = f"https://www.google.com/maps/dir/{pontos_rota}"

        # Formata o aviso de limite separadamente para quebrar linha, se existir
        aviso_limite = (
            "<br><span style='font-size: 9pt;'>(Limitado aos 10 primeiros pontos devido a restrições do Google Maps)</span>"
            if len(pontos_unicos) > 10
            else ""
        )

        # Define o texto do botão dinamicamente
        if len(pontos_unicos) < 10:
            texto_botao = f"Mostrar {len(pontos_unicos)} pontos únicos no Google Maps"
        else:
            texto_botao = "Mostrar 10 primeiros pontos únicos no Google Maps"

        # Criação do botão solicitado para abrir o mapa integrado
        btn_mostrar_10_pontos = QPushButton(texto_botao)
        btn_mostrar_10_pontos.setMinimumHeight(35)
        janela_gps.btn_maps = btn_mostrar_10_pontos  # Vincula o botão

        # --- MELHORIA DA TOOLTIP (HTML + POSIÇÃO CENTRALIZADA) ---
        tooltip_texto = (
            "<table width='500'><tr><td align='center' style='padding: 5px; font-size: 11pt;'>"
            "Como o Google Maps não permite alfinetes múltiplos por URL,<br>"
            "você pode usar o modo <b>'Rota'</b> para ver os pontos interligados de forma sequencial."
            f"{aviso_limite}"
            "</td></tr></table>"
        )
        btn_mostrar_10_pontos.setToolTip(tooltip_texto)

        # Instancia o filtro e atrela ao botão
        btn_mostrar_10_pontos._filtro_centro = FiltroTooltipCentro(btn_mostrar_10_pontos)
        btn_mostrar_10_pontos.installEventFilter(btn_mostrar_10_pontos._filtro_centro)

        # Função interna para chamar o navegador nativo
        def abrir_rota_agrupada():
            webbrowser.open(link_todos)

        btn_mostrar_10_pontos.clicked.connect(abrir_rota_agrupada)
        layout.addWidget(btn_mostrar_10_pontos)

    # Botões do Rodapé
    layout.addSpacing(10)
    layout_botoes = QHBoxLayout()

    btn_copiar = QPushButton("Copiar Lista (Ctrl+C) de links Google Maps (todos os pontos encontrados)")
    btn_copiar.setMinimumHeight(35)
    janela_gps.btn_copiar = btn_copiar  # Vincula o botão

    # Função interna para formatar a lista simplificada e mandar para a área de transferência
    def copiar_links():
        texto_copia = "=== COORDENADAS GPS EXTRAÍDAS ===\n\n"
        for caminho_completo, lat, lon in coordenadas_gps:
            lat_float = float(lat)
            lon_float = float(lon)
            link = f"https://www.google.com/maps/search/?api=1&query={lat_float:.6f},{lon_float:.6f}"
            texto_copia += f"Arquivo: {caminho_completo}\nLink: {link}\n\n"

        QApplication.clipboard().setText(texto_copia)
        btn_copiar.setText("Copiado!")

        # Restaura o texto original do botão após 1.5 segundos (vinculado ao ciclo de vida do botão)
        QTimer.singleShot(
            1500,
            btn_copiar,
            lambda: btn_copiar.setText("Copiar Lista (Ctrl+C) de links Google Maps (todos os pontos encontrados)"),
        )

    btn_copiar.clicked.connect(copiar_links)

    # --- BOTÃO UNIFICADO KML ---
    btn_exportar_kml_todos = QPushButton("Exportar KML (todos os pontos encontrados)")
    btn_exportar_kml_todos.setMinimumHeight(35)

    # --- TOOLTIP KML COM ESTILO E FILTRO ---
    tooltip_texto_kml = (
        "<table width='350'><tr><td align='center' style='padding: 5px; font-size: 11pt;'>"
        "Para visualização no Google Earth<br>e no Google MyMaps"
        "</td></tr></table>"
    )
    btn_exportar_kml_todos.setToolTip(tooltip_texto_kml)

    # Reutiliza o filtro criado acima para garantir que a tooltip apareça centralizada abaixo do botão
    btn_exportar_kml_todos._filtro_centro = FiltroTooltipCentro(btn_exportar_kml_todos)
    btn_exportar_kml_todos.installEventFilter(btn_exportar_kml_todos._filtro_centro)

    janela_gps.btn_kml = btn_exportar_kml_todos  # Vincula o botão

    btn_exportar_kml_todos.clicked.connect(on_abrir_menu_kml)

    # Montagem do layout
    layout_botoes.addWidget(btn_copiar)
    layout_botoes.addWidget(btn_exportar_kml_todos)

    layout.addLayout(layout_botoes)
    return janela_gps


def exibir_menu_exportacao_kml(
    parent,
    *,
    coordenadas_gps,
    is_dark: bool,
    on_exportar_pontos,
    on_exportar_poligono,
    on_mostrar_instrucoes,
) -> None:
    """Abre o diálogo modal com as opções de exportação KML (Pontos, Polígono e Instruções)."""
    dialog_kml = QDialog(parent)
    dialog_kml.setWindowTitle("Opções de Exportação KML")
    dialog_kml.setMinimumWidth(380)
    layout = QVBoxLayout(dialog_kml)

    lbl_info = QLabel("Selecione o formato desejado para a exportação:")
    lbl_info.setStyleSheet("margin-bottom: 10px;")
    layout.addWidget(lbl_info)

    estilos = obter_estilos_menu_kml(is_dark)

    btn_kml_pontos = QPushButton("📍 Exportar KML (Pontos)")
    btn_kml_pontos.setMinimumHeight(35)
    btn_kml_pontos.setStyleSheet(estilos["pontos"])
    btn_kml_pontos.clicked.connect(on_exportar_pontos)

    btn_kml_poligono = QPushButton("🛑 Exportar KML (Polígono)")
    btn_kml_poligono.setMinimumHeight(35)
    btn_kml_poligono.setStyleSheet(estilos["poligono"])
    btn_kml_poligono.clicked.connect(on_exportar_poligono)

    # Lógica de desativação do polígono (considerando apenas coordenadas numéricas únicas)
    coordenadas_unicas = {(float(lat), float(lon)) for _, lat, lon in coordenadas_gps}
    if len(coordenadas_unicas) < 3:
        btn_kml_poligono.setEnabled(False)
        btn_kml_poligono.setToolTip("Necessário no mínimo 3 coordenadas distintas para desenhar um polígono.")

    btn_instrucoes = QPushButton("Instruções para visualizar arquivos KML")
    btn_instrucoes.setMinimumHeight(35)
    btn_instrucoes.setStyleSheet(estilos["instrucoes"])
    btn_instrucoes.clicked.connect(on_mostrar_instrucoes)

    # Adiciona botões ao layout
    layout.addWidget(btn_kml_pontos)
    layout.addWidget(btn_kml_poligono)
    layout.addWidget(btn_instrucoes)

    # Botão Fechar padrão
    layout.addSpacing(10)
    btn_fechar = QPushButton("Fechar")
    btn_fechar.clicked.connect(dialog_kml.accept)
    layout.addWidget(btn_fechar)

    dialog_kml.exec()


def exibir_instrucoes_kml(parent, *, is_dark: bool = False) -> None:
    """Exibe as instruções sobre como abrir os arquivos KML no Google Earth/Maps."""
    msg = QMessageBox(parent)
    msg.setWindowTitle("Como visualizar arquivos KML?")

    # Habilita a interação com a caixa de texto para que os links sejam clicáveis
    msg.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)

    cor_link = "#66b2ff" if is_dark else "#0056b3"
    msg.setText(
        "<div style='font-size: 11pt; line-height: 1.4;'>"
        "<h3 style='margin-bottom: 5px;'>Opção 1: Google Earth Web (Recomendado)</h3>"
        f"<p style='margin-top: 0;'>1. Acesse <a href='https://earth.google.com/web' style='color: {cor_link}; text-decoration: none;'><b>earth.google.com/web</b></a> no seu navegador.<br>"
        "2. No menu lateral, clique em <b>Projetos</b> (ícone de alfinete sobre um quadrado).<br>"
        "3. Clique no botão <b>Novo</b> e depois em <b>Importar arquivo para o projeto do mapa</b>.</p>"
        "<hr>"
        "<h3 style='margin-bottom: 5px;'>Opção 2: Google Maps (My Maps)</h3>"
        f"<p style='margin-top: 0;'>1. Acesse o <a href='https://www.google.com/maps/d/' style='color: {cor_link}; text-decoration: none;'><b>Google My Maps</b></a> (logado na sua conta Google).<br>"
        "2. Clique no botão vermelho <b>Criar um novo mapa</b>.<br>"
        "3. Na caixa flutuante do lado esquerdo, clique no link <b>Importar</b> e selecione o arquivo gerado.</p>"
        "</div>"
    )
    msg.exec()


def confirmar_custodia_sem_hashes(parent, *, is_dark: bool) -> bool:
    """Exibe aviso modal quando o campo de custódia não contém hashes válidos. Retorna True para prosseguir."""
    msg_box = QMessageBox(parent)
    msg_box.setWindowTitle("Aviso Forense - Validação de Custódia")

    fonte = msg_box.font()
    fonte.setPointSize(11)
    msg_box.setFont(fonte)

    msg_box.setText("<b>Nenhum hash criptográfico foi encontrado no texto inserido.</b>")
    msg_box.setInformativeText(
        "O campo de validação da cadeia de custódia não está vazio, mas o sistema não conseguiu "
        "localizar nenhum formato de hash válido (MD5, SHA-1, SHA-256, etc.) no seu conteúdo.\n\n"
        "Sendo assim, a validação automática não poderá ser realizada.\n\n"
        "Deseja prosseguir com a extração de hashes e/ou metadados sem validação de cadeia de custódia mesmo assim ou cancelar a operação?"
    )
    msg_box.setIcon(QMessageBox.Icon.Warning)

    btn_prosseguir = msg_box.addButton("Prosseguir com a extração", QMessageBox.ButtonRole.AcceptRole)
    btn_cancelar = msg_box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)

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
    return msg_box.clickedButton() == btn_prosseguir


def exibir_dialogo_ajuste_hashes_custodia(
    parent,
    *,
    algos_detectados: list[str],
    faltando: list[str],
    is_dark: bool,
) -> tuple[str | None, list[str]]:
    """Exibe diálogo de ajuste de algoritmos detectados na custódia. Retorna (acao, algos_selecionados)."""
    dialog = QDialog(parent)
    dialog.setWindowTitle("Inteligência Forense - Ajuste Necessário")
    dialog.setMinimumWidth(720)

    layout = QVBoxLayout(dialog)

    lbl_aviso = QLabel(
        f"<span style='font-size: 11pt;'>"
        f"Foram detectados automaticamente os seguintes hashes no texto de <b>Validação da Cadeia de Custódia</b>:<br><br>"
        f"<b>{', '.join(algos_detectados)}</b><br><br>"
        f"No entanto, as caixas de seleção da interface não estão marcadas para todos eles.<br>"
        f"Como podem ocorrer <b>falsos positivos na detecção automática do validador</b> "
        f"(ex: um nome de arquivo ser confundido com um hash), "
        f"selecione abaixo quais destes algoritmos sugeridos você deseja de fato adicionar à extração:</span>"
    )
    lbl_aviso.setWordWrap(True)
    layout.addWidget(lbl_aviso)

    layout.addSpacing(10)

    # Checkboxes dinâmicas para os hashes detectados que não estavam marcados
    checkboxes = {}
    for algo in faltando:
        chk = QCheckBox(f"Adicionar validação de {algo}")
        chk.setChecked(True)  # Sugere incluir, mas deixa o usuário desmarcar
        chk.setStyleSheet("font-size: 11pt; font-weight: bold; margin-left: 10px;")
        checkboxes[algo] = chk
        layout.addWidget(chk)

    layout.addSpacing(15)

    botoes = QHBoxLayout()
    btn_aplicar = QPushButton("Aplicar Selecionados")
    btn_ignorar = QPushButton("Ignorar Aviso (Manter seleção atual de hashes)")
    btn_cancelar = QPushButton("Cancelar Extração")

    if is_dark:
        estilo_btn_principal = "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #3c3f41; border: 1px solid #555555; border-radius: 4px; color: #ffffff; } QPushButton:hover { background-color: #505355; border: 1px solid #777777; }"
        estilo_btn_secundario = "QPushButton { padding: 6px 12px; background-color: #2b2b2b; border: 1px solid #444444; border-radius: 4px; color: #ffffff; } QPushButton:hover { background-color: #3b3b3b; border: 1px solid #666666; }"
    else:
        estilo_btn_principal = "QPushButton { padding: 6px 12px; font-weight: bold; background-color: #e0e0e0; border: 1px solid #cccccc; border-radius: 4px; color: #000000; } QPushButton:hover { background-color: #d0d0d0; border: 1px solid #aaaaaa; }"
        estilo_btn_secundario = "QPushButton { padding: 6px 12px; background-color: #ffffff; border: 1px solid #cccccc; border-radius: 4px; color: #000000; } QPushButton:hover { background-color: #eeeeee; border: 1px solid #bbbbbb; }"

    btn_aplicar.setStyleSheet(estilo_btn_principal)
    btn_ignorar.setStyleSheet(estilo_btn_secundario)
    btn_cancelar.setStyleSheet(estilo_btn_secundario)

    # Lógica de resposta do Dialog customizado
    escolha: dict[str, str | None] = {"acao": None}

    def on_aplicar():
        escolha["acao"] = "aplicar"
        dialog.accept()

    def on_ignorar():
        escolha["acao"] = "ignorar"
        dialog.accept()

    def on_cancelar():
        escolha["acao"] = "cancelar"
        dialog.reject()

    btn_aplicar.clicked.connect(on_aplicar)
    btn_ignorar.clicked.connect(on_ignorar)
    btn_cancelar.clicked.connect(on_cancelar)

    botoes.addStretch()
    botoes.addWidget(btn_aplicar)
    botoes.addWidget(btn_ignorar)
    botoes.addWidget(btn_cancelar)

    layout.addLayout(botoes)

    if dialog.exec() == QDialog.DialogCode.Accepted:
        if escolha["acao"] == "aplicar":
            selecionados = [algo for algo, chk in checkboxes.items() if chk.isChecked()]
            return "aplicar", selecionados
        if escolha["acao"] == "ignorar":
            return "ignorar", []
    return None, []
