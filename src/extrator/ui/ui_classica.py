# -*- coding: utf-8 -*-
"""Construção do layout do Visual Clássico e do contêiner móvel de resultados."""

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ..config import carregar_config
from ..constantes import MENSAGEM_INICIAL, MENSAGEM_VISUAL
from .widgets_custodia import TextEditCustodia


def escapar_texto_para_html_tela(texto: str) -> str:
    """Escapa texto puro (&, <, > e quebras de linha) para exibição literal em QTextEdit."""
    return (
        texto.replace('&', '&amp;')
        .replace('<', '&lt;')
        .replace('>', '&gt;')
        .replace('\n', '<br>')
    )


class UiClassicaMixin:
    """Mixin responsável por montar a tela do Visual Clássico e o painel de resultados."""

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
                # Protege &, <, > e quebras de linha para não quebrar o HTML nem interpretar entidades no QTextEdit
                texto_tela = escapar_texto_para_html_tela(texto)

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
