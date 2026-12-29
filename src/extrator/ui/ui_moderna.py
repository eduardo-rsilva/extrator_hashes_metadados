# -*- coding: utf-8 -*-
"""Construção do layout do Visual Moderno (barra superior de menus e botão USB)."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QMenu,
    QMenuBar,
    QPushButton,
    QVBoxLayout,
    QWidgetAction,
)


class UiModernaMixin:
    """Mixin responsável por montar a tela do Visual Moderno."""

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

        # Sincroniza o estado/cor e a tooltip do botão USB logo na inicialização do visual moderno
        self.atualizar_ui_write_blocker()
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
