# -*- coding: utf-8 -*-
"""Folhas de estilo QSS e helpers visuais de temas (Claro, Escuro, Admin, GPS e Write-Blocker)."""

# ==============================================================================
# TEMA GLOBAL (MODO ESCURO / CLARO)
# ==============================================================================

ESTILO_GLOBAL_ESCURO = """
                QWidget { background-color: #2b2b2b; color: #f0f0f0; }
                QPushButton { background-color: #3c3f41; border: 1px solid #555555; padding: 4px; border-radius: 4px; }
                QPushButton:hover { background-color: #4b4d4f; }
                QPushButton:pressed { background-color: #2b2b2b; }
                QPushButton:disabled { background-color: #2b2b2b; color: #666666; border: 1px solid #444444; }
                QCheckBox { color: #f0f0f0; }
                QCheckBox:disabled { color: #666666; }
                QComboBox { background-color: #3c3f41; color: #f0f0f0; border: 1px solid #555555; }
                QTextBrowser { background-color: #1e1e1e; color: #d4d4d4; border: 1px solid #555555; }
                QMenu::item:disabled { color: #666666; background-color: transparent; }
                QMenuBar::item:disabled { color: #666666; }
            """

ESTILO_CAIXAS_ESCURO = """
                QGroupBox { border: 1px solid #555555; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #f0f0f0; }
            """

ESTILO_CAIXAS_CLARO = """
                QGroupBox { border: 1px solid #cccccc; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #111111; }
            """

ESTILO_CUSTODIA_MODERNO_ESCURO = (
    "QGroupBox { border: 1px solid #555555; border-top: none; margin-top: 0px; padding-top: 5px; background-color: #2b2b2b; }"
)

ESTILO_CAIXAS_ADMIN = """
                QGroupBox { border: 1px solid #8a2020; margin-top: 10px; border-radius: 3px; padding-top: 5px; }
                QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 3px; color: #f0f0f0; }
            """

ESTILO_CUSTODIA_MODERNO_ADMIN = (
    "QGroupBox { border: 1px solid #8a2020; border-top: none; margin-top: 0px; padding-top: 5px; background-color: #3a0000; }"
)

ESTILO_BTN_TOGGLE_CUSTODIA_CLARO = """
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
                """

ESTILO_BTN_TOGGLE_CUSTODIA_ESCURO = """
                    QPushButton {
                        text-align: left;
                        font-weight: bold;
                        padding: 8px;
                        background-color: #3c3f41;
                        color: #f0f0f0;
                        border: 1px solid #555555;
                        border-radius: 3px;
                        margin-top: 10px;
                    }
                    QPushButton:hover { background-color: #4b4d4f; }
                """

ESTILO_BTN_TOGGLE_CUSTODIA_ADMIN = """
                    QPushButton {
                        text-align: left;
                        font-weight: bold;
                        padding: 8px;
                        background-color: #6a0000;
                        color: #ffffff;
                        border: 1px solid #a30000;
                        border-radius: 3px;
                        margin-top: 10px;
                    }
                    QPushButton:hover { background-color: #850000; }
                """

ESTILO_BTN_CANCELAR_CLARO = """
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
                """

ESTILO_BTN_CANCELAR_ESCURO = """
                    QPushButton {
                        background-color: #5a1e1e; 
                        color: #ffcccc; 
                        font-weight: bold;
                        border: 1px solid #a33b3b;
                        border-radius: 5px;
                    }
                    QPushButton:hover { background-color: #752626; border: 1px solid #cc4d4d; }
                    QPushButton:pressed { background-color: #451515; }
                    QPushButton:disabled { background-color: #2b2b2b; color: #666666; border: 1px solid #444444; }
                """

ESTILO_BTN_CANCELAR_ADMIN = """
                    QPushButton {
                        background-color: #b30000; 
                        color: #ffffff; 
                        font-weight: bold;
                        border: 1px solid #ff8080;
                        border-radius: 5px;
                    }
                    QPushButton:hover { background-color: #cc0000; border: 1px solid #ffaaaa; }
                    QPushButton:pressed { background-color: #800000; }
                    QPushButton:disabled { background-color: #330000; color: #888888; border: 1px solid #550000; }
                """

ESTILO_BTN_OK_DIALOGO_CLARO = """
            QPushButton {
                font-weight: bold; 
                background-color: #e0e0e0; 
                color: #111111;
                border: 1px solid #b5b5b5;
                border-radius: 4px;
                padding: 4px;
            }
            QPushButton:hover {
                background-color: #d4d4d4;
            }
            QPushButton:pressed {
                background-color: #c5c5c5;
            }
        """

ESTILO_BTN_OK_DIALOGO_ESCURO = """
            QPushButton {
                font-weight: bold; 
                background-color: #3c3f41; 
                color: #f0f0f0;
                border: 1px solid #666666;
                border-radius: 4px;
                padding: 4px;
            }
            QPushButton:hover {
                background-color: #4b4d4f;
            }
            QPushButton:pressed {
                background-color: #2b2b2b;
            }
        """

ESTILO_TOOLTIP_ESCURO = """
                    QToolTip {
                        background-color: #3c3f41;
                        color: #ffffff;
                        border: 1px solid #555555;
                        padding: 2px;
                        font-size: 10pt;
                    }
                """

ESTILO_TOOLTIP_CLARO = """
                    QToolTip {
                        background-color: #ffffff;
                        color: #000000;
                        border: 1px solid #cccccc;
                        padding: 2px;
                        font-size: 10pt;
                    }
                """

ESTILO_TEXTO_SAIDA_ESCURO = (
    "background-color: #1e1e1e; color: #d4d4d4; font-family: Consolas; font-size: 10pt; border: 1px solid #555555;"
)

ESTILO_TEXTO_SAIDA_CLARO = (
    "background-color: #f4f4f4; color: #111111; font-family: Consolas; font-size: 10pt;"
)

ESTILO_BTN_UNIDADE_RAW_ESCURO = """
                QPushButton { 
                    font-weight: bold; 
                    color: #ff6666; 
                    background-color: #3c3f41; 
                    border: 1px solid #ff6666;
                    border-radius: 4px;
                    padding: 4px;
                }
                QPushButton:hover { background-color: #4b4d4f; }
                QPushButton:pressed { background-color: #2b2b2b; }
                QPushButton:disabled { color: #666666; background-color: #2b2b2b; border: 1px solid #444444; }
            """

ESTILO_BTN_UNIDADE_RAW_CLARO = """
                QPushButton { font-weight: bold; color: #800000; background-color: #e6e6e6; border: 1px solid #cccccc; border-radius: 4px; padding: 4px; }
                QPushButton:hover { background-color: #d4d4d4; border: 1px solid #b3b3b3; }
                QPushButton:pressed { background-color: #c5c5c5; border: 1px solid #999999; }
                QPushButton:disabled { color: #999999; background-color: #f0f0f0; border: 1px solid #cccccc; }
            """

ESTILO_TEXTO_REFERENCIA_ESCURO = (
    "background-color: #1e1e1e; color: #d4d4d4; border: 1px solid #555555;"
)

ESTILO_BTN_ALERTA_DOURADO_ESCURO = """
                                            QPushButton { 
                                                background-color: #4d3300; 
                                                color: #ffcc33; 
                                                font-weight: bold; 
                                                border: 1px solid #ffb300;
                                                border-radius: 4px;
                                                padding: 6px;
                                            }
                                            QPushButton:hover { background-color: #664400; }
                                            QPushButton:pressed { background-color: #332200; }
                                        """

ESTILO_BTN_ALERTA_DOURADO_CLARO = """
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
                                        """

# ==============================================================================
# MODO ADMINISTRADOR (AQUISIÇÃO RAW / E01)
# ==============================================================================

ESTILO_MODO_ADMIN = """
                            #MainWindow { background-color: #4a0000; }
                            #MainWindow QLabel, #MainWindow QGroupBox { color: #f0f0f0; }
    
                            #MainWindow QCheckBox { color: #f0f0f0; }
                            #MainWindow QCheckBox::indicator { background-color: #ffffff; border: 1px solid #cccccc; width: 13px; height: 13px; }
                            #MainWindow QCheckBox::indicator:checked { background-color: #cc0000; border: 1px solid #ff9999; }
    
                            #MainWindow QPushButton { 
                                background-color: #7a0000; 
                                color: #ffffff; 
                                border: 1px solid #a30000;
                                padding: 4px;
                                border-radius: 4px;
                            }
                            #MainWindow QPushButton:hover { background-color: #990000; }
                            #MainWindow QPushButton:pressed { background-color: #5a0000; border: 1px solid #800000; } /* <-- ADICIONADO AQUI */
                            #MainWindow QPushButton:disabled { 
                                background-color: #330000; 
                                color: #888888; 
                                border: 1px solid #550000; 
                            }

                            /* Protege QMessageBox filhos da janela principal contra texto claro em fundo claro */
                            #MainWindow QMessageBox {
                                background-color: #f5f5f5;
                            }
                            #MainWindow QMessageBox QLabel {
                                color: #111111;
                            }
                            #MainWindow QMessageBox QPushButton {
                                background-color: #e0e0e0;
                                color: #000000;
                                border: 1px solid #b5b5b5;
                                padding: 6px 14px;
                                border-radius: 4px;
                            }
                            #MainWindow QMessageBox QPushButton:hover {
                                background-color: #d0d0d0;
                            }
    
                            QProgressBar {
                                border: 1px solid #7a0000;
                                background-color: #2a0000;
                                text-align: center;
                                color: #ffffff;
                                font-weight: bold;
                                border-radius: 4px;
                            }
                            QProgressBar::chunk {
                                background-color: #cc0000;
                            }
                        """

ESTILO_TEXTO_SAIDA_ADMIN = (
    "background-color: #330000; color: #ffffff; font-family: Consolas; font-size: 10pt; border: 1px solid #7a0000;"
)

# ==============================================================================
# SOFTWARE WRITE-BLOCKER USB
# ==============================================================================

# 1. ESTILO: ATIVADO (Sempre Vermelho Vivo para alerta)
ESTILO_WB_ATIVO_CLASSICO = """
            QPushButton {
                font-weight: bold; color: #ffffff; background-color: #990000; border: 1px solid #770000; padding: 4px; border-radius: 4px;
            }
            QPushButton:hover {
                background-color: #cc0000;
                border: 1px solid #990000;
            }
            QPushButton:pressed {
                background-color: #660000;
                padding-top: 5px; padding-bottom: 3px;
            }
            QPushButton:disabled {
                background-color: #cc9999; color: #f0f0f0; border: 1px solid #bb8888;
            }
        """

# 2. ESTILO INVERTIDO: DESATIVADO NO MODO ESCURO (Botão Claro)
ESTILO_WB_INATIVO_ESCURO = """
            QPushButton {
                font-weight: bold; color: #111111; background-color: #e0e0e0; border: 1px solid #cccccc; padding: 4px; border-radius: 4px;
            }
            QPushButton:hover {
                background-color: #ffffff;
                border: 1px solid #aaaaaa;
            }
            QPushButton:pressed {
                background-color: #c0c0c0;
                padding-top: 5px; padding-bottom: 3px;
            }
            QPushButton:disabled {
                background-color: #2b2b2b; color: #666666; border: 1px solid #444444; font-weight: normal;
            }
        """

# 3. ESTILO INVERTIDO: DESATIVADO NO MODO CLARO (Botão Escuro)
ESTILO_WB_INATIVO_CLARO = """
            QPushButton {
                font-weight: bold; color: #f0f0f0; background-color: #3c3f41; border: 1px solid #555555; padding: 4px; border-radius: 4px;
            }
            QPushButton:hover {
                background-color: #4c4f51;
                border: 1px solid #777777;
            }
            QPushButton:pressed {
                background-color: #2c2f31;
                padding-top: 5px; padding-bottom: 3px;
            }
            QPushButton:disabled {
                background-color: #e0e0e0; color: #888888; border: 1px solid #cccccc; font-weight: normal;
            }
        """

ESTILO_WB_ATIVO_MODERNO = """
                    QPushButton {
                        background-color: #990000;
                        color: #ffffff;
                        font-weight: bold;
                        border: 1px solid #770000;
                        border-radius: 4px;
                        padding: 4px 10px;
                        margin-right: 5px;
                        min-height: 22px;
                    }
                    QPushButton:hover { background-color: #cc0000; }
                    QPushButton::menu-indicator { image: none; }
                """


def obter_estilo_wb_inativo_classico(is_dark: bool) -> str:
    """Retorna o QSS do botão Write-Blocker desativado no visual clássico."""
    return ESTILO_WB_INATIVO_ESCURO if is_dark else ESTILO_WB_INATIVO_CLARO


def obter_estilo_wb_inativo_moderno(is_dark: bool) -> str:
    """Retorna o QSS do botão Write-Blocker desativado na barra do visual moderno."""
    css_base = obter_estilo_wb_inativo_classico(is_dark)
    return (
        css_base
        + "\nQPushButton { margin-right: 5px; padding: 4px 10px; min-height: 22px; }\n"
        + "QPushButton::menu-indicator { image: none; }"
    )


def obter_estilo_menu_wb_desabilitado(is_dark: bool) -> str:
    """Força o estilo apagado para itens desabilitados do menu dropdown USB."""
    cor_desabilitado = "#666666" if is_dark else "#a0a0a0"
    return f"QMenu::item:disabled {{ color: {cor_desabilitado}; background-color: transparent; }}"


def gerar_tooltip_wb(is_dark: bool) -> str:
    """Gera o HTML da tooltip do Software Write-Blocker adaptado ao tema."""
    # #ff5555 = Vermelho vivo/claro (ótimo para fundos escuros)
    # #990000 = Vermelho escuro (ótimo para fundos claros)
    cor_alerta = "#ff5555" if is_dark else "#990000"
    return (
        "<p><b>Software Write-Blocker (Bloqueio de Registro)</b></p>"
        "<ul>"
        "<li>Impede que o Windows grave arquivos ou altere atributos em mídias USB.</li>"
        "<li><b>Como usar:</b> Ative o bloqueio ANTES de plugar o pendrive/HD na entrada USB da máquina.</li>"
        "</ul>"
        f"<p><span style='color: {cor_alerta};'><b>⚠️ AVISO PERICIAL:</b> O bloqueio lógico via software é um método seguro e "
        "com pleno valor probatório para a preservação de evidências, desde que seja seguido o protocolo correto: ativação do "
        "bloqueio <b>ANTES</b> da conexão do dispositivo à entrada USB. Contudo, as diretrizes forenses internacionais mantêm o "
        "<b>Hardware Write-Blocker (Bloqueador Físico)</b> como <b>Padrão-Ouro</b>, pois, ao atuar na camada física, ele elimina "
        "os riscos de eventuais falhas de procedimento e/ou instabilidades do Sistema Operacional.</span></p>"
    )


def gerar_tooltip_crc32(is_dark: bool) -> str:
    """Gera o HTML da tooltip do CRC32 com cor de alerta adaptada ao tema."""
    cor_alerta_crc32 = "#ff6666" if is_dark else "#990000"
    return (
        "<p><b>CRC32:</b> Verificação de redundância (Não Criptográfico).</p>"
        "<ul><li><b>Segurança:</b> Nula.</li>"
        "<li><b>Colisão:</b> Altíssima.</li>"
        "<li><b>Uso:</b> Inseguro para evidências. Útil apenas para detecção rápida de corrupção. <br><br>"
        f"<span style='color: {cor_alerta_crc32};'><b>⚠️ Nota Pericial:</b> Para evitar falsos positivos, o CRC32 é "
        "intencionalmente ignorado na conferência automática da Cadeia de Custódia.</span></li></ul>"
    )


# ==============================================================================
# BOTÕES DA JANELA DE GPS E MENU DE EXPORTAÇÃO KML
# ==============================================================================

def obter_estilos_botoes_gps(is_dark: bool) -> dict[str, str]:
    """Retorna os estilos QSS dos botões Maps, Copiar e KML da janela de GPS."""
    # 1. Cores do Botão Maps (Amarelo)
    bg_maps = "#2b2000" if is_dark else "#fff2cc"
    fg_maps = "#ffcc66" if is_dark else "#b27a00"
    bd_maps = "#664d00" if is_dark else "#ffe599"
    hv_maps = "#403000" if is_dark else "#ffe599"
    pr_maps = "#1a1300" if is_dark else "#ffd966"
    qss_maps = f"""
                QPushButton {{ background-color: {bg_maps}; color: {fg_maps}; font-weight: bold; border: 1px solid {bd_maps}; border-radius: 4px; }}
                QPushButton:hover {{ background-color: {hv_maps}; }}
                QPushButton:pressed {{ background-color: {pr_maps}; }}
            """

    # 2. Cores do Botão Copiar (Verde)
    bg_copy = "#0d2611" if is_dark else "#e8f5e9"
    fg_copy = "#81c784" if is_dark else "#2e7d32"
    bd_copy = "#1b5e20" if is_dark else "#c8e6c9"
    hv_copy = "#143d1a" if is_dark else "#c8e6c9"
    pr_copy = "#0a1a0c" if is_dark else "#a5d6a7"
    qss_copiar = f"""
                QPushButton {{ background-color: {bg_copy}; color: {fg_copy}; font-weight: bold; border: 1px solid {bd_copy}; border-radius: 4px; }}
                QPushButton:hover {{ background-color: {hv_copy}; }}
                QPushButton:pressed {{ background-color: {pr_copy}; }}
            """

    # 3. Cores do Botão KML (Azul)
    bg_kml = "#001a33" if is_dark else "#e6f2ff"
    fg_kml = "#66b2ff" if is_dark else "#005a9e"
    bd_kml = "#003366" if is_dark else "#b3d4ff"
    hv_kml = "#002b5e" if is_dark else "#cce5ff"
    pr_kml = "#001122" if is_dark else "#99ccff"
    qss_kml = f"""
                QPushButton {{ background-color: {bg_kml}; color: {fg_kml}; font-weight: bold; border: 1px solid {bd_kml}; border-radius: 4px; }}
                QPushButton:hover {{ background-color: {hv_kml}; }}
                QPushButton:pressed {{ background-color: {pr_kml}; }}
            """

    return {
        "maps": qss_maps,
        "copiar": qss_copiar,
        "kml": qss_kml,
    }


def obter_estilos_menu_kml(is_dark: bool) -> dict[str, str]:
    """Retorna os estilos QSS dos botões Pontos, Polígono e Instruções no menu KML."""
    # --- BOTÃO KML (PONTOS) - AZUL ---
    bg_pt = "#001a33" if is_dark else "#e6f2ff"
    fg_pt = "#66b2ff" if is_dark else "#005a9e"
    bd_pt = "#003366" if is_dark else "#b3d4ff"
    hv_pt = "#002b5e" if is_dark else "#cce5ff"
    pr_pt = "#001122" if is_dark else "#99ccff"
    qss_pontos = f"""
                            QPushButton {{
                                background-color: {bg_pt}; 
                                color: {fg_pt}; 
                                font-weight: bold; 
                                border: 1px solid {bd_pt}; 
                                border-radius: 4px;
                            }}
                            QPushButton:hover {{ background-color: {hv_pt}; }}
                            QPushButton:pressed {{ background-color: {pr_pt}; }}
                        """

    # --- BOTÃO KML (POLÍGONO) - VERMELHO ---
    bg_pl = "#330000" if is_dark else "#ffe6e6"
    fg_pl = "#ff6666" if is_dark else "#990000"
    bd_pl = "#660000" if is_dark else "#ffb3b3"
    hv_pl = "#4d0000" if is_dark else "#ffcccc"
    pr_pl = "#1a0000" if is_dark else "#ff9999"

    # Cores para o estado desativado (disabled)
    bg_dis = "#2b2b2b" if is_dark else "#e0e0e0"
    fg_dis = "#666666" if is_dark else "#888888"
    bd_dis = "#444444" if is_dark else "#cccccc"
    qss_poligono = f"""
                            QPushButton {{
                                background-color: {bg_pl}; 
                                color: {fg_pl}; 
                                font-weight: bold; 
                                border: 1px solid {bd_pl}; 
                                border-radius: 4px;
                            }}
                            QPushButton:hover {{ background-color: {hv_pl}; }}
                            QPushButton:pressed {{ background-color: {pr_pl}; }}
                            QPushButton:disabled {{
                                background-color: {bg_dis}; 
                                color: {fg_dis}; 
                                border: 1px solid {bd_dis}; 
                                font-weight: normal;
                            }}
                        """

    # --- BOTÃO INSTRUÇÕES (CINZA/NEUTRO) ---
    bg_inst = "#3c3f41" if is_dark else "#f0f0f0"
    fg_inst = "#f0f0f0" if is_dark else "#000000"
    bd_inst = "#555555" if is_dark else "#cccccc"
    hv_inst = "#4b4d4f" if is_dark else "#e0e0e0"
    pr_inst = "#2b2b2b" if is_dark else "#d0d0d0"
    qss_instrucoes = f"""
                            QPushButton {{
                                font-weight: bold;
                                background-color: {bg_inst};
                                color: {fg_inst};
                                border: 1px solid {bd_inst};
                                border-radius: 4px;
                            }}
                            QPushButton:hover {{ background-color: {hv_inst}; }}
                            QPushButton:pressed {{ background-color: {pr_inst}; }}
                        """

    return {
        "pontos": qss_pontos,
        "poligono": qss_poligono,
        "instrucoes": qss_instrucoes,
    }


# ==============================================================================
# HELPERS DE DIÁLOGOS (NOVIDADES, SOBRE, FORMATOS E CUSTÓDIA)
# ==============================================================================

def obter_estilo_novidades(is_dark: bool) -> tuple[str, str, str]:
    """Retorna (qss_texto, cor_titulo, qss_btn_fechar) para JanelaNovidades."""
    if is_dark:
        qss_texto = "background-color: #1e1e1e; color: #d4d4d4; font-size: 11pt; border: 1px solid #555555;"
        cor_titulo = "#66b2ff"
        qss_btn = """
                QPushButton { background-color: #3c3f41; color: #f0f0f0; border: 1px solid #555555; border-radius: 4px; font-weight: bold; padding: 6px; }
                QPushButton:hover { background-color: #4b4d4f; }
                QPushButton:pressed { background-color: #2b2b2b; }
            """
    else:
        qss_texto = "background-color: #ffffff; color: #111111; font-size: 11pt; border: 1px solid #cccccc;"
        cor_titulo = "#0078D7"
        qss_btn = """
                QPushButton { background-color: #e0e0e0; color: #111111; border: 1px solid #cccccc; border-radius: 4px; font-weight: bold; padding: 6px; }
                QPushButton:hover { background-color: #d4d4d4; }
                QPushButton:pressed { background-color: #c5c5c5; }
            """
    return qss_texto, cor_titulo, qss_btn


def obter_estilo_btn_verificar_atualizacao(is_dark: bool) -> str:
    """Retorna o QSS do botão Verificar Atualizações na janela Sobre."""
    if is_dark:
        return """
                    QPushButton { background-color: #3c3f41; color: #f0f0f0; border: 1px solid #555555; border-radius: 4px; padding: 6px 15px; font-weight: bold; }
                    QPushButton:hover { background-color: #505355; border: 1px solid #777777; }
                    QPushButton:pressed { background-color: #2b2b2b; }
                    QPushButton:disabled { color: #888888; }
                """
    return """
                    QPushButton { background-color: #e0e0e0; color: #111111; border: 1px solid #cccccc; border-radius: 4px; padding: 6px 15px; font-weight: bold; }
                    QPushButton:hover { background-color: #d4d4d4; border: 1px solid #aaaaaa; }
                    QPushButton:pressed { background-color: #c5c5c5; }
                    QPushButton:disabled { color: #888888; }
                """


def obter_estilo_texto_leitura(is_dark: bool) -> str:
    """Retorna o QSS para áreas QTextEdit somente-leitura de Sobre e Formatos."""
    if is_dark:
        return "background-color: #1e1e1e; color: #d4d4d4; font-size: 10pt; border: none;"
    return "background-color: #ffffff; color: #111111; font-size: 10pt; border: none;"


def obter_estilo_texto_licenca(is_dark: bool) -> str:
    """Retorna o QSS para a aba Licença e Termos de Uso."""
    if is_dark:
        return "background-color: #1e1e1e; color: #d4d4d4; font-family: Consolas, monospace; font-size: 10pt; border: none; padding: 10px;"
    return "background-color: #f8f9fa; color: #333; font-family: Consolas, monospace; font-size: 10pt; border: none; padding: 10px;"
