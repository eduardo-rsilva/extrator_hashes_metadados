# -*- coding: utf-8 -*-
"""Testes de cancelamento seguro do WorkerExtracao e encerramento em closeEvent."""

import os
import threading
import unittest
from unittest.mock import MagicMock, patch

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.ui.janela_principal import JanelaHashes
from extrator.ui.worker import WorkerExtracao


class TestWorkerCancelamento(unittest.TestCase):
    """Valida o cancelamento cooperativo do WorkerExtracao sem travamento em espera de nuvem."""

    def test_solicitar_cancelamento_destrava_nuvem_event_sem_deadlock(self):
        """Garante que solicitar_cancelamento() libera nuvem_event.wait() imediatamente sem deadlock na QThread."""
        worker = WorkerExtracao(
            lista_arquivos=[],
            info_drive=None,
            texto_custodia="",
            veio_de_pdf=False,
            algos_selecionados=["SHA-256"],
            extrair_meta=False,
            extrair_raw=False,
            extrair_nfe=False,
        )

        acordou = threading.Event()

        def _esperar_nuvem():
            worker.nuvem_event.wait(timeout=5)
            acordou.set()

        t = threading.Thread(target=_esperar_nuvem, daemon=True)
        t.start()

        worker.solicitar_cancelamento()
        self.assertTrue(acordou.wait(timeout=2), "solicitar_cancelamento() não acordou nuvem_event.wait()")
        self.assertTrue(worker.cancelar_operacao)
        self.assertFalse(worker.nuvem_resposta)
        t.join(timeout=2)

    def test_alerta_extensao_disfarcada_nfe_ignora_ponto_em_nome_de_pasta(self):
        """Valida que um PDF sem extensão dentro de pasta com ponto ('Dr. Joao') exibe '(sem extensão)' no alerta NF-e."""
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "Dr. Joao"
            pasta.mkdir(parents=True, exist_ok=True)
            arq = pasta / "DANFE"
            arq.write_bytes(b"%PDF-1.4\n%conteudo de teste\n")

            worker = WorkerExtracao(
                lista_arquivos=[str(arq)],
                info_drive=None,
                texto_custodia="",
                veio_de_pdf=False,
                algos_selecionados=["SHA-256"],
                extrair_meta=False,
                extrair_raw=False,
                extrair_nfe=True,
            )

            linhas_emitidas = []
            worker.sig_texto_append.connect(linhas_emitidas.append)

            resultado_fake = {
                "sucesso": True,
                "hashes": {"SHA-256": "AA" * 32},
                "bytes": arq.stat().st_size,
                "mb": arq.stat().st_size / (1024 * 1024),
                "data": "01/01/2026 00:00:00",
                "entropia": "4.2000 (Entropia normal)",
                "arquivo_vazio": False,
                "mime_real": "application/pdf",
                "cabecalho_hex": "25 50 44 46",
            }

            with (
                patch.object(worker, "_obter_metadados_e_hashes_worker", return_value=resultado_fake),
                patch.object(worker, "_extrair_dados_nfe", return_value=None),
            ):
                worker.run()

            saida = "\n".join(linhas_emitidas)
            self.assertIn("Extensão Apresentada: (sem extensão)", saida)
            self.assertNotIn("Extensão Apresentada: .", saida)
            self.assertNotIn(".sem_extensao", saida)
            self.assertEqual(
                worker.contagem_extensoes_falsas.get("(SEM EXTENSÃO) (Possível formato real: APPLICATION/PDF)"),
                1,
            )


class TestCloseEventProcessamentoAtivo(unittest.TestCase):
    """Valida a proteção de encerramento em JanelaHashes.closeEvent quando há extração ou RAW ativos."""

    def _criar_fake_janela(self, *, worker_rodando: bool, raw_ativo: bool):
        fake = MagicMock()
        fake.processando = worker_rodando or raw_ativo
        fake.worker = MagicMock()
        fake.worker.isRunning.return_value = worker_rodando
        for nome_sinal in (
            "sig_texto_append",
            "sig_progresso_arquivo",
            "sig_progresso_total",
            "sig_lbl_arquivo",
            "sig_lbl_total",
            "sig_sync_bytes",
            "sig_apagar_ultima_linha",
            "sig_perguntar_nuvem",
            "sig_conclusao",
        ):
            setattr(fake.worker, nome_sinal, MagicMock())

        fake._raw_timer = MagicMock()
        fake._raw_timer.isActive.return_value = raw_ativo
        fake.timer_tempo = MagicMock()
        fake.timer_tempo.isActive.return_value = worker_rodando
        fake.timer_wb = MagicMock()
        fake.timer_wb.isActive.return_value = True
        fake._verificar_status_wb.return_value = False
        fake._e01_em_andamento = False
        fake._worker_atualizacao = None
        fake.worker.wait.return_value = True
        fake.janela_gps = None
        return fake

    def test_close_event_ignora_fechamento_quando_usuario_escolhe_continuar(self):
        """Confirma que o fechamento é cancelado (event.ignore) e nada é interrompido ao escolher 'Continuar'."""
        fake = self._criar_fake_janela(worker_rodando=True, raw_ativo=False)
        event = MagicMock()

        btn_cancelar = object()
        btn_continuar = object()
        fake_msg = MagicMock()
        fake_msg.addButton.side_effect = [btn_cancelar, btn_continuar]
        fake_msg.clickedButton.return_value = btn_continuar

        with patch("extrator.ui.janela_principal.QMessageBox", return_value=fake_msg):
            JanelaHashes.closeEvent(fake, event)

        event.ignore.assert_called_once()
        event.accept.assert_not_called()
        fake.acao_cancelar.assert_not_called()
        fake.worker.wait.assert_not_called()

    def test_close_event_cancela_worker_e_aguarda_termino_ao_confirmar_fechamento(self):
        """Confirma cancelamento, parada de timers e espera limpa da QThread (worker.wait) antes de fechar a janela."""
        fake = self._criar_fake_janela(worker_rodando=True, raw_ativo=False)
        worker_ref = fake.worker
        event = MagicMock()

        btn_cancelar = object()
        btn_continuar = object()
        fake_msg = MagicMock()
        fake_msg.addButton.side_effect = [btn_cancelar, btn_continuar]
        fake_msg.clickedButton.return_value = btn_cancelar

        with patch("extrator.ui.janela_principal.QMessageBox", return_value=fake_msg):
            JanelaHashes.closeEvent(fake, event)

        fake.acao_cancelar.assert_called_once()
        fake.timer_tempo.stop.assert_called_once()
        worker_ref.wait.assert_called_once_with(25000)
        worker_ref.terminate.assert_not_called()
        self.assertIsNone(fake.worker)
        fake.timer_wb.stop.assert_called_once()
        event.accept.assert_called_once()
        event.ignore.assert_not_called()

    def test_close_event_cancela_raw_e_para_raw_timer_ao_confirmar_fechamento(self):
        """Confirma que confirmar fechamento com RAW ativo aciona acao_cancelar() (flag) e para o _raw_timer."""
        fake = self._criar_fake_janela(worker_rodando=False, raw_ativo=True)
        worker_ref = fake.worker
        event = MagicMock()

        btn_cancelar = object()
        btn_continuar = object()
        fake_msg = MagicMock()
        fake_msg.addButton.side_effect = [btn_cancelar, btn_continuar]
        fake_msg.clickedButton.return_value = btn_cancelar

        with patch("extrator.ui.janela_principal.QMessageBox", return_value=fake_msg):
            JanelaHashes.closeEvent(fake, event)

        fake.acao_cancelar.assert_called_once()
        fake._raw_timer.stop.assert_called_once()
        worker_ref.wait.assert_not_called()
        self.assertIsNone(fake.worker)
        event.accept.assert_called_once()

    def test_close_event_restaura_interface_quando_cancela_processamento_e_desiste_no_write_blocker(self):
        """Confirma destravamento da GUI, saída do Modo Admin e restauração de hashes ao desistir no aviso do Write-Blocker."""
        fake = self._criar_fake_janela(worker_rodando=False, raw_ativo=True)
        fake._verificar_status_wb.return_value = True
        fake.chk_modo_escuro.isChecked.return_value = False
        event = MagicMock()

        # 1º diálogo (Processamento em Andamento): escolhe "Cancelar processamento e fechar"
        btn_canc_proc, btn_cont_proc = object(), object()
        msg_proc = MagicMock()
        msg_proc.addButton.side_effect = [btn_canc_proc, btn_cont_proc]
        msg_proc.clickedButton.return_value = btn_canc_proc

        # 2º diálogo (Write-Blocker Ativo): escolhe "Cancelar fechamento do programa"
        btn_desbloq, btn_manter, btn_canc_wb = object(), object(), object()
        msg_wb = MagicMock()
        msg_wb.addButton.side_effect = [btn_desbloq, btn_manter, btn_canc_wb]
        msg_wb.clickedButton.return_value = btn_canc_wb

        with patch("extrator.ui.janela_principal.QMessageBox", side_effect=[msg_proc, msg_wb]):
            JanelaHashes.closeEvent(fake, event)

        event.ignore.assert_called_once()
        event.accept.assert_not_called()
        fake._fechar_monitor_raw.assert_called_once()
        fake._desativar_modo_admin_visual.assert_called_once()
        fake.destravar_interface.assert_called_once()
        fake._restaurar_hashes_anteriores.assert_called_once()
        fake.btn_cancelar.setText.assert_called_with("CANCELAR PROCESSAMENTO")
        fake.btn_cancelar.setEnabled.assert_called_with(False)
        self.assertIsNone(fake._raw_cancel_flag)

    def test_copiar_e_salvar_relatorio_usam_single_shot_com_contexto_e_rotulo_fixo(self):
        """Valida contexto QObject em QTimer.singleShot e que salvar 2x seguidas sempre restaura 'Salvar Relatório em TXT'."""
        from pathlib import Path
        import tempfile

        fake = MagicMock()
        fake._relatorio_memoria = ["Relatório forense válido"]
        fake.btn_salvar.text.return_value = "Salvo com sucesso!"

        with (
            patch("extrator.ui.janela_principal.QApplication.clipboard", return_value=MagicMock()),
            patch("extrator.ui.janela_principal.QTimer.singleShot") as mock_single,
        ):
            JanelaHashes.copiar_para_area_transferencia(fake)

        mock_single.assert_called_once()
        self.assertEqual(mock_single.call_args.args[0], 1000)
        self.assertIs(mock_single.call_args.args[1], fake.btn_copiar)

        with tempfile.TemporaryDirectory() as tmp:
            destino = str(Path(tmp) / "relatorio.txt")
            with (
                patch("extrator.ui.janela_principal.QFileDialog.getSaveFileName", return_value=(destino, "")),
                patch("extrator.ui.janela_principal.QTimer.singleShot") as mock_single_save,
            ):
                JanelaHashes.salvar_relatorio(fake)

            mock_single_save.assert_called_once()
            self.assertEqual(mock_single_save.call_args.args[0], 1500)
            self.assertIs(mock_single_save.call_args.args[1], fake.btn_salvar)
            # Dispara o callback agendado e garante restauração para o rótulo fixo mesmo com botão já em "Salvo com sucesso!"
            mock_single_save.call_args.args[2]()
            fake.btn_salvar.setText.assert_called_with("Salvar Relatório em TXT")

    def test_close_event_impede_fechamento_durante_aquisicao_e01_ativa(self):
        """Garante que closeEvent ignora o fechamento com aviso enquanto ewfacquire/ewfverify está ativo."""
        fake = self._criar_fake_janela(worker_rodando=False, raw_ativo=False)
        fake._e01_em_andamento = True
        fake.processando = True
        event = MagicMock()
        fake_msg = MagicMock()

        with patch("extrator.ui.janela_principal.QMessageBox", return_value=fake_msg):
            JanelaHashes.closeEvent(fake, event)

        event.ignore.assert_called_once()
        event.accept.assert_not_called()
        fake.acao_cancelar.assert_not_called()
        fake_msg.exec.assert_called_once()

    def test_close_event_impede_fechamento_durante_atualizacao_em_qthread(self):
        """Garante que closeEvent ignora o fechamento com aviso enquanto WorkerAtualizacao está rodando."""
        fake = self._criar_fake_janela(worker_rodando=False, raw_ativo=False)
        fake._worker_atualizacao = MagicMock()
        fake._worker_atualizacao.isRunning.return_value = True
        fake.processando = True
        event = MagicMock()
        fake_msg = MagicMock()

        with patch("extrator.ui.janela_principal.QMessageBox", return_value=fake_msg):
            JanelaHashes.closeEvent(fake, event)

        event.ignore.assert_called_once()
        event.accept.assert_not_called()
        fake_msg.exec.assert_called_once()

    def test_worker_atualizacao_emite_progresso_e_resultado_sem_bloquear_gui(self):
        """Executa WorkerAtualizacao.run() com atualização mockada e valida emissão dos sinais de progresso e conclusão."""
        from extrator.ui.worker import WorkerAtualizacao

        def fake_exec(url, versao, on_progresso=None):
            if on_progresso is not None:
                on_progresso("Baixando...", True)
            return {"status": "sucesso", "pasta_extracao": r"C:\NovaPasta", "erro": None}

        worker_upd = WorkerAtualizacao("https://exemplo/release.zip", "v7.4.0")
        msgs = []
        resultados = []
        worker_upd.sig_progresso.connect(msgs.append)
        worker_upd.sig_concluido.connect(resultados.append)

        with patch("extrator.ui.worker.executar_atualizacao_automatica", side_effect=fake_exec):
            worker_upd.run()

        self.assertEqual(msgs, ["Baixando..."])
        self.assertEqual(
            resultados,
            [{"status": "sucesso", "pasta_extracao": r"C:\NovaPasta", "erro": None}],
        )

    def test_finalizar_atualizacao_sucesso_limpa_processando_antes_de_quit(self):
        """Confirma que _finalizar_atualizacao_automatica zera processando e aguarda a thread antes de QApplication.quit()."""
        fake = self._criar_fake_janela(worker_rodando=False, raw_ativo=False)
        fake.processando = True
        fake._worker_atualizacao = MagicMock()
        fake.chk_modo_escuro.isChecked.return_value = False

        estado_no_quit = {}

        def fake_quit():
            estado_no_quit["processando"] = fake.processando

        with (
            patch("extrator.ui.janela_principal.QMessageBox", return_value=MagicMock()),
            patch("extrator.ui.janela_principal.os.startfile", create=True),
            patch("extrator.ui.janela_principal.QApplication.quit", side_effect=fake_quit),
        ):
            JanelaHashes._finalizar_atualizacao_automatica(
                fake,
                {"status": "sucesso", "pasta_extracao": r"C:\NovaPasta", "erro": None},
            )

        self.assertIs(estado_no_quit.get("processando"), False)
        fake._worker_atualizacao.wait.assert_called_once_with(2000)

    def test_finalizar_atualizacao_sucesso_encerra_mesmo_se_startfile_lancar_oserror(self):
        """Confirma que OSError em os.startfile não impede QApplication.quit() após atualização bem-sucedida."""
        fake = self._criar_fake_janela(worker_rodando=False, raw_ativo=False)
        fake.processando = True
        fake._worker_atualizacao = MagicMock()
        fake.chk_modo_escuro.isChecked.return_value = False

        with (
            patch("extrator.ui.janela_principal.QMessageBox", return_value=MagicMock()),
            patch("extrator.ui.janela_principal.os.startfile", side_effect=OSError("Explorer bloqueado"), create=True),
            patch("extrator.ui.janela_principal.QApplication.quit") as mock_quit,
        ):
            JanelaHashes._finalizar_atualizacao_automatica(
                fake,
                {"status": "sucesso", "pasta_extracao": r"C:\NovaPasta", "erro": None},
            )

        self.assertFalse(fake.processando)
        mock_quit.assert_called_once()


class _FakeSignal:
    def __init__(self):
        self.slots = []

    def connect(self, slot):
        self.slots.append(slot)

    def disconnect(self, slot=None):
        if slot is None:
            self.slots.clear()
        else:
            self.slots.remove(slot)

    def emit(self, *args):
        for slot in list(self.slots):
            slot(*args)


class TestDialogoSobreDesconexaoSinal(unittest.TestCase):
    """Valida desconexão segura do sinal de atualização manual ao encerrar o diálogo Sobre."""

    def test_desconecta_sinal_atualizacao_manual_ao_fechar_dialogo_sobre(self):
        """Confirma desconexão do slot ao fechar Sobre e que sinais tardios (ex.: timeout de rede) não causam crash."""
        from PySide6.QtWidgets import QApplication, QDialog
        from extrator.ui.dialogos import exibir_dialogo_sobre

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        sinal = _FakeSignal()
        slots_durante_exec = []

        def fake_exec(self_dialog):
            # Enquanto o diálogo está aberto, o slot deve estar conectado
            slots_durante_exec.extend(sinal.slots)
            return 0

        with (
            patch.object(QDialog, "exec", new=fake_exec),
            patch("extrator.ui.dialogos.QMessageBox.information") as mock_info,
        ):
            exibir_dialogo_sobre(
                None,
                is_dark=False,
                hash_codigo_fonte="ABC123",
                sinal_atualizacao_manual=sinal,
                on_verificar_atualizacoes=lambda: None,
                on_exportar_codigo=lambda: None,
            )

            self.assertEqual(len(slots_durante_exec), 1)
            # Após fechar o diálogo, o slot foi desconectado
            self.assertEqual(len(sinal.slots), 0)

            # Emitir sinal tardio (e até chamar o slot capturado diretamente) não dispara QMessageBox nem erro
            sinal.emit(False, "Timeout tardio")
            slots_durante_exec[0](False, "Evento enfileirado tardio")
            mock_info.assert_not_called()


class TestLimparTelaEstadoUi(unittest.TestCase):
    """Valida a limpeza completa de memória e visibilidade de botões auxiliares em JanelaHashes.limpar_tela."""

    def test_limpar_tela_zera_notas_fiscais_gps_e_oculta_botoes_exportacao(self):
        """Confirma que limpar_tela() limpa notas_fiscais_extraidas/GPS, fecha janela_gps e oculta btn_exportar_nfe."""
        fake = MagicMock()
        fake._relatorio_memoria = ["Relatório anterior"]
        fake._chars_na_tela = 123
        fake.stacked_widget.currentIndex.return_value = 1
        fake.coordenadas_gps_encontradas = [{"lat": -23.55, "lon": -46.63}]
        janela_gps_mock = MagicMock()
        fake.janela_gps = janela_gps_mock
        fake.notas_fiscais_extraidas = [{"chave": "35260111222333000181550010000000011000000014"}]

        JanelaHashes.limpar_tela(fake)

        self.assertEqual(fake.notas_fiscais_extraidas, [])
        fake.btn_exportar_nfe.setVisible.assert_called_once_with(False)
        self.assertEqual(fake.coordenadas_gps_encontradas, [])
        janela_gps_mock.close.assert_called_once()
        janela_gps_mock.deleteLater.assert_called_once()
        self.assertIsNone(fake.janela_gps)
        fake.btn_reabrir_gps.setVisible.assert_called_once_with(False)
        fake.container_progresso.hide.assert_called_once()


class TestDialogosGpsEKml(unittest.TestCase):
    """Valida escape HTML em nomes de arquivos na janela de GPS e deduplicação numérica no menu KML."""

    def test_criar_janela_alerta_gps_escapa_html_no_nome_do_arquivo(self):
        """Garante que caracteres '<', '>' e '&' no nome do arquivo aparecem literalmente no QTextBrowser de GPS."""
        from PySide6.QtWidgets import QApplication, QTextBrowser
        from extrator.ui.dialogos import criar_janela_alerta_gps

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        nome_especial = "Foto <1> & 2.jpg"
        janela = criar_janela_alerta_gps(
            None,
            coordenadas_gps=[(nome_especial, -23.55052, -46.633308)],
            tem_hash_forte=True,
            estilo_janela="",
            on_fechar=None,
            on_abrir_menu_kml=lambda: None,
        )
        try:
            self.assertFalse(janela.isModal())
            navegador = janela.findChild(QTextBrowser)
            self.assertIsNotNone(navegador)
            self.assertIn(nome_especial, navegador.toPlainText())
            self.assertIn("Foto &lt;1&gt; &amp; 2.jpg", navegador.toHtml())
        finally:
            janela.close()
            janela.deleteLater()

    def test_copiar_links_gps_vincula_single_shot_ao_ciclo_de_vida_do_botao(self):
        """Garante que QTimer.singleShot em btn_copiar recebe btn_copiar como contexto para evitar RuntimeError após deleteLater."""
        from PySide6.QtWidgets import QApplication
        from extrator.ui.dialogos import criar_janela_alerta_gps

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        janela = criar_janela_alerta_gps(
            None,
            coordenadas_gps=[("foto.jpg", -23.55052, -46.633308)],
            tem_hash_forte=True,
            estilo_janela="",
            on_fechar=None,
            on_abrir_menu_kml=lambda: None,
        )
        try:
            with patch("extrator.ui.dialogos.QTimer.singleShot") as mock_single:
                janela.btn_copiar.click()

            self.assertEqual(janela.btn_copiar.text(), "Copiado!")
            mock_single.assert_called_once()
            args = mock_single.call_args.args
            self.assertEqual(args[0], 1500)
            self.assertIs(args[1], janela.btn_copiar)
            self.assertTrue(callable(args[2]))
        finally:
            janela.close()
            janela.deleteLater()

    def test_exibir_menu_exportacao_kml_deduplica_coordenadas_por_float(self):
        """Confirma que o botão de polígono normaliza string/float e fica desabilitado com menos de 3 pontos reais."""
        from PySide6.QtWidgets import QApplication, QDialog, QPushButton
        from extrator.ui.dialogos import exibir_menu_exportacao_kml

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        estados_poligono = []

        def fake_exec(self_dialog):
            for btn in self_dialog.findChildren(QPushButton):
                if "Polígono" in btn.text():
                    estados_poligono.append(btn.isEnabled())
            return 0

        # 3 registros, porém os dois primeiros representam a mesma coordenada (string vs float)
        coords_2_distintas = [
            ("a.jpg", "-23.550000", "-46.630000"),
            ("b.jpg", -23.55, -46.63),
            ("c.jpg", -23.56, -46.64),
        ]
        coords_3_distintas = coords_2_distintas + [("d.jpg", -23.57, -46.65)]

        with patch.object(QDialog, "exec", new=fake_exec):
            exibir_menu_exportacao_kml(
                None,
                coordenadas_gps=coords_2_distintas,
                is_dark=False,
                on_exportar_pontos=lambda: None,
                on_exportar_poligono=lambda: None,
                on_mostrar_instrucoes=lambda: None,
            )
            exibir_menu_exportacao_kml(
                None,
                coordenadas_gps=coords_3_distintas,
                is_dark=False,
                on_exportar_pontos=lambda: None,
                on_exportar_poligono=lambda: None,
                on_mostrar_instrucoes=lambda: None,
            )

        self.assertEqual(estados_poligono, [False, True])


class TestEscapeHtmlTelaRelatorio(unittest.TestCase):
    """Valida inserção literal de texto puro no QTextEdit sem interpretação HTML nem vazamento de entidades."""

    def test_anexar_texto_plano_tela_preserva_setas_entidades_tags_e_espacos_sem_vazar_html(self):
        """Confirma que '->', '&', '<', '>', '&copy;', '<b>' e indentação aparecem literalmente no QTextEdit."""
        from PySide6.QtWidgets import QApplication, QTextEdit
        from extrator.ui.ui_classica import anexar_texto_plano_tela

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        linhas = [
            "ERRO: Código OS: 433 -> Dispositivo Inexistente (NO_SUCH_DEVICE)",
            "Arquivo: C:\\Users\\Joao & Maria\\doc.txt",
            "Tempo total de processamento: < 1s",
            "Pasta A&copy; <1> & B\n   ↳ Linha &lt;literal&gt;   com espaços",
            "<b>negrito</b> & \"aspas\" 'simples'",
        ]

        editor = QTextEdit()
        try:
            for linha in linhas:
                anexar_texto_plano_tela(editor, linha)

            texto_tela = editor.toPlainText()
            self.assertEqual(texto_tela, "\n".join(linhas))
            self.assertNotIn("-&gt;", texto_tela)
            self.assertNotIn("&amp; Maria", texto_tela)
        finally:
            editor.deleteLater()


class TestPosAquisicaoE01(unittest.TestCase):
    """Valida resiliência da pós-aquisição E01 em JanelaHashes._iniciar_raw_hash_elevado."""

    def test_pos_aquisicao_e01_sem_ewf_log_nao_gera_unbound_local_error_e_conclui_hashes(self):
        """Simula aquisição E01 cujo .ewf.log está ausente e garante conclusão sem UnboundLocalError em sha256_coleta."""
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp)
            arq_e01 = pasta / "imagem_forense_1234.E01"
            arq_e01.write_bytes(b"DADOS_E01_TESTE")
            arq_audit = pasta / "imagem_forense_1234_auditoria.txt"

            fake = MagicMock()
            fake.texto_referencia.toPlainText.return_value = ""
            fake._verificar_pre_extracao_custodia.return_value = ""
            chk_sha256 = MagicMock()
            chk_sha256.isChecked.return_value = True
            fake.chk_hashes = {"SHA-256": chk_sha256}
            fake._raw_metodo_escolhido = "Aquisição E01"
            fake._caminho_audit_log = str(arq_audit)
            mensagens = []
            fake.texto_saida.append.side_effect = mensagens.append
            fake.obter_metadados_e_hashes.return_value = {
                "sucesso": True,
                "hashes": {"SHA-256": "BB" * 32},
            }

            with (
                patch("extrator.ui.janela_principal.try_acquire_raw_device_lock", return_value=(["lock"], "locked")),
                patch("extrator.ui.janela_principal.release_raw_device_lock"),
                patch("extrator.ui.janela_principal.executar_aquisicao_e01_ewf", return_value=True),
                patch("extrator.ui.janela_principal.verificar_integridade_automatica") as mock_verify,
                patch("extrator.ui.janela_principal.QApplication.processEvents"),
            ):
                JanelaHashes._iniciar_raw_hash_elevado(
                    fake,
                    r"\\.\PhysicalDrive9",
                    caminho_imagem=str(arq_e01),
                    metadados_e01={"fazer_validacao": True},
                )

            saida = "\n".join(mensagens)
            self.assertNotIn("ERRO NA AQUISIÇÃO E01", saida)
            self.assertNotIn("UnboundLocalError", saida)
            self.assertIn("BB" * 32, saida)
            mock_verify.assert_not_called()
            fake.obter_metadados_e_hashes.assert_called_once_with(
                str(arq_e01), ["SHA-256"], extrair_metadados=False
            )
            fake.lbl_progresso_total.setText.assert_any_call("Progresso RAW - Concluído!")
            self.assertTrue(arq_audit.is_file())
            self.assertIn("BB" * 32, arq_audit.read_text(encoding="utf-8"))
            self.assertFalse(fake._e01_em_andamento)

    def test_aquisicao_e01_mantem_lock_ativo_durante_ewfacquire_e_libera_no_finally(self):
        """Confirma que o lock do dispositivo permanece ativo durante executar_aquisicao_e01_ewf e é liberado mesmo em erro."""
        eventos = []

        def fake_acquire(_dev):
            token = [f"lock_{len(eventos)}"]
            eventos.append(("acquire", token[0]))
            return token, "locked"

        def fake_release(tok):
            eventos.append(("release", tok[0]))

        def fake_exec_erro(*_args, **_kwargs):
            eventos.append(("ewfacquire", None))
            raise RuntimeError("falha simulada no ewfacquire")

        fake = MagicMock()
        fake.texto_referencia.toPlainText.return_value = ""
        fake._verificar_pre_extracao_custodia.return_value = ""
        chk_sha256 = MagicMock()
        chk_sha256.isChecked.return_value = True
        fake.chk_hashes = {"SHA-256": chk_sha256}

        with (
            patch("extrator.ui.janela_principal.try_acquire_raw_device_lock", side_effect=fake_acquire),
            patch("extrator.ui.janela_principal.release_raw_device_lock", side_effect=fake_release),
            patch("extrator.ui.janela_principal.executar_aquisicao_e01_ewf", side_effect=fake_exec_erro),
            patch("extrator.ui.janela_principal.QApplication.processEvents"),
        ):
            JanelaHashes._iniciar_raw_hash_elevado(
                fake,
                r"\\.\PhysicalDrive9",
                caminho_imagem=r"C:\Temp\imagem.E01",
                metadados_e01={},
            )

        # Pré-checagem (acquire/release), depois lock real adquirido ANTES do ewfacquire e liberado DEPOIS no finally
        self.assertEqual(
            [e[0] for e in eventos],
            ["acquire", "release", "acquire", "ewfacquire", "release"],
        )
        self.assertEqual(eventos[2][1], eventos[4][1])
        self.assertFalse(fake._e01_em_andamento)

    def test_aquisicao_e01_evita_checagem_dupla_de_espaco_e_usa_parent_no_fallback(self):
        """Confirma callback None quando espaço já foi validado e QMessageBox(self) no fallback de espaço E01."""
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            caminho_e01 = str(Path(tmp) / "imagem_forense.e01")
            fake = MagicMock()
            fake.texto_referencia.toPlainText.return_value = ""
            fake._verificar_pre_extracao_custodia.return_value = ""
            chk_sha = MagicMock()
            chk_sha.isChecked.return_value = True
            fake.chk_hashes = {"SHA-256": chk_sha}
            fake._raw_metodo_escolhido = "Físico + E01"
            fake._caminho_audit_log = None
            fake._raw_caminho_relatorio_auto = None

            callbacks_recebidos = []

            def fake_ewf(*_args, **kwargs):
                callbacks_recebidos.append(kwargs.get("confirmar_espaco_insuficiente"))
                raise RuntimeError("interrompido para teste")

            with (
                patch("extrator.ui.janela_principal.try_acquire_raw_device_lock", return_value=(MagicMock(), "l")),
                patch("extrator.ui.janela_principal.release_raw_device_lock"),
                patch("extrator.ui.janela_principal.executar_aquisicao_e01_ewf", side_effect=fake_ewf),
                patch("extrator.ui.janela_principal.QMessageBox"),
            ):
                JanelaHashes._iniciar_raw_hash_elevado(
                    fake, r"\\.\PhysicalDrive9", caminho_e01, {"caso": "X"}, espaco_ja_validado=True
                )
                JanelaHashes._iniciar_raw_hash_elevado(
                    fake, r"\\.\PhysicalDrive9", caminho_e01, {"caso": "X"}, espaco_ja_validado=False
                )

            self.assertIsNone(callbacks_recebidos[0])
            self.assertIsNotNone(callbacks_recebidos[1])

            with patch("extrator.ui.janela_principal.QMessageBox") as mock_msg_cb:
                callbacks_recebidos[1](1024 * 1024 * 500, 1024 * 1024 * 10)
                mock_msg_cb.assert_called_once_with(fake)


class TestCancelamentoUacERestauracaoHashes(unittest.TestCase):
    """Valida limpeza de UI/pasta temporária no cancelamento UAC (rc <= 32) e restauração de hashes em retornos antecipados."""

    def test_falha_uac_rc_menor_igual_32_desabilita_cancelar_reseta_label_restaura_hashes_e_limpa_temp(self):
        """Simula cancelamento UAC (rc=0) no helper RAW e verifica limpeza completa de botões, rótulo, hashes e pasta temp."""
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            pasta_temp_raw = Path(tmp) / "ERS_IC_NIC_RAW_teste"
            pasta_temp_raw.mkdir()
            out_json = str(pasta_temp_raw / "resultado.json")
            prog_json = str(pasta_temp_raw / "progresso.json")
            cancel_flag = str(pasta_temp_raw / "CANCELAR.flag")

            fake = MagicMock()
            fake.texto_referencia.toPlainText.return_value = ""
            fake._verificar_pre_extracao_custodia.return_value = ""
            chk_sha256 = MagicMock()
            chk_sha256.isChecked.return_value = True
            fake.chk_hashes = {"SHA-256": chk_sha256}
            fake._temp_paths_raw.return_value = (out_json, prog_json, cancel_flag)

            with (
                patch("extrator.ui.janela_principal.try_acquire_raw_device_lock", return_value=(["lock"], "locked")),
                patch("extrator.ui.janela_principal.release_raw_device_lock"),
                patch("extrator.ui.janela_principal.run_raw_helper_elevated", return_value=0),
                patch("extrator.ui.janela_principal.QMessageBox.warning") as mock_warn,
            ):
                JanelaHashes._iniciar_raw_hash_elevado(
                    fake,
                    r"\\.\PhysicalDrive9",
                    caminho_imagem="",
                )

            self.assertIsNone(fake._raw_cancel_flag)
            fake.btn_cancelar.setEnabled.assert_any_call(False)
            self.assertEqual(fake.btn_cancelar.setEnabled.call_args.args, (False,))
            fake.lbl_progresso_total.setText.assert_any_call("Progresso Total (Arquivos):")
            fake._restaurar_hashes_anteriores.assert_called_once()
            fake.destravar_interface.assert_called_once()
            self.assertFalse(pasta_temp_raw.exists(), "Pasta temporária RAW deveria ter sido removida")
            mock_warn.assert_called_once()

    def test_retornos_antecipados_em_processar_arquivos_restauram_hashes_anteriores(self):
        """Valida que cancelar no prompt de histórico ou selecionar pasta vazia chama _restaurar_hashes_anteriores()."""
        # 1) Pasta vazia (total_arquivos == 0)
        fake_vazio = MagicMock()
        fake_vazio._verificar_pre_extracao_custodia.return_value = ""
        fake_vazio.chk_hashes = {}
        fake_vazio._relatorio_memoria = ["cabecalho"]
        fake_vazio._erros_varredura_recentes = []

        with patch("extrator.ui.janela_principal.inicializar_mimetypes"):
            JanelaHashes.processar_arquivos(fake_vazio, [], caminhos_iniciais=[r"C:\PastaVazia"])

        fake_vazio._restaurar_hashes_anteriores.assert_called_once()

        # 2) Cancelamento no prompt de resultados anteriores
        fake_cancel = MagicMock()
        fake_cancel._verificar_pre_extracao_custodia.return_value = ""
        fake_cancel.chk_hashes = {}
        fake_cancel._relatorio_memoria = ["cabecalho", "resultado anterior"]

        btn_add, btn_limpar, btn_cancelar = object(), object(), object()
        fake_msg = MagicMock()
        fake_msg.addButton.side_effect = [btn_add, btn_limpar, btn_cancelar]
        fake_msg.clickedButton.return_value = btn_cancelar

        with (
            patch("extrator.ui.janela_principal.inicializar_mimetypes"),
            patch("extrator.ui.janela_principal.QMessageBox", return_value=fake_msg),
        ):
            JanelaHashes.processar_arquivos(fake_cancel, [r"C:\arq.txt"])

        fake_cancel._restaurar_hashes_anteriores.assert_called_once()


class TestTextEditCustodiaRastreabilidade(unittest.TestCase):
    """Valida manutenção e invalidação de nome/hash de origem em TextEditCustodia após edições manuais."""

    def test_edicao_manual_invalida_origem_e_novo_arquivo_repopula_rastreabilidade(self):
        """Carrega arquivo de custódia, simula edição manual (invalidando origem) e recarrega um 2º arquivo."""
        import hashlib
        from pathlib import Path
        import tempfile
        from PySide6.QtWidgets import QApplication
        from extrator.ui.widgets_custodia import TextEditCustodia

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        with tempfile.TemporaryDirectory() as tmp:
            arq1 = Path(tmp) / "laudo_1.txt"
            arq1.write_text("SHA-256: " + ("A" * 64), encoding="utf-8")
            hash1 = hashlib.sha256(arq1.read_bytes()).hexdigest().upper()

            arq2 = Path(tmp) / "laudo_2.txt"
            arq2.write_text("SHA-256: " + ("B" * 64), encoding="utf-8")
            hash2 = hashlib.sha256(arq2.read_bytes()).hexdigest().upper()

            widget = TextEditCustodia()
            try:
                # 1) Carregamento via arquivo mantém nome e SHA-256 do arquivo original
                widget.carregar_arquivo(str(arq1))
                self.assertEqual(widget.nome_arquivo_origem, "laudo_1.txt")
                self.assertEqual(widget.hash_arquivo_origem, hash1)

                # 2) Edição manual (colar/digitar/apagar) invalida a referência ao arquivo anterior
                widget.insertPlainText("\neditado manualmente")
                self.assertIsNone(widget.nome_arquivo_origem)
                self.assertIsNone(widget.hash_arquivo_origem)

                # 3) Carregar um 2º arquivo restaura corretamente a rastreabilidade para o novo arquivo
                widget.carregar_arquivo(str(arq2))
                self.assertEqual(widget.nome_arquivo_origem, "laudo_2.txt")
                self.assertEqual(widget.hash_arquivo_origem, hash2)
            finally:
                widget.deleteLater()


class TestProgressoEtaEStatusRaw(unittest.TestCase):
    """Valida sincronização de bytes/ETA para arquivos < 1 MiB e rótulo de erro/cancelamento no RAW."""

    def test_worker_emite_sig_sync_bytes_para_arquivos_menores_que_1_mib(self):
        """Processa arquivos pequenos (< 1 MiB) e confirma emissão de sig_sync_bytes para destravar o ETA."""
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            arq1 = Path(tmp) / "pequeno_1.bin"
            arq2 = Path(tmp) / "pequeno_2.bin"
            arq1.write_bytes(b"A" * 1024)
            arq2.write_bytes(b"B" * 2048)

            worker = WorkerExtracao(
                lista_arquivos=[str(arq1), str(arq2)],
                info_drive=None,
                texto_custodia="",
                veio_de_pdf=False,
                algos_selecionados=["SHA-256"],
                extrair_meta=False,
                extrair_raw=False,
                extrair_nfe=False,
            )
            bytes_emitidos = []
            worker.sig_sync_bytes.connect(bytes_emitidos.append)

            res1 = worker._obter_metadados_e_hashes_worker(str(arq1), ["SHA-256"])
            res2 = worker._obter_metadados_e_hashes_worker(str(arq2), ["SHA-256"])

            self.assertTrue(res1["sucesso"])
            self.assertTrue(res2["sucesso"])
            self.assertEqual(bytes_emitidos, [1024, 3072])

    def test_poll_raw_hash_status_erro_ou_cancelamento_nao_exibe_concluido(self):
        """Grava resultado.json com ok=False e confirma barras zeradas e status 'Cancelado / Erro' na GUI."""
        import json
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            pasta_raw = Path(tmp) / "ERS_IC_NIC_RAW_erro"
            pasta_raw.mkdir()
            out_json = pasta_raw / "resultado.json"
            out_json.write_text(
                json.dumps({"ok": False, "error": "OPERAÇÃO CANCELADA PELO USUÁRIO"}),
                encoding="utf-8",
            )

            fake = MagicMock()
            fake._raw_progress_json = str(pasta_raw / "progresso.json")
            fake._raw_out_json = str(out_json)
            fake._raw_device = r"\\.\PhysicalDrive9"
            fake._raw_caminho_imagem = ""
            fake._raw_metodo_escolhido = "Hash RAW"

            with patch("extrator.ui.janela_principal.QApplication.processEvents"):
                JanelaHashes._poll_raw_hash_status(fake)

            fake.barra_arquivo.setValue.assert_called_with(0)
            fake.barra_total.setValue.assert_called_with(0)
            fake.lbl_progresso_arquivo.setText.assert_called_with(
                "Progresso do Arquivo Atual: Cancelado / Erro"
            )
            fake.lbl_progresso_total.setText.assert_called_with("Progresso RAW - Cancelado / Erro")
            fake.btn_cancelar.setEnabled.assert_called_with(False)

    def test_worker_relatorio_nfe_separa_tipo_emissao_e_codigo_numerico_8_digitos(self):
        """Confirma separação correta de tpEmis (posição 34) e cNF (posições 35..42) no relatório NF-e do worker."""
        from pathlib import Path
        import tempfile

        base43 = "35" + "2603" + "11222333000181" + "55" + "001" + "000000321" + "9" + "87654321"
        soma = sum(int(d) * (2 + ((len(base43) - 1 - i) % 8)) for i, d in enumerate(base43))
        resto = soma % 11
        dv = 0 if resto in (0, 1) else 11 - resto
        chave = f"{base43}{dv}"
        self.assertEqual(len(chave), 44)

        with tempfile.TemporaryDirectory() as tmp:
            arq = Path(tmp) / "nota_teste.txt"
            arq.write_text(f"Chave: {chave}\n", encoding="utf-8")

            worker = WorkerExtracao(
                lista_arquivos=[str(arq)],
                info_drive=None,
                texto_custodia="",
                veio_de_pdf=False,
                algos_selecionados=["SHA-256"],
                extrair_meta=False,
                extrair_raw=False,
                extrair_nfe=True,
            )
            linhas = []
            worker.sig_texto_append.connect(linhas.append)
            worker.run()

            texto_relatorio = "\n".join(linhas)
            self.assertIn("Tipo de Emissão : 9 - Contingência Off-line (NFC-e)", texto_relatorio)
            self.assertIn("Código Numérico : 87654321", texto_relatorio)
            self.assertIn(f"Díg. Verificador: {dv}", texto_relatorio)
            self.assertNotIn("Código Numérico : 987654321", texto_relatorio)


class TestWorkerHashingEEntropia(unittest.TestCase):
    """Valida hashing, cálculo de entropia, detecção de arquivo vazio e trava msvcrt.locking no WorkerExtracao."""

    def test_obter_metadados_e_hashes_worker_calcula_hashes_entropia_e_arquivo_vazio(self):
        """Valida CRC32/MD5/SHA-256, baixa e alta entropia, cabeçalho hex e flag arquivo_vazio no worker."""
        import hashlib
        from pathlib import Path
        import tempfile
        import zlib

        dados_repetitivos = b"A" * 4096
        dados_alta_entropia = bytes(range(256)) * 16

        with tempfile.TemporaryDirectory() as tmp:
            arq_rep = Path(tmp) / "repetitivo.bin"
            arq_ent = Path(tmp) / "alta_entropia.bin"
            arq_vazio = Path(tmp) / "vazio.bin"
            arq_rep.write_bytes(dados_repetitivos)
            arq_ent.write_bytes(dados_alta_entropia)
            arq_vazio.write_bytes(b"")

            worker = WorkerExtracao(
                lista_arquivos=[str(arq_rep), str(arq_ent), str(arq_vazio)],
                info_drive=None,
                texto_custodia="",
                veio_de_pdf=False,
                algos_selecionados=["CRC32", "MD5", "SHA-256"],
                extrair_meta=True,
                extrair_raw=False,
                extrair_nfe=False,
            )

            motor_falso = MagicMock()
            motor_falso.from_buffer.return_value = "application/octet-stream"

            with patch("extrator.ui.worker.obter_motor_magic", return_value=motor_falso):
                res_rep = worker._obter_metadados_e_hashes_worker(
                    str(arq_rep), ["CRC32", "MD5", "SHA-256"], extrair_metadados=True
                )
                res_ent = worker._obter_metadados_e_hashes_worker(
                    str(arq_ent), ["SHA-256"], extrair_metadados=True
                )
                res_vazio = worker._obter_metadados_e_hashes_worker(
                    str(arq_vazio), ["SHA-256"], extrair_metadados=True
                )

            self.assertTrue(res_rep["sucesso"])
            self.assertEqual(
                res_rep["hashes"]["CRC32"],
                f"{zlib.crc32(dados_repetitivos) & 0xFFFFFFFF:08X}",
            )
            self.assertEqual(
                res_rep["hashes"]["MD5"],
                hashlib.md5(dados_repetitivos).hexdigest().upper(),
            )
            self.assertEqual(
                res_rep["hashes"]["SHA-256"],
                hashlib.sha256(dados_repetitivos).hexdigest().upper(),
            )
            self.assertIn("0.0000", res_rep["entropia"])
            self.assertIn("Baixa entropia", res_rep["entropia"])
            self.assertTrue(res_rep["cabecalho_hex"].startswith("41 41 41"))
            self.assertFalse(res_rep["arquivo_vazio"])

            self.assertTrue(res_ent["sucesso"])
            self.assertIn("8.0000", res_ent["entropia"])
            self.assertIn("ALERTA: Alta entropia", res_ent["entropia"])

            self.assertTrue(res_vazio["sucesso"])
            self.assertTrue(res_vazio["arquivo_vazio"])
            self.assertEqual(res_vazio["cabecalho_hex"], "VAZIO")

    @unittest.skipUnless(os.name == "nt", "Teste específico de msvcrt.locking no Windows")
    def test_obter_metadados_e_hashes_worker_usa_e_reporta_erro_de_msvcrt_locking(self):
        """Confirma bloqueio/desbloqueio pareado via msvcrt.locking e retorno de erro quando o arquivo está em uso."""
        import msvcrt
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            arq = Path(tmp) / "evidencia.bin"
            arq.write_bytes(b"conteudo forense")

            worker = WorkerExtracao(
                lista_arquivos=[str(arq)],
                info_drive=None,
                texto_custodia="",
                veio_de_pdf=False,
                algos_selecionados=["SHA-256"],
                extrair_meta=False,
                extrair_raw=False,
                extrair_nfe=False,
            )

            chamadas_lock = []

            def fake_locking(fd, modo, nbytes):
                chamadas_lock.append((modo, nbytes))

            with patch("extrator.ui.worker.msvcrt.locking", side_effect=fake_locking):
                res_ok = worker._obter_metadados_e_hashes_worker(str(arq), ["SHA-256"])

            self.assertTrue(res_ok["sucesso"])
            self.assertEqual(chamadas_lock, [(msvcrt.LK_NBLCK, 1), (msvcrt.LK_UNLCK, 1)])

            with patch("extrator.ui.worker.msvcrt.locking", side_effect=OSError("em uso")):
                res_erro = worker._obter_metadados_e_hashes_worker(str(arq), ["SHA-256"])

            self.assertFalse(res_erro["sucesso"])
            self.assertIn("ARQUIVO EM USO", res_erro["erro"])


class TestTravarInterfaceEGuardas(unittest.TestCase):
    """Valida bloqueio de troca de visual e banner de atualização durante processamento ativo."""

    def test_travar_e_destravar_interface_alternam_btn_visual_e_banner_atualizacao(self):
        """Confirma que travar_interface desabilita btn_alternar_visual/lbl_alerta_versao e destravar_interface reabilita."""
        fake = MagicMock()
        fake.janela_gps = None

        JanelaHashes.travar_interface(fake)
        self.assertTrue(fake.processando)
        fake.btn_alternar_visual.setEnabled.assert_called_with(False)
        fake.lbl_alerta_versao.setEnabled.assert_called_with(False)

        JanelaHashes.destravar_interface(fake)
        self.assertFalse(fake.processando)
        fake.btn_alternar_visual.setEnabled.assert_called_with(True)
        fake.lbl_alerta_versao.setEnabled.assert_called_with(True)

    def test_guardas_processando_bloqueiam_alternar_visual_e_atualizacao(self):
        """Garante que alternar_visual, _tratar_clique_atualizacao e atualizar_programa_automaticamente retornam cedo com processando=True."""
        fake = MagicMock()
        fake.processando = True
        fake.url_atualizacao_pendente = "https://exemplo/release.zip"
        fake.versao_atualizacao_pendente = "v7.4.0"

        JanelaHashes.alternar_visual(fake)
        fake.stacked_widget.setCurrentIndex.assert_not_called()
        fake.salvar_estado_atual.assert_not_called()

        with patch("extrator.ui.janela_principal.QMessageBox") as mock_msg:
            JanelaHashes._tratar_clique_atualizacao(fake, "atualizar_agora")
            mock_msg.assert_not_called()

        with patch("extrator.ui.janela_principal.WorkerAtualizacao") as mock_worker_upd:
            JanelaHashes.atualizar_programa_automaticamente(fake, "https://exemplo/release.zip", "v7.4.0")
            mock_worker_upd.assert_not_called()
            fake.texto_saida.clear.assert_not_called()

    def test_primeira_extracao_sem_mime_types_nao_abre_prompt_historico_e_preserva_aviso(self):
        """Valida que inicializar_mimetypes roda após clear() sem disparar falso alerta de resultados anteriores."""
        from pathlib import Path
        import tempfile
        from extrator.forense import bibliotecas as mod_bib

        class TextoFake:
            def __init__(self, mem):
                self._mem = mem

            def append(self, texto):
                self._mem.append(texto)

            def clear(self):
                self._mem.clear()

        with tempfile.TemporaryDirectory() as tmp:
            arq = Path(tmp) / "evidencia.txt"
            arq.write_text("conteudo", encoding="utf-8")

            fake = MagicMock()
            fake._relatorio_memoria = ["Mensagem inicial"]
            fake.texto_saida = TextoFake(fake._relatorio_memoria)
            fake._verificar_pre_extracao_custodia.return_value = ""
            chk_sha = MagicMock()
            chk_sha.isChecked.return_value = True
            fake.chk_hashes = {"SHA-256": chk_sha}
            fake.chk_metadados.isChecked.return_value = False
            fake.chk_metadados_raw.isChecked.return_value = False
            fake.chk_nfe.isChecked.return_value = False
            fake._erros_varredura_recentes = []

            with (
                patch.object(mod_bib, "_MIME_TYPES_CARREGADO", False),
                patch.object(mod_bib, "BASE_DIR", Path(tmp)),
                patch("extrator.ui.janela_principal.QMessageBox") as mock_msg,
                patch("extrator.ui.janela_principal.WorkerExtracao"),
            ):
                JanelaHashes.processar_arquivos(fake, [str(arq)])

            # Não abriu prompt de "Resultados Anteriores Encontrados"
            mock_msg.assert_not_called()
            # O aviso forense sobre mime.types ausente permaneceu visível após o clear() inicial
            texto_final = "\n".join(fake._relatorio_memoria)
            self.assertIn("Arquivo 'magic/mime.types' ausente!", texto_final)
            fake.container_progresso.show.assert_called_once()

    def test_cancelar_pre_extracao_custodia_nao_exibe_barras_de_progresso(self):
        """Confirma que cancelar na validação prévia de custódia não exibe container_progresso nem carrega mimetypes."""
        fake = MagicMock()
        fake._verificar_pre_extracao_custodia.return_value = None

        with patch("extrator.ui.janela_principal.inicializar_mimetypes") as mock_init_mime:
            JanelaHashes.processar_arquivos(fake, ["arquivo.txt"], texto_custodia="abc")

        fake.container_progresso.show.assert_not_called()
        mock_init_mime.assert_not_called()


class TestTemasContrasteAdminEEscuro(unittest.TestCase):
    """Valida contraste de QGroupBox/barras no Modo Admin e botões/links no Modo Escuro."""

    def test_modo_admin_atualiza_groupboxes_barras_botoes_e_restaura_tema_ao_desativar(self):
        """Confirma que _ativar_modo_admin_visual limpa barras e aplica estilo claro nos títulos e restaura ao desativar."""
        from extrator.ui.temas import (
            ESTILO_BTN_CANCELAR_ADMIN,
            ESTILO_BTN_TOGGLE_CUSTODIA_ADMIN,
            ESTILO_CAIXAS_ADMIN,
        )

        fake = MagicMock()
        fake.windowTitle.return_value = "Extrator"
        fake.stacked_widget.currentIndex.return_value = 0
        fake.chk_modo_escuro.isChecked.return_value = False
        fake.estilo_barra_padrao = "QProgressBar { text-align: center; }"

        JanelaHashes._ativar_modo_admin_visual(fake)
        fake.grupo_topo.setStyleSheet.assert_called_with(ESTILO_CAIXAS_ADMIN)
        fake.grupo_saida.setStyleSheet.assert_called_with(ESTILO_CAIXAS_ADMIN)
        fake.btn_toggle_custodia.setStyleSheet.assert_called_with(ESTILO_BTN_TOGGLE_CUSTODIA_ADMIN)
        fake.btn_cancelar.setStyleSheet.assert_called_with(ESTILO_BTN_CANCELAR_ADMIN)
        fake.barra_arquivo.setStyleSheet.assert_called_with("")
        fake.barra_total.setStyleSheet.assert_called_with("")

        JanelaHashes._desativar_modo_admin_visual(fake)
        fake.alternar_modo_escuro.assert_called_once_with(False)
        fake.barra_arquivo.setStyleSheet.assert_called_with(fake.estilo_barra_padrao)
        fake.barra_total.setStyleSheet.assert_called_with(fake.estilo_barra_padrao)

    def test_dialogos_gps_kml_e_metadados_adaptam_contraste_no_modo_escuro(self):
        """Valida links #66b2ff na janela GPS e instruções KML e botão escuro em DialogoMetadadosKML."""
        from PySide6.QtWidgets import QApplication
        from extrator.ui.dialogos import (
            DialogoMetadadosKML,
            criar_janela_alerta_gps,
            exibir_instrucoes_kml,
        )
        from extrator.ui.temas import ESTILO_BTN_OK_DIALOGO_ESCURO

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        janela_gps = criar_janela_alerta_gps(
            None,
            coordenadas_gps=[("foto.jpg", -23.5, -46.6)],
            tem_hash_forte=True,
            estilo_janela="",
            on_fechar=lambda: None,
            on_abrir_menu_kml=lambda: None,
            is_dark=True,
        )
        try:
            self.assertIn("#66b2ff", janela_gps.texto_links.toHtml())
            janela_gps.atualizar_tema_links(False)
            self.assertIn("#0056b3", janela_gps.texto_links.toHtml())
        finally:
            janela_gps.close()

        parent_dark = MagicMock()
        parent_dark.chk_modo_escuro.isChecked.return_value = True
        dlg_meta = DialogoMetadadosKML(None)
        try:
            self.assertIn("#e0e0e0", dlg_meta.btn_ok.styleSheet())
        finally:
            dlg_meta.close()

        # Passa parent real com atributo chk_modo_escuro marcado para validar tema escuro do botão OK
        from PySide6.QtWidgets import QWidget

        pai_widget = QWidget()
        pai_widget.chk_modo_escuro = MagicMock()
        pai_widget.chk_modo_escuro.isChecked.return_value = True
        dlg_meta_dark = DialogoMetadadosKML(pai_widget)
        try:
            self.assertEqual(dlg_meta_dark.btn_ok.styleSheet(), ESTILO_BTN_OK_DIALOGO_ESCURO)
        finally:
            dlg_meta_dark.close()
            pai_widget.close()

        with patch("extrator.ui.dialogos.QMessageBox") as mock_msg_cls:
            exibir_instrucoes_kml(None, is_dark=True)
            texto_kml = mock_msg_cls.return_value.setText.call_args.args[0]
            self.assertIn("#66b2ff", texto_kml)


class TestProtecaoLinksSimbolicos(unittest.TestCase):
    """Valida que links simbólicos nunca são seguidos na coleta nem no WorkerExtracao, gerando aviso explícito."""

    def test_coletar_e_processar_ignora_links_simbolicos_em_selecao_direta_listdir_e_os_walk(self):
        """Simula symlinks em seleção direta, pasta sem subdiretórios e os.walk, garantindo exclusão e aviso forense."""
        from pathlib import Path
        import stat
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "evidencias"
            sub = pasta / "sub"
            sub.mkdir(parents=True)
            arq_real = sub / "real.txt"
            arq_link = sub / "link_falso.txt"
            arq_real.write_text("real", encoding="utf-8")
            arq_link.write_text("placeholder", encoding="utf-8")

            lstat_real = os.lstat

            def lstat_simulando_symlink(caminho):
                st = lstat_real(caminho)
                if os.path.basename(str(caminho)) == "link_falso.txt":
                    fake_st = MagicMock()
                    fake_st.st_mode = stat.S_IFLNK | 0o777
                    fake_st.st_size = 0
                    fake_st.st_reparse_tag = 0
                    return fake_st
                return st

            # 1) Seleção direta do link simbólico
            fake_direto = MagicMock()
            fake_direto.texto_referencia.toPlainText.return_value = ""
            with patch("extrator.ui.janela_principal.os.lstat", side_effect=lstat_simulando_symlink):
                JanelaHashes.coletar_e_processar(fake_direto, [str(arq_link)], override_subdirs=True)

            self.assertEqual(fake_direto.processar_arquivos.call_args.args[0], [])
            self.assertEqual(len(fake_direto._erros_varredura_recentes), 1)
            self.assertIn("Link simbólico", fake_direto._erros_varredura_recentes[0])

            # 2) Pasta com subdiretórios (os.walk): coleta apenas real.txt e registra link_falso.txt como ignorado
            fake_walk = MagicMock()
            fake_walk.texto_referencia.toPlainText.return_value = ""
            with patch("extrator.ui.janela_principal.os.lstat", side_effect=lstat_simulando_symlink):
                JanelaHashes.coletar_e_processar(fake_walk, [str(pasta)], override_subdirs=True)

            encontrados_walk = fake_walk.processar_arquivos.call_args.args[0]
            self.assertEqual([os.path.basename(p) for p in encontrados_walk], ["real.txt"])
            self.assertEqual(len(fake_walk._erros_varredura_recentes), 1)
            self.assertIn("link_falso.txt", fake_walk._erros_varredura_recentes[0])

            # 3) Pasta sem subdiretórios (os.listdir): coleta apenas real.txt e registra link_falso.txt
            fake_flat = MagicMock()
            fake_flat.texto_referencia.toPlainText.return_value = ""
            with patch("extrator.ui.janela_principal.os.lstat", side_effect=lstat_simulando_symlink):
                JanelaHashes.coletar_e_processar(fake_flat, [str(sub)], override_subdirs=False)

            encontrados_flat = fake_flat.processar_arquivos.call_args.args[0]
            self.assertEqual([os.path.basename(p) for p in encontrados_flat], ["real.txt"])
            self.assertEqual(len(fake_flat._erros_varredura_recentes), 1)
            self.assertIn("link_falso.txt", fake_flat._erros_varredura_recentes[0])

    def test_worker_recusa_abrir_link_simbolico_sem_seguir_alvo(self):
        """Garante que WorkerExtracao._obter_metadados_e_hashes_worker bloqueia S_ISLNK antes de chamar open()."""
        import stat

        fake_st = MagicMock()
        fake_st.st_mode = stat.S_IFLNK | 0o777
        fake_st.st_size = 0

        worker = WorkerExtracao(
            lista_arquivos=[r"C:\Temp\link_falso.txt"],
            info_drive=None,
            texto_custodia="",
            veio_de_pdf=False,
            algos_selecionados=["SHA-256"],
            extrair_meta=False,
            extrair_raw=False,
            extrair_nfe=False,
        )

        with (
            patch("extrator.ui.worker.os.lstat", return_value=fake_st),
            patch("builtins.open") as mock_open,
        ):
            res = worker._obter_metadados_e_hashes_worker(r"C:\Temp\link_falso.txt", ["SHA-256"])

        self.assertFalse(res["sucesso"])
        self.assertIn("LINK SIMBÓLICO", res["erro"])
        mock_open.assert_not_called()

    def test_poll_raw_destrava_gui_se_helper_encerrar_sem_gravar_resultado_json(self):
        """Simula morte externa do helper RAW (sem resultado.json) e confirma folga de 1 tick e destravamento no 2º tick."""
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            pasta_raw = Path(tmp) / "ERS_IC_NIC_RAW_morto"
            pasta_raw.mkdir()
            out_json = pasta_raw / "resultado.json"

            monitor_fake = MagicMock()
            monitor_fake.ja_encerrou.return_value = True
            monitor_fake.obter_codigo_saida.return_value = 1

            fake = MagicMock()
            fake._raw_progress_json = str(pasta_raw / "progresso.json")
            fake._raw_out_json = str(out_json)
            fake._raw_device = r"\\.\PhysicalDrive9"
            fake._raw_process_monitor = monitor_fake
            fake._raw_helper_morto_ticks = 0
            fake._fechar_monitor_raw.side_effect = lambda: (
                monitor_fake.fechar(),
                setattr(fake, "_raw_process_monitor", None),
            )

            with patch("extrator.ui.janela_principal.QApplication.processEvents"):
                # 1º tick: folga para evitar corrida com rename atômico de resultado.json
                JanelaHashes._poll_raw_hash_status(fake)
                fake.destravar_interface.assert_not_called()

                # 2º tick: confirma ausência definitiva de resultado.json e destrava GUI com erro claro
                JanelaHashes._poll_raw_hash_status(fake)

            fake._raw_timer.stop.assert_called_once()
            monitor_fake.fechar.assert_called_once()
            fake._desativar_modo_admin_visual.assert_called_once()
            fake.destravar_interface.assert_called_once()
            fake._restaurar_hashes_anteriores.assert_called_once()
            fake.btn_cancelar.setEnabled.assert_called_with(False)
            fake.btn_cancelar.setText.assert_called_with("CANCELAR PROCESSAMENTO")
            fake.lbl_progresso_total.setText.assert_called_with("Progresso RAW - Cancelado / Erro")
            self.assertFalse(pasta_raw.exists())

    def test_ciclo_de_vida_worker_extracao_delete_later_wait_e_cancelamento_seguro(self):
        """Valida finished->deleteLater no início, wait(2000) antes de destravar na conclusão e acao_cancelar com worker=None."""
        from pathlib import Path
        import tempfile

        # 1) processar_arquivos conecta worker.finished a worker.deleteLater
        with tempfile.TemporaryDirectory() as tmp:
            arq = Path(tmp) / "evidencia.txt"
            arq.write_text("ok", encoding="utf-8")

            fake_proc = MagicMock()
            fake_proc.chk_hashes = {"SHA-256": MagicMock(isChecked=MagicMock(return_value=True))}
            fake_proc.chk_metadados.isChecked.return_value = False
            fake_proc.chk_metadados_raw.isChecked.return_value = False
            fake_proc.chk_nfe.isChecked.return_value = False
            fake_proc.texto_referencia.toPlainText.return_value = ""
            fake_proc.texto_referencia.nome_arquivo_origem = None
            fake_proc._relatorio_memoria = []
            fake_proc._erros_varredura_recentes = []

            fake_worker = MagicMock()
            with (
                patch("extrator.ui.janela_principal.WorkerExtracao", return_value=fake_worker),
                patch("extrator.ui.janela_principal.inicializar_mimetypes"),
            ):
                JanelaHashes.processar_arquivos(fake_proc, [str(arq)])

            fake_worker.finished.connect.assert_called_once_with(fake_worker.deleteLater)
            fake_worker.start.assert_called_once()

        # 2) finalizar_processamento aguarda worker.wait(2000) e zera self.worker ANTES de destravar_interface()
        ordem = []
        fake_fin = MagicMock()
        fake_fin.video_teve_fps_geral = False
        fake_fin.video_teve_fps_min_max = False
        fake_fin.tempo_inicio_total = 0.0
        fake_fin.chk_metadados.isChecked.return_value = False
        fake_fin.chk_metadados_raw.isChecked.return_value = False
        fake_fin.worker = MagicMock()
        fake_fin.worker.isRunning.return_value = True
        fake_fin.worker.wait.side_effect = lambda ms: ordem.append(("wait", ms))
        fake_fin.destravar_interface.side_effect = lambda: ordem.append(("destravar", fake_fin.worker))

        JanelaHashes.finalizar_processamento(
            fake_fin,
            {
                "cancelar_operacao": False,
                "coordenadas_gps_encontradas": [],
                "contagem_extensoes": {"TXT": 1},
                "arquivos_processados_qtd": 1,
            },
        )

        self.assertEqual(ordem, [("wait", 2000), ("destravar", None)])
        self.assertIsNone(fake_fin.worker)

        # 3) acao_cancelar não falha quando self.worker já foi zerado (ex.: cancelando RAW após extração anterior)
        fake_canc = MagicMock()
        fake_canc.worker = None
        fake_canc._raw_cancel_flag = None
        with patch("extrator.ui.janela_principal.QApplication.processEvents"):
            JanelaHashes.acao_cancelar(fake_canc)
        self.assertTrue(fake_canc.cancelar_operacao)

    def test_drop_event_nao_pergunta_subdiretorios_para_juncao_ou_symlink_de_pasta(self):
        """Garante que arrastar uma junção NTFS ou symlink de diretório não dispara perguntar_incluir_subdiretorios."""
        import stat

        fake_st_juncao = MagicMock()
        fake_st_juncao.st_mode = stat.S_IFDIR | 0o755
        fake_st_juncao.st_reparse_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)

        fake_url = MagicMock()
        fake_url.toLocalFile.return_value = r"C:\Temp\juncao_pasta"
        fake_event = MagicMock()
        fake_event.mimeData.return_value.urls.return_value = [fake_url]

        fake_janela = MagicMock()
        fake_janela.processando = False

        with (
            patch("extrator.ui.janela_principal.os.lstat", return_value=fake_st_juncao),
            patch("extrator.ui.janela_principal.QTimer.singleShot") as mock_single,
        ):
            JanelaHashes.dropEvent(fake_janela, fake_event)

        fake_janela.perguntar_incluir_subdiretorios.assert_not_called()
        mock_single.assert_called_once()
        self.assertIs(mock_single.call_args.args[1], fake_janela)


class TestIntegracaoWorkerEFinalizarProcessamento(unittest.TestCase):
    """Valida a integração entre WorkerExtracao.run() e JanelaHashes.finalizar_processamento()."""

    def test_worker_e_finalizar_agrupam_duplicados_validam_custodia_e_deduplicam_gps_por_hash(self):
        """Executa WorkerExtracao.run() + finalizar_processamento() validando duplicados sem CRC32, custódia e GPS único por hash."""
        import hashlib
        from pathlib import Path
        import tempfile

        conteudo_dup = b"imagem_evidencia_identica_com_gps_123456"
        conteudo_parcial = b"arquivo_com_sha_valido_mas_md5_divergente"
        conteudo_nao_val = b"arquivo_fora_da_relacao_de_custodia"

        md5_dup = hashlib.md5(conteudo_dup).hexdigest().upper()
        sha_dup = hashlib.sha256(conteudo_dup).hexdigest().upper()
        sha_parcial = hashlib.sha256(conteudo_parcial).hexdigest().upper()
        md5_errado = "0" * 32

        texto_custodia = (
            f"Arquivo 1: MD5={md5_dup} SHA256={sha_dup}\n"
            f"Arquivo 2: MD5={md5_errado} SHA256={sha_parcial}\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            arq_dup_a = Path(tmp) / "dup_a.jpg"
            arq_dup_b = Path(tmp) / "dup_b.jpg"
            arq_parcial = Path(tmp) / "parcial.txt"
            arq_nao_val = Path(tmp) / "nao_validado.txt"

            arq_dup_a.write_bytes(conteudo_dup)
            arq_dup_b.write_bytes(conteudo_dup)
            arq_parcial.write_bytes(conteudo_parcial)
            arq_nao_val.write_bytes(conteudo_nao_val)

            motor_falso = MagicMock()
            motor_falso.from_buffer.side_effect = (
                lambda buf: "image/jpeg" if buf == conteudo_dup else "text/plain"
            )

            def fake_metadados(caminho, **_kwargs):
                nome = os.path.basename(caminho)
                flags = {"teve_fps_geral": False, "teve_fps_min_max": False}
                if nome in ("dup_a.jpg", "dup_b.jpg"):
                    return (["📍 GPS (Latitude, Longitude): -23.550520, -46.633308"], None, flags)
                if nome == "parcial.txt":
                    return (["📍 GPS (Latitude, Longitude): -22.906847, -43.172896"], None, flags)
                return ([], None, flags)

            worker = WorkerExtracao(
                lista_arquivos=[str(arq_dup_a), str(arq_dup_b), str(arq_parcial), str(arq_nao_val)],
                info_drive=None,
                texto_custodia=texto_custodia,
                veio_de_pdf=False,
                algos_selecionados=["CRC32", "MD5", "SHA-256"],
                extrair_meta=True,
                extrair_raw=False,
                extrair_nfe=False,
            )

            payloads = []
            worker.sig_conclusao.connect(payloads.append)

            with (
                patch("extrator.ui.worker.obter_motor_magic", return_value=motor_falso),
                patch("extrator.ui.worker.obter_metadados_avancados", side_effect=fake_metadados),
            ):
                worker.run()

            self.assertEqual(len(payloads), 1)
            payload = payloads[0]

            # 1) Contadores da Cadeia de Custódia
            self.assertEqual(payload["qtd_validados"], 2)
            self.assertEqual(payload["qtd_alertas_parciais"], 1)
            self.assertEqual(payload["qtd_nao_validados"], 1)

            # 2) Deduplicação de GPS por hash forte: dup_a e dup_b contam apenas 1x + parcial.txt = 2 entradas
            self.assertEqual(len(payload["coordenadas_gps_encontradas"]), 2)
            coords = [(lat, lon) for _, lat, lon in payload["coordenadas_gps_encontradas"]]
            self.assertEqual(coords, [("-23.550520", "-46.633308"), ("-22.906847", "-43.172896")])

            # 3) Agrupamento de duplicados ignora CRC32 quando existem hashes fortes
            grupos_dup = [
                (chave, caminhos)
                for chave, caminhos in payload["arquivos_por_hash"].items()
                if len(caminhos) > 1
            ]
            self.assertEqual(len(grupos_dup), 1)
            chave_dup, caminhos_dup = grupos_dup[0]
            algos_chave = [algo for algo, _ in chave_dup]
            self.assertNotIn("CRC32", algos_chave)
            self.assertIn("MD5", algos_chave)
            self.assertIn("SHA-256", algos_chave)
            self.assertEqual([os.path.basename(c) for c in caminhos_dup], ["dup_a.jpg", "dup_b.jpg"])

            # 4) Alimenta payload em finalizar_processamento() e valida o resumo consolidado na GUI
            linhas_saida = []
            fake_janela = MagicMock()
            fake_janela.video_teve_fps_geral = False
            fake_janela.video_teve_fps_min_max = False
            fake_janela.tempo_inicio_total = 0.0
            fake_janela.chk_metadados.isChecked.return_value = True
            fake_janela.chk_metadados_raw.isChecked.return_value = False
            fake_janela.texto_referencia.nome_arquivo_origem = "laudo_custodia.txt"
            fake_janela.texto_referencia.hash_arquivo_origem = "AB" * 32
            fake_janela.texto_saida.append.side_effect = linhas_saida.append
            fake_janela.worker = None

            JanelaHashes.finalizar_processamento(fake_janela, payload)

            texto_final = "\n".join(linhas_saida)
            self.assertIn("Idênticos em MD5 + SHA-256", texto_final)
            self.assertIn("dup_a.jpg", texto_final)
            self.assertIn("dup_b.jpg", texto_final)
            self.assertIn("Arquivos validados com sucesso (Integridade mantida): 2", texto_final)
            self.assertIn("Arquivos com alerta parcial (algum hash com divergência): 1", texto_final)
            self.assertIn("Arquivos não validados (Hash divergente ou não encontrados): 1", texto_final)
            fake_janela.mostrar_alerta_gps.assert_called_once()
            fake_janela.destravar_interface.assert_called_once()

    @unittest.skipUnless(os.name == "nt", "Teste ponta a ponta com msvcrt.locking e libmagic reais no Windows")
    def test_worker_ponta_a_ponta_real_sem_mocks_cobre_hashes_custodia_nfe_disfarce_e_lock_real(self):
        """Executa WorkerExtracao.run() 100% real (libmagic, metadados, NF-e, custódia e lock real msvcrt) sem mocks."""
        import hashlib
        import msvcrt
        from pathlib import Path
        import tempfile
        import zipfile
        import zlib
        from extrator.caminhos import BASE_DIR

        if not (BASE_DIR / "magic" / "magic.mgc").is_file():
            self.skipTest("src/magic/magic.mgc não encontrado no ambiente")

        base_nfe = "35" + "2603" + "11222333000181" + "55" + "001" + "000012345" + "1" + "98765432"
        soma_nfe = sum(int(d) * (2 + ((len(base_nfe) - 1 - i) % 8)) for i, d in enumerate(base_nfe))
        resto_nfe = soma_nfe % 11
        dv_nfe = 0 if resto_nfe in (0, 1) else 11 - resto_nfe
        chave_nfe = base_nfe + str(dv_nfe)

        with tempfile.TemporaryDirectory() as tmp:
            # 1) Arquivo TXT real com chave NF-e válida + cópia duplicada
            arq_nfe = Path(tmp) / "nota_real.txt"
            arq_nfe_dup = Path(tmp) / "nota_real_copia.txt"
            conteudo_nfe = f"Documento fiscal de teste - Chave: {chave_nfe}\n".encode("utf-8")
            arq_nfe.write_bytes(conteudo_nfe)
            arq_nfe_dup.write_bytes(conteudo_nfe)

            # 2) Arquivo DOCX real mascarado como .jpg (testa libmagic + inspeção profunda ZIP reais)
            arq_disfarcado = Path(tmp) / "contrato_falso.jpg"
            with zipfile.ZipFile(arq_disfarcado, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("word/document.xml", b"<w:document/>")

            # 3) Arquivo fisicamente travado por outro handle via msvcrt.locking real
            arq_travado = Path(tmp) / "em_uso.bin"
            arq_travado.write_bytes(b"dados bloqueados pelo sistema operacional")

            sha_nfe = hashlib.sha256(conteudo_nfe).hexdigest().upper()
            crc_nfe = f"{zlib.crc32(conteudo_nfe) & 0xFFFFFFFF:08X}"

            with open(arq_travado, "r+b") as handle_bloqueio:
                msvcrt.locking(handle_bloqueio.fileno(), msvcrt.LK_NBLCK, 1)
                try:
                    worker = WorkerExtracao(
                        lista_arquivos=[str(arq_nfe), str(arq_nfe_dup), str(arq_disfarcado), str(arq_travado)],
                        info_drive=None,
                        texto_custodia=f"Referência oficial: {sha_nfe}\n",
                        veio_de_pdf=False,
                        algos_selecionados=["CRC32", "SHA-256"],
                        extrair_meta=True,
                        extrair_raw=False,
                        extrair_nfe=True,
                    )
                    linhas = []
                    payloads = []
                    worker.sig_texto_append.connect(linhas.append)
                    worker.sig_conclusao.connect(payloads.append)
                    worker.run()
                finally:
                    handle_bloqueio.seek(0)
                    msvcrt.locking(handle_bloqueio.fileno(), msvcrt.LK_UNLCK, 1)

            self.assertEqual(len(payloads), 1)
            payload = payloads[0]
            relatorio = "\n".join(linhas)

            # Hashes reais calculados sem mocks
            self.assertIn(f"SHA-256: {sha_nfe}", relatorio)
            self.assertIn(f"CRC32: {crc_nfe}", relatorio)

            # Custódia real: 2 cópias validadas + 1 contrato fora da referência
            self.assertEqual(payload["qtd_validados"], 2)
            self.assertEqual(payload["qtd_nao_validados"], 1)

            # NF-e real detectada nos 2 arquivos de texto
            chaves_encontradas = [nf["chave"] for nf in payload["notas_fiscais"]]
            self.assertEqual(chaves_encontradas.count(chave_nfe), 2)

            # Disfarce real ZIP -> DOCX identificado pelo libmagic nativo e propagado ao resumo
            self.assertIn("JPG (Possível formato real: DOCX)", payload["contagem_extensoes_falsas"])

            # Lock real do Windows capturado sem mock
            self.assertIn("ARQUIVO EM USO", relatorio)


if __name__ == "__main__":
    unittest.main()
