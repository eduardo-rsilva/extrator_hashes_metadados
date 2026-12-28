# -*- coding: utf-8 -*-
"""Testes de cancelamento seguro do WorkerExtracao e encerramento em closeEvent."""

import threading
import unittest
from unittest.mock import MagicMock, patch

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.ui.janela_principal import JanelaHashes
from extrator.ui.worker import WorkerExtracao


class TestWorkerCancelamento(unittest.TestCase):
    def test_solicitar_cancelamento_destrava_nuvem_event_sem_deadlock(self):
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


class TestCloseEventProcessamentoAtivo(unittest.TestCase):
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
        fake.janela_gps = None
        return fake

    def test_close_event_ignora_fechamento_quando_usuario_escolhe_continuar(self):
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
        fake = self._criar_fake_janela(worker_rodando=True, raw_ativo=False)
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
        fake.worker.wait.assert_called_once_with(5000)
        fake.timer_wb.stop.assert_called_once()
        event.accept.assert_called_once()
        event.ignore.assert_not_called()

    def test_close_event_cancela_raw_e_para_raw_timer_ao_confirmar_fechamento(self):
        fake = self._criar_fake_janela(worker_rodando=False, raw_ativo=True)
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
        fake.worker.wait.assert_not_called()
        event.accept.assert_called_once()


if __name__ == "__main__":
    unittest.main()
