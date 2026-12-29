# -*- coding: utf-8 -*-
"""Testes de cancelamento seguro do WorkerExtracao e encerramento em closeEvent."""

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
        """Confirma que confirmar fechamento com RAW ativo aciona acao_cancelar() (flag) e para o _raw_timer."""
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


if __name__ == "__main__":
    unittest.main()
