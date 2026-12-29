# -*- coding: utf-8 -*-
"""Testes unitários do motor RAW (fallback de bad blocks, setores ópticos 2048 B, resto e cancelamento)."""

import ctypes
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.aquisicao.raw_engine import (
    _escrever_json_atomico,
    cli_raw_mode_main,
    raw_hash_device,
)


class _FakeRawDevice:
    """Simula um dispositivo Win32 RAW com controle de cursor, bad blocks e restrição de alinhamento."""

    def __init__(self, dados: bytes, bad_ranges: list[tuple[int, int]], min_sector_alignment: int = 1):
        self.dados = dados
        self.bad_ranges = bad_ranges
        self.min_sector_alignment = min_sector_alignment
        self.pos = 0
        self.read_sizes: list[int] = []
        self.on_read = None

    def set_pointer(self, _h, dist_move, _new_ptr, move_method):
        offset = int(dist_move.value if hasattr(dist_move, "value") else dist_move)
        if move_method == 0:
            self.pos = offset
        return 1

    def read_file(self, _h, buf, to_read, br_ptr, _overlapped):
        self.read_sizes.append(to_read)
        if self.on_read is not None:
            self.on_read(self.pos, to_read)

        # Simula exigência de alinhamento de setor (ex.: 2048 B em CD/DVD)
        if self.min_sector_alignment > 1 and (to_read % self.min_sector_alignment != 0 or self.pos % self.min_sector_alignment != 0):
            br_ptr._obj.value = 0
            return 0

        inicio = self.pos
        fim = min(len(self.dados), inicio + to_read)

        # Falha se o intervalo lido interceptar algum bad block
        for b_ini, b_fim in self.bad_ranges:
            if inicio < b_fim and fim > b_ini:
                br_ptr._obj.value = 0
                return 0

        bloco = self.dados[inicio:fim]
        ctypes.memmove(buf, bloco, len(bloco))
        br_ptr._obj.value = len(bloco)
        self.pos = fim
        return 1


class TestRawEngineFallbackBadBlocks(unittest.TestCase):
    """Valida a recuperação setor-a-setor do motor RAW em bad blocks, mídia óptica, restos e cancelamento."""

    def test_bad_block_ultimo_setor_do_chunk_reposiciona_ponteiro_e_preserva_demais_dados(self):
        """Simula bad block no último setor de 512 B do 1º chunk, confirma zero-padding exato e leitura do 2º chunk."""
        # 2 chunks de 4096 B; bad block exatamente no último setor do 1º chunk (3584..4095)
        dados = bytes((i % 251) + 1 for i in range(8192))
        bad_range = (3584, 4096)
        dev = _FakeRawDevice(dados, bad_ranges=[bad_range])

        esperado = bytearray(dados)
        esperado[bad_range[0]:bad_range[1]] = b"\x00" * 512
        esperado_bytes = bytes(esperado)

        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "disco.dd"
            with (
                patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=101),
                patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close,
                patch("extrator.aquisicao.raw_engine.device_get_length_bytes", return_value=len(dados)),
                patch("extrator.aquisicao.raw_engine.ReadFile", side_effect=dev.read_file),
                patch("extrator.aquisicao.raw_engine.SetFilePointerEx", side_effect=dev.set_pointer),
                patch("extrator.aquisicao.raw_engine.is_device_cdrom", return_value=False),
            ):
                res = raw_hash_device(
                    device_path=r"\\.\PhysicalDrive9",
                    algos=["SHA-256"],
                    chunk_size=4096,
                    progress_json_path=None,
                    cancel_flag_path=None,
                    image_out_path=str(img_path),
                )

            self.assertFalse(res["cancelado"])
            self.assertEqual(res["bytes_read"], len(dados))
            self.assertEqual(res["bytes_zerados"], 512)
            self.assertEqual(len(res["erros_io"]), 1)
            self.assertEqual(img_path.read_bytes(), esperado_bytes)
            self.assertEqual(res["hashes"]["SHA-256"], hashlib.sha256(esperado_bytes).hexdigest().upper())
            mock_close.assert_called_once_with(101)

    def test_midia_optica_usa_setor_2048_bytes_no_fallback_de_bad_blocks(self):
        """Simula CD/DVD exigindo alinhamento de 2048 B e valida que o fallback nunca usa 512 B e isola só o setor ruim."""
        # Mídia óptica de 8192 B exigindo leituras múltiplas de 2048 B; bad block no 2º setor óptico (2048..4095)
        dados = bytes(((i * 7) % 251) + 1 for i in range(8192))
        bad_range = (2048, 4096)
        dev = _FakeRawDevice(dados, bad_ranges=[bad_range], min_sector_alignment=2048)

        esperado = bytearray(dados)
        esperado[bad_range[0]:bad_range[1]] = b"\x00" * 2048
        esperado_bytes = bytes(esperado)

        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "cdrom.dd"
            with (
                patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=202),
                patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close,
                patch("extrator.aquisicao.raw_engine.device_get_length_bytes", return_value=len(dados)),
                patch("extrator.aquisicao.raw_engine.ReadFile", side_effect=dev.read_file),
                patch("extrator.aquisicao.raw_engine.SetFilePointerEx", side_effect=dev.set_pointer),
                patch("extrator.aquisicao.raw_engine.is_device_cdrom", return_value=True),
            ):
                res = raw_hash_device(
                    device_path=r"\\.\CDROM0",
                    algos=["SHA-256"],
                    chunk_size=4096,
                    progress_json_path=None,
                    cancel_flag_path=None,
                    image_out_path=str(img_path),
                )

            self.assertFalse(res["cancelado"])
            self.assertNotIn(512, dev.read_sizes)
            self.assertIn(2048, dev.read_sizes)
            self.assertEqual(res["bytes_read"], len(dados))
            self.assertEqual(res["bytes_zerados"], 2048)
            self.assertEqual(len(res["erros_io"]), 1)
            self.assertEqual(img_path.read_bytes(), esperado_bytes)
            self.assertEqual(res["hashes"]["SHA-256"], hashlib.sha256(esperado_bytes).hexdigest().upper())
            mock_close.assert_called_once_with(202)

    def test_cancelamento_interrompe_imediatamente_dentro_do_loop_de_bad_blocks(self):
        """Cria CANCELAR.flag durante o fallback e garante interrupção imediata no 2º setor, sem ler o bloco inteiro."""
        # Chunk de 4096 B (8 setores de 512 B) inteiramente danificado; flag de cancelamento aparece após o 2º setor
        dados = b"\xAA" * 8192
        dev = _FakeRawDevice(dados, bad_ranges=[(0, 4096)])
        tempo_atual = [100.0]

        with tempfile.TemporaryDirectory() as tmp:
            cancel_flag = Path(tmp) / "CANCELAR.flag"
            img_path = Path(tmp) / "parcial.dd"
            leituras_setor = [0]

            def ao_ler(_pos, to_read):
                if to_read == 512:
                    leituras_setor[0] += 1
                    tempo_atual[0] += 1.0  # simula lentidão de setor defeituoso (> 0.5s)
                    if leituras_setor[0] == 2:
                        cancel_flag.write_text("CANCELAR", encoding="utf-8")

            dev.on_read = ao_ler

            with (
                patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=303),
                patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close,
                patch("extrator.aquisicao.raw_engine.device_get_length_bytes", return_value=len(dados)),
                patch("extrator.aquisicao.raw_engine.ReadFile", side_effect=dev.read_file),
                patch("extrator.aquisicao.raw_engine.SetFilePointerEx", side_effect=dev.set_pointer),
                patch("extrator.aquisicao.raw_engine.is_device_cdrom", return_value=False),
                patch("extrator.aquisicao.raw_engine.time.time", side_effect=lambda: tempo_atual[0]),
            ):
                res = raw_hash_device(
                    device_path=r"\\.\PhysicalDrive9",
                    algos=["SHA-256"],
                    chunk_size=4096,
                    progress_json_path=None,
                    cancel_flag_path=str(cancel_flag),
                    image_out_path=str(img_path),
                )

            self.assertTrue(res["cancelado"])
            # Interrompeu logo após o 2º setor, sem precisar percorrer os 8 setores do chunk
            self.assertEqual(leituras_setor[0], 2)
            self.assertEqual(res["bytes_read"], 1024)
            mock_close.assert_called_once_with(303)

    def test_resto_nao_multiplo_de_512_nao_e_truncado_no_fallback(self):
        """Simula dispositivo de 1200 B (512+512+176) com bad block no 2º setor e garante preservação dos 176 B finais."""
        # Tamanho total = 1200 B (512 + 512 + 176); bad block no 2º setor (512..1023), resto de 176 B íntegro
        dados = bytes(((i * 13) % 251) + 1 for i in range(1200))
        bad_range = (512, 1024)
        dev = _FakeRawDevice(dados, bad_ranges=[bad_range])

        esperado = bytearray(dados)
        esperado[bad_range[0]:bad_range[1]] = b"\x00" * 512
        esperado_bytes = bytes(esperado)

        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "resto.dd"
            with (
                patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=404),
                patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close,
                patch("extrator.aquisicao.raw_engine.device_get_length_bytes", return_value=len(dados)),
                patch("extrator.aquisicao.raw_engine.ReadFile", side_effect=dev.read_file),
                patch("extrator.aquisicao.raw_engine.SetFilePointerEx", side_effect=dev.set_pointer),
                patch("extrator.aquisicao.raw_engine.is_device_cdrom", return_value=False),
            ):
                res = raw_hash_device(
                    device_path=r"\\.\PhysicalDrive9",
                    algos=["SHA-256"],
                    chunk_size=4096,
                    progress_json_path=None,
                    cancel_flag_path=None,
                    image_out_path=str(img_path),
                )

            self.assertFalse(res["cancelado"])
            self.assertEqual(res["bytes_read"], 1200)
            self.assertEqual(res["bytes_zerados"], 512)
            self.assertEqual(len(res["erros_io"]), 1)
            self.assertEqual(len(img_path.read_bytes()), 1200)
            self.assertEqual(img_path.read_bytes(), esperado_bytes)
            self.assertEqual(res["hashes"]["SHA-256"], hashlib.sha256(esperado_bytes).hexdigest().upper())
            mock_close.assert_called_once_with(404)

    def test_desconexao_abrupta_de_dispositivo_aborta_imediatamente_sem_zero_padding(self):
        """Simula desconexão física (433 no chunk e 1167 no fallback) garantindo aborto imediato e erro limpo no JSON."""
        dados = b"\xAB" * 8192

        # 1) Erro fatal 433 (ERROR_NO_SUCH_DEVICE) já no 2º chunk (offset 4096): aborta sem entrar em fallback
        dev_macro = _FakeRawDevice(dados, bad_ranges=[(4096, 8192)])
        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "desconectado_macro.dd"
            with (
                patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=505),
                patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close,
                patch("extrator.aquisicao.raw_engine.device_get_length_bytes", return_value=len(dados)),
                patch("extrator.aquisicao.raw_engine.ReadFile", side_effect=dev_macro.read_file),
                patch("extrator.aquisicao.raw_engine.SetFilePointerEx", side_effect=dev_macro.set_pointer),
                patch("extrator.aquisicao.raw_engine.is_device_cdrom", return_value=False),
                patch("extrator.aquisicao.raw_engine.ctypes.get_last_error", return_value=433),
            ):
                with self.assertRaises(RuntimeError) as ctx_macro:
                    raw_hash_device(
                        device_path=r"\\.\PhysicalDrive9",
                        algos=["SHA-256"],
                        chunk_size=4096,
                        progress_json_path=None,
                        cancel_flag_path=None,
                        image_out_path=str(img_path),
                    )

            self.assertIn("DISPOSITIVO DESCONECTADO", str(ctx_macro.exception))
            self.assertIn("4096", str(ctx_macro.exception))
            self.assertNotIn(512, dev_macro.read_sizes)
            mock_close.assert_called_once_with(505)

        # 2) Erro 23 (CRC) no chunk aciona fallback, mas no 2º setor ocorre 1167 (ERROR_DEVICE_NOT_CONNECTED)
        dev_micro = _FakeRawDevice(dados, bad_ranges=[(0, 4096)])
        erros_seq = [23, 23, 1167]
        idx_err = [0]

        def fake_last_error():
            val = erros_seq[min(idx_err[0], len(erros_seq) - 1)]
            idx_err[0] += 1
            return val

        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "resultado.json"
            with (
                patch("extrator.aquisicao.raw_engine.os.name", "nt"),
                patch("extrator.aquisicao.raw_engine.try_acquire_raw_device_lock", return_value=(["lk"], "ok")),
                patch("extrator.aquisicao.raw_engine.release_raw_device_lock") as mock_release,
                patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=506),
                patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close_micro,
                patch("extrator.aquisicao.raw_engine.device_get_length_bytes", return_value=len(dados)),
                patch("extrator.aquisicao.raw_engine.ReadFile", side_effect=dev_micro.read_file),
                patch("extrator.aquisicao.raw_engine.SetFilePointerEx", side_effect=dev_micro.set_pointer),
                patch("extrator.aquisicao.raw_engine.is_device_cdrom", return_value=False),
                patch("extrator.aquisicao.raw_engine.ctypes.get_last_error", side_effect=fake_last_error),
            ):
                rc = cli_raw_mode_main(
                    ["--raw-hash", "--device", r"\\.\PhysicalDrive9", "--chunk", "4096", "--out-json", str(out_json)]
                )

            self.assertEqual(rc, 0)
            mock_close_micro.assert_called_once_with(506)
            mock_release.assert_called_once_with(["lk"])
            # Leu 1 chunk (4096) + apenas 2 setores (512 cada), abortando no 2º setor sem ler os demais 6 setores
            self.assertEqual(dev_micro.read_sizes, [4096, 512, 512])
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertFalse(payload["ok"])
            self.assertIn("DISPOSITIVO DESCONECTADO", payload["error"])
            self.assertIn("Código OS: 1167", payload["error"])
            self.assertFalse(payload["error"].startswith("RuntimeError("))

    def test_limite_amostras_erros_io_preserva_contador_total_e_exibe_total_na_gui(self):
        """Limita a amostra textual de erros_io sem perder erros_io_total e confirma exibição do total real na GUI."""
        from unittest.mock import MagicMock
        from extrator.ui.janela_principal import JanelaHashes

        # 8 setores ruins consecutivos (4096 B) com limite de amostra reduzido para 3
        dados = b"\xCC" * 4096
        dev = _FakeRawDevice(dados, bad_ranges=[(0, 4096)])

        with (
            patch("extrator.aquisicao.raw_engine.MAX_AMOSTRAS_ERROS_IO", 3),
            patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=606),
            patch("extrator.aquisicao.raw_engine.CloseHandle"),
            patch("extrator.aquisicao.raw_engine.device_get_length_bytes", return_value=len(dados)),
            patch("extrator.aquisicao.raw_engine.ReadFile", side_effect=dev.read_file),
            patch("extrator.aquisicao.raw_engine.SetFilePointerEx", side_effect=dev.set_pointer),
            patch("extrator.aquisicao.raw_engine.is_device_cdrom", return_value=False),
            patch("extrator.aquisicao.raw_engine.ctypes.get_last_error", return_value=23),
        ):
            res = raw_hash_device(
                device_path=r"\\.\PhysicalDrive9",
                algos=["SHA-256"],
                chunk_size=4096,
                progress_json_path=None,
                cancel_flag_path=None,
                image_out_path=None,
            )

        self.assertEqual(len(res["erros_io"]), 3)
        self.assertEqual(res["erros_io_total"], 8)
        self.assertEqual(res["bytes_zerados"], 4096)

        # Confirma que _poll_raw_hash_status reporta o total real (8) e não o teto da amostra (3)
        with tempfile.TemporaryDirectory() as tmp:
            pasta_raw = Path(tmp) / "raw_cap"
            pasta_raw.mkdir()
            out_json = pasta_raw / "resultado.json"
            out_json.write_text(json.dumps({"ok": True, "result": res}), encoding="utf-8")

            linhas = []
            fake = MagicMock()
            fake._raw_progress_json = str(pasta_raw / "progresso.json")
            fake._raw_out_json = str(out_json)
            fake._raw_device = r"\\.\PhysicalDrive9"
            fake._raw_metodo_escolhido = "Hash RAW"
            fake._raw_caminho_imagem = None
            fake._caminho_audit_log = None
            fake.texto_referencia.toPlainText.return_value = ""
            fake.texto_saida.append.side_effect = linhas.append

            with patch("extrator.ui.janela_principal.QApplication.processEvents"):
                JanelaHashes._poll_raw_hash_status(fake)

            saida = "\n".join(linhas)
            self.assertIn("Foram detectadas 8 falhas de leitura de I/O na unidade de origem.", saida)


class TestRawEngineJsonAtomico(unittest.TestCase):
    """Valida gravação atômica de progresso e resultado JSON sem deixar arquivos temporários órfãos."""

    def test_escrever_json_atomico_substitui_sem_deixar_temporario(self):
        """Confirma que _escrever_json_atomico cria o JSON final íntegro e não deixa arquivos .tmp no diretório."""
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "subpasta" / "progresso.json"
            payload = {"percent": 42, "bytes_read": 4096, "status": "em_andamento"}

            _escrever_json_atomico(str(destino), payload, indent=2)

            self.assertTrue(destino.is_file())
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), payload)
            restantes = [p.name for p in destino.parent.iterdir()]
            self.assertEqual(restantes, ["progresso.json"])

    def test_escrever_json_atomico_preserva_arquivo_anterior_em_caso_de_falha(self):
        """Força erro durante serialização JSON e valida que a versão anterior permanece íntegra sem sobras .tmp."""
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "resultado.json"
            inicial = {"ok": True, "percent": 10}
            _escrever_json_atomico(str(destino), inicial)

            with self.assertRaises(TypeError):
                _escrever_json_atomico(str(destino), {"invalido": object()})

            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), inicial)
            restantes = [p.name for p in destino.parent.iterdir()]
            self.assertEqual(restantes, ["resultado.json"])


class TestRawEngineCliTravaOptica(unittest.TestCase):
    """Valida a trava de segurança de escopo físico óptico (\\\\.\\CDROM*) em cli_raw_mode_main."""

    def test_cli_raw_aborta_escopo_hardware_optico_cdrom(self):
        """Passa \\\\.\\CDROM0/cdrom1 ao CLI RAW e garante abortamento imediato com JSON explicativo, sem abrir lock."""
        for device in (r"\\.\CDROM0", r"  \\.\cdrom1  "):
            with self.subTest(device=device), tempfile.TemporaryDirectory() as tmp:
                out_json = Path(tmp) / "resultado.json"
                with (
                    patch("extrator.aquisicao.raw_engine.os.name", "nt"),
                    patch("extrator.aquisicao.raw_engine.try_acquire_raw_device_lock") as mock_lock,
                    patch("extrator.aquisicao.raw_engine.raw_hash_device") as mock_hash,
                ):
                    rc = cli_raw_mode_main(
                        ["--raw-hash", "--device", device, "--out-json", str(out_json)]
                    )

                self.assertEqual(rc, 0)
                mock_lock.assert_not_called()
                mock_hash.assert_not_called()
                payload = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertFalse(payload["ok"])
                self.assertIn("OPERAÇÃO ABORTADA", payload["error"])
                self.assertIn("volume lógico", payload["error"])

    def test_cli_raw_permite_volume_logico_optico(self):
        """Garante que o acesso a mídia óptica via volume lógico (\\\\.\\D:) não é bloqueado pela trava de hardware."""
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "resultado.json"
            fake_res = {
                "device": r"\\.\D:",
                "bytes_total": 2048,
                "bytes_read": 2048,
                "hashes": {"SHA-256": "AA" * 32},
                "cancelado": False,
                "erros_io": [],
                "bytes_zerados": 0,
            }
            with (
                patch("extrator.aquisicao.raw_engine.os.name", "nt"),
                patch("extrator.aquisicao.raw_engine.try_acquire_raw_device_lock", return_value=(["lock"], "locked")) as mock_lock,
                patch("extrator.aquisicao.raw_engine.release_raw_device_lock") as mock_release,
                patch("extrator.aquisicao.raw_engine.raw_hash_device", return_value=fake_res) as mock_hash,
            ):
                rc = cli_raw_mode_main(
                    ["--raw-hash", "--device", r"\\.\D:", "--algos", "SHA-256", "--out-json", str(out_json)]
                )

            self.assertEqual(rc, 0)
            mock_lock.assert_called_once_with(r"\\.\D:")
            mock_hash.assert_called_once()
            mock_release.assert_called_once_with(["lock"])
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["result"]["device"], r"\\.\D:")

    def test_entrypoint_helper_raw_em_excecao_grava_erro_no_json_e_encerra_com_codigo_1(self):
        """Força exceção não tratada em cli_raw_mode_main e confirma SystemExit(1) + crash_log + JSON de erro."""
        import extrator_hashes_metadados as entrypoint

        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "resultado.json"
            with (
                patch("extrator.aquisicao.raw_engine.cli_raw_mode_main", side_effect=RuntimeError("falha inesperada")),
                patch("extrator.config.gravar_crash_log") as mock_crash,
            ):
                with self.assertRaises(SystemExit) as ctx:
                    entrypoint._executar_helper_raw_ou_sair(
                        ["--raw-hash", "--device", r"\\.\PhysicalDrive9", "--out-json", str(out_json)]
                    )

            self.assertEqual(ctx.exception.code, 1)
            mock_crash.assert_called_once()
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertFalse(payload["ok"])
            self.assertIn("falha inesperada", payload["error"])

    def test_shellexecuteinfow_layout_e_monitoramento_processo_helper_win32(self):
        """Valida tamanho da struct SHELLEXECUTEINFOW (112B em x64), mapeamento UAC e fechamento idempotente de handle."""
        import ctypes
        import os
        import subprocess
        import sys
        from extrator.aquisicao.raw_engine import relancar_elevado_com_handle
        from extrator.aquisicao.win32_raw import ProcessoHelperWin32, SHELLEXECUTEINFOW

        if os.name == "nt" and ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(SHELLEXECUTEINFOW), 112)

        # Monitoramento real com subprocess.Popen efêmero
        proc = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(7)"])
        proc.wait(timeout=10)
        monitor_popen = ProcessoHelperWin32(popen=proc)
        self.assertTrue(monitor_popen.ja_encerrou())
        self.assertEqual(monitor_popen.obter_codigo_saida(), 7)
        monitor_popen.fechar()

        # Fechamento idempotente do handle Win32
        with patch("extrator.aquisicao.win32_raw.CloseHandle") as mock_close:
            monitor_h = ProcessoHelperWin32(h_process=12345)
            monitor_h.fechar()
            monitor_h.fechar()
            mock_close.assert_called_once_with(12345)

        # Mapeamento de cancelamento UAC (1223 -> rc=0) e sucesso com hProcess
        def fake_exec_cancel(_sei_ptr):
            ctypes.set_last_error(1223)
            return 0

        with (
            patch("extrator.aquisicao.raw_engine.ShellExecuteExW", side_effect=fake_exec_cancel),
            patch("extrator.aquisicao.raw_engine.ctypes.get_last_error", return_value=1223),
        ):
            rc_cancel, mon_cancel = relancar_elevado_com_handle(["--raw-hash"])
        self.assertEqual(rc_cancel, 0)
        self.assertIsNone(mon_cancel)

        def fake_exec_ok(sei_ptr):
            sei_ptr._obj.hProcess = 777
            return 1

        with (
            patch("extrator.aquisicao.raw_engine.ShellExecuteExW", side_effect=fake_exec_ok),
            patch("extrator.aquisicao.win32_raw.CloseHandle") as mock_close_ok,
        ):
            rc_ok, mon_ok = relancar_elevado_com_handle(["--raw-hash"])
            self.assertEqual(rc_ok, 42)
            self.assertIsNotNone(mon_ok)
            mon_ok.fechar()
            mock_close_ok.assert_called_once_with(777)


if __name__ == "__main__":
    unittest.main()
