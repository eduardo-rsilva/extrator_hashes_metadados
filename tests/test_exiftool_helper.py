# -*- coding: utf-8 -*-
"""Testes unitários do helper único _executar_exiftool em forense/metadados.py (com mocks)."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.forense.metadados import (
    _EXIFTOOL_FLAGS_PADRAO,
    _executar_exiftool,
    obter_metadados_avancados,
)


class TestExiftoolHelper(unittest.TestCase):
    """Valida a montagem de comandos, tratamento de erros e timeouts do helper _executar_exiftool."""

    def test_montagem_comando_flags_padrao_e_creationflags(self):
        """Confirma envio das flags UTF-8 (-@ -), caminho via stdin, timeout e CREATE_NO_WINDOW."""
        payload = [{"SourceFile": "C:/Evidência 🔥/Foto — 01.jpg", "EXIF:Model": "Canon EOS"}]
        fake_proc = subprocess.CompletedProcess(
            args=["exiftool"],
            returncode=0,
            stdout=json.dumps(payload),
            stderr="",
        )
        with patch("extrator.forense.metadados.subprocess.run", return_value=fake_proc) as mock_run:
            meta = _executar_exiftool(
                r"C:\exiftool\exiftool.exe",
                r"C:\Evidência 🔥\Foto — 01.jpg",
                timeout=20,
            )

        self.assertEqual(meta, payload[0])
        self.assertEqual(mock_run.call_count, 1)
        cmd_chamado = mock_run.call_args.args[0]
        self.assertEqual(
            cmd_chamado,
            [r"C:\exiftool\exiftool.exe", *_EXIFTOOL_FLAGS_PADRAO],
        )
        kwargs = mock_run.call_args.kwargs
        self.assertEqual(kwargs["input"], "C:\\Evidência 🔥\\Foto — 01.jpg\n")
        self.assertTrue(kwargs["capture_output"])
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], 20)
        self.assertEqual(kwargs["creationflags"], 0x08000000 if os.name == "nt" else 0)

    def test_args_customizados(self):
        """Verifica que flags customizadas passadas em args substituem as flags padrão na chamada do ExifTool."""
        fake_proc = subprocess.CompletedProcess(
            args=["exiftool"], returncode=0, stdout='[{"File:FileType": "JPEG"}]', stderr=""
        )
        with patch("extrator.forense.metadados.subprocess.run", return_value=fake_proc) as mock_run:
            meta = _executar_exiftool("exiftool.exe", "img.jpg", timeout=10, args=["-j", "-G"])

        self.assertEqual(meta, {"File:FileType": "JPEG"})
        self.assertEqual(mock_run.call_args.args[0], ["exiftool.exe", "-j", "-G", "img.jpg"])
        self.assertIsNone(mock_run.call_args.kwargs["input"])
        self.assertEqual(mock_run.call_args.kwargs["timeout"], 10)

    def test_returncode_nao_zero_ou_lista_vazia_retorna_none(self):
        """Assegura retorno None quando o ExifTool encerra com erro (returncode != 0) ou devolve JSON vazio []."""
        proc_erro = subprocess.CompletedProcess(args=["exiftool"], returncode=1, stdout="", stderr="err")
        with patch("extrator.forense.metadados.subprocess.run", return_value=proc_erro):
            self.assertIsNone(_executar_exiftool("exiftool.exe", "arq.jpg"))

        proc_vazio = subprocess.CompletedProcess(args=["exiftool"], returncode=0, stdout="[]", stderr="")
        with patch("extrator.forense.metadados.subprocess.run", return_value=proc_vazio):
            self.assertIsNone(_executar_exiftool("exiftool.exe", "arq.jpg"))

    def test_propaga_timeout_expired(self):
        """Confirma que TimeoutExpired do subprocesso é propagada para o chamador emitir orientação pericial."""
        with patch(
            "extrator.forense.metadados.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="exiftool.exe", timeout=15),
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                _executar_exiftool("exiftool.exe", "video.mp4", timeout=15)

    def test_propaga_erro_execucao_e_json_invalido(self):
        """Garante propagação de FileNotFoundError (binário ausente) e JSONDecodeError (saída corrompida)."""
        with patch(
            "extrator.forense.metadados.subprocess.run",
            side_effect=FileNotFoundError("exiftool.exe"),
        ):
            with self.assertRaises(FileNotFoundError):
                _executar_exiftool("exiftool.exe", "arq.jpg")

        proc_json_ruim = subprocess.CompletedProcess(
            args=["exiftool"], returncode=0, stdout="{json invalido", stderr=""
        )
        with patch("extrator.forense.metadados.subprocess.run", return_value=proc_json_ruim):
            with self.assertRaises(json.JSONDecodeError):
                _executar_exiftool("exiftool.exe", "arq.jpg")

    def test_integracao_timeout_video_usa_timeout_20_e_preserva_nome_original(self):
        """Simula timeout de vídeo no ExifTool e verifica uso de timeout=20s e nome original acentuado no aviso."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "Pasta_Com_Acentuação_Teste"
            pasta.mkdir(parents=True, exist_ok=True)
            arq_video = pasta / "Gravação Câmera Segurança 01.mp4"
            arq_video.write_bytes(b"\x00" * 32)

            with (
                patch("extrator.forense.metadados.obter_caminho_exiftool", return_value="exiftool.exe"),
                patch("extrator.forense.metadados.HAS_PYMEDIAINFO", False),
                patch("extrator.forense.metadados.HAS_CV2", False),
                patch(
                    "extrator.forense.metadados.subprocess.run",
                    side_effect=subprocess.TimeoutExpired(cmd="exiftool.exe", timeout=20),
                ) as mock_run,
            ):
                extras, _, _ = obter_metadados_avancados(
                    str(arq_video),
                    extrair_raw=False,
                    mime_pre_calculado="video/mp4",
                )

            self.assertEqual(mock_run.call_args.kwargs["timeout"], 20)
            texto_relatorio = "\n".join(extras)
            self.assertIn("Tempo limite de 20s excedido", texto_relatorio)
            self.assertIn('exiftool -j -G "Gravação Câmera Segurança 01.mp4"', texto_relatorio)


if __name__ == "__main__":
    unittest.main()
