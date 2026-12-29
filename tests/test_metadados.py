# -*- coding: utf-8 -*-
"""Testes unitários de detecção de extensão e extração de metadados em forense/metadados.py."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, PropertyMock, patch
import zipfile

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.forense.metadados import obter_metadados_avancados


def _criar_docx_minimo(destino: Path, autor: str = "Perito Teste", titulo: str = "Laudo 01") -> None:
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties '
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:creator>{autor}</dc:creator>"
        f"<dc:title>{titulo}</dc:title>"
        "</cp:coreProperties>"
    )
    with zipfile.ZipFile(destino, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", b"<w:document/>")
        zf.writestr("docProps/core.xml", core_xml.encode("utf-8"))


class TestExtensaoOriginalMetadados(unittest.TestCase):
    """Valida detecção da extensão original sem truncamento DOS 8.3 e tratamento de arquivos sem extensão."""

    def test_docx_com_caminho_curto_8dot3_nao_gera_falso_positivo_nem_cai_em_ole(self):
        """Simula .docx truncado para ~1.DOC pelo 8.3 e garante ausência de falso alerta e leitura XML correta."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_real = Path(tmp) / "Relatorio_Pericial_2026.docx"
            _criar_docx_minimo(arq_real, autor="Eduardo Silva", titulo="Exame Forense")

            # Simula um volume Windows com nomes 8.3 ativos truncando .docx -> .DOC
            arq_curto_simulado = Path(tmp) / "RELATO~1.DOC"
            arq_curto_simulado.write_bytes(arq_real.read_bytes())

            for mime in (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "application/zip",
                "application/octet-stream",
            ):
                with self.subTest(mime=mime):
                    with patch(
                        "extrator.forense.metadados.obter_caminho_curto_dos",
                        return_value=str(arq_curto_simulado),
                    ):
                        extras, ext_falsa, _ = obter_metadados_avancados(
                            str(arq_real),
                            extrair_raw=False,
                            mime_pre_calculado=mime,
                        )

                    relatorio = "\n".join(extras)
                    self.assertIsNone(ext_falsa)
                    self.assertNotIn("ADULTERAÇÃO DE EXTENSÃO", relatorio)
                    self.assertIn("Autor (Office): Eduardo Silva", relatorio)
                    self.assertIn("Título Interno (Office): Exame Forense", relatorio)

    def test_jpeg_com_caminho_curto_8dot3_jpe_nao_dispara_alerta_falso(self):
        """Simula .jpeg truncado para ~1.JPE pelo 8.3 e confirma que não dispara falso alerta de adulteração."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_real = Path(tmp) / "Evidencia_Foto_01.jpeg"
            arq_real.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 16)
            arq_curto_simulado = Path(tmp) / "EVIDEN~1.JPE"
            arq_curto_simulado.write_bytes(arq_real.read_bytes())

            with (
                patch(
                    "extrator.forense.metadados.obter_caminho_curto_dos",
                    return_value=str(arq_curto_simulado),
                ),
                patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
                patch("extrator.forense.metadados.HAS_PIL", False),
            ):
                extras, ext_falsa, _ = obter_metadados_avancados(
                    str(arq_real),
                    extrair_raw=False,
                    mime_pre_calculado="image/jpeg",
                )

            relatorio = "\n".join(extras)
            self.assertIsNone(ext_falsa)
            self.assertNotIn("ADULTERAÇÃO DE EXTENSÃO", relatorio)

    def test_arquivo_sem_extensao_em_pasta_com_ponto_nao_confunde_pasta_como_extensao(self):
        """Garante que arquivo sem extensão dentro de pasta com ponto (caso.2026) exibe '(sem extensão)' no alerta."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "caso.2026"
            pasta.mkdir(parents=True, exist_ok=True)
            arq = pasta / "evidencia_sem_extensao"
            arq.write_bytes(b"%PDF-1.7\n")

            with patch("extrator.forense.metadados.HAS_PYPDF", False):
                extras, ext_falsa, _ = obter_metadados_avancados(
                    str(arq),
                    extrair_raw=False,
                    mime_pre_calculado="application/pdf",
                    cabecalho_hex_pre_calculado="25 50 44 46 2D 31 2E 37 (Hex)",
                )

            relatorio = "\n".join(extras)
            self.assertEqual(ext_falsa, "PDF")
            self.assertIn("Extensão Apresentada: (sem extensão)", relatorio)
            self.assertNotIn("caso.2026", relatorio)

    def test_docx_real_em_disco_sem_mock_de_caminho_curto(self):
        """Valida ponta a ponta um .docx real em subpasta acentuada usando o obter_caminho_curto_dos real do SO."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "Pasta_Acentuação_Perícia"
            pasta.mkdir(parents=True, exist_ok=True)
            arq_real = pasta / "Laudo_Técnico_Completo.docx"
            _criar_docx_minimo(arq_real, autor="Perito Criminal", titulo="Relatório Final")

            extras, ext_falsa, _ = obter_metadados_avancados(
                str(arq_real),
                extrair_raw=False,
                mime_pre_calculado="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )

            relatorio = "\n".join(extras)
            self.assertIsNone(ext_falsa)
            self.assertNotIn("ADULTERAÇÃO DE EXTENSÃO", relatorio)
            self.assertIn("Autor (Office): Perito Criminal", relatorio)
            self.assertIn("Título Interno (Office): Relatório Final", relatorio)


class TestFechamentoHandlesMetadados(unittest.TestCase):
    """Garante liberação determinística de handles/mmap em pefile, extract_msg e OpenCV mesmo sob exceção."""

    def test_pefile_close_chamado_em_sucesso_e_em_excecao(self):
        """Verifica que pe.close() é invocado tanto na leitura normal quanto quando ocorre falha nos metadados PE."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_exe = Path(tmp) / "teste.exe"
            arq_exe.write_bytes(b"MZ" + b"\x00" * 64)

            # 1) Caminho de sucesso
            fake_pe_ok = MagicMock()
            fake_pe_ok.FILE_HEADER.TimeDateStamp = 1700000000
            dir_sec = MagicMock(VirtualAddress=0, Size=0)
            fake_pe_ok.OPTIONAL_HEADER.DATA_DIRECTORY = {4: dir_sec}
            fake_pe_ok.FileInfo = []

            fake_pefile_mod = MagicMock()
            fake_pefile_mod.PE.return_value = fake_pe_ok
            fake_pefile_mod.DIRECTORY_ENTRY = {"IMAGE_DIRECTORY_ENTRY_SECURITY": 4}

            with (
                patch("extrator.forense.metadados.HAS_PEFILE", True),
                patch("extrator.forense.metadados.pefile", fake_pefile_mod),
            ):
                extras, _, _ = obter_metadados_avancados(
                    str(arq_exe),
                    extrair_raw=False,
                    mime_pre_calculado="application/x-dosexec",
                )
            self.assertIn("Data de Compilação (TimeDateStamp):", "\n".join(extras))
            fake_pe_ok.close.assert_called_once()

            # 2) Caminho de exceção durante leitura do PE
            fake_pe_err = MagicMock()
            fake_pe_err.FILE_HEADER.TimeDateStamp = "invalido"
            fake_pefile_mod.PE.return_value = fake_pe_err

            with (
                patch("extrator.forense.metadados.HAS_PEFILE", True),
                patch("extrator.forense.metadados.pefile", fake_pefile_mod),
            ):
                obter_metadados_avancados(
                    str(arq_exe),
                    extrair_raw=False,
                    mime_pre_calculado="application/x-dosexec",
                )
            fake_pe_err.close.assert_called_once()

    def test_extract_msg_close_chamado_mesmo_quando_leitura_lanca_excecao(self):
        """Verifica que msg.close() é chamado no finally mesmo quando a leitura de um .msg corrompido lança erro."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_msg = Path(tmp) / "email.msg"
            arq_msg.write_bytes(b"\xd0\xcf\x11\xe0" + b"\x00" * 32)

            fake_msg = MagicMock()
            type(fake_msg).sender = PropertyMock(side_effect=RuntimeError("msg corrompido"))
            fake_extract_msg = MagicMock()
            fake_extract_msg.Message.return_value = fake_msg

            with (
                patch("extrator.forense.metadados.HAS_EXTRACT_MSG", True),
                patch("extrator.forense.metadados.extract_msg", fake_extract_msg),
            ):
                extras, _, _ = obter_metadados_avancados(
                    str(arq_msg),
                    extrair_raw=False,
                    mime_pre_calculado="application/octet-stream",
                )

            self.assertIn("Erro ao ler metadados do Outlook (.msg)", "\n".join(extras))
            fake_msg.close.assert_called_once()

    def test_cv2_release_chamado_mesmo_quando_get_lanca_excecao(self):
        """Verifica que cap.release() é chamado no finally mesmo quando OpenCV falha ao ler propriedades do vídeo."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_vid = Path(tmp) / "video.mp4"
            arq_vid.write_bytes(b"\x00" * 32)

            fake_cap = MagicMock()
            fake_cap.isOpened.return_value = True
            fake_cap.get.side_effect = RuntimeError("falha opencv")
            fake_cv2 = MagicMock()
            fake_cv2.VideoCapture.return_value = fake_cap

            with (
                patch("extrator.forense.metadados.HAS_PYMEDIAINFO", False),
                patch("extrator.forense.metadados.HAS_CV2", True),
                patch("extrator.forense.metadados.cv2", fake_cv2),
                patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
            ):
                extras, _, _ = obter_metadados_avancados(
                    str(arq_vid),
                    extrair_raw=False,
                    mime_pre_calculado="video/mp4",
                )

            self.assertIn("Erro ao processar estrutura do vídeo com OpenCV", "\n".join(extras))
            fake_cap.release.assert_called_once()


if __name__ == "__main__":
    unittest.main()
