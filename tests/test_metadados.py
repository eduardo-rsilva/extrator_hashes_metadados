# -*- coding: utf-8 -*-
"""Testes unitários de detecção de extensão e extração de metadados em forense/metadados.py."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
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
    def test_docx_com_caminho_curto_8dot3_nao_gera_falso_positivo_nem_cai_em_ole(self):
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


if __name__ == "__main__":
    unittest.main()
