# -*- coding: utf-8 -*-
"""Testes de caminhos longos Windows (> MAX_PATH), prefixo estendido e Unicode no ExifTool."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.caminhos import (
    obter_caminho_exiftool,
    obter_caminho_io_windows,
    obter_caminho_longo,
)
from extrator.exportacao.csv_nfe import exportar_notas_fiscais_csv
from extrator.exportacao.kml import salvar_kml_pontos
from extrator.forense.bibliotecas import HAS_PIL, Image
from extrator.forense.metadados import obter_metadados_avancados
from extrator.validacao.custodia import extrair_texto_arquivo_referencia
from extrator.validacao.nfe import extrair_dados_nfe


def _gerar_chave_nfe_valida_teste() -> str:
    base = "3526031122233300018155001000001234112345678"
    soma = 0
    peso = 2
    for ch in reversed(base):
        soma += int(ch) * peso
        peso = 2 if peso == 9 else peso + 1
    resto = soma % 11
    dv = 0 if resto in (0, 1) else 11 - resto
    return f"{base}{dv}"


class TestCaminhosLongosEUnicode(unittest.TestCase):
    """Valida prefixo estendido Win32 (\\\\?\\ e \\\\?\\UNC\\), I/O acima de 260 chars e ExifTool UTF-8."""

    def test_obter_caminho_io_windows_aplica_prefixo_apenas_em_caminhos_longos_e_unc(self):
        """Verifica que caminhos curtos ficam limpos e caminhos >= 240 chars recebem \\\\?\\ ou \\\\?\\UNC\\."""
        with patch("extrator.caminhos.os.name", "nt"):
            curto = obter_caminho_io_windows(r"C:\Evidencias\laudo.txt")
            self.assertFalse(curto.startswith("\\\\?\\"))

            segmento = "Subpasta_Pericial_Muito_Longa_" * 4
            longo_local = f"D:\\{segmento}\\{segmento}\\evidencia.bin"
            res_local = obter_caminho_io_windows(longo_local)
            self.assertTrue(res_local.startswith("\\\\?\\D:\\"))

            longo_unc = f"\\\\servidor\\compartilhamento\\{segmento}\\{segmento}\\evidencia.bin"
            res_unc = obter_caminho_io_windows(longo_unc)
            self.assertTrue(res_unc.startswith("\\\\?\\UNC\\servidor\\compartilhamento\\"))

            # Já prefixado não duplica prefixo
            self.assertEqual(obter_caminho_io_windows(res_local), res_local)

    def test_obter_caminho_longo_remove_prefixo_estendido_local_e_unc(self):
        """Confirma que obter_caminho_longo devolve caminho legível sem \\\\?\\ para exibição na interface."""
        with patch("extrator.caminhos.os.name", "nt"):
            with patch("ctypes.windll.kernel32.GetLongPathNameW", return_value=0):
                self.assertEqual(
                    obter_caminho_longo(r"\\?\C:\Pasta_Inexistente\arquivo.txt"),
                    r"C:\Pasta_Inexistente\arquivo.txt",
                )
                self.assertEqual(
                    obter_caminho_longo(r"\\?\UNC\servidor\share\arquivo.txt"),
                    r"\\servidor\share\arquivo.txt",
                )

    @unittest.skipUnless(os.name == "nt", "Teste real de MAX_PATH no sistema de arquivos Windows")
    def test_io_leitura_e_escrita_acima_de_260_caracteres(self):
        """Cria pasta com mais de 270 chars e valida CSV NF-e, KML, extração de NF-e e custódia sem erro."""
        chave_ok = _gerar_chave_nfe_valida_teste()
        sha256_ref = hashlib.sha256(b"evidencia").hexdigest().upper()

        with tempfile.TemporaryDirectory() as tmp:
            pasta_profunda = os.path.join(
                tmp,
                "Evidencias_Periciais_Sao_Paulo_" + ("A" * 80),
                "Subdiretorio_Acentuacao_Laudo_" + ("B" * 80),
                "Nivel_Interno_Profundo_" + ("C" * 80),
            )
            os.makedirs(obter_caminho_io_windows(pasta_profunda), exist_ok=True)
            self.assertGreater(len(pasta_profunda), 260)

            # 1) Escrita de CSV NF-e em caminho > MAX_PATH
            csv_path = os.path.join(pasta_profunda, "notas_fiscais_longo.csv")
            exportar_notas_fiscais_csv(csv_path, [{"arquivo": "danfe.pdf", "chave": chave_ok, "numero": "000001234"}])
            self.assertTrue(os.path.exists(obter_caminho_io_windows(csv_path)))

            # 2) Escrita de KML de pontos em caminho > MAX_PATH
            kml_path = os.path.join(pasta_profunda, "pontos_longo.kml")
            salvar_kml_pontos(
                kml_path,
                [(os.path.join(pasta_profunda, "foto.jpg"), -23.55052, -46.633308)],
                {"caso": "Caso", "laudo": "Laudo", "perito": "Perito", "descricao": "Desc"},
            )
            self.assertTrue(os.path.exists(obter_caminho_io_windows(kml_path)))

            # 3) Leitura de custódia e NF-e em arquivo TXT > MAX_PATH
            txt_path = os.path.join(pasta_profunda, "referencia_longa.txt")
            with open(obter_caminho_io_windows(txt_path), "w", encoding="utf-8") as f:
                f.write(f"SHA-256: {sha256_ref}\nChave NF-e: {chave_ok}\n")

            texto_cust = extrair_texto_arquivo_referencia(txt_path)
            self.assertIn(sha256_ref, texto_cust)

            res_nfe = extrair_dados_nfe(txt_path)
            self.assertIsNotNone(res_nfe)
            self.assertEqual(res_nfe[0]["chave"], chave_ok)

    @unittest.skipUnless(
        os.name == "nt" and HAS_PIL and obter_caminho_exiftool() is not None,
        "Requer Windows, Pillow e binário local do ExifTool",
    )
    def test_exiftool_utf8_le_imagem_com_emoji_travessao_e_caminho_acima_de_260_chars(self):
        """Valida ponta a ponta que o ExifTool lê imagem com emojis, travessão e caminho > 260 chars via stdin UTF-8."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta_profunda = os.path.join(
                tmp,
                "Pasta — “Perícia” 🔥_" + ("X" * 90),
                "Subpasta_São_Paulo_" + ("Y" * 90),
                "Nivel_Final_" + ("Z" * 80),
            )
            os.makedirs(obter_caminho_io_windows(pasta_profunda), exist_ok=True)

            arq_jpg = os.path.join(pasta_profunda, "Foto 🔥 — Evidência.jpg")
            self.assertGreater(len(arq_jpg), 260)

            with open(obter_caminho_io_windows(arq_jpg), "wb") as fout:
                Image.new("RGB", (32, 24), "blue").save(fout, format="JPEG")

            extras, ext_falsa, _ = obter_metadados_avancados(
                arq_jpg,
                extrair_raw=False,
                mime_pre_calculado="image/jpeg",
            )
            relatorio = "\n".join(extras)
            self.assertIsNone(ext_falsa)
            self.assertIn("Resolução: 32x24 pixels", relatorio)
            self.assertIn("Formato: JPEG", relatorio)


if __name__ == "__main__":
    unittest.main()
