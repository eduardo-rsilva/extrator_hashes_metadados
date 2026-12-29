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

            # forcar_estendido=True aplica prefixo mesmo em raízes curtas (os.walk / extractall)
            self.assertEqual(
                obter_caminho_io_windows(r"E:\Evidencias", forcar_estendido=True),
                r"\\?\E:\Evidencias",
            )
            self.assertEqual(
                obter_caminho_io_windows(r"\\servidor\share", forcar_estendido=True),
                r"\\?\UNC\servidor\share",
            )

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

    @unittest.skipUnless(os.name == "nt", "Teste real de os.walk e MAX_PATH no Windows")
    def test_coletar_e_processar_os_walk_descobre_arquivo_em_subarvore_acima_de_260_chars(self):
        """Parte de uma raiz curta (< 100 chars) e valida descoberta de arquivo em subpasta > 280 chars sem \\\\?\\."""
        from unittest.mock import MagicMock
        from extrator.ui.janela_principal import JanelaHashes

        with tempfile.TemporaryDirectory() as tmp:
            raiz_curta = os.path.join(tmp, "Evidencias")
            self.assertLess(len(raiz_curta), 150)

            pasta_profunda = os.path.join(
                raiz_curta,
                "Nivel_Um_" + ("A" * 85),
                "Nivel_Dois_" + ("B" * 85),
                "Nivel_Tres_" + ("C" * 85),
            )
            os.makedirs(obter_caminho_io_windows(pasta_profunda), exist_ok=True)
            arq_profundo = os.path.join(pasta_profunda, "prova_oculta.txt")
            self.assertGreater(len(arq_profundo), 280)
            with open(obter_caminho_io_windows(arq_profundo), "w", encoding="utf-8") as f:
                f.write("conteudo forense")

            fake = MagicMock()
            fake.texto_referencia.toPlainText.return_value = ""
            JanelaHashes.coletar_e_processar(fake, [raiz_curta], override_subdirs=True)

            fake.processar_arquivos.assert_called_once()
            arquivos_encontrados = fake.processar_arquivos.call_args.args[0]
            self.assertEqual(len(arquivos_encontrados), 1)
            self.assertFalse(arquivos_encontrados[0].startswith("\\\\?\\"))
            self.assertEqual(os.path.basename(arquivos_encontrados[0]), "prova_oculta.txt")
            self.assertEqual(fake._erros_varredura_recentes, [])

    @unittest.skipUnless(os.name == "nt", "Teste real de MAX_PATH no Windows")
    def test_raw_engine_grava_json_atomico_e_imagem_dd_acima_de_260_caracteres(self):
        """Valida gravação de _escrever_json_atomico e imagem .dd em diretório com caminho > 260 caracteres."""
        import ctypes
        import json
        from extrator.aquisicao.raw_engine import _escrever_json_atomico, raw_hash_device

        with tempfile.TemporaryDirectory() as tmp:
            pasta_profunda = os.path.join(
                tmp,
                "Aquisicao_RAW_" + ("D" * 85),
                "Destino_Pericial_" + ("E" * 85),
                "Evidencia_Final_" + ("F" * 85),
            )
            destino_json = os.path.join(pasta_profunda, "resultado.json")
            destino_dd = os.path.join(pasta_profunda, "disco.dd")
            self.assertGreater(len(destino_dd), 260)

            _escrever_json_atomico(destino_json, {"ok": True, "percent": 100}, indent=2)
            with open(obter_caminho_io_windows(destino_json), "r", encoding="utf-8") as f:
                self.assertEqual(json.load(f), {"ok": True, "percent": 100})

            payload = b"SETOR_FORENSE_512" * 30
            lido = [False]

            def fake_read(_h, buf, to_read, br_ptr, _ov):
                if lido[0]:
                    br_ptr._obj.value = 0
                    return 1
                lido[0] = True
                bloco = payload[:to_read]
                ctypes.memmove(buf, bloco, len(bloco))
                br_ptr._obj.value = len(bloco)
                return 1

            with (
                patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=77),
                patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close,
                patch("extrator.aquisicao.raw_engine.device_get_length_bytes", return_value=len(payload)),
                patch("extrator.aquisicao.raw_engine.ReadFile", side_effect=fake_read),
                patch("extrator.aquisicao.raw_engine.is_device_cdrom", return_value=False),
            ):
                res = raw_hash_device(
                    device_path=r"\\.\PhysicalDrive9",
                    algos=["SHA-256"],
                    chunk_size=4096,
                    progress_json_path=os.path.join(pasta_profunda, "progresso.json"),
                    cancel_flag_path=None,
                    image_out_path=destino_dd,
                )

            self.assertFalse(res["cancelado"])
            self.assertEqual(res["bytes_read"], len(payload))
            with open(obter_caminho_io_windows(destino_dd), "rb") as f:
                self.assertEqual(f.read(), payload)
            mock_close.assert_called_once_with(77)

    @unittest.skipUnless(os.name == "nt", "Teste real de MAX_PATH no Windows")
    def test_deteccao_binarios_e_disk_usage_acima_de_260_caracteres(self):
        """Valida localização de ExifTool/ewfacquire/ewfverify e shutil.disk_usage em diretório > 260 caracteres."""
        import shutil
        from extrator import caminhos as mod_caminhos

        with tempfile.TemporaryDirectory() as tmp:
            base_profunda = os.path.join(
                tmp,
                "Instalacao_Extrator_" + ("G" * 80),
                "Subnivel_Profundo_" + ("H" * 80),
                "Extrator_v7_" + ("I" * 80),
            )
            pasta_exif = os.path.join(base_profunda, "exiftool-13.59_64")
            pasta_ewf = os.path.join(base_profunda, "ewf")
            os.makedirs(obter_caminho_io_windows(pasta_exif), exist_ok=True)
            os.makedirs(obter_caminho_io_windows(pasta_ewf), exist_ok=True)

            arq_exif = os.path.join(pasta_exif, "exiftool.exe")
            arq_acq = os.path.join(pasta_ewf, "ewfacquire.exe")
            arq_ver = os.path.join(pasta_ewf, "ewfverify.exe")
            self.assertGreater(len(arq_exif), 260)

            for arq in (arq_exif, arq_acq, arq_ver):
                with open(obter_caminho_io_windows(arq), "wb") as f:
                    f.write(b"MZ")

            uso = shutil.disk_usage(obter_caminho_io_windows(base_profunda))
            self.assertGreater(uso.free, 0)

            with patch.object(mod_caminhos, "BASE_DIR", Path(base_profunda)):
                self.assertEqual(mod_caminhos.obter_caminho_exiftool(), arq_exif)
                self.assertEqual(mod_caminhos.obter_caminho_ewfacquire(), arq_acq)
                self.assertEqual(mod_caminhos.obter_caminho_ewfverify(), arq_ver)

    def test_normalizar_caminho_exibicao_evita_syscall_e_expande_apenas_83(self):
        """Valida que normalizar_caminho_exibicao evita GetLongPathNameW para nomes comuns e expande caminhos 8.3."""
        from extrator import caminhos as mod_caminhos

        with patch("extrator.caminhos.obter_caminho_longo", wraps=mod_caminhos.obter_caminho_longo) as mock_longo:
            self.assertEqual(
                mod_caminhos.normalizar_caminho_exibicao(r"\\?\C:\Pasta\Sub\~$planilha.xlsx"),
                os.path.normpath(r"C:\Pasta\Sub\~$planilha.xlsx"),
            )
            self.assertEqual(
                mod_caminhos.normalizar_caminho_exibicao(r"\\?\UNC\srv\share\arq.pdf", expandir_83=False),
                os.path.normpath(r"\\srv\share\arq.pdf"),
            )
            mock_longo.assert_not_called()

            if os.name == "nt":
                mod_caminhos.normalizar_caminho_exibicao(r"C:\PROGRA~1\Pasta\arq.txt")
                mock_longo.assert_called_once_with(r"C:\PROGRA~1\Pasta\arq.txt")

    def test_coletar_e_processar_chama_obter_caminho_longo_apenas_na_raiz_do_lote(self):
        """Confirma que coletar_e_processar expande a raiz uma única vez e não chama obter_caminho_longo por arquivo."""
        from unittest.mock import MagicMock
        from extrator import caminhos as mod_caminhos
        from extrator.ui import janela_principal as mod_jp
        from extrator.ui.janela_principal import JanelaHashes

        with tempfile.TemporaryDirectory() as tmp:
            sub = os.path.join(tmp, "Subpasta_Lote")
            os.makedirs(sub, exist_ok=True)
            for idx in range(6):
                with open(os.path.join(sub, f"evidencia_{idx}.txt"), "w", encoding="utf-8") as f:
                    f.write("dados")

            fake = MagicMock()
            fake.texto_referencia.toPlainText.return_value = ""

            with patch.object(
                mod_jp,
                "obter_caminho_longo",
                wraps=mod_caminhos.obter_caminho_longo,
            ) as mock_longo:
                JanelaHashes.coletar_e_processar(fake, [tmp], override_subdirs=True)

            # Apenas 1 chamada para a raiz selecionada (zero chamadas por arquivo dentro do os.walk)
            self.assertEqual(mock_longo.call_count, 1)
            encontrados = fake.processar_arquivos.call_args.args[0]
            self.assertEqual(len(encontrados), 6)
            for arq in encontrados:
                self.assertFalse(arq.startswith("\\\\?\\"))

    @unittest.skipUnless(os.name == "nt", "Teste real de MAX_PATH no Windows")
    def test_arquitetura_executavel_e_auditoria_fonte_em_caminhos_acima_de_260_caracteres(self):
        """Valida identificar_arquitetura_executavel e gerar_zip_auditoria_fontes em diretórios > 260 caracteres."""
        import struct
        import zipfile
        from extrator.auditoria_fonte import gerar_zip_auditoria_fontes
        from extrator.forense.sistema_windows import identificar_arquitetura_executavel

        with tempfile.TemporaryDirectory() as tmp:
            pasta_profunda = os.path.join(
                tmp,
                "Projeto_Profundo_" + ("J" * 80),
                "Nivel_Auditoria_" + ("K" * 80),
                "Subnivel_Final_" + ("L" * 80),
            )
            os.makedirs(obter_caminho_io_windows(pasta_profunda), exist_ok=True)

            # 1) Executável PE sintético em caminho > 260 chars
            arq_exe = os.path.join(pasta_profunda, "binario_teste.exe")
            self.assertGreater(len(arq_exe), 260)
            cabecalho_pe = bytearray(b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00")
            with open(obter_caminho_io_windows(arq_exe), "wb") as f:
                f.write(cabecalho_pe)
            self.assertEqual(identificar_arquitetura_executavel(arq_exe), "PE (32/64-bits Moderno)")

            # 2) Árvore de código-fonte e ZIP de auditoria em caminho > 260 chars
            src_dir = os.path.join(pasta_profunda, "src")
            pkg_dir = os.path.join(src_dir, "extrator")
            os.makedirs(obter_caminho_io_windows(pkg_dir), exist_ok=True)
            with open(obter_caminho_io_windows(os.path.join(src_dir, "extrator_hashes_metadados.py")), "wb") as f:
                f.write(b"# entry\n")
            with open(obter_caminho_io_windows(os.path.join(pkg_dir, "mod.py")), "wb") as f:
                f.write(b"X = 1\n")

            destino_zip = os.path.join(pasta_profunda, "saida", "auditoria.zip")
            self.assertGreater(len(destino_zip), 260)
            hash_raiz, hashes = gerar_zip_auditoria_fontes(Path(src_dir), Path(destino_zip), "7.3.1")
            self.assertEqual(len(hash_raiz), 64)
            self.assertEqual(sorted(hashes.keys()), ["extrator/mod.py", "extrator_hashes_metadados.py"])
            with zipfile.ZipFile(obter_caminho_io_windows(destino_zip), "r") as zf:
                self.assertIn("manifesto_fontes.sha256", zf.namelist())
                self.assertIn("extrator/mod.py", zf.namelist())


if __name__ == "__main__":
    unittest.main()
