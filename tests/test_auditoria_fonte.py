# -*- coding: utf-8 -*-
"""Testes de determinismo e integridade do manifesto e ZIP de auditoria de código-fonte."""

import hashlib
from pathlib import Path
import tempfile
import unittest
import zipfile

from tests import SRC_DIR
from extrator.auditoria_fonte import (
    calcular_manifesto_fontes,
    coletar_arquivos_fonte,
    gerar_zip_auditoria_fontes,
)
from extrator.constantes import VERSAO_APP


class TestAuditoriaFonte(unittest.TestCase):
    """Valida determinismo do manifesto SHA-256 e integridade ponta a ponta do ZIP de auditoria."""

    def test_determinismo_manifesto_e_exclusoes(self):
        """Garante manifesto SHA-256 determinístico, ordenado, em LF sem BOM e excluindo hash_fonte.py, tests e cache."""
        r1 = calcular_manifesto_fontes(SRC_DIR)
        r2 = calcular_manifesto_fontes(SRC_DIR)

        self.assertEqual(r1[0], r2[0])  # hash_raiz
        self.assertEqual(r1[1], r2[1])  # hashes_arquivos_fonte
        self.assertEqual(r1[2], r2[2])  # manifesto_texto

        hashes = r1[1]
        manifesto_texto = r1[2]
        chaves = list(hashes.keys())

        self.assertGreater(len(chaves), 0)
        self.assertEqual(chaves, sorted(chaves))
        self.assertIn("extrator_hashes_metadados.py", hashes)
        self.assertIn("extrator/auditoria_fonte.py", hashes)
        self.assertNotIn("hash_fonte.py", hashes)
        self.assertTrue(all(not c.startswith("tests/") for c in chaves))
        self.assertTrue(all("__pycache__" not in c for c in chaves))
        self.assertNotIn("\r", manifesto_texto)
        self.assertFalse(manifesto_texto.startswith("\ufeff"))

        # Confere consistência com coletar_arquivos_fonte
        coletados = [rel for rel, _ in coletar_arquivos_fonte(SRC_DIR)]
        self.assertEqual(coletados, chaves)

    def test_zip_auditoria_ponta_a_ponta(self):
        """Gera e extrai o ZIP de auditoria conferindo o hash raiz do manifesto, cada .py extraído e o LEIA-ME."""
        hash_raiz_esp, hashes_esp, _, _ = calcular_manifesto_fontes(SRC_DIR)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tmp_zip = tmp_path / "codigo_fonte_auditoria_teste.zip"
            hash_raiz_zip, hashes_zip = gerar_zip_auditoria_fontes(
                SRC_DIR, tmp_zip, VERSAO_APP
            )

            self.assertEqual(hash_raiz_zip, hash_raiz_esp)
            self.assertEqual(hashes_zip, hashes_esp)

            extracao = tmp_path / "extraido"
            with zipfile.ZipFile(tmp_zip, "r") as zf:
                nomes_zip = set(zf.namelist())
                self.assertIn("manifesto_fontes.sha256", nomes_zip)
                self.assertIn("LEIA-ME_AUDITORIA.txt", nomes_zip)
                self.assertNotIn("hash_fonte.py", nomes_zip)
                self.assertTrue(all(not n.startswith("tests/") for n in nomes_zip))
                zf.extractall(extracao)

            # Passo 1: SHA-256 de manifesto_fontes.sha256 extraído == hash_raiz
            manifesto_bytes = (extracao / "manifesto_fontes.sha256").read_bytes()
            self.assertFalse(manifesto_bytes.startswith(b"\xef\xbb\xbf"))
            hash_manifesto_extraido = hashlib.sha256(manifesto_bytes).hexdigest().upper()
            self.assertEqual(hash_manifesto_extraido, hash_raiz_esp)

            # Passo 2: 100% dos .py extraídos batem com cada linha do manifesto
            linhas = manifesto_bytes.decode("utf-8").splitlines()
            self.assertEqual(len(linhas), len(hashes_esp))
            for linha in linhas:
                hash_linha, rel_path = linha.split(" *", 1)
                arq_extraido = extracao / rel_path
                self.assertTrue(arq_extraido.is_file(), f"Arquivo ausente: {rel_path}")
                hash_real = hashlib.sha256(arq_extraido.read_bytes()).hexdigest().upper()
                self.assertEqual(hash_real, hash_linha, f"Divergência em {rel_path}")

            # LEIA-ME_AUDITORIA.txt presente, UTF-8 sem BOM e referenciando versão e hash raiz
            leia_me_bytes = (extracao / "LEIA-ME_AUDITORIA.txt").read_bytes()
            self.assertFalse(leia_me_bytes.startswith(b"\xef\xbb\xbf"))
            leia_me_txt = leia_me_bytes.decode("utf-8")
            self.assertIn(hash_raiz_esp, leia_me_txt)
            self.assertIn(VERSAO_APP, leia_me_txt)

    def test_build_py_inclui_pacote_magic_e_manifesto_relativo_ao_dist_dir(self):
        """Valida em build.py a inclusão explícita de --include-package=magic e caminhos relativos a dist_dir."""
        build_py = (SRC_DIR.parent / "build.py").read_text(encoding="utf-8")
        self.assertIn('"--include-package=magic"', build_py)
        self.assertIn("os.path.relpath(filepath, dist_dir)", build_py)
        self.assertNotIn('os.path.relpath(filepath, "src")', build_py)


if __name__ == "__main__":
    unittest.main()
