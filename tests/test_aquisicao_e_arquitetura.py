# -*- coding: utf-8 -*-
"""Testes de utilitários de aquisição RAW e invariantes de arquitetura/DAG."""

from pathlib import Path
import subprocess
import sys
import unittest

from tests import REPO_ROOT, SRC_DIR
from extrator.aquisicao.raw_engine import _build_runas_command_args
from extrator.aquisicao.win32_raw import normalize_drive_root, traduzir_erro_windows
from extrator.atualizacoes import extrair_tupla_versao, ha_versao_mais_recente
from extrator.caminhos import obter_entrypoint_script


MODULOS_CAMADA_0_E_1 = [
    "extrator.constantes",
    "extrator.caminhos",
    "extrator.config",
    "extrator.auditoria_fonte",
    "extrator.validacao.custodia",
    "extrator.validacao.nfe",
    "extrator.forense.bibliotecas",
    "extrator.forense.hashing",
    "extrator.forense.sistema_windows",
    "extrator.forense.metadados",
    "extrator.aquisicao.win32_raw",
    "extrator.aquisicao.raw_engine",
    "extrator.aquisicao.ewf_engine",
    "extrator.aquisicao.write_blocker",
    "extrator.exportacao.csv_nfe",
    "extrator.exportacao.kml",
    "extrator.atualizacoes",
]


class TestAquisicaoUtilitarios(unittest.TestCase):
    def test_build_runas_command_args(self):
        args = _build_runas_command_args([
            "--raw-hash",
            "C:\\Pasta Com Espaço\\arquivo.dd",
            "C:\\Pasta Com Espaço\\",
            'texto "entre aspas"',
            "",
        ])
        self.assertEqual(
            args,
            '--raw-hash "C:\\Pasta Com Espaço\\arquivo.dd" '
            '"C:\\Pasta Com Espaço\\\\" '
            '"texto \\"entre aspas\\"" ""',
        )

    def test_traduzir_erro_windows(self):
        msg_acesso = traduzir_erro_windows(5, "CreateFileW")
        self.assertIn("Código OS: 5", msg_acesso)
        self.assertIn("Acesso Negado", msg_acesso)

        msg_crc = traduzir_erro_windows(23, "ReadFile")
        self.assertIn("CRC", msg_crc)

        msg_desc = traduzir_erro_windows(999999, "Teste")
        self.assertIn("Erro desconhecido", msg_desc)

    def test_normalize_drive_root(self):
        self.assertEqual(normalize_drive_root("e:"), "E:\\")
        self.assertEqual(normalize_drive_root(" d:/ "), "D:\\")
        self.assertEqual(normalize_drive_root("C:\\"), "C:\\")
        with self.assertRaises(ValueError):
            normalize_drive_root("invalido")

    def test_obter_entrypoint_script(self):
        entrypoint = Path(obter_entrypoint_script())
        self.assertEqual(entrypoint.resolve(), (SRC_DIR / "extrator_hashes_metadados.py").resolve())
        self.assertTrue(entrypoint.is_file())

    def test_comparacao_versoes_sem_rede(self):
        self.assertEqual(extrair_tupla_versao("v7.3.1"), (7, 3, 1))
        self.assertIsNone(extrair_tupla_versao("sem-versao"))
        self.assertTrue(ha_versao_mais_recente("v7.4.0", "7.3.1"))
        self.assertFalse(ha_versao_mais_recente("v7.3.1", "7.3.1"))
        self.assertIsNone(ha_versao_mais_recente("invalida", "7.3.1"))


class TestArquiteturaEDag(unittest.TestCase):
    def test_modulos_camada_0_e_1_nao_carregam_pyside6(self):
        codigo = (
            "import importlib, sys; "
            f"sys.path.insert(0, {str(SRC_DIR)!r}); "
            f"modulos = {MODULOS_CAMADA_0_E_1!r}; "
            "[importlib.import_module(m) for m in modulos]; "
            "assert 'PySide6' not in sys.modules, 'PySide6 carregado em Camada 0/1!'; "
            "assert 'extrator_hashes_metadados' not in sys.modules, 'Import reverso detectado!'; "
            "print('OK')"
        )
        res = subprocess.run(
            [sys.executable, "-c", codigo],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Falha no teste de isolamento:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}",
        )
        self.assertEqual(res.stdout.strip(), "OK")

    def test_import_versao_app_da_raiz_sem_pyside6(self):
        codigo = (
            "import sys; "
            "from src.extrator_hashes_metadados import VERSAO_APP; "
            "assert isinstance(VERSAO_APP, str) and len(VERSAO_APP) > 0; "
            "assert 'PySide6' not in sys.modules, 'PySide6 carregado no import de VERSAO_APP!'; "
            "print(VERSAO_APP)"
        )
        res = subprocess.run(
            [sys.executable, "-c", codigo],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Falha ao importar VERSAO_APP da raiz:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}",
        )
        self.assertTrue(bool(res.stdout.strip()))


if __name__ == "__main__":
    unittest.main()
