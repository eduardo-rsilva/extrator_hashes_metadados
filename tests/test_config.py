# -*- coding: utf-8 -*-
"""Testes unitários de persistência criptografada de configurações e geração de crash logs."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import tests  # noqa: F401 - garante src/ em sys.path
from extrator import config as cfg_mod
from extrator.constantes import EMAIL_CONTATO, VERSAO_APP


class TestConfigCriptografada(unittest.TestCase):
    """Valida leitura e gravação criptografada (Fernet) de config.dat sem tocar arquivos reais do projeto."""

    def test_salvar_e_carregar_config_round_trip_criptografado(self):
        """Grava configuração em pasta temporária, confirma criptografia em disco e restaura o mesmo dicionário."""
        dados_originais = {
            "modo_escuro": True,
            "interface": "moderna",
            "perito": "Dr. João — Seção de Informática",
            "algoritmos": ["MD5", "SHA-256", "SHA-512"],
        }

        with tempfile.TemporaryDirectory() as tmp:
            caminho_cfg = Path(tmp) / "config.dat"
            with patch.object(cfg_mod, "CONFIG_FILE", caminho_cfg):
                cfg_mod.salvar_config(dados_originais)

                self.assertTrue(caminho_cfg.is_file())
                bruto = caminho_cfg.read_bytes()
                # Garante que o arquivo salvo está criptografado e não expõe JSON em texto plano
                self.assertNotIn(b"modo_escuro", bruto)
                self.assertNotIn(b"SHA-512", bruto)

                carregado = cfg_mod.carregar_config()
                self.assertEqual(carregado, dados_originais)

    def test_carregar_config_ausente_ou_corrompido_retorna_dict_vazio(self):
        """Confirma retorno seguro de dicionário vazio quando config.dat não existe ou está corrompido."""
        with tempfile.TemporaryDirectory() as tmp:
            caminho_cfg = Path(tmp) / "config.dat"
            with patch.object(cfg_mod, "CONFIG_FILE", caminho_cfg):
                # 1) Arquivo inexistente
                self.assertEqual(cfg_mod.carregar_config(), {})

                # 2) Arquivo corrompido / token Fernet inválido
                caminho_cfg.write_bytes(b"DADOS_CORROMPIDOS_NAO_FERNET")
                self.assertEqual(cfg_mod.carregar_config(), {})


class TestCrashLog(unittest.TestCase):
    """Valida formatação e escrita resiliente do arquivo crash_log_*.txt em caso de erro crítico."""

    def test_gravar_crash_log_gera_arquivo_com_versao_email_e_traceback(self):
        """Simula exceção real e verifica criação do crash_log_*.txt contendo versão, e-mail e traceback completo."""
        with tempfile.TemporaryDirectory() as tmp:
            base_tmp = Path(tmp)
            try:
                raise ValueError("falha simulada de auditoria")
            except ValueError:
                exc_type, exc_value, exc_tb = sys.exc_info()

            with patch.object(cfg_mod, "BASE_DIR", base_tmp):
                caminho_log = cfg_mod.gravar_crash_log(exc_type, exc_value, exc_tb)

            self.assertTrue(caminho_log.is_file())
            self.assertTrue(caminho_log.name.startswith("crash_log_"))
            self.assertTrue(caminho_log.name.endswith(".txt"))

            conteudo = caminho_log.read_text(encoding="utf-8")
            self.assertIn(VERSAO_APP, conteudo)
            self.assertIn(EMAIL_CONTATO, conteudo)
            self.assertIn("ValueError: falha simulada de auditoria", conteudo)
            self.assertIn("test_gravar_crash_log_gera_arquivo_com_versao_email_e_traceback", conteudo)

    def test_gravar_crash_log_nao_propaga_erro_quando_sem_permissao(self):
        """Simula PermissionError ao gravar o log e garante que gravar_crash_log não relança exceção."""
        with tempfile.TemporaryDirectory() as tmp:
            base_tmp = Path(tmp)
            try:
                raise RuntimeError("erro original")
            except RuntimeError:
                exc_type, exc_value, exc_tb = sys.exc_info()

            with (
                patch.object(cfg_mod, "BASE_DIR", base_tmp),
                patch("builtins.open", side_effect=PermissionError("diretório somente leitura")),
            ):
                caminho_log = cfg_mod.gravar_crash_log(exc_type, exc_value, exc_tb)

            self.assertEqual(caminho_log.parent, base_tmp)
            self.assertFalse(caminho_log.exists())


if __name__ == "__main__":
    unittest.main()
