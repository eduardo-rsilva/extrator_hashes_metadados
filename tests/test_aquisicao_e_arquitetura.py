# -*- coding: utf-8 -*-
"""Testes de utilitários de aquisição RAW e invariantes de arquitetura/DAG."""

import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from tests import REPO_ROOT, SRC_DIR
from extrator.aquisicao.raw_engine import _build_runas_command_args, raw_hash_device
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
    """Valida utilitários de aquisição RAW, versões, entrypoint e segurança de handles."""

    def test_build_runas_command_args(self):
        """Garante escape MSVC/CRT de espaços, barras invertidas, aspas, Path e strings vazias no ShellExecuteW (UAC)."""
        args = _build_runas_command_args([
            "--raw-hash",
            Path("C:\\Pasta Com Espaço\\arquivo.dd"),
            "C:\\Pasta Com Espaço\\",
            'texto \\"entre aspas\\"',
            "",
        ])
        self.assertEqual(
            args,
            '--raw-hash "C:\\Pasta Com Espaço\\arquivo.dd" '
            '"C:\\Pasta Com Espaço\\\\" '
            '"texto \\\\\\"entre aspas\\\\\\"" ""',
        )

    def test_traduzir_erro_windows(self):
        """Verifica se códigos de erro Win32 (acesso negado, CRC e desconhecido) geram mensagens forenses claras."""
        msg_acesso = traduzir_erro_windows(5, "CreateFileW")
        self.assertIn("Código OS: 5", msg_acesso)
        self.assertIn("Acesso Negado", msg_acesso)

        msg_crc = traduzir_erro_windows(23, "ReadFile")
        self.assertIn("CRC", msg_crc)

        msg_desc = traduzir_erro_windows(999999, "Teste")
        self.assertIn("Erro desconhecido", msg_desc)

    def test_normalize_drive_root(self):
        """Confirma normalização de letras de unidade para o formato 'X:\\' e rejeição de entradas inválidas."""
        self.assertEqual(normalize_drive_root("e:"), "E:\\")
        self.assertEqual(normalize_drive_root(" d:/ "), "D:\\")
        self.assertEqual(normalize_drive_root("C:\\"), "C:\\")
        with self.assertRaises(ValueError):
            normalize_drive_root("invalido")

    def test_obter_entrypoint_script(self):
        """Assegura que o entrypoint em modo desenvolvimento aponta para src/extrator_hashes_metadados.py."""
        entrypoint = Path(obter_entrypoint_script())
        self.assertEqual(entrypoint.resolve(), (SRC_DIR / "extrator_hashes_metadados.py").resolve())
        self.assertTrue(entrypoint.is_file())

    def test_get_base_dir_ignora_nuitka_onefile_parent_pid_e_resolve_dev_e_compilado(self):
        """Confirma que get_base_dir ignora NUITKA_ONEFILE_PARENT (PID) e resolve corretamente em dev e compilado."""
        import os
        from extrator import caminhos as mod_caminhos

        with patch.dict(os.environ, {"NUITKA_ONEFILE_PARENT": "14520"}, clear=False):
            self.assertEqual(mod_caminhos.get_base_dir().resolve(), SRC_DIR.resolve())

            exe_falso = str(REPO_ROOT / "dist_fake" / "extrator_hashes_metadados.exe")
            with (
                patch.object(mod_caminhos, "is_running_compiled", return_value=True),
                patch.object(mod_caminhos, "obter_caminho_exe", return_value=exe_falso),
            ):
                self.assertEqual(mod_caminhos.get_base_dir(), Path(exe_falso).resolve().parent)

    def test_comparacao_versoes_sem_rede(self):
        """Valida extração semântica (major, minor, patch) e comparação entre versão remota e local sem acesso à rede."""
        self.assertEqual(extrair_tupla_versao("v7.3.1"), (7, 3, 1))
        self.assertIsNone(extrair_tupla_versao("sem-versao"))
        self.assertTrue(ha_versao_mais_recente("v7.4.0", "7.3.1"))
        self.assertFalse(ha_versao_mais_recente("v7.3.1", "7.3.1"))
        self.assertIsNone(ha_versao_mais_recente("invalida", "7.3.1"))

    def test_raw_hash_device_fecha_handle_quando_falha_abrir_imagem(self):
        """Garante fechamento do handle Win32 (CloseHandle) quando falha abrir o arquivo de imagem .dd no destino."""
        fake_handle = 123456
        with (
            patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=fake_handle),
            patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close,
            patch("extrator.aquisicao.raw_engine.os.makedirs"),
            patch("builtins.open", side_effect=PermissionError("acesso negado ao destino")),
        ):
            with self.assertRaises(PermissionError):
                raw_hash_device(
                    device_path=r"\\.\PhysicalDrive9",
                    algos=["SHA-256"],
                    chunk_size=4096,
                    progress_json_path=None,
                    cancel_flag_path=None,
                    image_out_path=r"Z:\sem_permissao\imagem.dd",
                )

        mock_close.assert_called_once_with(fake_handle)

    def test_raw_hash_device_fecha_handle_quando_falha_makedirs_imagem(self):
        """Garante fechamento do handle Win32 (CloseHandle) quando falha criar a pasta de destino da imagem .dd."""
        fake_handle = 654321
        with (
            patch("extrator.aquisicao.raw_engine.open_device_readonly", return_value=fake_handle),
            patch("extrator.aquisicao.raw_engine.CloseHandle") as mock_close,
            patch("extrator.aquisicao.raw_engine.os.makedirs", side_effect=OSError("unidade indisponível")),
        ):
            with self.assertRaises(OSError):
                raw_hash_device(
                    device_path=r"\\.\PhysicalDrive9",
                    algos=["SHA-256"],
                    chunk_size=4096,
                    progress_json_path=None,
                    cancel_flag_path=None,
                    image_out_path=r"Z:\inexistente\imagem.dd",
                )

        mock_close.assert_called_once_with(fake_handle)

    def test_obter_tamanho_dispositivo_seguro_fecha_handle_quando_device_get_length_falha(self):
        """Garante CloseHandle mesmo se device_get_length_bytes lançar exceção, e retorno 0 em erro de abertura."""
        from extrator.aquisicao.win32_raw import obter_tamanho_dispositivo_seguro

        # 1) Falha em device_get_length_bytes: handle DEVE ser fechado e retorno deve ser 0
        with (
            patch("extrator.aquisicao.win32_raw.open_device_readonly", return_value=789),
            patch("extrator.aquisicao.win32_raw.device_get_length_bytes", side_effect=RuntimeError("dispositivo não pronto")),
            patch("extrator.aquisicao.win32_raw.CloseHandle") as mock_close,
        ):
            self.assertEqual(obter_tamanho_dispositivo_seguro(r"\\.\PhysicalDrive9"), 0)
            mock_close.assert_called_once_with(789)

        # 2) Sucesso: retorna tamanho e fecha handle
        with (
            patch("extrator.aquisicao.win32_raw.open_device_readonly", return_value=790),
            patch("extrator.aquisicao.win32_raw.device_get_length_bytes", return_value=4096),
            patch("extrator.aquisicao.win32_raw.CloseHandle") as mock_close,
        ):
            self.assertEqual(obter_tamanho_dispositivo_seguro(r"\\.\PhysicalDrive9"), 4096)
            mock_close.assert_called_once_with(790)

        # 3) Falha ao abrir dispositivo: não chama CloseHandle e retorna 0
        with (
            patch("extrator.aquisicao.win32_raw.open_device_readonly", side_effect=RuntimeError("acesso negado")),
            patch("extrator.aquisicao.win32_raw.CloseHandle") as mock_close,
        ):
            self.assertEqual(obter_tamanho_dispositivo_seguro(r"\\.\PhysicalDrive9"), 0)
            mock_close.assert_not_called()

    def test_try_acquire_raw_device_lock_fecha_arquivo_quando_locking_falha(self):
        """Simula contenção em msvcrt.locking (OSError) e garante fechamento imediato do arquivo .lock aberto."""
        from unittest.mock import MagicMock
        from extrator.aquisicao.win32_raw import try_acquire_raw_device_lock

        fake_file = MagicMock()
        fake_file.fileno.return_value = 99

        with (
            patch("extrator.aquisicao.win32_raw._raw_lock_key_from_device", return_value=["PD_9"]),
            patch("builtins.open", return_value=fake_file),
            patch("extrator.aquisicao.win32_raw.msvcrt.locking", side_effect=OSError("lock ocupado")),
        ):
            acquired, lock_path = try_acquire_raw_device_lock(r"\\.\PhysicalDrive9")

        self.assertIsNone(acquired)
        self.assertIn("PD_9", lock_path)
        fake_file.close.assert_called_once()

    def test_volume_to_physical_drives_usa_acesso_query_zero_e_resolve_c_sem_elevacao(self):
        """Garante abertura com dwDesiredAccess=0 em volume_to_physical_drives e resolução real de \\\\.\\C: sem UAC."""
        import os
        from extrator.aquisicao.win32_raw import (
            _raw_lock_key_from_device,
            open_device_query,
            volume_to_physical_drives,
        )

        with patch("extrator.aquisicao.win32_raw.CreateFileW", return_value=123) as mock_cf:
            h = open_device_query(r"\\.\C:")
        self.assertEqual(h, 123)
        self.assertEqual(mock_cf.call_args.args[1], 0)

        if os.name == "nt":
            so_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/")
            vol_so = rf"\\.\{so_drive}"
            discos = volume_to_physical_drives(vol_so)
            self.assertTrue(len(discos) >= 1 and all(isinstance(d, int) and d >= 0 for d in discos))
            chaves_lock = _raw_lock_key_from_device(vol_so)
            self.assertTrue(all(k.startswith("PD_") for k in chaves_lock))


class TestArquiteturaEDag(unittest.TestCase):
    """Valida regras de arquitetura em camadas (DAG) e ausência de acoplamento indevido com a GUI."""

    def test_modulos_camada_0_e_1_nao_carregam_pyside6(self):
        """Importa os módulos de Camada 0/1 em processo isolado e garante ausência de PySide6 e de import reverso."""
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
        """Confirma que build.py consegue importar VERSAO_APP da raiz do repositório sem carregar PySide6."""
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

    def test_temas_sem_pyside6_e_worker_sem_qtwidgets_ou_janela_principal(self):
        """Valida em processos isolados que temas.py não carrega PySide6 e worker.py não carrega QtWidgets/JanelaHashes."""
        codigo_temas = (
            "import importlib, sys; "
            f"sys.path.insert(0, {str(SRC_DIR)!r}); "
            "importlib.import_module('extrator.ui.temas'); "
            "assert 'PySide6' not in sys.modules, 'PySide6 carregado em temas.py!'; "
            "assert 'extrator_hashes_metadados' not in sys.modules, 'Import reverso detectado em temas.py!'; "
            "print('OK')"
        )
        res_temas = subprocess.run(
            [sys.executable, "-c", codigo_temas],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            res_temas.returncode,
            0,
            f"Falha no isolamento de temas.py:\nSTDOUT: {res_temas.stdout}\nSTDERR: {res_temas.stderr}",
        )
        self.assertEqual(res_temas.stdout.strip(), "OK")

        codigo_worker = (
            "import importlib, sys; "
            f"sys.path.insert(0, {str(SRC_DIR)!r}); "
            "importlib.import_module('extrator.ui.worker'); "
            "assert 'PySide6.QtWidgets' not in sys.modules, 'QtWidgets carregado em worker.py!'; "
            "assert 'PySide6.QtGui' not in sys.modules, 'QtGui carregado em worker.py!'; "
            "assert 'extrator.ui.janela_principal' not in sys.modules, 'janela_principal importada em worker.py!'; "
            "assert 'extrator_hashes_metadados' not in sys.modules, 'Import reverso detectado em worker.py!'; "
            "print('OK')"
        )
        res_worker = subprocess.run(
            [sys.executable, "-c", codigo_worker],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            res_worker.returncode,
            0,
            f"Falha no isolamento de worker.py:\nSTDOUT: {res_worker.stdout}\nSTDERR: {res_worker.stderr}",
        )
        self.assertEqual(res_worker.stdout.strip(), "OK")


class TestWriteBlockerRegistro(unittest.TestCase):
    """Valida leitura e alteração do WriteProtect USB no Registro do Windows via mocks isolados."""

    def test_verificar_status_wb_ativo_inativo_e_chave_ausente(self):
        """Confirma retorno True para WriteProtect=1, False para WriteProtect=0 e False quando a chave não existe."""
        from extrator.aquisicao.write_blocker import verificar_status_wb

        fake_handle = object()
        with (
            patch("extrator.aquisicao.write_blocker.winreg.OpenKey", return_value=fake_handle),
            patch("extrator.aquisicao.write_blocker.winreg.QueryValueEx", return_value=(1, 4)),
            patch("extrator.aquisicao.write_blocker.winreg.CloseKey") as mock_close,
        ):
            self.assertTrue(verificar_status_wb())
            mock_close.assert_called_once_with(fake_handle)

        with (
            patch("extrator.aquisicao.write_blocker.winreg.OpenKey", return_value=fake_handle),
            patch("extrator.aquisicao.write_blocker.winreg.QueryValueEx", return_value=(0, 4)),
            patch("extrator.aquisicao.write_blocker.winreg.CloseKey"),
        ):
            self.assertFalse(verificar_status_wb())

        with patch(
            "extrator.aquisicao.write_blocker.winreg.OpenKey",
            side_effect=FileNotFoundError("chave inexistente"),
        ):
            self.assertFalse(verificar_status_wb())

        # Chave existe mas valor WriteProtect ausente: garante CloseKey no finally
        with (
            patch("extrator.aquisicao.write_blocker.winreg.OpenKey", return_value=fake_handle),
            patch(
                "extrator.aquisicao.write_blocker.winreg.QueryValueEx",
                side_effect=FileNotFoundError("valor ausente"),
            ),
            patch("extrator.aquisicao.write_blocker.winreg.CloseKey") as mock_close_exc,
        ):
            self.assertFalse(verificar_status_wb())
            mock_close_exc.assert_called_once_with(fake_handle)

    def test_definir_write_blocker_registro_monta_comando_elevado(self):
        """Valida que definir_write_blocker_registro invoca reg.exe elevado (RunAs) com o DWORD esperado (0 ou 1)."""
        from extrator.aquisicao.write_blocker import definir_write_blocker_registro

        for valor in (1, 0):
            with self.subTest(valor=valor):
                with patch("extrator.aquisicao.write_blocker.subprocess.run") as mock_run:
                    definir_write_blocker_registro(valor)

                mock_run.assert_called_once()
                cmd = mock_run.call_args.args[0]
                self.assertEqual(cmd[0], "powershell")
                comando_ps = cmd[-1]
                self.assertIn("reg.exe", comando_ps)
                self.assertIn("StorageDevicePolicies", comando_ps)
                self.assertIn(f"/v WriteProtect /t REG_DWORD /d {valor} /f", comando_ps)
                self.assertIn("-Verb RunAs", comando_ps)

    @unittest.skipUnless(os.name == "nt", "Leitura real do Registro só existe no Windows")
    def test_verificar_status_wb_real_no_registro_windows_retorna_booleano(self):
        """Consulta o Registro real do Windows em modo somente leitura via verificar_status_wb() sem mocks."""
        from extrator.aquisicao.write_blocker import verificar_status_wb

        status = verificar_status_wb()
        self.assertIsInstance(status, bool)


if __name__ == "__main__":
    unittest.main()
