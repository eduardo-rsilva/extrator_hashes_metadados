# -*- coding: utf-8 -*-
"""Testes unitários de atualização side-by-side e limpeza de artefatos em caso de falha."""

import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.atualizacoes import (
    executar_atualizacao_automatica,
    formatar_nome_pasta_atualizacao,
)


class _FakeHttpResponse:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _gerar_zip_em_memoria(arquivos: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for nome, conteudo in arquivos.items():
            zf.writestr(nome, conteudo)
    return buf.getvalue()


class TestAtualizacoesSideBySide(unittest.TestCase):
    """Valida a atualização automática side-by-side e a limpeza de artefatos em cenários de falha."""

    def test_formatar_nome_pasta_atualizacao(self):
        """Verifica a limpeza de prefixos 'v'/'v.' e a montagem do nome padrão da pasta da nova versão."""
        self.assertEqual(
            formatar_nome_pasta_atualizacao("v7.4.0"),
            ("7.4.0", "Extrator_ERS-IC-SP-NIC_v7.4.0"),
        )
        self.assertEqual(
            formatar_nome_pasta_atualizacao("v.7.4.1"),
            ("7.4.1", "Extrator_ERS-IC-SP-NIC_v7.4.1"),
        )

    def test_sucesso_extrai_side_by_side_migra_config_e_apaga_zip_temp(self):
        """Simula atualização bem-sucedida: extrai na pasta irmã, migra config.dat e apaga o ZIP temporário."""
        zip_bytes = _gerar_zip_em_memoria({"extrator.exe": b"BINARIO_NOVO"})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pasta_atual = root / "Extrator_ERS-IC-SP-NIC_v7.3.1"
            pasta_atual.mkdir()
            (pasta_atual / "config.dat").write_bytes(b"CONFIG_TESTE")
            pasta_temp = root / "temp"
            pasta_temp.mkdir()

            with (
                patch("extrator.atualizacoes.is_running_compiled", return_value=False),
                patch("extrator.atualizacoes.BASE_DIR", pasta_atual),
                patch("extrator.atualizacoes.tempfile.gettempdir", return_value=str(pasta_temp)),
                patch("extrator.atualizacoes.obter_caminho_io_windows", side_effect=lambda p: p),
                patch("extrator.atualizacoes.urllib.request.urlopen", return_value=_FakeHttpResponse(zip_bytes)),
            ):
                res = executar_atualizacao_automatica("https://exemplo/release.zip", "v7.4.0")

            self.assertEqual(res["status"], "sucesso")
            nova_pasta = root / "Extrator_ERS-IC-SP-NIC_v7.4.0"
            self.assertTrue((nova_pasta / "extrator.exe").is_file())
            self.assertEqual((nova_pasta / "config.dat").read_bytes(), b"CONFIG_TESTE")
            self.assertFalse((pasta_temp / "extrator_update_7.4.0.zip").exists())

    def test_erro_extracao_limpa_zip_temp_e_pasta_parcialmente_extraida(self):
        """Simula falha durante extractall e garante remoção do ZIP em Temp e da pasta parcialmente extraída."""
        zip_bytes = _gerar_zip_em_memoria({"ok.txt": b"parte1", "quebrado.dll": b"parte2"})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pasta_atual = root / "Extrator_ERS-IC-SP-NIC_v7.3.1"
            pasta_atual.mkdir()
            pasta_temp = root / "temp"
            pasta_temp.mkdir()
            nova_pasta = root / "Extrator_ERS-IC-SP-NIC_v7.4.0"

            def fake_extractall(_self, destino):
                Path(destino).mkdir(parents=True, exist_ok=True)
                (Path(destino) / "parcial.dll").write_bytes(b"incompleto")
                raise OSError("disco cheio durante extração")

            with (
                patch("extrator.atualizacoes.is_running_compiled", return_value=False),
                patch("extrator.atualizacoes.BASE_DIR", pasta_atual),
                patch("extrator.atualizacoes.tempfile.gettempdir", return_value=str(pasta_temp)),
                patch("extrator.atualizacoes.obter_caminho_io_windows", side_effect=lambda p: p),
                patch("extrator.atualizacoes.urllib.request.urlopen", return_value=_FakeHttpResponse(zip_bytes)),
                patch.object(zipfile.ZipFile, "extractall", new=fake_extractall),
            ):
                res = executar_atualizacao_automatica("https://exemplo/release.zip", "v7.4.0")

            self.assertEqual(res["status"], "erro_extracao")
            self.assertFalse((pasta_temp / "extrator_update_7.4.0.zip").exists(), "ZIP órfão permaneceu em Temp")
            self.assertFalse(nova_pasta.exists(), "Pasta parcialmente extraída permaneceu no disco")

    def test_erro_preparar_dir_limpa_zip_temp_e_preserva_pasta_bloqueada(self):
        """Simula pasta destino bloqueada (rmtree falha): apaga o ZIP em Temp e preserva a pasta existente intacta."""
        zip_bytes = _gerar_zip_em_memoria({"extrator.exe": b"BINARIO"})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pasta_atual = root / "Extrator_ERS-IC-SP-NIC_v7.3.1"
            pasta_atual.mkdir()
            pasta_temp = root / "temp"
            pasta_temp.mkdir()

            pasta_existente = root / "Extrator_ERS-IC-SP-NIC_v7.4.0"
            pasta_existente.mkdir()
            marcador = pasta_existente / "arquivo_existente.txt"
            marcador.write_text("preservar", encoding="utf-8")

            with (
                patch("extrator.atualizacoes.is_running_compiled", return_value=False),
                patch("extrator.atualizacoes.BASE_DIR", pasta_atual),
                patch("extrator.atualizacoes.tempfile.gettempdir", return_value=str(pasta_temp)),
                patch("extrator.atualizacoes.obter_caminho_io_windows", side_effect=lambda p: p),
                patch("extrator.atualizacoes.urllib.request.urlopen", return_value=_FakeHttpResponse(zip_bytes)),
                patch("extrator.atualizacoes.shutil.rmtree", side_effect=PermissionError("pasta aberta no Explorer")),
            ):
                res = executar_atualizacao_automatica("https://exemplo/release.zip", "v7.4.0")

            self.assertEqual(res["status"], "erro_preparar_dir")
            self.assertFalse((pasta_temp / "extrator_update_7.4.0.zip").exists(), "ZIP órfão permaneceu em Temp")
            self.assertTrue(marcador.is_file(), "Pasta anterior bloqueada não deveria ser removida")


if __name__ == "__main__":
    unittest.main()
