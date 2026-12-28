# -*- coding: utf-8 -*-
"""Testes de hashing, detecção de arquivo vazio, formatação de bytes e listagem de discos."""

import hashlib
import json
import subprocess
from types import MappingProxyType
import unittest
from unittest.mock import patch
import zlib

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.forense.hashing import (
    HASHES_ARQUIVO_VAZIO,
    detectar_arquivo_vazio,
    finalize_hashes,
    init_hash_objects,
    parse_algos_csv,
)
from extrator.forense.sistema_windows import (
    formatar_bytes_dinamico,
    listar_discos_fisicos_windows,
)

TODOS_ALGOS = ["CRC32", "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"]


def _calcular_digests_referencia(dados: bytes) -> dict[str, str]:
    return {
        "CRC32": f"{zlib.crc32(dados) & 0xFFFFFFFF:08X}",
        "MD5": hashlib.md5(dados).hexdigest().upper(),
        "SHA-1": hashlib.sha1(dados).hexdigest().upper(),
        "SHA-256": hashlib.sha256(dados).hexdigest().upper(),
        "SHA-384": hashlib.sha384(dados).hexdigest().upper(),
        "SHA-512": hashlib.sha512(dados).hexdigest().upper(),
    }


class TestHashing(unittest.TestCase):
    def test_parse_algos_csv(self):
        self.assertEqual(parse_algos_csv(" md5, sha-256 , ,crc32 "), ["MD5", "SHA-256", "CRC32"])
        self.assertEqual(parse_algos_csv(""), [])

    def test_init_e_finalize_hashes_vazio_e_abc(self):
        for payload in (b"", b"abc"):
            with self.subTest(payload=payload):
                objs = init_hash_objects(TODOS_ALGOS)
                if payload:
                    for algo, obj in objs.items():
                        if algo == "CRC32":
                            objs["CRC32"] = zlib.crc32(payload, obj)
                        else:
                            obj.update(payload)
                self.assertEqual(finalize_hashes(objs), _calcular_digests_referencia(payload))

    def test_hashes_arquivo_vazio_e_detectar_arquivo_vazio(self):
        self.assertIsInstance(HASHES_ARQUIVO_VAZIO, MappingProxyType)
        self.assertEqual(dict(HASHES_ARQUIVO_VAZIO), _calcular_digests_referencia(b""))

        # Cada um dos 6 algoritmos isoladamente em arquivo de 0 bytes
        for alg, digest in HASHES_ARQUIVO_VAZIO.items():
            with self.subTest(algoritmo=alg):
                self.assertTrue(detectar_arquivo_vazio(0, {alg: digest}))

        # Proteção contra falso positivo de colisão em arquivo não vazio
        self.assertFalse(detectar_arquivo_vazio(1024, {"CRC32": "00000000"}))
        self.assertFalse(detectar_arquivo_vazio(1, {"SHA-256": HASHES_ARQUIVO_VAZIO["SHA-256"]}))

        # Nenhum hash calculado em arquivo de 0 bytes
        self.assertFalse(detectar_arquivo_vazio(0, {}))


class TestSistemaWindows(unittest.TestCase):
    def test_formatar_bytes_dinamico(self):
        self.assertEqual(formatar_bytes_dinamico(0), "0 B")
        self.assertEqual(formatar_bytes_dinamico(512), "512,00 B")
        self.assertEqual(formatar_bytes_dinamico(1024), "1,00 KB")
        self.assertEqual(formatar_bytes_dinamico(1024 * 1024), "1,00 MB")
        self.assertEqual(formatar_bytes_dinamico(2 * 1024**3), "2,00 GB")

    def test_listar_discos_powershell_unico_dict_json(self):
        payload = {
            "DeviceID": r"\\.\PHYSICALDRIVE0",
            "Model": "NVMe Samsung SSD 980 PRO 1TB",
            "Size": 1000202273280,
        }
        fake_res = subprocess.CompletedProcess(
            args=["powershell"], returncode=0, stdout=json.dumps(payload), stderr=""
        )
        with patch("extrator.forense.sistema_windows.subprocess.run", return_value=fake_res) as mock_run:
            discos = listar_discos_fisicos_windows()

        self.assertEqual(mock_run.call_count, 1)
        self.assertEqual(
            discos,
            [
                {
                    "device_id": r"\\.\PHYSICALDRIVE0",
                    "numero": "0",
                    "model": "NVMe Samsung SSD 980 PRO 1TB",
                    "size": 1000202273280,
                }
            ],
        )

    def test_listar_discos_powershell_multiplos_lista_json(self):
        payload = [
            {"DeviceID": r"\\.\PHYSICALDRIVE0", "Model": "SSD Interno", "Size": 512110190592},
            {"DeviceID": r"\\.\PHYSICALDRIVE1", "Model": "SanDisk USB", "Size": 31004295168},
        ]
        fake_res = subprocess.CompletedProcess(
            args=["powershell"], returncode=0, stdout=json.dumps(payload), stderr=""
        )
        with patch("extrator.forense.sistema_windows.subprocess.run", return_value=fake_res) as mock_run:
            discos = listar_discos_fisicos_windows()

        self.assertEqual(mock_run.call_count, 1)
        self.assertEqual(len(discos), 2)
        self.assertEqual(discos[1]["numero"], "1")
        self.assertEqual(discos[1]["model"], "SanDisk USB")

    def test_listar_discos_fallback_wmic(self):
        ps_fail = subprocess.CompletedProcess(
            args=["powershell"], returncode=1, stdout="", stderr="blocked"
        )
        wmic_out = (
            "DeviceID            Model                     Size\n"
            r"\\.\PHYSICALDRIVE0  KINGSTON SA400S37480G     480101368320" + "\n"
        )
        wmic_ok = subprocess.CompletedProcess(
            args=["wmic"], returncode=0, stdout=wmic_out, stderr=""
        )
        with patch(
            "extrator.forense.sistema_windows.subprocess.run",
            side_effect=[ps_fail, wmic_ok],
        ) as mock_run:
            discos = listar_discos_fisicos_windows()

        self.assertEqual(mock_run.call_count, 2)
        self.assertEqual(mock_run.call_args_list[1][0][0][0], "wmic")
        self.assertEqual(
            discos,
            [
                {
                    "device_id": r"\\.\PHYSICALDRIVE0",
                    "numero": "0",
                    "model": "KINGSTON SA400S37480G",
                    "size": "480101368320",
                }
            ],
        )

    def test_listar_discos_ambos_indisponiveis_sem_excecao(self):
        with patch(
            "extrator.forense.sistema_windows.subprocess.run",
            side_effect=[FileNotFoundError("powershell"), FileNotFoundError("wmic")],
        ) as mock_run:
            discos = listar_discos_fisicos_windows()

        self.assertEqual(mock_run.call_count, 2)
        self.assertEqual(discos, [])


if __name__ == "__main__":
    unittest.main()
