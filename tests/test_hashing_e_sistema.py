# -*- coding: utf-8 -*-
"""Testes de hashing, detecção de arquivo vazio, formatação de bytes e listagem de discos."""

import ctypes
import hashlib
import json
import os
import subprocess
from types import MappingProxyType
import unittest
from unittest.mock import MagicMock, patch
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
    obter_info_hardware_por_letra,
    obter_info_volume,
    obter_serial_hardware,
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
    """Valida parsing de algoritmos, cálculo de hashes (CRC32 a SHA-512) e detecção de arquivos vazios."""

    def test_parse_algos_csv(self):
        """Verifica limpeza de espaços, padronização em maiúsculas e descarte de entradas vazias no CSV de algoritmos."""
        self.assertEqual(parse_algos_csv(" md5, sha-256 , ,crc32 "), ["MD5", "SHA-256", "CRC32"])
        self.assertEqual(parse_algos_csv(""), [])

    def test_init_e_finalize_hashes_vazio_e_abc(self):
        """Compara init_hash_objects + finalize_hashes contra digests de referência para payload vazio e b'abc'."""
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
        """Garante imutabilidade de HASHES_ARQUIVO_VAZIO e impede falso positivo em arquivos não vazios com CRC32 zero."""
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
    """Valida formatação de bytes, listagem de discos físicos (PowerShell/WMIC) e contrato Win32 de volume."""

    def test_formatar_bytes_dinamico(self):
        """Confirma conversão dinâmica para B, KB, MB e GB com vírgula decimal no padrão brasileiro."""
        self.assertEqual(formatar_bytes_dinamico(0), "0 B")
        self.assertEqual(formatar_bytes_dinamico(512), "512,00 B")
        self.assertEqual(formatar_bytes_dinamico(1024), "1,00 KB")
        self.assertEqual(formatar_bytes_dinamico(1024 * 1024), "1,00 MB")
        self.assertEqual(formatar_bytes_dinamico(2 * 1024**3), "2,00 GB")

    def test_listar_discos_powershell_unico_dict_json(self):
        """Valida parsing quando Get-CimInstance retorna um único objeto JSON (dict) para máquinas com 1 disco."""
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
        """Valida parsing quando Get-CimInstance retorna uma lista JSON com múltiplos discos físicos."""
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
        """Confirma acionamento automático do fallback WMIC quando o comando PowerShell falha."""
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
        """Garante retorno de lista vazia sem lançar exceção quando nem PowerShell nem WMIC estão disponíveis."""
        with patch(
            "extrator.forense.sistema_windows.subprocess.run",
            side_effect=[FileNotFoundError("powershell"), FileNotFoundError("wmic")],
        ) as mock_run:
            discos = listar_discos_fisicos_windows()

        self.assertEqual(mock_run.call_count, 2)
        self.assertEqual(discos, [])

    def test_obter_info_volume_passa_tamanho_em_wchars_nao_em_bytes(self):
        """Valida que GetVolumeInformationW recebe o tamanho dos buffers em WCHARs (len) e não em bytes (sizeof)."""
        chamadas = {}

        def fake_get_vol_info(
            root_path,
            vol_buf,
            vol_size,
            serial_ptr,
            max_comp_ptr,
            flags_ptr,
            fs_buf,
            fs_size,
        ):
            chamadas["vol_size"] = vol_size
            chamadas["vol_len"] = len(vol_buf)
            chamadas["vol_sizeof"] = ctypes.sizeof(vol_buf)
            chamadas["fs_size"] = fs_size
            chamadas["fs_len"] = len(fs_buf)
            chamadas["fs_sizeof"] = ctypes.sizeof(fs_buf)
            vol_buf.value = "EVIDENCIA_01"
            fs_buf.value = "NTFS"
            serial_ptr._obj.value = 0x1A2B3C4D
            return 1

        def fake_disk_free(root_path, free_caller, total_bytes, free_total):
            total_bytes._obj.value = 1024 * 1024 * 1024
            return 1

        fake_kernel32 = MagicMock()
        fake_kernel32.GetVolumeInformationW.side_effect = fake_get_vol_info
        fake_kernel32.GetDiskFreeSpaceExW.side_effect = fake_disk_free
        fake_kernel32.GetDriveTypeW.return_value = 3

        with (
            patch("extrator.forense.sistema_windows.os.name", "nt"),
            patch("extrator.forense.sistema_windows.ctypes.windll.kernel32", fake_kernel32),
        ):
            info = obter_info_volume(r"E:\pasta\arquivo.bin")

        self.assertIsNotNone(info)
        self.assertEqual(chamadas["vol_size"], chamadas["vol_len"])
        self.assertEqual(chamadas["fs_size"], chamadas["fs_len"])
        self.assertNotEqual(chamadas["vol_size"], chamadas["vol_sizeof"])
        self.assertNotEqual(chamadas["fs_size"], chamadas["fs_sizeof"])
        self.assertEqual(info["unidade"], "E:\\")
        self.assertEqual(info["rotulo"], "EVIDENCIA_01")
        self.assertEqual(info["serial"], "1A2B-3C4D")
        self.assertEqual(info["sistema_arquivos"], "NTFS")
        self.assertIn("1,00 GB", info["capacidade"])

    @unittest.skipUnless(os.name == "nt", "Teste Win32 real apenas no Windows")
    def test_obter_info_volume_real_no_drive_sistema(self):
        """Executa obter_info_volume() contra o drive real do sistema e valida unidade, serial XXXX-XXXX e FS."""
        drive_so = os.environ.get("SystemDrive", "C:") + "\\"
        info = obter_info_volume(drive_so)
        self.assertIsNotNone(info)
        self.assertEqual(info["unidade"].upper(), drive_so.upper())
        self.assertRegex(info["serial"], r"^[0-9A-F]{4}-[0-9A-F]{4}$")
        self.assertTrue(bool(info["sistema_arquivos"]))

    def test_obter_info_hardware_por_letra_usa_timeout_e_trata_expiracao(self):
        """Valida passagem de timeout=10 na consulta PowerShell por letra e retorno seguro quando o comando expira."""
        fake_ok = subprocess.CompletedProcess(
            args=["powershell"], returncode=0, stdout="USB\nSanDisk Ultra\nSER123456\n", stderr=""
        )
        with patch("extrator.forense.sistema_windows.subprocess.run", return_value=fake_ok) as mock_run:
            info = obter_info_hardware_por_letra("E:\\")

        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 10)
        self.assertEqual(info, {"bus_type": "USB", "modelo_fabricante": "SanDisk Ultra", "serial": "SER123456"})

        with patch(
            "extrator.forense.sistema_windows.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="powershell", timeout=10),
        ):
            info_timeout = obter_info_hardware_por_letra("E:")

        self.assertEqual(
            info_timeout,
            {"bus_type": "Não detectado", "modelo_fabricante": "Não detectado", "serial": "Não detectado"},
        )

    def test_obter_serial_hardware_usa_get_ciminstance_e_timeout(self):
        """Confirma migração para Get-CimInstance com timeout=10 e fallback limpo em caso de TimeoutExpired."""
        fake_ok = subprocess.CompletedProcess(
            args=["powershell"], returncode=0, stdout="SN-987654\n", stderr=""
        )
        with patch("extrator.forense.sistema_windows.subprocess.run", return_value=fake_ok) as mock_run:
            serial = obter_serial_hardware(r"\\.\PHYSICALDRIVE2")

        cmd_args = mock_run.call_args.args[0]
        script_ps = cmd_args[-1]
        self.assertIn("Get-CimInstance", script_ps)
        self.assertNotIn("Get-WmiObject", script_ps)
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 10)
        self.assertEqual(serial, "SN-987654")

        with patch(
            "extrator.forense.sistema_windows.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="powershell", timeout=10),
        ):
            serial_timeout = obter_serial_hardware("2")

        self.assertEqual(serial_timeout, "Não detectado / Indisponível")


class TestArquiteturaAdsEBibliotecas(unittest.TestCase):
    """Valida detecção de arquitetura de executáveis, fluxos ocultos ADS NTFS e inicialização de bibliotecas."""

    def test_identificar_arquitetura_executavel_cobre_pe_ne_le_e_nao_mz(self):
        """Testa identificação de assinaturas binárias PE, NE, LE/LX e retorno None para arquivos não-MZ."""
        from pathlib import Path
        import struct
        import tempfile
        from extrator.forense.sistema_windows import identificar_arquitetura_executavel

        casos = [
            ("pe.exe", b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00", "PE (32/64-bits Moderno)"),
            ("ne.exe", b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"NE\x00\x00", "NE (16-bits Legado - Windows 3.x)"),
            ("lx.vxd", b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"LX\x00\x00", "LE/LX (OS/2 ou Virtual Device Driver)"),
            ("txt.bin", b"NAO_EH_EXECUTAVEL", None),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for nome, conteudo, esperado in casos:
                with self.subTest(arquivo=nome):
                    arq = Path(tmp) / nome
                    arq.write_bytes(conteudo)
                    self.assertEqual(identificar_arquitetura_executavel(str(arq)), esperado)

    def test_detectar_ads_windows_identifica_fluxo_oculto_ntfs(self):
        """Cria um Alternate Data Stream real em NTFS no Windows e valida detecção e alerta pericial em detectar_ads_windows."""
        import os
        from pathlib import Path
        import tempfile
        from extrator.forense.sistema_windows import detectar_ads_windows

        if os.name != "nt":
            self.skipTest("Alternate Data Streams (ADS) são específicos do Windows NTFS")

        with tempfile.TemporaryDirectory() as tmp:
            arq = Path(tmp) / "evidencia_ads.txt"
            arq.write_text("conteudo principal", encoding="utf-8")
            try:
                with open(f"{arq}:fluxo_oculto.txt", "w", encoding="utf-8") as f_ads:
                    f_ads.write("segredo_forense_ads")
            except OSError:
                self.skipTest("Volume temporário não suporta NTFS Alternate Data Streams")

            linhas = detectar_ads_windows(str(arq))
            texto = "\n".join(linhas)
            self.assertIn("Fluxos de Dados Ocultos (ADS) detectados", texto)
            self.assertIn("ALERTA PERICIAL", texto)
            self.assertIn("fluxo_oculto.txt", texto)
            self.assertIn("segredo_forense_ads", texto)

    def test_inicializar_mimetypes_e_cache_motor_magic(self):
        """Valida inicialização única de mimetypes (com e sem arquivo mime.types) e cache de obter_motor_magic."""
        from pathlib import Path
        import tempfile
        from unittest.mock import MagicMock
        from extrator.forense import bibliotecas as mod_bib

        with tempfile.TemporaryDirectory() as tmp:
            pasta_magic = Path(tmp) / "magic"
            pasta_magic.mkdir()
            arq_mime = pasta_magic / "mime.types"
            arq_mime.write_text("text/plain txt\n", encoding="utf-8")

            # 1) Com magic/mime.types presente: chama mimetypes.init(files=[...]) e não emite aviso
            saida_ok = MagicMock()
            with (
                patch.object(mod_bib, "_MIME_TYPES_CARREGADO", False),
                patch.object(mod_bib, "BASE_DIR", Path(tmp)),
                patch("extrator.forense.bibliotecas.mimetypes.init") as mock_init,
            ):
                mod_bib.inicializar_mimetypes(saida_ok)
                # Segunda chamada deve ser no-op devido ao cache global
                mod_bib.inicializar_mimetypes(saida_ok)

            mock_init.assert_called_once()
            self.assertIn("files", mock_init.call_args.kwargs)
            saida_ok.append.assert_not_called()

            # 2) Cache de obter_motor_magic evita recarregar libmagic em chamadas repetidas
            motor_falso = object()
            with patch.object(mod_bib, "_MOTOR_MAGIC_CACHE", motor_falso):
                self.assertIs(mod_bib.obter_motor_magic(), motor_falso)

    def test_estimar_tamanho_dispositivo_sem_uac_usa_cache_disk_usage_e_cim(self):
        """Valida estimativa sem UAC via mapa em cache, shutil.disk_usage para volumes lógicos e WMI/CIM para PhysicalDrive."""
        from types import SimpleNamespace
        from extrator.forense.sistema_windows import estimar_tamanho_dispositivo_sem_uac

        # 1) Cache local (sem chamadas externas)
        self.assertEqual(
            estimar_tamanho_dispositivo_sem_uac(
                r"\\.\PhysicalDrive9",
                mapa_tamanhos={r"\\.\PHYSICALDRIVE9": 4_000_000_000},
            ),
            4_000_000_000,
        )

        # 2) Volume lógico via shutil.disk_usage
        with patch(
            "extrator.forense.sistema_windows.shutil.disk_usage",
            return_value=SimpleNamespace(total=16_000_000_000, used=1, free=1),
        ) as mock_du:
            self.assertEqual(estimar_tamanho_dispositivo_sem_uac(r"\\.\E:"), 16_000_000_000)
            mock_du.assert_called_once_with("E:\\")

        # 3) Disco físico via listar_discos_fisicos_windows
        discos_fake = [
            {"device_id": r"\\.\PHYSICALDRIVE3", "numero": "3", "model": "HD", "size": 500_000_000_000}
        ]
        with patch(
            "extrator.forense.sistema_windows.listar_discos_fisicos_windows",
            return_value=discos_fake,
        ):
            self.assertEqual(estimar_tamanho_dispositivo_sem_uac(r"\\.\PhysicalDrive3"), 500_000_000_000)
            self.assertEqual(estimar_tamanho_dispositivo_sem_uac(r"\\.\PhysicalDrive99"), 0)


class TestIntegracaoRealWindowsELibmagic(unittest.TestCase):
    """Testes reais (sem mock) de PowerShell CIM sem WMIC, API Win32 de volume e libmagic nativo."""

    @unittest.skipUnless(os.name == "nt", "Teste real específico de Windows")
    def test_powershell_cim_real_lista_discos_e_hardware_de_c_sem_chamar_wmic(self):
        """Executa PowerShell Get-CimInstance real bloqueando wmic (simulando Windows 11 24H2+) e valida retorno."""
        from extrator.aquisicao.win32_raw import volume_to_physical_drives
        from extrator.forense.sistema_windows import (
            estimar_tamanho_dispositivo_sem_uac,
            obter_info_hardware_por_letra,
            obter_info_volume,
        )

        orig_run = subprocess.run

        def run_sem_wmic(cmd, *args, **kwargs):
            if cmd and str(cmd[0]).lower() == "wmic":
                raise FileNotFoundError("wmic removido (simulação Windows 11 24H2+)")
            return orig_run(cmd, *args, **kwargs)

        with patch("extrator.forense.sistema_windows.subprocess.run", side_effect=run_sem_wmic):
            discos = listar_discos_fisicos_windows()
            hw_c = obter_info_hardware_por_letra("C:\\")

        self.assertGreaterEqual(len(discos), 1)
        self.assertTrue(all(d["device_id"].upper().startswith(r"\\.\PHYSICALDRIVE") for d in discos))
        self.assertIsInstance(hw_c, dict)
        self.assertTrue(hw_c.get("modelo_fabricante"))

        info_vol = obter_info_volume("C:\\")
        self.assertIsNotNone(info_vol)
        self.assertEqual(info_vol["unidade"], "C:\\")
        self.assertTrue(info_vol["sistema_arquivos"])

        tam_vol_c = estimar_tamanho_dispositivo_sem_uac(r"\\.\C:")
        self.assertGreater(tam_vol_c, 0)

        discos_c = volume_to_physical_drives(r"\\.\C:")
        self.assertGreaterEqual(len(discos_c), 1)
        with patch("extrator.forense.sistema_windows.subprocess.run", side_effect=run_sem_wmic):
            tam_pd_c = estimar_tamanho_dispositivo_sem_uac(f"\\\\.\\PhysicalDrive{discos_c[0]}")
        self.assertGreater(tam_pd_c, 0)

    @unittest.skipUnless(os.name == "nt", "Teste real de libmagic empacotado no Windows")
    def test_libmagic_e_mimetypes_reais_identificam_assinaturas_e_disfarce_zip(self):
        """Carrega magic.mgc e mime.types reais em src/magic/ e valida identificação binária sem mocks."""
        from pathlib import Path
        import tempfile
        import zipfile
        from extrator.caminhos import BASE_DIR
        from extrator.forense import bibliotecas as mod_bib
        from extrator.forense.metadados import obter_metadados_avancados

        if not (BASE_DIR / "magic" / "magic.mgc").is_file():
            self.skipTest("src/magic/magic.mgc não encontrado no ambiente")

        mod_bib.inicializar_mimetypes(None)
        motor = mod_bib.obter_motor_magic()

        with tempfile.TemporaryDirectory() as tmp:
            arq_pdf = Path(tmp) / "doc.pdf"
            arq_pdf.write_bytes(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
            self.assertEqual(motor.from_buffer(arq_pdf.read_bytes()), "application/pdf")

            arq_falso = Path(tmp) / "planilha_disfarcada.jpg"
            with zipfile.ZipFile(arq_falso, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("meta_inicial.txt", b"cabecalho")
                zf.writestr("xl/workbook.xml", b"<workbook/>")

            mime_real = motor.from_buffer(arq_falso.read_bytes()[:2048])
            self.assertIn(
                mime_real,
                ("application/zip", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            )

            extras, ext_falsa, _ = obter_metadados_avancados(
                str(arq_falso),
                extrair_raw=False,
                mime_pre_calculado=mime_real,
                cabecalho_hex_pre_calculado="50 4B 03 04",
            )
            self.assertEqual(ext_falsa, "XLSX")
            self.assertIn("POSSÍVEL ADULTERAÇÃO DE EXTENSÃO DETECTADA", "\n".join(extras))


if __name__ == "__main__":
    unittest.main()
