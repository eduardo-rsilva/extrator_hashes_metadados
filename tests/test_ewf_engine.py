# -*- coding: utf-8 -*-
"""Testes unitários e de integração PowerShell para escaping/montagem do ewf_engine."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.aquisicao.ewf_engine import (
    _decodificar_saida_powershell,
    _formatar_arg_nativo_ps,
    _formatar_literal_ps,
    _higienizar_metadado_ewf,
    _montar_comando_ps_ewfverify,
    _montar_comando_ps_uac_runner,
    _montar_script_ps1_ewfacquire,
    _preparar_caminho_base_destino_ewf,
    listar_segmentos_imagem_ewf,
)


class TestEwfEnginePowerShellEscaping(unittest.TestCase):
    """Valida sanitização de metadados E01 e proteção contra quebra/expansão de comandos no PowerShell 5.1."""

    def test_formatar_literal_ps_usa_aspas_simples_e_duplica_apostrofo(self):
        """Confirma que caminhos/textos usam aspas simples PowerShell com apóstrofo duplicado e cifrão intacto."""
        self.assertEqual(
            _formatar_literal_ps(r"C:\Evidência$1\O'Connor\img.e01"),
            r"'C:\Evidência$1\O''Connor\img.e01'",
        )

    def test_higienizar_metadado_trunca_normaliza_acentos_e_achata_quebras_de_linha(self):
        """Verifica normalização ASCII (NFKD), conversão de travessões, remoção de quebras de linha e truncamento."""
        self.assertEqual(
            _higienizar_metadado_ewf("Operação Fênix — Não informado\r\nLinha 2\nLinha 3", 100),
            "Operacao Fenix - Nao informado - Linha 2 - Linha 3",
        )
        self.assertEqual(_higienizar_metadado_ewf("Dr. João d'Ávila", 100), "Dr. Joao d'Avila")
        self.assertEqual(_higienizar_metadado_ewf("abcdef", 4), "abcd")
        self.assertEqual(_higienizar_metadado_ewf("", 255), "")

    def test_montar_comando_ewfverify_usa_aspas_simples_contra_expansao_dolar(self):
        """Garante que a chamada do ewfverify usa apenas literais em aspas simples, evitando expansão de '$' no PS."""
        cmd = _montar_comando_ps_ewfverify(
            r"C:\Tools$1\ewfverify.exe",
            r"D:\Caso$2\O'Connor\imagem.e01",
            r"D:\Caso$2\O'Connor\imagem.e01.verify_temp.txt",
        )
        self.assertNotIn('"', cmd)
        self.assertIn(r"& 'C:\Tools$1\ewfverify.exe'", cmd)
        self.assertIn(r"'D:\Caso$2\O''Connor\imagem.e01'", cmd)
        self.assertIn(
            r"StreamWriter('D:\Caso$2\O''Connor\imagem.e01.verify_temp.txt'",
            cmd,
        )

    def test_montar_script_ps1_ewfacquire_gera_array_com_aspas_simples(self):
        """Valida que o .ps1 do ewfacquire usa array @ewfArgs, preserva acentos em caminhos e normaliza metadados."""
        ps1 = _montar_script_ps1_ewfacquire(
            caminho_ewf=r"C:\ewf\ewfacquire.exe",
            caminho_destino=r"D:\Evidência$1\imagem",
            caminho_log_ewf=r"D:\Evidência$1\imagem.ewf.log",
            caminho_log_temp=r"D:\Evidência$1\imagem.ewf_console.txt",
            device_path=r"\\.\PhysicalDrive1",
            metadados={
                "caso": 'Operação "X" R$ 500',
                "descricao": "O'Connor `teste`\nLinha 2",
                "laudo": "Laudo 123/2026",
                "perito": "Perito ; echo HACK | dir",
                "split": "4G",
            },
        )
        self.assertIn("$ewfArgs = @(", ps1)
        self.assertIn("& 'C:\\ewf\\ewfacquire.exe' @ewfArgs 2>&1", ps1)
        # Caminhos mantêm acentuação intacta, enquanto metadados E01 são normalizados para ASCII
        self.assertIn(r"'D:\Evidência$1\imagem'", ps1)
        self.assertIn("O''Connor `teste` - Linha 2", ps1)
        self.assertIn('Operacao \\"X\\" R$ 500', ps1)
        self.assertIn("exit $LASTEXITCODE", ps1)

    @unittest.skipUnless(os.name == "nt", "Teste real de Windows PowerShell 5.1 apenas no Windows")
    def test_powershell_51_entrega_argumentos_especiais_intactos_para_executavel_nativo(self):
        """Executa o .ps1 no PowerShell 5.1 real e confirma entrega intacta de aspas, apóstrofo, $, crase, ; e |."""
        caso_orig = 'Operação "Fênix" R$ 1.500 $(whoami)'
        desc_orig = "Perícia O'Connor `crase` ; echo INJECT | dir \\"
        laudo_orig = "Laudo 42/2026"
        perito_orig = "Dr. João d'Ávila"

        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "Pasta [2026] $Especial O'Connor"
            pasta.mkdir(parents=True, exist_ok=True)

            # Script Python que atua como um "ewfacquire.exe" falso, salvando sys.argv em JSON
            receptor_py = pasta / "receptor.py"
            argv_json = pasta / "argv_recebido.json"
            receptor_py.write_text(
                "import json, sys\n"
                f"with open({str(argv_json)!r}, 'w', encoding='utf-8') as f:\n"
                "    json.dump(sys.argv[1:], f, ensure_ascii=False)\n"
                "print('ewfacquire: SUCCESS')\n",
                encoding="utf-8",
            )

            destino = str(pasta / "imagem_teste")
            log_ewf = f"{destino}.ewf.log"
            log_console = f"{destino}.ewf_console.txt"

            # Monta o .ps1 exatamente com a função de produção e injeta apenas o script receptor
            ps1_prod = _montar_script_ps1_ewfacquire(
                caminho_ewf=sys.executable,
                caminho_destino=destino,
                caminho_log_ewf=log_ewf,
                caminho_log_temp=log_console,
                device_path=r"\\.\PhysicalDrive9",
                metadados={
                    "caso": caso_orig,
                    "descricao": desc_orig,
                    "laudo": laudo_orig,
                    "perito": perito_orig,
                    "split": "4G",
                },
            )
            # Prepend do script Python receptor no @ewfArgs para o python.exe executá-lo
            ps1_exec = ps1_prod.replace(
                "$ewfArgs = @(",
                f"$ewfArgs = @({_formatar_arg_nativo_ps(str(receptor_py))}, ",
                1,
            )

            script_ps1 = pasta / "teste_runner.ps1"
            script_ps1.write_text(ps1_exec, encoding="utf-8-sig")

            res = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_ps1)],
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=0x08000000,
            )
            self.assertEqual(res.returncode, 0, f"STDERR: {res.stderr}\nSTDOUT: {res.stdout}")
            self.assertTrue(argv_json.is_file(), "Script receptor não foi executado pelo PowerShell")
            self.assertTrue(Path(log_console).is_file(), "Tee-Object falhou ao gravar log em pasta com colchetes")
            self.assertIn(
                "ewfacquire: SUCCESS",
                _decodificar_saida_powershell(Path(log_console).read_bytes()),
            )

            recebidos = json.loads(argv_json.read_text(encoding="utf-8"))
            self.assertEqual(recebidos[recebidos.index("-t") + 1], destino)
            self.assertEqual(recebidos[recebidos.index("-l") + 1], log_ewf)
            self.assertEqual(recebidos[recebidos.index("-S") + 1], "4G")
            self.assertEqual(recebidos[recebidos.index("-C") + 1], 'Operacao "Fenix" R$ 1.500 $(whoami)')
            self.assertEqual(recebidos[recebidos.index("-D") + 1], "Pericia O'Connor `crase` ; echo INJECT | dir \\")
            self.assertEqual(recebidos[recebidos.index("-E") + 1], laudo_orig)
            self.assertEqual(recebidos[recebidos.index("-e") + 1], "Dr. Joao d'Avila")
            self.assertEqual(recebidos[-1], r"\\.\PhysicalDrive9")

    @unittest.skipUnless(os.name == "nt", "Teste real de Start-Process no Windows PowerShell 5.1")
    def test_start_process_uac_runner_executa_ps1_em_temp_com_espacos_acentos_e_especiais(self):
        """Executa Start-Process real no PowerShell 5.1 apontando para .ps1 em pasta com espaços, acentos, ' e $."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta_temp_com_espaco = Path(tmp) / "Maria Silva O'Connor [Temp] $1"
            pasta_temp_com_espaco.mkdir(parents=True, exist_ok=True)
            marcador = pasta_temp_com_espaco / "executou.txt"
            script_ps1 = pasta_temp_com_espaco / "ers_ewf_runner_teste.ps1"
            script_ps1.write_text(
                f"[System.IO.File]::WriteAllText({_formatar_literal_ps(str(marcador))}, 'OK_SPACE_TEMP'); exit 0\n",
                encoding="utf-8-sig",
            )

            # Confirma presença de -Verb RunAs e quoting em modo produção
            cmd_uac = _montar_comando_ps_uac_runner(str(script_ps1), elevar_uac=True)
            self.assertIn("-Verb RunAs", cmd_uac[-1])
            self.assertIn("$scriptArg", cmd_uac[-1])

            # Executa o mesmo Start-Process no PowerShell 5.1 real (sem -Verb RunAs para não abrir prompt UAC)
            cmd_exec = _montar_comando_ps_uac_runner(str(script_ps1), elevar_uac=False)
            res = subprocess.run(
                cmd_exec,
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=0x08000000,
            )
            self.assertEqual(res.returncode, 0, f"STDERR: {res.stderr}\nSTDOUT: {res.stdout}")
            self.assertTrue(marcador.is_file(), "Start-Process falhou ao executar .ps1 em diretório com espaços")
            self.assertEqual(marcador.read_text(encoding="utf-8"), "OK_SPACE_TEMP")


class TestEwfEngineDecodificacaoPowerShell(unittest.TestCase):
    """Valida decodificação de logs do PowerShell/Tee-Object preservando acentuação e removendo bytes nulos."""

    def test_decodifica_utf16_com_e_sem_bom_preservando_acentos_e_sem_bytes_nulos(self):
        """Testa UTF-16LE com BOM, UTF-16BE com BOM e UTF-16LE sem BOM contendo acentos portugueses."""
        frase = "Operação concluída: verificação à prova de falhas (São Paulo)\r\n"

        casos = [
            ("utf-16le-bom", b"\xff\xfe" + frase.encode("utf-16-le")),
            ("utf-16be-bom", b"\xfe\xff" + frase.encode("utf-16-be")),
            ("utf-16le-sem-bom", frase.encode("utf-16-le")),
        ]
        for nome, bruto in casos:
            with self.subTest(codificacao=nome):
                texto = _decodificar_saida_powershell(bruto)
                self.assertEqual(texto, frase)
                self.assertNotIn("\x00", texto)

    def test_decodifica_utf8_cp1252_e_bytes_vazios(self):
        """Confirma suporte a UTF-8 (com/sem BOM), fallback CP1252 (ANSI Windows) e entrada vazia."""
        frase = "Evidência nº 42 — aquisição concluída"

        self.assertEqual(_decodificar_saida_powershell(b""), "")
        self.assertEqual(_decodificar_saida_powershell(frase.encode("utf-8")), frase)
        self.assertEqual(_decodificar_saida_powershell(b"\xef\xbb\xbf" + frase.encode("utf-8")), frase)
        self.assertEqual(_decodificar_saida_powershell(frase.encode("cp1252")), frase)


class TestEwfEngineSegmentosEDestino(unittest.TestCase):
    """Valida preservação do nome-base ao sobrescrever .E01 e listagem de segmentos (.E01..E99/.EAA..EZZ)."""

    def test_preparar_caminho_base_destino_preserva_nome_longo_mesmo_quando_e01_ja_existe(self):
        """Cria um .e01 preexistente na pasta e confirma que o nome-base não é convertido para 8.3 (IMAGEM~1)."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "Evidência Longa [2026]"
            pasta.mkdir(parents=True, exist_ok=True)
            destino_existente = pasta / "imagem_forense_serial_123456.e01"
            destino_existente.write_bytes(b"E01_ANTERIOR")

            base = _preparar_caminho_base_destino_ewf(str(destino_existente))
            self.assertEqual(os.path.basename(base), "imagem_forense_serial_123456")
            self.assertNotIn("~", os.path.basename(base))
            self.assertFalse(base.lower().endswith(".e01"))

    def test_listar_segmentos_suporta_colchetes_e_captura_segmentos_eaa_em_ordem(self):
        """Cria pasta com '[' e ']' contendo .E01..E99, .EAA, .EAB e arquivos extras e valida filtragem/ordem."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "[2026] Caso [A]"
            pasta.mkdir(parents=True, exist_ok=True)
            base = pasta / "imagem_forense_99"

            for ext in (".EAB", ".E02", ".EAA", ".E99", ".E01", ".ewf.log", ".txt"):
                (pasta / f"imagem_forense_99{ext}").write_bytes(b"x")
            # Outro prefixo parecido não deve ser misturado
            (pasta / "imagem_forense_99_extra.E01").write_bytes(b"x")

            encontrados = listar_segmentos_imagem_ewf(f"{base}.E01")
            nomes = [os.path.basename(p) for p in encontrados]
            self.assertEqual(
                nomes,
                [
                    "imagem_forense_99.E01",
                    "imagem_forense_99.E02",
                    "imagem_forense_99.E99",
                    "imagem_forense_99.EAA",
                    "imagem_forense_99.EAB",
                ],
            )

    def test_verificar_integridade_automatica_confirma_hash_detecta_divergencia_e_limpa_log(self):
        """Valida verificar_integridade_automatica para hash igual, hash divergente, saída sem SHA-256 e limpeza de log."""
        from unittest.mock import MagicMock, patch
        from extrator.aquisicao.ewf_engine import verificar_integridade_automatica

        sha_ok = "A" * 64
        sha_diff = "B" * 64
        md5_ok = "C" * 32

        with tempfile.TemporaryDirectory() as tmp:
            caminho_e01 = str(Path(tmp) / "img.e01")
            log_capturado = []

            def _rodar_cenario(conteudo_log: str):
                def fake_popen(cmd, **_kwargs):
                    # Extrai o caminho do log temporário passado ao StreamWriter no comando PowerShell
                    import re
                    m = re.search(r"StreamWriter\('([^']+)'", cmd[-1])
                    self.assertIsNotNone(m)
                    arq_log = m.group(1)
                    log_capturado.append(arq_log)
                    Path(arq_log).write_text(conteudo_log, encoding="utf-8")
                    proc = MagicMock()
                    proc.poll.side_effect = [None, 0]
                    return proc

                ticks = []
                with (
                    patch("extrator.aquisicao.ewf_engine.obter_caminho_ewfverify", return_value=r"C:\ewf\ewfverify.exe"),
                    patch("extrator.aquisicao.ewf_engine.obter_caminho_curto_dos", side_effect=lambda p: p),
                    patch("extrator.aquisicao.ewf_engine.subprocess.Popen", side_effect=fake_popen),
                    patch("extrator.aquisicao.ewf_engine.time.sleep"),
                ):
                    ok, msg = verificar_integridade_automatica(caminho_e01, sha_ok, on_tick=lambda: ticks.append(1))
                self.assertGreaterEqual(len(ticks), 1)
                self.assertFalse(os.path.exists(log_capturado[-1]))
                return ok, msg

            ok1, msg1 = _rodar_cenario(
                f"MD5 hash calculated over data:\t{md5_ok}\nSHA256 hash calculated over data:\t{sha_ok}\n"
            )
            self.assertTrue(ok1)
            self.assertIn("INTEGRIDADE CONFIRMADA", msg1)
            self.assertIn(md5_ok, msg1)

            ok2, msg2 = _rodar_cenario(f"SHA256 hash calculated over data:\t{sha_diff}\n")
            self.assertFalse(ok2)
            self.assertIn("QUEBRA DE INTEGRIDADE", msg2)

            ok3, msg3 = _rodar_cenario("ewfverify: aborted\n")
            self.assertFalse(ok3)
            self.assertIn("Não foi possível localizar a linha do SHA-256", msg3)

    def test_executar_aquisicao_e01_valida_espaco_sem_uac_aborto_e_limpeza_temporarios(self):
        """Testa executar_aquisicao_e01_ewf: fallback de espaço sem UAC, aborto sem SUCCESS e limpeza de .ps1/log."""
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch
        from extrator.aquisicao.ewf_engine import executar_aquisicao_e01_ewf

        with tempfile.TemporaryDirectory() as tmp:
            destino = str(Path(tmp) / "imagem_teste.e01")
            pasta_temp = Path(tmp) / "temp_ewf"
            pasta_temp.mkdir()

            # 1) Fallback de tamanho sem UAC dispara callback de espaço insuficiente e cancela antes do Popen
            chamadas_cb = []

            def cb_cancelar(tam_orig, livre):
                chamadas_cb.append((tam_orig, livre))
                return False

            with (
                patch("extrator.aquisicao.ewf_engine.obter_caminho_ewfacquire", return_value=r"C:\ewf\ewfacquire.exe"),
                patch("extrator.aquisicao.ewf_engine.obter_caminho_curto_dos", side_effect=lambda p: p),
                patch("extrator.aquisicao.ewf_engine.obter_tamanho_dispositivo_seguro", return_value=0),
                patch("extrator.aquisicao.ewf_engine.estimar_tamanho_dispositivo_sem_uac", return_value=10 * 1024**3),
                patch(
                    "extrator.aquisicao.ewf_engine.shutil.disk_usage",
                    return_value=SimpleNamespace(total=20 * 1024**3, used=19 * 1024**3, free=1 * 1024**3),
                ),
                patch("extrator.aquisicao.ewf_engine.subprocess.Popen") as mock_popen,
            ):
                with self.assertRaises(RuntimeError) as ctx_espaco:
                    executar_aquisicao_e01_ewf(
                        r"\\.\PhysicalDrive3",
                        destino,
                        {"caso": "X"},
                        confirmar_espaco_insuficiente=cb_cancelar,
                    )

            self.assertIn("Espaço insuficiente", str(ctx_espaco.exception))
            self.assertEqual(chamadas_cb, [(10 * 1024**3, 1 * 1024**3)])
            mock_popen.assert_not_called()

            # 2) returncode == 0 mas log sem 'SUCCESS'/'COMPLETED' (com 'Status: at') lança cancelamento e limpa temp
            def fake_popen_abortado(_cmd, **_kwargs):
                for arq in pasta_temp.glob("ers_ewf_runner_*.ps1"):
                    token = arq.stem.replace("ers_ewf_runner_", "")
                    (pasta_temp / f"ers_ewf_console_{token}.txt").write_text(
                        "Status: at 12%.\n", encoding="utf-8"
                    )
                proc = MagicMock()
                proc.poll.side_effect = [None, 0]
                proc.returncode = 0
                return proc

            with (
                patch("extrator.aquisicao.ewf_engine.obter_caminho_ewfacquire", return_value=r"C:\ewf\ewfacquire.exe"),
                patch("extrator.aquisicao.ewf_engine.obter_caminho_curto_dos", side_effect=lambda p: p),
                patch("extrator.aquisicao.ewf_engine.tempfile.gettempdir", return_value=str(pasta_temp)),
                patch("extrator.aquisicao.ewf_engine.subprocess.Popen", side_effect=fake_popen_abortado),
                patch("extrator.aquisicao.ewf_engine.time.sleep"),
            ):
                with self.assertRaises(RuntimeError) as ctx_abort:
                    executar_aquisicao_e01_ewf(r"\\.\PhysicalDrive3", destino, {"caso": "X"})

            self.assertIn("CANCELADA OU INTERROMPIDA", str(ctx_abort.exception))
            self.assertEqual(list(pasta_temp.iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "Binários EWF são executáveis Windows")
    def test_binarios_ewfacquire_e_ewfverify_reais_executam_sem_erro_de_dll(self):
        """Executa ewfacquire.exe -V e ewfverify.exe -V reais em src/ewf/ confirmando carregamento das DLLs nativas."""
        from extrator.caminhos import obter_caminho_ewfacquire, obter_caminho_ewfverify

        caminho_acq = obter_caminho_ewfacquire()
        caminho_ver = obter_caminho_ewfverify()
        if not caminho_acq or not caminho_ver:
            self.skipTest("Binários EWF não encontrados em src/ewf/")

        for nome, exe in (("ewfacquire", caminho_acq), ("ewfverify", caminho_ver)):
            with self.subTest(binario=nome):
                res = subprocess.run(
                    [exe, "-V"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    creationflags=0x08000000,
                )
                self.assertEqual(res.returncode, 0, f"{nome} falhou: {res.stderr}")
                self.assertIn(nome, (res.stdout + res.stderr).lower())


if __name__ == "__main__":
    unittest.main()
