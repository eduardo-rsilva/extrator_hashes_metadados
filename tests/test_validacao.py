# -*- coding: utf-8 -*-
"""Testes dos validadores puros de Cadeia de Custódia e Notas Fiscais Eletrônicas."""

import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.validacao.custodia import (
    ValidadorCustodia,
    _reunir_hashes_quebrados_pdf,
    extrair_texto_arquivo_referencia,
)
from extrator.validacao.nfe import (
    extrair_dados_nfe,
    validar_chave_nfe,
    validar_cnpj,
)


def _gerar_chave_nfe_valida(
    uf: str = "35",
    aamm: str = "2603",
    cnpj: str = "11222333000181",
    modelo: str = "55",
    serie: str = "001",
    numero: str = "000001234",
    tp_emis: str = "1",
    cnf: str = "12345678",
) -> str:
    base = f"{uf}{aamm}{cnpj}{modelo}{serie}{numero}{tp_emis}{cnf}"
    assert len(base) == 43
    soma = 0
    peso = 2
    for ch in reversed(base):
        soma += int(ch) * peso
        peso = 2 if peso == 9 else peso + 1
    resto = soma % 11
    dv = 0 if resto in (0, 1) else 11 - resto
    return f"{base}{dv}"


class TestValidadorCustodia(unittest.TestCase):
    """Valida agrupamento de blocos criptográficos, detecção de divergências e cura de hashes partidos em PDF."""

    def setUp(self):
        self.md5_a = hashlib.md5(b"evidencia A").hexdigest().upper()
        self.sha256_a = hashlib.sha256(b"evidencia A").hexdigest().upper()
        self.md5_b = hashlib.md5(b"evidencia B").hexdigest().upper()
        self.sha256_b = hashlib.sha256(b"evidencia B").hexdigest().upper()

        self.texto_ref = (
            f"Arquivo: foto1.jpg\n"
            f"MD5: {self.md5_a}\n"
            f"SHA-256: {self.sha256_a}\n\n"
            f"Arquivo: foto2.jpg\n"
            f"MD5: {self.md5_b}\n"
            f"SHA-256: {self.sha256_b}\n"
        )

    def test_bloco_valido(self):
        """Confirma status CONFERE (1) quando os hashes calculados batem integralmente com um bloco da custódia."""
        val = ValidadorCustodia(self.texto_ref)
        self.assertEqual(len(val.blocos), 2)

        status, msg = val.validar("foto1.jpg", {"MD5": self.md5_a, "SHA-256": self.sha256_a})
        self.assertEqual(status, 1)
        self.assertIn("CONFERE", msg)

        status_raw, msg_raw = val.validar_hash_simples({"SHA-256": self.sha256_b})
        self.assertEqual(status_raw, 1)
        self.assertIn("CONFERE", msg_raw)

    def test_divergencia_parcial(self):
        """Valida ALERTA PARCIAL (4 em arquivo, 2 em RAW) quando um algoritmo confere mas outro diverge no bloco."""
        val = ValidadorCustodia(self.texto_ref)
        status, msg = val.validar("foto1.jpg", {"MD5": self.md5_a, "SHA-256": self.sha256_b})
        self.assertEqual(status, 4)
        self.assertIn("ALERTA PARCIAL", msg)

        status_raw, msg_raw = val.validar_hash_simples({"MD5": self.md5_a, "SHA-256": self.sha256_b})
        self.assertEqual(status_raw, 2)
        self.assertIn("ALERTA PARCIAL", msg_raw)

    def test_divergencia_total_e_crc32_ignorado(self):
        """Confirma DIVERGÊNCIA (3) para hashes ausentes na relação e garante que CRC32 é ignorado na custódia."""
        val = ValidadorCustodia(self.texto_ref)
        status, _ = val.validar("desconhecido.bin", {"MD5": "0" * 32})
        self.assertEqual(status, 3)

        status_crc, _ = val.validar("foto1.jpg", {"CRC32": "DEADBEEF"})
        self.assertEqual(status_crc, 3)

    def test_reunir_hashes_quebrados_pdf(self):
        """Verifica junção de SHA-256/SHA-512 partidos por quebra de linha/caracteres invisíveis sem fundir hashes distintos."""
        sha256 = hashlib.sha256(b"quebra pdf").hexdigest().upper()
        sha512 = hashlib.sha512(b"quebra pdf 512").hexdigest().upper()
        sha1 = hashlib.sha1(b"nao fundir").hexdigest().upper()

        texto_quebrado = (
            f"SHA-256: {sha256[:32]}\u200b\n{sha256[32:]}\n"
            f"SHA-512: {sha512[:64]}\r\n{sha512[64:]}\n"
            f"Distintos: {sha1}\n{sha256}\n"
        )
        curado = _reunir_hashes_quebrados_pdf(texto_quebrado)
        self.assertIn(sha256, curado)
        self.assertIn(sha512, curado)
        # SHA-1 (40) + SHA-256 (64) = 104 (não é tamanho válido) -> permanecem separados
        self.assertIn(f"{sha1}\n{sha256}", curado)

    def test_nao_funde_hashes_validos_consecutivos_em_linhas_ou_colunas(self):
        """Impede fusão destrutiva de MD5+MD5, SHA-256+SHA-256, MD5+SHA-256 e 4 MD5s consecutivos, preservando quebras reais."""
        md5_1 = hashlib.md5(b"arq1").hexdigest().upper()
        md5_2 = hashlib.md5(b"arq2").hexdigest().upper()
        md5_3 = hashlib.md5(b"arq3").hexdigest().upper()
        md5_4 = hashlib.md5(b"arq4").hexdigest().upper()
        sha256_1 = hashlib.sha256(b"arq1").hexdigest().upper()
        sha256_2 = hashlib.sha256(b"arq2").hexdigest().upper()
        sha512_quebrado = hashlib.sha512(b"quebrado assimetrico").hexdigest().upper()

        # 1) Lista pura com 4 MD5 consecutivos (ex.: coluna de XLSX) não deve colapsar em SHA-256/SHA-512
        val_md5s = ValidadorCustodia(f"{md5_1}\n{md5_2}\n{md5_3}\n{md5_4}\n")
        self.assertEqual(len(val_md5s.blocos), 4)
        for idx, h in enumerate((md5_1, md5_2, md5_3, md5_4), start=1):
            status, _ = val_md5s.validar(f"a{idx}.bin", {"MD5": h})
            self.assertEqual(status, 1)

        # 2) Dois SHA-256 consecutivos não devem fundir em um SHA-512 falso
        val_sha256s = ValidadorCustodia(f"{sha256_1}\n{sha256_2}\n")
        self.assertEqual(len(val_sha256s.blocos), 2)
        self.assertEqual(val_sha256s.validar("a1.bin", {"SHA-256": sha256_1})[0], 1)
        self.assertEqual(val_sha256s.validar("a2.bin", {"SHA-256": sha256_2})[0], 1)

        # 3) MD5 + SHA-256 na mesma linha (espaço/tab) e em linhas seguidas não devem fundir em SHA-384
        for sep in (" ", "\t", "\n"):
            with self.subTest(separador=repr(sep)):
                val_par = ValidadorCustodia(f"{md5_1}{sep}{sha256_1}\n")
                self.assertEqual(len(val_par.blocos), 1)
                self.assertEqual(val_par.validar("a1.bin", {"MD5": md5_1, "SHA-256": sha256_1})[0], 1)

        # 4) Quebra real assimétrica sem rótulo (48+16 e 70+58) continua sendo reunida corretamente
        texto_quebras_reais = (
            f"{sha256_1[:48]}\n{sha256_1[48:]}\n"
            f"{sha512_quebrado[:70]}\r\n{sha512_quebrado[70:]}\n"
        )
        val_quebrado = ValidadorCustodia(texto_quebras_reais)
        self.assertEqual(
            val_quebrado.validar("a1.bin", {"SHA-256": sha256_1, "SHA-512": sha512_quebrado})[0],
            1,
        )

    def test_extrair_texto_pdf_sem_pypdf_retorna_aviso_amigavel(self):
        """Garante retorno de aviso claro em vez de TypeError quando pypdf está ausente ao ler PDF de custódia."""
        with (
            patch("extrator.validacao.custodia.HAS_PYPDF", False),
            patch("extrator.validacao.custodia.PdfReader", None),
        ):
            aviso = extrair_texto_arquivo_referencia("laudo_referencia.pdf")
        self.assertIn("BIBLIOTECA AUSENTE", aviso)
        self.assertIn("pypdf", aviso)


class TestExtracaoReferenciaCustodia(unittest.TestCase):
    """Valida a extração de texto de laudos de referência em DOCX, XLSX, PDF escaneado, legados e TXT multi-encoding."""

    def test_extrair_texto_docx_valido_e_corrompido(self):
        """Confirma leitura de parágrafos/runs em DOCX válido e retorno de aviso claro em DOCX corrompido."""
        sha256 = hashlib.sha256(b"laudo docx").hexdigest().upper()
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp)

            docx_ok = pasta / "laudo.docx"
            doc_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body>"
                "<w:p><w:r><w:t>Arquivo: prova.bin</w:t></w:r></w:p>"
                f"<w:p><w:r><w:t>SHA-256: {sha256[:32]}</w:t></w:r><w:r><w:t>{sha256[32:]}</w:t></w:r></w:p>"
                "</w:body>"
                "</w:document>"
            )
            with zipfile.ZipFile(docx_ok, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("word/document.xml", doc_xml.encode("utf-8"))

            texto = extrair_texto_arquivo_referencia(str(docx_ok))
            self.assertIn("Arquivo: prova.bin", texto)
            self.assertIn(f"SHA-256: {sha256}", texto)

            docx_ruim = pasta / "quebrado.docx"
            docx_ruim.write_bytes(b"NAO_EH_ZIP_DOCX")
            aviso = extrair_texto_arquivo_referencia(str(docx_ruim))
            self.assertIn("DOCX está corrompido", aviso)

    def test_extrair_texto_xlsx_valido_e_corrompido(self):
        """Confirma leitura de sharedStrings em XLSX válido e retorno de aviso claro em XLSX corrompido."""
        md5 = hashlib.md5(b"planilha xlsx").hexdigest().upper()
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp)

            xlsx_ok = pasta / "custodia.xlsx"
            shared_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<si><t>Evidência 01</t></si>"
                f"<si><r><t>{md5[:16]}</t></r><r><t>{md5[16:]}</t></r></si>"
                "</sst>"
            )
            with zipfile.ZipFile(xlsx_ok, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("xl/sharedStrings.xml", shared_xml.encode("utf-8"))

            texto = extrair_texto_arquivo_referencia(str(xlsx_ok))
            self.assertIn("Evidência 01", texto)
            self.assertIn(md5, texto)

            xlsx_ruim = pasta / "quebrado.xlsx"
            xlsx_ruim.write_bytes(b"NAO_EH_ZIP_XLSX")
            aviso = extrair_texto_arquivo_referencia(str(xlsx_ruim))
            self.assertIn("XLSX está corrompido", aviso)

    def test_extrair_texto_xlsx_sem_shared_strings_com_inline_str_e_formula_str(self):
        """Valida leitura de XLSX de ERP sem sharedStrings.xml contendo células inlineStr e fórmulas t='str'."""
        md5 = hashlib.md5(b"erp inline").hexdigest().upper()
        sha256 = hashlib.sha256(b"erp formula").hexdigest().upper()

        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1">'
            f'<c r="A1" t="inlineStr"><is><r><t>{md5[:16]}</t></r><r><t>{md5[16:]}</t></r></is></c>'
            f'<c r="B1" t="str"><f>CONCAT("x")</f><v>{sha256}</v></c>'
            "</row>"
            "</sheetData>"
            "</worksheet>"
        )
        with tempfile.TemporaryDirectory() as tmp:
            arq_xlsx = Path(tmp) / "erp_custodia.xlsx"
            with zipfile.ZipFile(arq_xlsx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("xl/worksheets/sheet1.xml", sheet_xml.encode("utf-8"))

            texto = extrair_texto_arquivo_referencia(str(arq_xlsx))
            self.assertIn(md5, texto)
            self.assertIn(sha256, texto)
            val = ValidadorCustodia(texto)
            self.assertEqual(val.validar("evidencia.bin", {"MD5": md5, "SHA-256": sha256})[0], 1)

    def test_extrair_texto_formatos_legados_doc_e_xls_retornam_aviso(self):
        """Garante que arquivos legados .doc e .xls retornam aviso explícito de formato não suportado."""
        for ext in ("doc", "xls"):
            with self.subTest(extensao=ext):
                aviso = extrair_texto_arquivo_referencia(f"relatorio_antigo.{ext}")
                self.assertIn("FORMATO LEGADO NÃO SUPORTADO", aviso)
                self.assertIn(f".{ext}", aviso)

    def test_extrair_texto_txt_utf16_cp1252_e_fallback_bytes(self):
        """Valida leitura de TXT em UTF-16 e CP1252 preservando acentos e hashes sem falhar com UnicodeDecodeError."""
        sha256 = hashlib.sha256(b"encoding").hexdigest().upper()
        conteudo = f"Laudo Pericial — Seção de Informática\nSHA-256: {sha256}\n"

        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp)

            arq_utf16 = pasta / "laudo_utf16.txt"
            arq_utf16.write_bytes(conteudo.encode("utf-16"))
            lido_utf16 = extrair_texto_arquivo_referencia(str(arq_utf16))
            self.assertIn("Seção de Informática", lido_utf16)
            self.assertIn(sha256, lido_utf16)

            arq_cp1252 = pasta / "laudo_cp1252.txt"
            arq_cp1252.write_bytes(conteudo.encode("cp1252"))
            lido_cp1252 = extrair_texto_arquivo_referencia(str(arq_cp1252))
            self.assertIn("Seção de Informática", lido_cp1252)
            self.assertIn(sha256, lido_cp1252)

    def test_extrair_texto_pdf_escaneado_sem_texto_retorna_aviso_forense(self):
        """Simula PDF composto apenas por imagens (extract_text vazio) e valida o aviso forense exibido."""
        class _FakePage:
            def extract_text(self):
                return "   \n  "

        class _FakeReader:
            def __init__(self, _path):
                self.pages = [_FakePage()]

        with (
            patch("extrator.validacao.custodia.HAS_PYPDF", True),
            patch("extrator.validacao.custodia.PdfReader", _FakeReader),
        ):
            aviso = extrair_texto_arquivo_referencia("digitalizado.pdf")

        self.assertIn("AVISO FORENSE", aviso)
        self.assertIn("escaneado", aviso)


class TestValidacaoNfe(unittest.TestCase):
    """Valida CNPJ, dígito verificador Módulo 11 de chaves SEFAZ e extração de NF-e em TXT, XLSX e DOCX."""

    def test_validar_cnpj(self):
        """Testa aceitação de CNPJ válido e rejeição de DV inválido, dígitos repetidos, tamanho incorreto e letras."""
        self.assertTrue(validar_cnpj("11222333000181"))
        self.assertFalse(validar_cnpj("11222333000182"))  # DV inválido
        self.assertFalse(validar_cnpj("00000000000000"))  # Todos dígitos iguais
        self.assertFalse(validar_cnpj("1122233300018"))   # Tamanho < 14
        self.assertFalse(validar_cnpj("1122233300018A"))  # Não numérico

    def test_validar_chave_nfe(self):
        """Valida chave NF-e de 44 dígitos correta e rejeita DV adulterado, UF/mês/modelo inválidos ou CNPJ inválido."""
        chave_ok = _gerar_chave_nfe_valida()
        self.assertTrue(validar_chave_nfe(chave_ok))

        # DV adulterado
        dv_errado = "0" if chave_ok[-1] != "0" else "1"
        self.assertFalse(validar_chave_nfe(chave_ok[:-1] + dv_errado))

        # UF inválida (99 e códigos inexistentes dentro da faixa 11..53 como 18, 20, 30, 40)
        self.assertFalse(validar_chave_nfe(_gerar_chave_nfe_valida(uf="99")))
        for uf_inexistente in ("18", "19", "20", "30", "34", "36", "40", "49"):
            with self.subTest(uf=uf_inexistente):
                self.assertFalse(validar_chave_nfe(_gerar_chave_nfe_valida(uf=uf_inexistente)))
        # Mês inválido (13), modelo inválido (99), CNPJ inválido
        self.assertFalse(validar_chave_nfe(_gerar_chave_nfe_valida(aamm="2613")))
        self.assertFalse(validar_chave_nfe(_gerar_chave_nfe_valida(modelo="99")))
        self.assertFalse(validar_chave_nfe(_gerar_chave_nfe_valida(cnpj="11222333000182")))

    def test_extrair_dados_nfe_xlsx_e_txt_em_subpasta_acentuada(self):
        """Extrai chave NF-e de XLSX e TXT em diretórios profundamente acentuados e confirma retorno None em TXT vazio."""
        chave_ok = _gerar_chave_nfe_valida(numero="000009876")
        with tempfile.TemporaryDirectory() as tmp:
            pasta = (
                Path(tmp)
                / "Evidências_Periciais_São_Paulo_Ação_Cautelar"
                / "Notas_Fiscais_Eletrônicas_Acentuação"
            )
            pasta.mkdir(parents=True, exist_ok=True)

            # 1) XLSX com xl/sharedStrings.xml
            arq_xlsx = pasta / "Planilha_Notas_Fiscais_2026.xlsx"
            shared_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f"<si><t>Chave NF-e: {chave_ok}</t></si>"
                "</sst>"
            )
            with zipfile.ZipFile(arq_xlsx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("xl/sharedStrings.xml", shared_xml.encode("utf-8"))

            res_xlsx = extrair_dados_nfe(str(arq_xlsx))
            self.assertIsNotNone(res_xlsx)
            self.assertEqual(len(res_xlsx), 1)
            self.assertTrue(res_xlsx[0]["valida"])
            self.assertEqual(res_xlsx[0]["chave"], chave_ok)
            self.assertEqual(res_xlsx[0]["numero"], "000009876")

            # 2) TXT UTF-8 em subpasta acentuada
            arq_txt = pasta / "Relatório_DANFE_Referência.txt"
            arq_txt.write_text(f"Documento fiscal: {chave_ok}\n", encoding="utf-8")
            res_txt = extrair_dados_nfe(str(arq_txt))
            self.assertIsNotNone(res_txt)
            self.assertTrue(res_txt[0]["valida"])
            self.assertEqual(res_txt[0]["chave"], chave_ok)

            # 3) TXT em CP1252 (ANSI Windows com acentos, sem BOM UTF-16)
            arq_cp1252 = pasta / "Relatório_DANFE_CP1252.txt"
            arq_cp1252.write_bytes(f"Relação de Notas — São Paulo: {chave_ok}\r\n".encode("cp1252"))
            res_cp1252 = extrair_dados_nfe(str(arq_cp1252))
            self.assertIsNotNone(res_cp1252)
            self.assertTrue(res_cp1252[0]["valida"])
            self.assertEqual(res_cp1252[0]["chave"], chave_ok)

            # 4) TXT vazio (exercita o fallback de leitura com errors='replace')
            arq_vazio = pasta / "Vazio_Acentuação.txt"
            arq_vazio.write_bytes(b"")
            self.assertIsNone(extrair_dados_nfe(str(arq_vazio)))

    def test_extrair_multiplas_chaves_consecutivas_em_txt_xlsx_e_docx(self):
        """Garante extração completa de várias chaves NF-e em sequência (TXT, XLSX, DOCX) sem perder notas após a 1ª."""
        chave1 = _gerar_chave_nfe_valida(numero="000001001", cnf="11111111")
        chave2 = _gerar_chave_nfe_valida(numero="000002002", cnf="22222222")
        chave3 = _gerar_chave_nfe_valida(numero="000003003", cnf="33333333")

        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp)

            # 1) TXT com chaves consecutivas uma por linha (e uma duplicata + prefixo numérico)
            arq_txt = pasta / "lista_chaves.txt"
            arq_txt.write_text(
                f"{chave1}\n{chave2}\n0099 {chave3}\n{chave1}\n",
                encoding="utf-8",
            )
            res_txt = extrair_dados_nfe(str(arq_txt))
            self.assertIsNotNone(res_txt)
            self.assertEqual([r["chave"] for r in res_txt], [chave1, chave2, chave3])
            self.assertEqual([r["numero"] for r in res_txt], ["000001001", "000002002", "000003003"])
            self.assertTrue(all(r["valida"] for r in res_txt))

            # 2) XLSX com células consecutivas contendo chaves (sem texto entre elas)
            arq_xlsx = pasta / "coluna_chaves.xlsx"
            shared_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f"<si><t>{chave1}</t></si>"
                f"<si><t>{chave2}</t></si>"
                f"<si><r><t>{chave3[:20]}</t></r><r><t>{chave3[20:]}</t></r></si>"
                "</sst>"
            )
            with zipfile.ZipFile(arq_xlsx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("xl/sharedStrings.xml", shared_xml.encode("utf-8"))

            res_xlsx = extrair_dados_nfe(str(arq_xlsx))
            self.assertIsNotNone(res_xlsx)
            self.assertEqual([r["chave"] for r in res_xlsx], [chave1, chave2, chave3])

            # 3) DOCX com parágrafos consecutivos (incluindo chave partida em dois runs <w:t>)
            arq_docx = pasta / "relatorio_notas.docx"
            doc_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body>"
                f"<w:p><w:r><w:t>{chave1}</w:t></w:r></w:p>"
                f"<w:p><w:r><w:t>{chave2[:22]}</w:t></w:r><w:r><w:t>{chave2[22:]}</w:t></w:r></w:p>"
                "</w:body>"
                "</w:document>"
            )
            with zipfile.ZipFile(arq_docx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("word/document.xml", doc_xml.encode("utf-8"))

            res_docx = extrair_dados_nfe(str(arq_docx))
            self.assertIsNotNone(res_docx)
            self.assertEqual([r["chave"] for r in res_docx], [chave1, chave2])

            # 4) Bloco numérico longo sem nenhuma chave válida continua sendo reportado como inválido
            arq_inv = pasta / "bloco_invalido.txt"
            bloco_invalido = "9" * 50
            arq_inv.write_text(f"Codigo: {bloco_invalido}\n", encoding="utf-8")
            res_inv = extrair_dados_nfe(str(arq_inv))
            self.assertEqual(res_inv, [{"chave": bloco_invalido, "numero": None, "valida": False}])

    def test_extrair_dados_nfe_xlsx_com_inline_str_e_formula_str_sem_shared_strings(self):
        """Valida extração de chaves NF-e em XLSX de ERP com inlineStr e t='str' sem xl/sharedStrings.xml."""
        chave1 = _gerar_chave_nfe_valida(numero="000007001", cnf="11112222")
        chave2 = _gerar_chave_nfe_valida(numero="000007002", cnf="33334444")

        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1">'
            f'<c r="A1" t="inlineStr"><is><t>{chave1}</t></is></c>'
            f'<c r="A2" t="str"><f>A1</f><v>{chave2}</v></c>'
            "</row>"
            "</sheetData>"
            "</worksheet>"
        )
        with tempfile.TemporaryDirectory() as tmp:
            arq_xlsx = Path(tmp) / "erp_notas.xlsx"
            with zipfile.ZipFile(arq_xlsx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("xl/worksheets/sheet1.xml", sheet_xml.encode("utf-8"))

            res = extrair_dados_nfe(str(arq_xlsx))
            self.assertIsNotNone(res)
            self.assertEqual([r["chave"] for r in res], [chave1, chave2])
            self.assertTrue(all(r["valida"] for r in res))

    def test_extrair_dados_nfe_arquivo_sem_extensao_em_pasta_com_ponto(self):
        """Valida que extrair_dados_nfe ignora pontos no nome da pasta ao identificar a extensão do arquivo."""
        chave = _gerar_chave_nfe_valida(numero="000009999", cnf="87654321")
        with tempfile.TemporaryDirectory() as tmp:
            pasta_com_ponto = Path(tmp) / "Dr. Joao.pdf"
            pasta_com_ponto.mkdir()
            arq_sem_ext = pasta_com_ponto / "documento_sem_extensao"
            arq_sem_ext.write_text(f"Chave de Acesso: {chave}\n", encoding="utf-8")

            # Sem MIME, o arquivo não tem extensão (não deve ser confundido com '.pdf' da pasta)
            self.assertIsNone(extrair_dados_nfe(str(arq_sem_ext)))
            # Com MIME real text/plain, extrai normalmente a chave
            res = extrair_dados_nfe(str(arq_sem_ext), mime_real="text/plain")
            self.assertIsNotNone(res)
            self.assertEqual(res[0]["chave"], chave)


if __name__ == "__main__":
    unittest.main()
