# -*- coding: utf-8 -*-
"""Testes dos exportadores puros de CSV (NF-e) e KML (pontos e polígono)."""

import csv
import math
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

import tests  # noqa: F401 - garante src/ em sys.path
from extrator import constantes
from extrator.exportacao import csv_nfe
from extrator.exportacao.csv_nfe import exportar_notas_fiscais_csv
from extrator.exportacao.kml import (
    extrair_pontos_unicos,
    ordenar_pontos_perimetro,
    salvar_kml_poligono,
    salvar_kml_pontos,
)

KML_NS = {"kml": "http://www.opengis.net/kml/2.2"}


class TestExportacaoCsvNfe(unittest.TestCase):
    """Valida os mapas fiscais centralizados e a exportação de NF-e para CSV compatível com Excel."""

    def test_mapas_fiscais_centralizados_e_consistentes(self):
        """Confirma consistência das 27 UFs e modelos SEFAZ e garante reuso direto sem duplicação em csv_nfe."""
        self.assertEqual(len(constantes.MAPA_UF), 27)
        self.assertEqual(constantes.MAPA_UF["35"], "São Paulo (SP)")
        self.assertEqual(constantes.MAPA_UF["53"], "Distrito Federal (DF)")

        chaves_modelo = {"55", "57", "58", "59", "65", "67"}
        self.assertEqual(set(constantes.MAPA_MODELO.keys()), chaves_modelo)
        self.assertEqual(set(constantes.MAPA_MODELO_DETALHADO.keys()), chaves_modelo)
        for cod in chaves_modelo:
            self.assertTrue(
                constantes.MAPA_MODELO_DETALHADO[cod].startswith(constantes.MAPA_MODELO[cod])
            )

        # Garante mesma referência importada em csv_nfe (sem duplicação)
        self.assertIs(csv_nfe.MAPA_UF, constantes.MAPA_UF)
        self.assertIs(csv_nfe.MAPA_MODELO, constantes.MAPA_MODELO)

    def test_csv_nfe_bom_cabecalho_e_linha_sintetica(self):
        """Gera CSV de NF-e e valida BOM UTF-8, separador ';', cabeçalho, decodificação de chave e preservação de zeros."""
        chave_44 = "35260311222333000181550010000012341123456789"
        notas = [
            {
                "arquivo": "danfe_são_paulo.pdf",
                "chave": chave_44,
                "numero": "000001234",
            }
        ]

        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "notas_exportadas.csv"
            exportar_notas_fiscais_csv(str(destino), notas)

            raw_bytes = destino.read_bytes()
            self.assertTrue(raw_bytes.startswith(b"\xef\xbb\xbf"), "CSV deve conter BOM UTF-8")

            texto = raw_bytes.decode("utf-8-sig")
            linhas = list(csv.reader(texto.splitlines(), delimiter=";"))
            self.assertEqual(len(linhas), 2)
            self.assertEqual(
                linhas[0],
                [
                    "Arquivo de Origem",
                    "Chave de Acesso",
                    "UF",
                    "Mês/Ano",
                    "CNPJ Emitente",
                    "Modelo",
                    "Série",
                    "Número da Nota",
                ],
            )
            self.assertEqual(
                linhas[1],
                [
                    "danfe_são_paulo.pdf",
                    f'="{chave_44}"',
                    "São Paulo (SP)",
                    "03/2026",
                    "11.222.333/0001-81",
                    "NF-e",
                    "1",
                    '="000001234"',
                ],
            )


class TestExportacaoKml(unittest.TestCase):
    """Valida ordenação espacial de perímetro e geração de arquivos KML (pontos e polígono) com escape XML."""

    def setUp(self):
        self.dados = {
            "caso": "Operação A & B <Teste> \"Aspas\" 'Simples'",
            "laudo": "Laudo #12 & <34> 'A'",
            "perito": "Perito <João> & \"Maria\"",
            "descricao": "Descrição com & <tag> \"duplas\" e 'simples'",
        }
        self.nome_evidencia = "Foto & <1> \"orig\" 'final'.jpg"
        self.caminho_evidencia = "C:\\Evidências\\Pasta A & B\\" + self.nome_evidencia
        self.coordenadas = [
            (self.caminho_evidencia, -23.550520, -46.633308),
            ("C:\\Evidências\\Pasta C & D\\Foto <2>.jpg", -23.551520, -46.634308),
            ("C:\\Evidências\\Pasta E & F\\Foto '3'.jpg", -23.552520, -46.632308),
        ]

    def _assert_sem_duplo_escape(self, xml_raw: str):
        for padrao in ("&amp;amp;", "&amp;lt;", "&amp;gt;", "&amp;quot;", "&amp;#x27;"):
            self.assertNotIn(padrao, xml_raw, f"Duplo escape detectado: {padrao}")

    def test_ordenacao_angular_perimetro(self):
        """Verifica que vértices embaralhados são ordenados angularmente ao redor do centróide sem cruzar arestas."""
        # Vértices de um quadrado centrados em (0, 0) em ordem embaralhada
        pontos_desordenados = [(1.0, 1.0), (-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0)]
        ordenados = ordenar_pontos_perimetro(pontos_desordenados)
        angulos = [math.atan2(lat, lon) for lat, lon in ordenados]
        self.assertEqual(angulos, sorted(angulos))

    def test_kml_pontos_escape_xml_e_parse(self):
        """Gera KML de pontos com caracteres XML especiais (&, <, >, aspas) e confirma XML válido sem duplo escape."""
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "pontos.kml"
            salvar_kml_pontos(str(destino), self.coordenadas, self.dados)

            xml_raw = destino.read_text(encoding="utf-8")
            self._assert_sem_duplo_escape(xml_raw)

            root = ET.fromstring(xml_raw)
            doc = root.find("kml:Document", KML_NS)
            self.assertIsNotNone(doc)
            self.assertEqual(
                doc.find("kml:name", KML_NS).text,
                f"Pontos - {self.dados['caso']} ({self.dados['laudo']})",
            )

            placemarks = doc.findall("kml:Placemark", KML_NS)
            self.assertEqual(len(placemarks), 3)
            pm0 = placemarks[0]
            self.assertEqual(pm0.find("kml:name", KML_NS).text, self.nome_evidencia)
            self.assertEqual(pm0.find("kml:description", KML_NS).text, self.dados["descricao"])
            val_caminho = pm0.find(
                "kml:ExtendedData/kml:Data[@name='Caminho Original']/kml:value", KML_NS
            )
            self.assertIsNotNone(val_caminho)
            self.assertEqual(val_caminho.text, self.caminho_evidencia)

    def test_kml_poligono_escape_xml_e_parse(self):
        """Gera KML de polígono com metadados escapados e confirma XML válido com anel fechado (início == fim)."""
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "poligono.kml"
            pontos = extrair_pontos_unicos(self.coordenadas)
            salvar_kml_poligono(str(destino), pontos, self.dados)

            xml_raw = destino.read_text(encoding="utf-8")
            self._assert_sem_duplo_escape(xml_raw)

            root = ET.fromstring(xml_raw)
            doc = root.find("kml:Document", KML_NS)
            self.assertIsNotNone(doc)
            self.assertEqual(
                doc.find("kml:name", KML_NS).text,
                f"Polígono - {self.dados['caso']} ({self.dados['laudo']})",
            )

            pm = doc.find("kml:Placemark", KML_NS)
            self.assertIsNotNone(pm)
            self.assertEqual(pm.find("kml:description", KML_NS).text, self.dados["descricao"])
            for campo, chave in (("Laudo", "laudo"), ("Operação", "caso"), ("Usuário", "perito")):
                no = pm.find(f"kml:ExtendedData/kml:Data[@name='{campo}']/kml:value", KML_NS)
                self.assertIsNotNone(no)
                self.assertEqual(no.text, self.dados[chave])

            # Anel fechado: primeiro e último vértices idênticos
            coords_txt = pm.find(
                "kml:Polygon/kml:outerBoundaryIs/kml:LinearRing/kml:coordinates", KML_NS
            ).text.strip()
            vertices = coords_txt.split()
            self.assertEqual(len(vertices), 4)
            self.assertEqual(vertices[0], vertices[-1])


if __name__ == "__main__":
    unittest.main()
