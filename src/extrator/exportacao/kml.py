# -*- coding: utf-8 -*-
"""Geração e gravação pura de arquivos KML (pontos e polígono de perímetro)."""

import html
import math
import os

from ..caminhos import obter_caminho_io_windows


def _escapar_xml(valor) -> str:
    """Escapa texto para inserção segura em nós XML/KML."""
    return html.escape(str(valor), quote=True)


def _sanitizar_dados_kml(dados_kml_sujos: dict) -> dict:
    """Retorna cópia dos metadados KML com todos os valores escapados para XML."""
    return {k: _escapar_xml(v) if v is not None else None for k, v in dados_kml_sujos.items()}


def gerar_kml_pontos(coordenadas_gps, dados_kml_sujos: dict) -> str:
    """Monta o XML KML minificado contendo um Placemark por coordenada de evidência."""
    # Higieniza os dados digitados pelo usuário para não corromper o XML do KML
    dados_kml = _sanitizar_dados_kml(dados_kml_sujos)

    # Formatação segura para o My Maps (Bullet points em linha única para não grudar)
    nome_doc = f"Pontos - {dados_kml['caso']} ({dados_kml['laudo']})"
    desc_doc = f"Laudo: {dados_kml['laudo']} • Operação: {dados_kml['caso']} • Usuário: {dados_kml['perito']} • Descrição: {dados_kml['descricao']}"

    # Usa o texto do usuário se houver, senão aplica o genérico
    desc_usuario = dados_kml['descricao']
    desc_placemark = desc_usuario if desc_usuario != "Sem descrição adicional." else "Ponto de interesse extraído dos metadados."

    # Cabeçalho padrão obrigatório do KML (Minificado)
    kml_content = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<kml xmlns="http://www.opengis.net/kml/2.2" xmlns:gx="http://www.google.com/kml/ext/2.2" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://www.opengis.net/kml/2.2 https://developers.google.com/kml/schema/kml22gx.xsd">',
        f'<Document><name>{nome_doc}</name><description>{desc_doc}</description>'
    ]

    # Cria um alfinete (Placemark) para cada arquivo, usando ExtendedData para criar uma tabela nativa
    for caminho_completo, lat, lon in coordenadas_gps:
        nome_arquivo = _escapar_xml(os.path.basename(caminho_completo))
        caminho_completo_xml = _escapar_xml(caminho_completo)
        lat_float = float(lat)
        lon_float = float(lon)

        # Injeta a variável {desc_placemark} dinamicamente na tag <description>
        kml_content.append(
            f'<Placemark><name>{nome_arquivo}</name><description>{desc_placemark}</description><ExtendedData><Data name="Caminho Original"><value>{caminho_completo_xml}</value></Data></ExtendedData><Point><coordinates>{lon_float:.6f},{lat_float:.6f}</coordinates></Point></Placemark>')

    kml_content.append('</Document></kml>')
    return "".join(kml_content)


def salvar_kml_pontos(caminho_salvar: str, coordenadas_gps, dados_kml_sujos: dict) -> None:
    """Gera e grava o arquivo KML de pontos em disco usando caminho seguro para MAX_PATH."""
    caminho_salvar_seguro = obter_caminho_io_windows(caminho_salvar)
    conteudo = gerar_kml_pontos(coordenadas_gps, dados_kml_sujos)
    with open(caminho_salvar_seguro, 'w', encoding='utf-8') as f:
        # Junta tudo sem quebras de linha
        f.write(conteudo)


def extrair_pontos_unicos(coordenadas_gps) -> list[tuple[float, float]]:
    """Extrai coordenadas (lat, lon) únicas em ponto flutuante."""
    return list(set((float(lat), float(lon)) for _, lat, lon in coordenadas_gps))


def ordenar_pontos_perimetro(pontos: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """Ordena coordenadas angularmente ao redor do centroide para formar o perímetro."""
    # =========================================================
    # INTELIGÊNCIA ESPACIAL: ORDENAÇÃO ANGULAR PARA PERÍMETRO
    # =========================================================
    centro_lat = sum(p[0] for p in pontos) / len(pontos)
    centro_lon = sum(p[1] for p in pontos) / len(pontos)

    def calcular_angulo(ponto):
        return math.atan2(ponto[0] - centro_lat, ponto[1] - centro_lon)

    return sorted(pontos, key=calcular_angulo)


def gerar_kml_poligono(pontos: list[tuple[float, float]], dados_kml: dict) -> str:
    """Monta o XML KML minificado de polígono de área periciada com perímetro ordenado."""
    pontos_ordenados = ordenar_pontos_perimetro(pontos)
    dados_escapados = _sanitizar_dados_kml(dados_kml)

    # Formatação segura para a pasta Document
    nome_doc = f"Polígono - {dados_escapados['caso']} ({dados_escapados['laudo']})"
    desc_doc = f"Laudo: {dados_escapados['laudo']} • Operação: {dados_escapados['caso']} • Usuário: {dados_escapados['perito']} • Descrição: {dados_escapados['descricao']}"

    # Usa o texto do usuário se houver, senão aplica o genérico
    desc_usuario = dados_escapados['descricao']
    desc_placemark = desc_usuario if desc_usuario != "Sem descrição adicional." else "Perímetro geográfico da área periciada."

    # Estrutura base do KML com ExtendedData gerando uma TABELA NATIVA
    kml_content = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<kml xmlns="http://www.opengis.net/kml/2.2" xmlns:gx="http://www.google.com/kml/ext/2.2" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://www.opengis.net/kml/2.2 https://developers.google.com/kml/schema/kml22gx.xsd">',
        f'<Document><name>{nome_doc}</name><description>{desc_doc}</description>',
        f'<Placemark><name>Área Mapeada</name><description>{desc_placemark}</description>',
        '<ExtendedData>',
        f'<Data name="Laudo"><value>{dados_escapados["laudo"]}</value></Data>',
        f'<Data name="Operação"><value>{dados_escapados["caso"]}</value></Data>',
        f'<Data name="Usuário"><value>{dados_escapados["perito"]}</value></Data>',
        '</ExtendedData>',
        '<Polygon><outerBoundaryIs><LinearRing><coordinates>'
    ]

    lista_coordenadas_kml = []
    for lat, lon in pontos_ordenados:
        lista_coordenadas_kml.append(f"{lon:.6f},{lat:.6f}")

    primeiro_ponto = lista_coordenadas_kml[0]
    lista_coordenadas_kml.append(primeiro_ponto)

    # O espaço simples entre as coordenadas é exigido pelo padrão KML
    linha_coordenadas = " ".join(lista_coordenadas_kml)
    kml_content.append(linha_coordenadas)

    kml_content.append('</coordinates></LinearRing></outerBoundaryIs></Polygon></Placemark></Document></kml>')
    return "".join(kml_content)


def salvar_kml_poligono(caminho_salvar: str, pontos: list[tuple[float, float]], dados_kml: dict) -> None:
    """Gera e grava o arquivo KML de polígono em disco usando caminho seguro para MAX_PATH."""
    caminho_salvar_seguro = obter_caminho_io_windows(caminho_salvar)
    conteudo = gerar_kml_poligono(pontos, dados_kml)
    with open(caminho_salvar_seguro, 'w', encoding='utf-8') as f:
        # Junta tudo sem quebras de linha
        f.write(conteudo)
