# -*- coding: utf-8 -*-
"""Exportação pura de Notas Fiscais Eletrônicas em CSV UTF-8 BOM compatível com Excel."""

import csv

# Dicionários de tradução forense
MAPA_UF = {
    '11': 'Rondônia (RO)', '12': 'Acre (AC)', '13': 'Amazonas (AM)', '14': 'Roraima (RR)',
    '15': 'Pará (PA)', '16': 'Amapá (AP)', '17': 'Tocantins (TO)', '21': 'Maranhão (MA)',
    '22': 'Piauí (PI)', '23': 'Ceará (CE)', '24': 'Rio Grande do Norte (RN)',
    '25': 'Paraíba (PB)', '26': 'Pernambuco (PE)', '27': 'Alagoas (AL)', '28': 'Sergipe (SE)',
    '29': 'Bahia (BA)', '31': 'Minas Gerais (MG)', '32': 'Espírito Santo (ES)',
    '33': 'Rio de Janeiro (RJ)', '35': 'São Paulo (SP)', '41': 'Paraná (PR)',
    '42': 'Santa Catarina (SC)', '43': 'Rio Grande do Sul (RS)', '50': 'Mato Grosso do Sul (MS)',
    '51': 'Mato Grosso (MT)', '52': 'Goiás (GO)', '53': 'Distrito Federal (DF)'
}

MAPA_MODELO = {
    '55': 'NF-e', '57': 'CT-e', '58': 'MDF-e', '59': 'CF-e-SAT', '65': 'NFC-e', '67': 'CT-e OS'
}


def exportar_notas_fiscais_csv(caminho_arquivo: str, notas_fiscais: list[dict]) -> None:
    """Grava planilha compatível com Excel (CSV UTF-8 BOM) com as notas fiscais extraídas."""
    # utf-8-sig injeta o BOM, forçando o Excel a ler acentos e colunas automaticamente
    with open(caminho_arquivo, mode='w', newline='', encoding='utf-8-sig') as arquivo_csv:
        writer = csv.writer(arquivo_csv, delimiter=';')

        # Cabeçalho da Planilha
        writer.writerow(
            ["Arquivo de Origem", "Chave de Acesso", "UF", "Mês/Ano", "CNPJ Emitente", "Modelo", "Série",
             "Número da Nota"])

        for nf in notas_fiscais:
            arquivo = nf.get('arquivo', '')
            chave = nf.get('chave', '')
            numero = nf.get('numero', '')

            uf = mes_ano = cnpj = modelo = serie = ""

            if chave and len(chave) == 44:
                cod_uf = chave[0:2]
                uf = MAPA_UF.get(cod_uf, cod_uf)
                mes_ano = f"{chave[4:6]}/20{chave[2:4]}"
                cnpj = f"{chave[6:8]}.{chave[8:11]}.{chave[11:14]}/{chave[14:18]}-{chave[18:20]}"
                cod_modelo = chave[20:22]
                modelo = MAPA_MODELO.get(cod_modelo, cod_modelo)
                serie = str(int(chave[22:25]))

            # Grava de forma a preservar os zeros usando marcação de string no Excel (opcional) ou texto direto
            writer.writerow([arquivo, f'="{chave}"' if chave else "", uf, mes_ano, cnpj, modelo, serie,
                             f'="{numero}"' if numero else ""])
