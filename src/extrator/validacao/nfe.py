# -*- coding: utf-8 -*-
import re
import zipfile
import xml.etree.ElementTree as ET

from ..caminhos import obter_caminho_io_windows
from ..constantes import MAPA_MODELO, MAPA_UF
from ..forense.bibliotecas import HAS_PYPDF, PdfReader


def extrair_dados_nfe(caminho_arquivo, mime_real=None):
    """Busca Número e Chave de Acesso de Notas Fiscais mapeando o formato real (Magic Bytes)."""
    caminho_seguro = obter_caminho_io_windows(caminho_arquivo)

    extensao_original = str(caminho_arquivo).lower().split('.')[-1]
    extensao_operacional = extensao_original
    resultados = []
    texto_bruto = ""

    # Sobrescreve a extensão operacional com base no MIME Type real detectado (Fura o disfarce)
    if mime_real:
        if 'application/pdf' in mime_real:
            extensao_operacional = 'pdf'
        elif 'wordprocessingml' in mime_real:
            extensao_operacional = 'docx'
        elif 'spreadsheetml' in mime_real:
            extensao_operacional = 'xlsx'
        elif any(m in mime_real for m in ['text/', 'message/rfc822', 'application/xml', 'application/json']):
            extensao_operacional = 'txt'

    try:
        # ==========================================
        # 1. EXTRAÇÃO DE TEXTO BRUTO (Todos os formatos)
        # ==========================================
        if extensao_operacional == 'pdf' and HAS_PYPDF:
            reader = PdfReader(caminho_seguro)
            for page in reader.pages:
                txt = page.extract_text()
                if txt: texto_bruto += txt + " "

            # Se após varrer o PDF inteiro não houver nenhum caractere, é um PDF Escaneado/Imagem
            if not texto_bruto.strip():
                return [{"erro_pdf_imagem": True}]

        elif extensao_operacional == 'docx':
            try:
                with zipfile.ZipFile(caminho_seguro) as z:
                    xml_content = z.read('word/document.xml')
                    tree = ET.fromstring(xml_content)
                    paragrafos = []
                    for p_node in tree.iter():
                        if p_node.tag.endswith('}p'):
                            texto_p = "".join(
                                t_node.text for t_node in p_node.iter()
                                if t_node.tag.endswith('}t') and t_node.text
                            )
                            if texto_p:
                                paragrafos.append(texto_p)
                    if paragrafos:
                        texto_bruto = "\n|\n".join(paragrafos)
                    else:
                        textos = [node.text for node in tree.iter() if node.tag.endswith('}t') and node.text]
                        texto_bruto = " ".join(textos)
            except Exception:
                pass

        elif extensao_operacional == 'xlsx':
            try:
                with zipfile.ZipFile(caminho_seguro) as z:
                    if 'xl/sharedStrings.xml' in z.namelist():
                        xml_content = z.read('xl/sharedStrings.xml')
                        tree = ET.fromstring(xml_content)
                        itens = []
                        for si_node in tree.iter():
                            if si_node.tag.endswith('}si'):
                                texto_si = "".join(
                                    t_node.text for t_node in si_node.iter()
                                    if t_node.tag.endswith('}t') and t_node.text
                                )
                                if texto_si:
                                    itens.append(texto_si)
                        texto_bruto = "\n|\n".join(itens)
            except Exception:
                pass

        elif extensao_operacional in ['txt', 'csv', 'json', 'log', 'eml', 'xml']:
            codificacoes = ['utf-8', 'utf-16', 'cp1252', 'latin-1']
            for cod in codificacoes:
                try:
                    with open(caminho_seguro, 'r', encoding=cod) as f:
                        texto_bruto = f.read()
                    break
                except UnicodeDecodeError:
                    continue
            if not texto_bruto:
                with open(caminho_seguro, 'r', encoding='utf-8', errors='replace') as f:
                    texto_bruto = f.read()

        # ==========================================
        # 2. EXTRAÇÃO VIA REGEX E VALIDAÇÃO (Módulo 11)
        # ==========================================
        if texto_bruto:
            blocos_processados = set()
            chaves_validas_vistas = set()

            # Varre o texto atrás de blocos contínuos de 44 OU MAIS dígitos
            for match_bloco in re.finditer(r'(?:\d[\s.-]*){44,}', texto_bruto):
                bloco_limpo = re.sub(r'[^\d]', '', match_bloco.group(0))

                if bloco_limpo in blocos_processados:
                    continue
                blocos_processados.add(bloco_limpo)

                nota_valida_encontrada = False

                # Desliza uma janela de 44 dígitos ao longo do bloco inteiro,
                # avançando 44 posições após cada chave válida para não perder chaves consecutivas
                i = 0
                limite = len(bloco_limpo) - 44
                while i <= limite:
                    candidata = bloco_limpo[i:i + 44]

                    if validar_chave_nfe(candidata):
                        nota_valida_encontrada = True
                        if candidata not in chaves_validas_vistas:
                            chaves_validas_vistas.add(candidata)
                            numero = candidata[25:34]
                            resultados.append({"chave": candidata, "numero": numero, "valida": True})
                        i += 44
                    else:
                        i += 1

                # Se nenhuma sequência dentro do bloco passar na validação, devolve o bloco completo
                if not nota_valida_encontrada:
                    resultados.append({"chave": bloco_limpo, "numero": None, "valida": False})

        return resultados if resultados else None

    except Exception:
        pass

    return None


def validar_chave_nfe(chave_completa: str) -> bool:
    """Valida o Dígito Verificador (Módulo 11) de uma Chave de Acesso SEFAZ."""
    # Passo 1: Validação básica estrutural
    if not chave_completa or len(chave_completa) != 44 or not chave_completa.isdigit():
        return False

    # Validação estrutural de campos fixos da SEFAZ usando tabelas oficiais centralizadas
    if chave_completa[0:2] not in MAPA_UF:
        return False

    mes = int(chave_completa[4:6])
    if mes < 1 or mes > 12:
        return False

    if chave_completa[20:22] not in MAPA_MODELO:
        return False

    soma = 0
    peso = 2

    # Passo 2: Multiplicação e Soma (da direita para a esquerda, ignorando o 44º dígito)
    for i in range(42, -1, -1):
        soma += int(chave_completa[i]) * peso
        peso += 1
        if peso > 9:
            peso = 2  # Reinicia o ciclo de pesos

    # Passos 3 e 4: Divisão, Resto e Definição do DV
    resto = soma % 11
    dv_calculado = 0 if resto in (0, 1) else 11 - resto

    # Passo 5: Confronto dos valores do DV Geral da Chave
    if dv_calculado != int(chave_completa[43]):
        return False

    # Passo 6: Extração e Validação do CNPJ Embutido
    # O CNPJ na chave padrão SEFAZ está entre as posições 7 e 20 (índices 6 a 19)
    cnpj_embutido = chave_completa[6:20]

    return validar_cnpj(cnpj_embutido)


def validar_cnpj(cnpj: str) -> bool:
    """Valida a estrutura e os dígitos verificadores de um CNPJ."""
    if not cnpj or len(cnpj) != 14 or not cnpj.isdigit():
        return False

    # Rejeita falsos positivos clássicos onde todos os números são iguais (ex: 00000000000000)
    # Esses números passam matematicamente no Módulo 11, mas são CNPJs inválidos.
    if cnpj == cnpj[0] * 14:
        return False

    # Validação do 1º Dígito Verificador
    pesos_1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    soma_1 = sum(int(cnpj[i]) * pesos_1[i] for i in range(12))
    dv_1 = 11 - (soma_1 % 11)
    dv_1 = 0 if dv_1 >= 10 else dv_1

    if int(cnpj[12]) != dv_1:
        return False

    # Validação do 2º Dígito Verificador
    pesos_2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    soma_2 = sum(int(cnpj[i]) * pesos_2[i] for i in range(13))
    dv_2 = 11 - (soma_2 % 11)
    dv_2 = 0 if dv_2 >= 10 else dv_2

    return int(cnpj[13]) == dv_2
