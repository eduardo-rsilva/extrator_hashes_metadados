# -*- coding: utf-8 -*-
import os
import re
import zipfile
import xml.etree.ElementTree as ET

from ..caminhos import obter_caminho_io_windows
from ..forense.bibliotecas import HAS_PYPDF, PdfReader


_TAMANHOS_HASH_VALIDOS = frozenset({32, 40, 64, 96, 128})
_ROTULO_ALGO_POR_TAMANHO = {
    64: re.compile(r'sha[\s\-_]?256', re.IGNORECASE),
    96: re.compile(r'sha[\s\-_]?384', re.IGNORECASE),
    128: re.compile(r'sha[\s\-_]?512', re.IGNORECASE),
}
_REGEX_PAR_HEX_QUEBRA_LINHA = re.compile(
    r'(?<![a-fA-F0-9])([a-fA-F0-9]{10,})[ \t]*[\r\n]+[ \t]*([a-fA-F0-9]{10,})(?![a-fA-F0-9])'
)


def _reunir_hashes_quebrados_pdf(texto: str) -> str:
    """Reúne hashes partidos por quebra de linha (ex.: extração de PDF) sem fundir hashes completos consecutivos."""
    # 1. Limpa caracteres invisíveis que o extrator de PDF injeta secretamente
    texto = re.sub(r'[\u200b\u200e\u200f\x00]', '', texto)

    pos = 0
    while True:
        # Procura exclusivamente pares de tokens hexadecimais separados por quebra de linha real
        # (jamais funde hashes separados por espaço/tab na mesma linha).
        match = _REGEX_PAR_HEX_QUEBRA_LINHA.search(texto, pos)
        if not match:
            break

        p1 = match.group(1)
        p2 = match.group(2)
        combinado = p1 + p2
        tam_comb = len(combinado)
        start_idx = match.start()

        deve_fundir = False
        if tam_comb in _TAMANHOS_HASH_VALIDOS:
            ambos_completos = (len(p1) in _TAMANHOS_HASH_VALIDOS) and (len(p2) in _TAMANHOS_HASH_VALIDOS)
            if not ambos_completos:
                # Pelo menos um fragmento não é hash completo (ex.: 48+16, 40+24, 70+58) -> quebra real
                deve_fundir = True
            else:
                # Ambos têm tamanho de hash completo (ex.: 32+32, 64+64, 32+64).
                # Só funde se o prefixo da linha de p1 declarar explicitamente o algoritmo maior
                # (ex.: "SHA-256: <32 chars>\n<32 chars>" ou "SHA-512: <64 chars>\n<64 chars>").
                inicio_linha = texto.rfind('\n', 0, start_idx) + 1
                prefixo_linha = texto[inicio_linha:start_idx]
                padrao_rotulo = _ROTULO_ALGO_POR_TAMANHO.get(tam_comb)
                if padrao_rotulo is not None and padrao_rotulo.search(prefixo_linha):
                    deve_fundir = True

        if deve_fundir:
            end_idx = match.end()
            texto = texto[:start_idx] + combinado + texto[end_idx:]
            pos = 0
        else:
            # Avança após p1 para permitir avaliar p2 em relação ao próximo token sem loop infinito
            pos = start_idx + len(p1)

    return texto


def extrair_texto_arquivo_referencia(caminho: str) -> str:
    """Extrai texto de laudos/listagens de referência (PDF, DOCX, XLSX ou texto puro) sem depender de UI."""
    extensao = os.path.splitext(caminho)[1].lstrip('.').lower()
    caminho_io = obter_caminho_io_windows(caminho)
    texto_extraido = ""

    # 1. LEITURA DE PDF
    if extensao == 'pdf':
        if not HAS_PYPDF or PdfReader is None:
            return (
                "⚠️ [BIBLIOTECA AUSENTE]\n"
                "A biblioteca 'pypdf' não está disponível neste ambiente para ler arquivos PDF.\n\n"
                "Por favor, copie e cole os hashes do documento manualmente aqui."
            )
        reader = PdfReader(caminho_io)
        for page in reader.pages:
            texto_pagina = page.extract_text()
            if texto_pagina:
                texto_extraido += texto_pagina + "\n"

        texto_extraido = _reunir_hashes_quebrados_pdf(texto_extraido)

        # Aviso de PDF Escaneado (Imagem)
        if not texto_extraido.strip():
            texto_extraido = (
                "⚠️ [AVISO FORENSE]\n"
                "Nenhum texto digital detectado neste PDF.\n\n"
                "O arquivo parece ser um documento escaneado (composto apenas por imagens). "
                "Por favor, copie e cole os hashes do documento original manualmente aqui."
            )

    # 2. LEITURA NATIVA DE WORD MODERNO (DOCX)
    elif extensao == 'docx':
        try:
            with zipfile.ZipFile(caminho_io) as z:
                xml_content = z.read('word/document.xml')
                tree = ET.fromstring(xml_content)
                textos = []
                # Itera sobre os parágrafos para não quebrar palavras ao meio
                for p_node in tree.iter():
                    if p_node.tag.endswith('}p'):
                        texto_paragrafo = ""
                        for t_node in p_node.iter():
                            if t_node.tag.endswith('}t') and t_node.text:
                                texto_paragrafo += t_node.text
                        if texto_paragrafo:
                            textos.append(texto_paragrafo)
                texto_extraido = "\n".join(textos)
        except zipfile.BadZipFile:
            texto_extraido = "⚠️ Erro: O arquivo DOCX está corrompido."

    # 3. LEITURA NATIVA DE EXCEL MODERNO (XLSX)
    elif extensao == 'xlsx':
        try:
            with zipfile.ZipFile(caminho_io) as z:
                nomes_zip = z.namelist()
                textos = []

                # 1) Tabela compartilhada padrão (xl/sharedStrings.xml)
                if 'xl/sharedStrings.xml' in nomes_zip:
                    try:
                        tree = ET.fromstring(z.read('xl/sharedStrings.xml'))
                        for si_node in tree.iter():
                            if si_node.tag.endswith('}si') or si_node.tag == 'si':
                                texto_item = "".join(
                                    t_node.text for t_node in si_node.iter()
                                    if (t_node.tag.endswith('}t') or t_node.tag == 't') and t_node.text
                                )
                                if texto_item:
                                    textos.append(texto_item)
                    except ET.ParseError:
                        pass

                # 2) Células inlineStr e resultados textuais de fórmulas (t="str") nas abas
                sheets = sorted(
                    nome for nome in nomes_zip
                    if nome.lower().startswith('xl/worksheets/') and nome.lower().endswith('.xml')
                )
                for sheet_name in sheets:
                    try:
                        tree_sheet = ET.fromstring(z.read(sheet_name))
                    except ET.ParseError:
                        continue
                    for c_node in tree_sheet.iter():
                        if not (c_node.tag.endswith('}c') or c_node.tag == 'c'):
                            continue
                        tipo_cel = c_node.attrib.get('t', '')
                        if tipo_cel == 'inlineStr':
                            texto_inline = "".join(
                                t_node.text for t_node in c_node.iter()
                                if (t_node.tag.endswith('}t') or t_node.tag == 't') and t_node.text
                            )
                            if texto_inline:
                                textos.append(texto_inline)
                        elif tipo_cel == 'str':
                            for filho in c_node:
                                if (filho.tag.endswith('}v') or filho.tag == 'v') and filho.text:
                                    textos.append(filho.text)
                                    break

                texto_extraido = "\n".join(textos)
        except zipfile.BadZipFile:
            texto_extraido = "⚠️ Erro: O arquivo XLSX está corrompido."

    # 4. AVISO PARA FORMATOS LEGADOS (DOC / XLS)
    elif extensao in ['doc', 'xls']:
        texto_extraido = (
            f"⚠️ [FORMATO LEGADO NÃO SUPORTADO]\n"
            f"O formato (.{extensao}) possui uma estrutura binária fechada.\n\n"
            f"Para garantir a precisão da extração sem corromper os hashes, abra o arquivo no Office e "
            f"copie/cole o texto aqui, ou salve-o como PDF e arraste novamente."
        )

    # 5. ARQUIVOS DE TEXTO COMUNS (TXT, CSV)
    else:
        codificacoes_para_tentar = ['utf-8', 'utf-16', 'cp1252', 'latin-1']
        texto_lido = False

        for codificacao in codificacoes_para_tentar:
            try:
                # Tenta ler estritamente com a codificação atual da lista
                with open(caminho_io, 'r', encoding=codificacao) as f:
                    texto_extraido = f.read()
                texto_lido = True
                break  # Se leu sem erro, quebra o loop
            except UnicodeError:
                continue  # Captura também UnicodeError("UTF-16 stream does not start with BOM")

        # Se todas as tentativas falharem, faz a leitura forçada substituindo os erros
        if not texto_lido:
            with open(caminho_io, 'r', encoding='utf-8', errors='replace') as f:
                texto_extraido = f.read()

    return texto_extraido


class ValidadorCustodia:
    """Implementa a validação por agrupamento de blocos de hashes sequenciais (Apartamentos Criptográficos)."""

    def __init__(self, texto_referencia: str, is_pdf: bool = False):
        # 🔥 PROTEÇÃO TOTAL: Executa a cura de hashes partidos diretamente na entrada do texto.
        # Isto garante que mesmo um Ctrl+V de um PDF limpe os caracteres invisíveis e junte o SHA-512.
        texto_curado = _reunir_hashes_quebrados_pdf(texto_referencia)

        self.linhas = [linha.strip() for linha in texto_curado.splitlines()]
        self.is_pdf = is_pdf

        # Padrões com 'word boundaries' para identificar tamanhos exatos de hashes hexadecimais
        self.padroes = {
            "MD5": r'\b[a-fA-F0-9]{32}\b',
            "SHA-1": r'\b[a-fA-F0-9]{40}\b',
            "SHA-256": r'\b[a-fA-F0-9]{64}\b',
            "SHA-384": r'\b[a-fA-F0-9]{96}\b',
            "SHA-512": r'\b[a-fA-F0-9]{128}\b'
        }

        self.blocos = []
        self._mapear_texto()

    def _mapear_texto(self):
        """Varre o texto linearmente e fecha o bloco atual sempre que qualquer algoritmo se repetir."""
        bloco_atual = {}

        for linha in self.linhas:
            if not linha:
                continue

            # Localiza os hashes mantendo a ordem de leitura horizontal (esquerda para a direita)
            hashes_linha = []
            for algo, padrao in self.padroes.items():
                for match in re.finditer(padrao, linha):
                    hashes_linha.append({
                        'algo': algo,
                        'valor': match.group().upper(),
                        'pos': match.start()
                    })

            # Ordena os tokens encontrados na mesma linha
            hashes_linha.sort(key=lambda x: x['pos'])

            for item in hashes_linha:
                algo = item['algo']
                valor = item['valor']

                # INTELEGÊNCIA CÍCLICA: se o algoritmo já existe no bloco, o ciclo mudou de arquivo.
                if algo in bloco_atual:
                    self.blocos.append(bloco_atual)
                    bloco_atual = {}

                bloco_atual[algo] = valor

        # Registra o último apartamento gerado caso não esteja vazio
        if bloco_atual:
            self.blocos.append(bloco_atual)

    def validar(self, caminho_arquivo: str, hashes_calculados: dict) -> tuple[int, str]:
        """Valida se TODOS os hashes calculados coexistem harmoniosamente dentro de um mesmo bloco."""
        nome_arquivo_atual = os.path.basename(caminho_arquivo)

        # Filtra o CRC32 do escopo da custódia para mitigar falsos positivos estruturais
        algos_para_validar = {algo: val for algo, val in hashes_calculados.items() if algo != "CRC32"}
        if not algos_para_validar:
            return 3, "❌ DIVERGÊNCIA - Nenhum algoritmo criptográfico forte disponível para validação de custódia."

        bloco_candidato = None
        algos_conferem = []
        algos_falharam = []

        # Localiza qual bloco "reivindica" a autoria deste arquivo (possui pelo menos um hash idêntico)
        for bloco in self.blocos:
            reivindicado = False
            for algo, val_calc in algos_para_validar.items():
                if algo in bloco and bloco[algo] == val_calc:
                    reivindicado = True
                    break

            if reivindicado:
                bloco_candidato = bloco
                # Uma vez achado o bloco correspondente, auditamos a integridade de TODOS os outros hashes nele
                for algo, val_calc in algos_para_validar.items():
                    if algo in bloco:
                        if bloco[algo] == val_calc:
                            algos_conferem.append(algo)
                        else:
                            algos_falharam.append(algo)
                break

        if bloco_candidato:
            # Sincroniza dados com o dicionário de resumo exigido pela GUI principal do programa
            if not hasattr(self, 'arquivos_validados_dict'):
                self.arquivos_validados_dict = {}
            if nome_arquivo_atual not in self.arquivos_validados_dict:
                self.arquivos_validados_dict[nome_arquivo_atual] = {}

            for a in algos_conferem:
                self.arquivos_validados_dict[nome_arquivo_atual][a] = algos_para_validar[a]

            # Se achou o bloco mas houve divergência interna entre os tipos de hashes (Vulnerabilidade Inversão)
            if algos_falharam:
                texto_conferem = ' e '.join(algos_conferem) if len(algos_conferem) < 3 else ', '.join(
                    algos_conferem[:-1]) + ' e ' + algos_conferem[-1]
                texto_falhos = ' e '.join(algos_falharam) if len(algos_falharam) < 3 else ', '.join(
                    algos_falharam[:-1]) + ' e ' + algos_falharam[-1]
                sufixo = 's' if len(algos_conferem) > 1 else ''
                return 4, f"⚠️ ALERTA PARCIAL - {texto_conferem} validado{sufixo}, mas houve DIVERGÊNCIA no {texto_falhos} dentro do mesmo bloco de custódia."

            texto_algos = ' e '.join(algos_conferem) if len(algos_conferem) < 3 else ', '.join(
                algos_conferem[:-1]) + ' e ' + algos_conferem[-1]
            sufixo = 's' if len(algos_conferem) > 1 else ''
            return 1, f"✅ CONFERE - {texto_algos} validado{sufixo}."

        return 3, "❌ DIVERGÊNCIA - Nenhum hash calculado para este arquivo consta na relação original da Cadeia de Custódia."

    def validar_hash_simples(self, hashes_calculados: dict) -> tuple[int, str]:
        """Aplica a mesma regra de integridade de blocos para mídias em processamento RAW."""
        algos_para_validar = {algo: val for algo, val in hashes_calculados.items() if algo != "CRC32"}
        if not algos_para_validar:
            return 3, "❌ NÃO CONFERE - Nenhum algoritmo criptográfico forte disponível para validação da unidade."

        bloco_candidato = None
        algos_conferem = []
        algos_falharam = []

        for bloco in self.blocos:
            reivindicado = False
            for algo, val_calc in algos_para_validar.items():
                if algo in bloco and bloco[algo] == val_calc:
                    reivindicado = True
                    break

            if reivindicado:
                bloco_candidato = bloco
                for algo, val_calc in algos_para_validar.items():
                    if algo in bloco:
                        if bloco[algo] == val_calc:
                            algos_conferem.append(algo)
                        else:
                            algos_falharam.append(algo)
                break

        if bloco_candidato:
            texto_algos = " e ".join(algos_conferem) if len(algos_conferem) < 3 else ", ".join(
                algos_conferem[:-1]) + " e " + algos_conferem[-1]
            sufixo = "s" if len(algos_conferem) > 1 else ""

            if algos_falharam:
                texto_falhos = " e ".join(algos_falharam) if len(algos_falharam) < 3 else ", ".join(
                    algos_falharam[:-1]) + " e " + algos_falharam[-1]
                return 2, f"⚠️ ALERTA PARCIAL - Hash{sufixo} confere ({texto_algos}), mas houve DIVERGÊNCIA no {texto_falhos} dentro do mesmo bloco de custódia."

            return 1, f"✅ CONFERE - Hash{sufixo} ({texto_algos}) localizado{sufixo} no documento de custódia."

        return 3, "❌ NÃO CONFERE / NENHUM HASH DA UNIDADE LOCALIZADO NO TEXTO"

    def obter_lista_limpa(self) -> list:
        """Estrutura os apartamentos criptográficos detectados de forma clara no log final da tela."""
        lista_limpa = []
        for idx, bloco in enumerate(self.blocos):
            hashes_str = " | ".join([f"{algo}: {val}" for algo, val in bloco.items()])
            lista_limpa.append(f"📦 Bloco #{idx + 1}   |   {hashes_str}")
        return lista_limpa
