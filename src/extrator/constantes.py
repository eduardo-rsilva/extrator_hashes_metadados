# -*- coding: utf-8 -*-

# --- INFORMAÇÕES DO PROGRAMA ---
NOME_APP = "Extrator de Hashes e Metadados (ERS-IC/SP-NIC)"
VERSAO_APP = "7.3.1"
DESENVOLVEDOR = "Eduardo Rodrigues da Silva"
EMAIL_CONTATO = "rodrigues.ers@policiacientifica.sp.gov.br"
USUARIO = "eduardo-rsilva"
REPOSITORIO = "extrator_hashes_metadados"
LINK_GITHUB = f"https://github.com/{USUARIO}/{REPOSITORIO}"
# -------------------------------

DEBUG_MESSAGES = False # USADO APENAS NA FASE DE DESENVOLVIMENTO

INTERVALO_ATUALIZACAO_BARRA_PREVISAO_PROGRESSO_TOTAL = 2 # em segundos

# Texto da licença (para ser carregado na GUI)
TEXTO_LICENCA = """AVISO DE LICENÇA E TERMOS DE USO

Este software e seu código fonte são propriedade intelectual exclusiva do autor. O uso deste software é concedido "no estado em que se encontra" ("as is"), sem qualquer tipo de garantia, expressa ou implícita.

1. USO PERMITIDO:
É concedido o direito de uso gratuito, não-exclusivo e intransferível deste software EXCLUSIVAMENTE para:
a) Uso acadêmico, pesquisa e estudo;
b) Uso institucional por órgãos de segurança pública, forças policiais, órgãos do poder judiciário e instituições governamentais;
c) Uso em investigações forenses e elaboração de laudos periciais (incluindo o uso por peritos criminais e assistentes técnicos particulares no exercício de suas funções processuais).

2. USO PROIBIDO (USO COMERCIAL):
É terminantemente proibido, sem a autorização prévia e por escrito do autor:
a) Integrar este código ou suas partes em softwares comerciais, produtos pagos ou plataformas como serviço (SaaS);
b) Vender, revender, alugar ou licenciar este software;
c) Distribuir versões modificadas deste software ao público sem a manutenção destes avisos de direitos autorais originais.

3. ISENÇÃO DE RESPONSABILIDADE:
O autor não se responsabiliza por quaisquer danos diretos, indiretos, incidentais ou lucros cessantes resultantes do uso ou da incapacidade de uso deste software em ambientes de produção ou perícia. A validação da integridade da evidência digital é de inteira responsabilidade do usuário final.

Ao utilizar este software, você concorda com estes termos.
"""

MENSAGEM_INICIAL = "Arraste e solte arquivo(s), diretório(s) ou ícones de unidades em qualquer lugar desta janela para extração de HASHES e/ou METADADOS."

# Mensagem em HTML para embelezar a caixa de texto (aceita Modo Escuro automaticamente)
MENSAGEM_VISUAL = f"""
<div style="text-align: center;">
    <span style="font-size: 16pt; font-weight: bold; color: #0078D7;">ÁREA DE EXTRAÇÃO FORENSE</span><br><br>
    <span style="font-size: 11pt;">
        <b>Arraste e solte</b> arquivo(s), diretório(s) ou ícones de unidades<br>
        em qualquer lugar desta área para extração de <b>HASHES</b> e/ou <b>METADADOS</b>.
    </span>
</div>
"""

# --- LISTAS CENTRALIZADAS DE FORMATOS SUPORTADOS ---
FORMATOS_IMAGEM = [
    '3fr', 'aae', 'ai', 'ait', 'arq', 'arw', 'avif', 'bmp', 'dib', 'bpg', 'btf',
    'c2pa', 'jumbf', 'cos', 'cr2', 'cr3', 'crw', 'ciff', 'cs1', 'dcm', 'dc3',
    'dic', 'dicm', 'dcp', 'dcr', 'djvu', 'djv', 'dng', 'dpx', 'dr4', 'eip',
    'eps', 'epsf', 'ps', 'erf', 'exif', 'exr', 'exv', 'fff', 'fits', 'fla',
    'flif', 'fpf', 'fpx', 'gif', 'gpr', 'hdp', 'wdp', 'jxr', 'hdr', 'heic',
    'heif', 'hif', 'icc', 'icm', 'ico', 'cur', 'iiq', 'ind', 'indd', 'indt',
    'insp', 'j2k', 'jpc', 'j2c', 'jng', 'jp2', 'jpf', 'jpm', 'jpx', 'jpeg',
    'jpg', 'jpe', 'jxl', 'k25', 'kdc', 'key', 'la', 'lrv', 'mef', 'mie',
    'miff', 'mif', 'mng', 'mos', 'mrw', 'neq', 'nef', 'nrw', 'orf', 'ori',
    'pac', 'pcx', 'pef', 'pgm', 'pict', 'pct', 'pic', 'png', 'pnm', 'ppm',
    'psb', 'psd', 'qtk', 'raf', 'raw', 'riq', 'rw2', 'rwl', 'rwz', 'sr2',
    'srf', 'srw', 'svg', 'tiff', 'tif', 'vrd', 'webp', 'x3f', 'xcf', 'xmp'
]

FORMATOS_VIDEO = [
    '3g2', '3gp2', '3gp', '3gpp', 'asf', 'avi', 'crm', 'divx', 'dv', 'dvb',
    'dvr-ms', 'f4p', 'f4v', 'flv', 'glv', 'insv', 'm2t', 'm2ts', 'mts', 'm4v',
    'mkv', 'mov', 'qt', 'mp4', 'mp4v', 'mpeg', 'mpg', 'mpe', 'm2v', 'mxf',
    'ogv', 'rm', 'rv', 'rmvb', 'seq', 'swf', 'ts', 'vob', 'webm', 'wmv', 'xavc'
]

FORMATOS_AUDIO = [
    'aa', 'aax', 'aac', 'aiff', 'aif', 'aifc', 'ape', 'dsf', 'dss', 'ds2',
    'f4a', 'f4b', 'flac', 'm4a', 'm4b', 'm4p', 'mac', 'mid', 'midi', 'mka',
    'mp3', 'mpca', 'ogg', 'oga', 'opus', 'pac', 'ra', 'spx', 'tak', 'wav',
    'wma', 'wv', 'wvc'
]

# --- Subcategorias de Documentos e Outros ---
FORMATOS_PDF = ['pdf']
FORMATOS_OFFICE_XML = ['docx', 'xlsx', 'pptx']
FORMATOS_OFFICE_LEGADO = ['doc', 'xls', 'ppt']
FORMATOS_ATALHOS = ['lnk']
FORMATOS_EXECUTAVEIS = ['exe', 'dll', 'sys']
FORMATOS_EMAIL_EML = ['eml']
FORMATOS_EMAIL_MSG = ['msg']
FORMATOS_COMPACTADOS = ['zip', 'rar', '7z', 'tar', 'gz']
FORMATOS_TORRENT = ['torrent']
FORMATOS_RTF = ['rtf']

FORMATOS_KML = ['kml', 'kmz', 'xml', 'gpx']

# Soma de todas as subcategorias para exibir na Interface do Usuário
FORMATOS_GERAIS = (FORMATOS_PDF + FORMATOS_OFFICE_XML + FORMATOS_OFFICE_LEGADO +
                   FORMATOS_ATALHOS + FORMATOS_EXECUTAVEIS + FORMATOS_EMAIL_EML +
                   FORMATOS_EMAIL_MSG + FORMATOS_COMPACTADOS + FORMATOS_TORRENT + FORMATOS_RTF + FORMATOS_KML)
# ---------------------------------------------------

# --- DICIONÁRIOS DE TRADUÇÃO FORENSE (SEFAZ / NF-e) ---
MAPA_UF = {
    '11': 'Rondônia (RO)', '12': 'Acre (AC)', '13': 'Amazonas (AM)', '14': 'Roraima (RR)',
    '15': 'Pará (PA)', '16': 'Amapá (AP)', '17': 'Tocantins (TO)', '21': 'Maranhão (MA)',
    '22': 'Piauí (PI)', '23': 'Ceará (CE)', '24': 'Rio Grande do Norte (RN)',
    '25': 'Paraíba (PB)', '26': 'Pernambuco (PE)', '27': 'Alagoas (AL)', '28': 'Sergipe (SE)',
    '29': 'Bahia (BA)', '31': 'Minas Gerais (MG)', '32': 'Espírito Santo (ES)',
    '33': 'Rio de Janeiro (RJ)', '35': 'São Paulo (SP)', '41': 'Paraná (PR)',
    '42': 'Santa Catarina (SC)', '43': 'Rio Grande do Sul (RS)', '50': 'Mato Grosso do Sul (MS)',
    '51': 'Mato Grosso (MT)', '52': 'Goiás (GO)', '53': 'Distrito Federal (DF)',
}

# Siglas curtas (usadas na coluna "Modelo" da exportação CSV/Excel)
MAPA_MODELO = {
    '55': 'NF-e',
    '57': 'CT-e',
    '58': 'MDF-e',
    '59': 'CF-e-SAT',
    '65': 'NFC-e',
    '67': 'CT-e OS',
}

# Descrições completas (usadas no relatório textual de Notas Fiscais do Worker)
MAPA_MODELO_DETALHADO = {
    '55': 'NF-e (Nota Fiscal Eletrônica)',
    '57': 'CT-e (Conhecimento de Transporte Eletrônico)',
    '58': 'MDF-e (Manifesto Eletrônico de Documentos Fiscais)',
    '59': 'CF-e-SAT (Cupom Fiscal Eletrônico)',
    '65': 'NFC-e (Nota Fiscal de Consumidor)',
    '67': 'CT-e OS (Conhecimento de Transporte para Outros Serviços)',
}

# Formas/Tipos de Emissão oficiais SEFAZ (dígito tpEmis na posição 34 da chave de 44 dígitos)
MAPA_TIPO_EMISSAO = {
    '1': 'Emissão Normal',
    '2': 'Contingência FS-IA',
    '3': 'Contingência SCAN / Regime Especial NFF',
    '4': 'Contingência EPEC / DPEC',
    '5': 'Contingência FS-DA',
    '6': 'Contingência SVC-AN',
    '7': 'Contingência SVC-RS',
    '8': 'Contingência SVC-SP',
    '9': 'Contingência Off-line (NFC-e)',
}
# ------------------------------------------------------
