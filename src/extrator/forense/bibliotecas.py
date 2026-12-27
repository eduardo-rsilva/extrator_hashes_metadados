# -*- coding: utf-8 -*-
import mimetypes
import os

from ..caminhos import BASE_DIR, obter_caminho_curto_dos

# --- TENTATIVA DE IMPORTAR BIBLIOTECAS DE METADADOS ---
try:
    from PIL import Image
    from PIL.ExifTags import GPSTAGS, TAGS

    HAS_PIL = True
except ImportError:
    HAS_PIL = False
    Image = GPSTAGS = TAGS = None

try:
    import cv2

    HAS_CV2 = True
except ImportError:
    HAS_CV2 = False
    cv2 = None

try:
    from pypdf import PdfReader

    HAS_PYPDF = True
except ImportError:
    HAS_PYPDF = False
    PdfReader = None

try:
    import olefile
    HAS_OLEFILE = True
except ImportError:
    HAS_OLEFILE = False
    olefile = None

try:
    import LnkParse3
    HAS_LNKPARSE = True
except ImportError:
    HAS_LNKPARSE = False
    LnkParse3 = None

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False
    pefile = None

try:
    import extract_msg
    HAS_EXTRACT_MSG = True
except ImportError:
    HAS_EXTRACT_MSG = False
    extract_msg = None

try:
    from tinytag import TinyTag
    HAS_TINYTAG = True
except ImportError:
    HAS_TINYTAG = False
    TinyTag = None

try:
    from pymediainfo import MediaInfo
    HAS_PYMEDIAINFO = True
except ImportError:
    HAS_PYMEDIAINFO = False
    MediaInfo = None

# ------------------------------------------------------

_MOTOR_MAGIC_CACHE = None
_MIME_TYPES_CARREGADO = False  # Nova flag global de controle


def inicializar_mimetypes(texto_saida=None):
    """Garante que a base do mime.types seja lida do disco rígido apenas uma vez."""
    global _MIME_TYPES_CARREGADO

    # Se já foi carregado em uma extração anterior, sai instantaneamente (evita a lentidão)
    if _MIME_TYPES_CARREGADO:
        return

    caminho_arquivo_mime = str(BASE_DIR / "magic" / "mime.types")
    if os.path.exists(caminho_arquivo_mime):
        # Força a leitura do arquivo limpo, impedindo que o Python varra o Registro do Windows
        mimetypes.init(files=[caminho_arquivo_mime])
    else:
        if texto_saida is not None:
            texto_saida.append("⚠️ AVISO FORENSE: Arquivo 'magic/mime.types' ausente!")
            texto_saida.append(" ↳ O extrator usará as extensões registradas no sistema operacional host.")
            texto_saida.append(" ↳ Os resultados podem variar dependendo dos softwares desta máquina.\n")
        mimetypes.init()

    _MIME_TYPES_CARREGADO = True


def obter_motor_magic():
    """Inicializa o libmagic apenas na primeira chamada e retorna a instância."""
    global _MOTOR_MAGIC_CACHE

    if _MOTOR_MAGIC_CACHE is not None:
        return _MOTOR_MAGIC_CACHE

    caminho_magic_dir = BASE_DIR / "magic"
    caminho_db = str(caminho_magic_dir / "magic.mgc")

    if hasattr(os, 'add_dll_directory') and caminho_magic_dir.exists():
        os.add_dll_directory(str(caminho_magic_dir))

    os.environ['PATH'] = str(caminho_magic_dir) + os.pathsep + os.environ.get('PATH', '')

    magic = __import__('magic')

    if os.path.exists(caminho_db):
        # Utiliza a função global para blindar o caminho contra acentos no C runtime
        caminho_db_seguro = obter_caminho_curto_dos(caminho_db)
        _MOTOR_MAGIC_CACHE = magic.Magic(magic_file=caminho_db_seguro, mime=True)
    else:
        _MOTOR_MAGIC_CACHE = magic.Magic(mime=True)

    return _MOTOR_MAGIC_CACHE
