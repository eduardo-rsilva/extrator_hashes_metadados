# -*- coding: utf-8 -*-
import ctypes
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

from .constantes import DEBUG_MESSAGES


def get_base_dir() -> Path:
    nuitka_onefile_parent = os.environ.get("NUITKA_ONEFILE_PARENT")
    if nuitka_onefile_parent:
        return Path(nuitka_onefile_parent).resolve().parent

    if is_running_compiled():
        return Path(obter_caminho_exe()).resolve().parent

    return Path(__file__).resolve().parents[1]


def obter_caminho_exe() -> str:
    """Obtém o caminho absoluto do .exe via API do Windows, imune a bugs do Nuitka."""
    if os.name == 'nt':
        buf = ctypes.create_unicode_buffer(32768)
        ctypes.windll.kernel32.GetModuleFileNameW(None, buf, 32768)
        return buf.value
    return os.path.abspath(sys.executable)


def is_running_compiled() -> bool:
    """Verifica com precisão se está compilado (PyInstaller ou Nuitka)."""
    if getattr(sys, "frozen", False):
        return True

    # Verifica nos globals ou nos built-ins se o Nuitka injetou a variável
    # (Assim o seu editor de código não apita variável não declarada)
    if "__compiled__" in globals() or hasattr(__builtins__, "__compiled__"):
        return True

    return False


BASE_DIR = get_base_dir()
REPO_ROOT = BASE_DIR.parent
ICON_PATH = str(BASE_DIR / "app.ico")


def obter_entrypoint_script() -> str:
    """Retorna o caminho absoluto do ponto de entrada principal (script .py ou .exe compilado)."""
    if is_running_compiled():
        return obter_caminho_exe()
    return str(BASE_DIR / "extrator_hashes_metadados.py")


def _aplicar_prefixo_estendido_win(caminho_norm: str) -> str:
    """Injeta prefixo estendido Win32 (``\\\\?\\`` ou ``\\\\?\\UNC\\``) sem duplicar."""
    if caminho_norm.startswith('\\\\?\\') or caminho_norm.startswith('\\\\.\\'):
        return caminho_norm
    if caminho_norm.startswith('\\\\'):
        return '\\\\?\\UNC\\' + caminho_norm[2:]
    return '\\\\?\\' + caminho_norm


def _remover_prefixo_estendido_win(caminho: str) -> str:
    """Remove prefixo estendido Win32 (``\\\\?\\`` / ``\\\\?\\UNC\\``) para exibição limpa."""
    if caminho.startswith('\\\\?\\UNC\\'):
        return '\\\\' + caminho[8:]
    if caminho.startswith('\\\\?\\'):
        return caminho[4:]
    return caminho


_RE_COMPONENTE_CURTO_83 = re.compile(r"~\d")


def normalizar_caminho_exibicao(caminho: str, *, expandir_83: bool = True) -> str:
    """Normaliza caminho para exibição limpa sem ``\\\\?\\``, evitando syscalls Win32 redundantes.

    Quando ``expandir_83=True`` (padrão), só aciona ``obter_caminho_longo()`` (``GetLongPathNameW``)
    se o caminho contiver indício de componente curto DOS 8.3 (``~<dígito>``). Quando
    ``expandir_83=False`` (ex.: diretórios já retornados por ``os.walk`` a partir de uma raiz
    expandida), executa apenas remoção do prefixo estendido e ``os.path.normpath`` em memória.
    """
    if not caminho:
        return caminho

    limpo = _remover_prefixo_estendido_win(caminho)
    if os.name == 'nt' and expandir_83 and _RE_COMPONENTE_CURTO_83.search(limpo):
        return obter_caminho_longo(limpo)
    return os.path.normpath(limpo)


def obter_caminho_io_windows(caminho: str, *, forcar_estendido: bool = False) -> str:
    """Prepara caminho absoluto para APIs Python/Win32 (open, os.lstat, os.walk, zipfile, FindFirstStreamW).

    No Windows, aplica automaticamente o prefixo estendido ``\\\\?\\`` (ou ``\\\\?\\UNC\\``)
    quando ``forcar_estendido=True`` (ideal para raízes de ``os.walk`` e ``ZipFile.extractall``
    cujos descendentes podem ultrapassar ``MAX_PATH``) ou quando o caminho se aproxima/excede
    ``MAX_PATH`` (>= 240 chars), garantindo leitura e escrita mesmo em volumes sem nomes curtos
    8.3 e com ``LongPathsEnabled=0``.
    """
    if os.name != 'nt' or not caminho:
        return caminho

    if caminho.startswith('\\\\?\\') or caminho.startswith('\\\\.\\'):
        return caminho

    caminho_norm = os.path.abspath(os.path.normpath(caminho))
    if not forcar_estendido and len(caminho_norm) < 240:
        return caminho_norm

    return _aplicar_prefixo_estendido_win(caminho_norm)


def obter_caminho_curto_dos(caminho_absoluto: str) -> str:
    """Converte um caminho com acentos para o formato curto (8.3) seguro para bibliotecas C/C++.
       Suporta limite MAX_PATH e contorna quebra de pastas acentuadas que ainda não existem."""
    if os.name != 'nt' or not caminho_absoluto:
        return caminho_absoluto

    import ctypes
    from ctypes import wintypes

    _GetShortPathNameW = ctypes.windll.kernel32.GetShortPathNameW
    _GetShortPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _GetShortPathNameW.restype = wintypes.DWORD

    # Normaliza e injeta o prefixo UNC nativo para blindar contra o limite MAX_PATH
    caminho_norm = os.path.abspath(os.path.normpath(caminho_absoluto))
    caminho_ext = _aplicar_prefixo_estendido_win(caminho_norm)

    def extrair_curto(path_in):
        tamanho = _GetShortPathNameW(path_in, None, 0)
        if tamanho > 0:
            buffer = ctypes.create_unicode_buffer(tamanho)
            _GetShortPathNameW(path_in, buffer, tamanho)
            # Remove o \\?\ pois ferramentas antigas em C++ engasgam com esse prefixo visível
            return _remover_prefixo_estendido_win(buffer.value)
        return None

    # Caso 1: O arquivo/diretório já existe
    if os.path.exists(caminho_ext):
        return extrair_curto(caminho_ext) or caminho_norm

    # Caso 2: O arquivo ainda será gerado (ex: destino da imagem .E01)
    pasta_pai = os.path.dirname(caminho_ext)
    nome_arquivo = os.path.basename(caminho_ext)

    if os.path.exists(pasta_pai):
        pasta_curta = extrair_curto(pasta_pai)
        if pasta_curta:
            return os.path.join(pasta_curta, nome_arquivo)

    return caminho_norm


def obter_caminho_longo(caminho_curto: str) -> str:
    """Restaura o caminho longo e legível a partir do formato 8.3 (DOS), superando o MAX_PATH."""
    if os.name != 'nt' or not caminho_curto:
        return caminho_curto

    import ctypes
    from ctypes import wintypes

    _GetLongPathNameW = ctypes.windll.kernel32.GetLongPathNameW
    _GetLongPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _GetLongPathNameW.restype = wintypes.DWORD

    caminho_limpo = _remover_prefixo_estendido_win(caminho_curto)
    caminho_norm = os.path.abspath(os.path.normpath(caminho_limpo))
    caminho_ext = _aplicar_prefixo_estendido_win(caminho_norm)

    tamanho = _GetLongPathNameW(caminho_ext, None, 0)
    if tamanho > 0:
        buffer = ctypes.create_unicode_buffer(tamanho)
        _GetLongPathNameW(caminho_ext, buffer, tamanho)
        # Remove o prefixo \\?\ antes de devolver para a interface ficar limpa
        return _remover_prefixo_estendido_win(buffer.value)

    return caminho_norm


# --- FUNÇÃO PARA LOCALIZAR O EXIFTOOL ---
def obter_caminho_exiftool():
    """
    Retorna o caminho do ExifTool (exclusivo para 64 bits).
    Procura tanto no diretório base do script quanto um nível acima.
    """
    pasta_exiftool = "exiftool-13.59_64"
    nome_executavel = "exiftool.exe"

    # Define os possíveis locais de busca (dentro da pasta .dist ou na raiz do projeto)
    caminhos_tentativa = [
        BASE_DIR / pasta_exiftool / nome_executavel,
        BASE_DIR.parent / pasta_exiftool / nome_executavel
    ]

    for caminho in caminhos_tentativa:
        if os.path.exists(obter_caminho_io_windows(str(caminho))):
            return str(caminho)

    return None


def obter_caminho_ewfacquire():
    """Procura o ewfacquire.exe na pasta 'ewf' ou na raiz do script."""
    nome_executavel = "ewfacquire.exe"
    caminhos_tentativa = [
        BASE_DIR / "ewf" / nome_executavel,
        BASE_DIR / nome_executavel,
        BASE_DIR / "bin" / nome_executavel
    ]
    for caminho in caminhos_tentativa:
        if os.path.exists(obter_caminho_io_windows(str(caminho))):
            return str(caminho)
    return None


def obter_caminho_ewfverify():
    """Procura o ewfverify.exe na pasta 'ewf' ou na raiz do script."""
    nome_executavel = "ewfverify.exe"
    caminhos_tentativa = [
        BASE_DIR / "ewf" / nome_executavel,
        BASE_DIR / nome_executavel,
        BASE_DIR / "bin" / nome_executavel
    ]
    for caminho in caminhos_tentativa:
        if os.path.exists(obter_caminho_io_windows(str(caminho))):
            return str(caminho)
    return None


def limpar_arquivos_temporarios():
    """
    Varre a pasta Temp do Windows, cria flags de cancelamento e remove diretórios órfãos.
    Remove apenas temporários RAW antigos (>24h). NÃO cancela operações ativas.
    """
    try:
        diretorio_temp_so = tempfile.gettempdir()
        agora = time.time()
        limite = 24 * 3600  # 24h

        for item in os.listdir(diretorio_temp_so):
            if not item.startswith("ERS_IC_NIC_RAW_"):
                continue

            caminho_completo = os.path.join(diretorio_temp_so, item)
            if not os.path.isdir(caminho_completo):
                continue

            try:
                mtime_dir = os.path.getmtime(caminho_completo)
            except Exception:
                continue

            # Só apaga se for claramente "órfão/antigo"
            if (agora - mtime_dir) > limite:
                shutil.rmtree(caminho_completo, ignore_errors=True)
    except Exception as e:
        if DEBUG_MESSAGES:
            print(f"[DEBUG] Erro ao executar limpeza global de temporários: {e}")
