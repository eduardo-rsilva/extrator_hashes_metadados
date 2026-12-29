# -*- coding: utf-8 -*-
"""Geração determinística de manifesto SHA-256 e pacote ZIP de auditoria do código-fonte.

Camada 0: depende exclusivamente da biblioteca padrão do Python (stdlib).
Compartilhado entre ``build.py`` e a funcionalidade *Baixar Código Fonte* da GUI.
"""

import hashlib
from pathlib import Path
import zipfile

from .caminhos import obter_caminho_io_windows


def _caminho_excluido(rel_parts: tuple[str, ...]) -> bool:
    """Retorna True se o caminho relativo pertencer a diretórios/arquivos excluídos da auditoria."""
    if not rel_parts:
        return True
    if rel_parts[-1] == "hash_fonte.py":
        return True
    for parte in rel_parts[:-1]:
        if parte == "__pycache__" or parte.endswith(".build") or parte.endswith(".dist"):
            return True
    return False


def coletar_arquivos_fonte(src_dir: Path) -> list[tuple[str, Path]]:
    """Coleta de forma determinística todos os arquivos ``.py`` auditáveis em ``src_dir``.

    Inclui ``extrator_hashes_metadados.py`` e toda a árvore ``extrator/**/*.py``
    (inclusive ``__init__.py``), excluindo explicitamente ``hash_fonte.py``,
    ``__pycache__``, ``*.build`` e ``*.dist``, ordenados lexicograficamente pelo
    caminho relativo em formato POSIX (``/``).
    """
    src_path = Path(obter_caminho_io_windows(str(src_dir), forcar_estendido=True))
    encontrados: list[tuple[str, Path]] = []

    entrypoint = src_path / "extrator_hashes_metadados.py"
    if entrypoint.is_file():
        encontrados.append(("extrator_hashes_metadados.py", entrypoint))

    pacote_dir = src_path / "extrator"
    if pacote_dir.is_dir():
        for arquivo in pacote_dir.rglob("*.py"):
            if not arquivo.is_file():
                continue
            rel = arquivo.relative_to(src_path)
            if _caminho_excluido(rel.parts):
                continue
            encontrados.append((rel.as_posix(), arquivo))

    encontrados.sort(key=lambda item: item[0])
    return encontrados


def calcular_manifesto_fontes(
    src_dir: Path,
) -> tuple[str, dict[str, str], str, list[tuple[str, bytes]]]:
    """Lê os arquivos-fonte uma única vez em bytes brutos e calcula o manifesto SHA-256.

    Retorna ``(hash_raiz, hashes_arquivos_fonte, manifesto_texto, arquivos_em_memoria)``:
    - ``hash_raiz``: SHA-256 em maiúsculas de ``manifesto_texto`` codificado em UTF-8 (sem BOM, ``\\n``).
    - ``hashes_arquivos_fonte``: dicionário ordenado ``{rel_path_posix: SHA256_UPPER}``.
    - ``manifesto_texto``: conteúdo canônico no formato ``<SHA256_UPPER> *<rel_path_posix>\\n``.
    - ``arquivos_em_memoria``: lista ``[(rel_path_posix, bytes_brutos), ...]`` na mesma ordem.
    """
    arquivos = coletar_arquivos_fonte(src_dir)
    hashes_arquivos_fonte: dict[str, str] = {}
    arquivos_em_memoria: list[tuple[str, bytes]] = []
    linhas_manifesto: list[str] = []

    for rel_path, caminho_arquivo in arquivos:
        conteudo_bytes = caminho_arquivo.read_bytes()
        sha256_hex = hashlib.sha256(conteudo_bytes).hexdigest().upper()
        hashes_arquivos_fonte[rel_path] = sha256_hex
        arquivos_em_memoria.append((rel_path, conteudo_bytes))
        linhas_manifesto.append(f"{sha256_hex} *{rel_path}\n")

    manifesto_texto = "".join(linhas_manifesto)
    hash_raiz = hashlib.sha256(manifesto_texto.encode("utf-8")).hexdigest().upper()
    return hash_raiz, hashes_arquivos_fonte, manifesto_texto, arquivos_em_memoria


def gerar_texto_leia_me_auditoria(versao_app: str, hash_raiz: str) -> str:
    """Gera o texto explicativo em português para o arquivo ``LEIA-ME_AUDITORIA.txt``."""
    linhas = [
        f"AUDITORIA DO CÓDIGO-FONTE — Extrator de Hashes e Metadados (ERS-IC/SP-NIC) v{versao_app}",
        "=" * 84,
        "",
        "Este pacote ZIP contém toda a árvore de código-fonte Python (.py) utilizada nesta",
        "versão do programa, acompanhada do manifesto criptográfico `manifesto_fontes.sha256`.",
        "",
        "IMPORTANTE:",
        "O valor `HASH_DO_CODIGO_FONTE` exibido na aba *Sobre* do programa corresponde ao",
        "SHA-256 do arquivo `manifesto_fontes.sha256` (UTF-8, sem BOM, quebras de linha LF),",
        "e NÃO ao hash do arquivo contêiner `.zip` em si.",
        "",
        f"HASH_DO_CODIGO_FONTE esperado (SHA-256 de manifesto_fontes.sha256):",
        f"  {hash_raiz}",
        "",
        "COMO REALIZAR A CONFERÊNCIA EM 2 PASSOS",
        "---------------------------------------",
        "Extraia todo o conteúdo deste ZIP para uma pasta local e abra um terminal nessa pasta.",
        "",
        "PASSO 1 — Conferir a integridade do manifesto contra a aba *Sobre* do programa:",
        "  • Windows (PowerShell):",
        "      Get-FileHash .\\manifesto_fontes.sha256 -Algorithm SHA256",
        "  • Linux / macOS / Git Bash:",
        "      sha256sum manifesto_fontes.sha256",
        "",
        "  O hash SHA-256 calculado deve coincidir exatamente com o valor exibido na aba",
        "  *Sobre* do executável (`HASH_DO_CODIGO_FONTE`).",
        "",
        "PASSO 2 — Conferir cada arquivo `.py` extraído contra o manifesto:",
        "  • Linux / macOS / Git Bash (verificação automática de todos os arquivos):",
        "      sha256sum -c manifesto_fontes.sha256",
        "  • Windows (PowerShell — conferência individual ou em lote):",
        "      Get-FileHash .\\extrator_hashes_metadados.py -Algorithm SHA256",
        "      # Ou conferência automática de todas as linhas do manifesto:",
        "      Get-Content .\\manifesto_fontes.sha256 | ForEach-Object {",
        "          $p = $_ -split ' \\*', 2",
        "          $h = (Get-FileHash $p[1] -Algorithm SHA256).Hash",
        "          [PSCustomObject]@{ Arquivo = $p[1]; OK = ($h -eq $p[0]) }",
        "      }",
        "",
        "Observação: o arquivo gerado automaticamente `hash_fonte.py` não integra o manifesto",
        "para evitar dependência circular de hash.",
        "",
    ]
    return "\n".join(linhas)


def gerar_zip_auditoria_fontes(
    src_dir: Path,
    destino_zip: Path,
    versao_app: str,
) -> tuple[str, dict[str, str]]:
    """Gera o pacote ZIP de auditoria usando exatamente os bytes lidos para o manifesto.

    Contém:
    - ``extrator_hashes_metadados.py`` e toda a árvore ``extrator/**/*.py``
    - ``manifesto_fontes.sha256`` (UTF-8 sem BOM, ``\\n``)
    - ``LEIA-ME_AUDITORIA.txt`` (UTF-8 sem BOM, ``\\n``)
    """
    hash_raiz, hashes_arquivos_fonte, manifesto_texto, arquivos_em_memoria = (
        calcular_manifesto_fontes(src_dir)
    )
    leia_me_texto = gerar_texto_leia_me_auditoria(versao_app, hash_raiz)

    destino_path = Path(obter_caminho_io_windows(str(destino_zip)))
    destino_path.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(destino_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path, conteudo_bytes in arquivos_em_memoria:
            zf.writestr(rel_path, conteudo_bytes)
        zf.writestr("manifesto_fontes.sha256", manifesto_texto.encode("utf-8"))
        zf.writestr("LEIA-ME_AUDITORIA.txt", leia_me_texto.encode("utf-8"))

    return hash_raiz, hashes_arquivos_fonte
