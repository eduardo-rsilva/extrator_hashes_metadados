# -*- coding: utf-8 -*-
"""Lógica pura de checagem de notas do desenvolvedor, releases no GitHub e atualização side-by-side."""

import hashlib
import json
import os
import re
import shutil
import ssl
import tempfile
import threading
import urllib.request
import uuid
import zipfile

from .caminhos import (
    BASE_DIR,
    REPO_ROOT,
    is_running_compiled,
    obter_caminho_exe,
    obter_caminho_io_windows,
)
from .constantes import (
    DEBUG_MESSAGES,
    LINK_GITHUB,
    NOME_APP,
    REPOSITORIO,
    USUARIO,
    VERSAO_APP,
)

TESTE_LOCAL_NOTAS_DESENVOLVIMENTO = False


def extrair_tupla_versao(versao_texto: str) -> tuple[int, int, int] | None:
    """Extrai a tupla semântica (major, minor, patch) de uma string de versão."""
    match = re.search(r'(\d+\.\d+\.\d+)', versao_texto)
    if not match:
        return None
    return tuple(map(int, match.group(1).split('.')))


def ha_versao_mais_recente(versao_remota: str, versao_local: str = VERSAO_APP) -> bool | None:
    """Compara versão remota e local. Retorna True/False se ambas forem válidas, ou None."""
    tup_gh = extrair_tupla_versao(versao_remota)
    tup_local = extrair_tupla_versao(versao_local)
    if tup_gh is None or tup_local is None:
        return None
    return tup_gh > tup_local


def formatar_nome_pasta_atualizacao(nova_versao: str) -> tuple[str, str]:
    """Limpa a string de versão do GitHub e monta o nome da pasta side-by-side."""
    # 1. Limpa a versão que vem do GitHub para garantir que teremos só os números (ex: "5.0.1")
    nova_versao_numeros = nova_versao.lower().replace('v', '').strip()
    if nova_versao_numeros.startswith('.'):  # Remove ponto extra se vier "v.5.0.1"
        nova_versao_numeros = nova_versao_numeros[1:]

    # 2. Monta o nome exato no seu padrão
    nome_nova_pasta = f"Extrator_ERS-IC-SP-NIC_v{nova_versao_numeros}"
    return nova_versao_numeros, nome_nova_pasta


def iniciar_checagem_notas_desenvolvedor(on_nota_encontrada=None, modo_teste_local=None) -> threading.Thread:
    """Inicia thread daemon para buscar notas_desenvolvimento.md (local ou no GitHub)."""
    usar_teste_local = (
        TESTE_LOCAL_NOTAS_DESENVOLVIMENTO if modo_teste_local is None else modo_teste_local
    )

    if usar_teste_local:
        def _worker():
            try:
                # Aponta para o arquivo na mesma pasta do seu script
                caminho_local = REPO_ROOT / "notas_desenvolvimento.md"

                if caminho_local.exists():
                    # Abre e lê o arquivo local
                    with open(caminho_local, 'r', encoding='utf-8') as f:
                        conteudo = f.read().strip()

                    # Se o arquivo não estiver em branco
                    if conteudo:
                        # O hash engana o sistema para achar que é uma nota nova
                        hash_conteudo = hashlib.md5(conteudo.encode('utf-8')).hexdigest()

                        # (Opcional) Truque: forçar um hash aleatório garante que a janela SEMPRE
                        # apareça em cada execução de teste, ignorando o salvamento no config.dat
                        hash_conteudo = uuid.uuid4().hex

                        if on_nota_encontrada is not None:
                            on_nota_encontrada(conteudo, hash_conteudo)
                else:
                    if DEBUG_MESSAGES:
                        print(f"[DEBUG] Arquivo de teste não encontrado em: {caminho_local}")

            except Exception as e:
                if DEBUG_MESSAGES:
                    print(f"[DEBUG] Erro ao ler nota local: {e}")
    else:
        url = f"https://raw.githubusercontent.com/{USUARIO}/{REPOSITORIO}/master/notas_desenvolvimento.md"

        def _worker():
            try:
                contexto_ssl = ssl._create_unverified_context()
                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})

                with urllib.request.urlopen(req, timeout=10, context=contexto_ssl) as response:
                    conteudo = response.read().decode('utf-8').strip()

                # Se o arquivo existir e não estiver em branco
                if conteudo:
                    # Cria um hash MD5 do texto. Se houver mudanças no aviso, o hash muda e a nota volta a aparecer.
                    hash_conteudo = hashlib.md5(conteudo.encode('utf-8')).hexdigest()
                    if on_nota_encontrada is not None:
                        on_nota_encontrada(conteudo, hash_conteudo)

            except Exception as e:
                # Se der erro 404 (arquivo não existe ainda) ou faltar internet, ignora silenciosamente.
                if DEBUG_MESSAGES:
                    print(f"[DEBUG] Erro ao checar notas do desenvolvedor: {e}")

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return t


def iniciar_checagem_atualizacoes(
    manual: bool = False,
    on_atualizacao=None,
    on_resultado_manual=None,
) -> threading.Thread:
    """Inicia thread daemon para checar na API do GitHub se há uma nova Release publicada."""
    url = f"https://api.github.com/repos/{USUARIO}/{REPOSITORIO}/releases/latest"

    def _worker():
        try:
            # Cria o contexto para contornar bloqueios de proxy/SSL corporativo
            contexto_ssl = ssl._create_unverified_context()

            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})

            with urllib.request.urlopen(req, timeout=10, context=contexto_ssl) as response:
                dados = json.loads(response.read().decode('utf-8'))

            versao_github_bruta = dados.get('tag_name', '')
            url_download_pagina = dados.get('html_url', LINK_GITHUB)
            notas_lancamento = dados.get('body', 'Sem notas de lançamento disponíveis.')

            # Busca o link direto do arquivo ZIP nos anexos da release
            url_download_zip = ""
            for asset in dados.get('assets', []):
                if asset.get('name', '').endswith('.zip'):
                    url_download_zip = asset.get('browser_download_url', '')
                    break

            resultado_comp = ha_versao_mais_recente(versao_github_bruta, VERSAO_APP)
            if resultado_comp is True:
                if on_atualizacao is not None:
                    on_atualizacao(versao_github_bruta, url_download_pagina, notas_lancamento, url_download_zip)
                if manual and on_resultado_manual is not None:
                    on_resultado_manual(True, "")
            elif resultado_comp is False:
                if manual and on_resultado_manual is not None:
                    on_resultado_manual(
                        False,
                        f"Você já está utilizando a versão mais recente do {NOME_APP} (v.{VERSAO_APP}).",
                    )
            else:
                if manual and on_resultado_manual is not None:
                    on_resultado_manual(
                        False,
                        "Não foi possível interpretar o número de versão publicado no GitHub.",
                    )

        except Exception as e:
            if manual and on_resultado_manual is not None:
                on_resultado_manual(False, f"Falha ao se conectar com o servidor para checar atualização:\n{e}")
            # Opcional: printar o erro caso o DEBUG_MESSAGES esteja ativado
            if DEBUG_MESSAGES:
                print(f"[DEBUG] Falha ao checar atualização: {e}")

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return t


def executar_atualizacao_automatica(
    url_download_zip: str,
    nova_versao: str,
    on_progresso=None,
) -> dict:
    """Baixa o ZIP da release, extrai side-by-side e migra config.dat sem dependências de UI."""
    # Inicializa as variáveis para o bloco de limpeza (evita alertas da IDE)
    caminho_zip = None
    pasta_extracao = None
    pasta_extracao_exibicao = None
    extracao_iniciada = False

    def _notificar(mensagem: str, processar_eventos: bool = False):
        if on_progresso is not None:
            on_progresso(mensagem, processar_eventos)

    def _limpar_artefatos(apagar_pasta: bool = False):
        if caminho_zip and os.path.exists(caminho_zip):
            try:
                os.remove(caminho_zip)
            except Exception:
                pass
        if apagar_pasta and pasta_extracao and os.path.exists(pasta_extracao):
            try:
                shutil.rmtree(pasta_extracao, ignore_errors=True)
            except Exception:
                pass

    try:
        # Descobre a pasta onde a versão atual está guardada
        if is_running_compiled():
            pasta_atual_programa = os.path.dirname(obter_caminho_exe())
        else:
            pasta_atual_programa = str(BASE_DIR)

        diretorio_pai = os.path.dirname(pasta_atual_programa)

        # Formata o nome da nova pasta baseada na versão do GitHub
        nova_versao_numeros, nome_nova_pasta = formatar_nome_pasta_atualizacao(nova_versao)

        pasta_extracao_exibicao = os.path.join(diretorio_pai, nome_nova_pasta)

        pasta_temp = tempfile.gettempdir()
        caminho_zip = os.path.join(pasta_temp, f"extrator_update_{nova_versao_numeros}.zip")

        # Força prefixo estendido em pasta_extracao para ZipFile.extractall suportar arquivos internos > MAX_PATH
        pasta_extracao = obter_caminho_io_windows(pasta_extracao_exibicao, forcar_estendido=True)
        caminho_zip = obter_caminho_io_windows(caminho_zip)

        # 1. Baixar
        _notificar("📥 1/3 - Baixando a nova versão do GitHub...", processar_eventos=True)

        contexto_ssl = ssl._create_unverified_context()  # Evita erros de proxy em redes policiais

        req = urllib.request.Request(url_download_zip, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=30, context=contexto_ssl) as response, open(caminho_zip, 'wb') as out_file:
            while True:
                bloco = response.read(65536)
                if not bloco:
                    break
                out_file.write(bloco)

        # 2. Descompactar
        _notificar(f"📦 2/3 - Extraindo arquivos para a nova pasta:\n   ↳ {pasta_extracao_exibicao}", processar_eventos=True)

        # --- 1. PREPARAÇÃO DO DIRETÓRIO (DELEÇÃO SE EXISTIR) ---
        if os.path.exists(pasta_extracao):
            try:
                # Tenta excluir a pasta da atualização anterior sem silenciar erros
                shutil.rmtree(pasta_extracao)
            except Exception as e:
                _limpar_artefatos(apagar_pasta=False)
                return {
                    "status": "erro_preparar_dir",
                    "pasta_extracao": pasta_extracao_exibicao,
                    "erro": str(e),
                }

        # --- 2. EXTRAÇÃO DO ARQUIVO ZIP ---
        extracao_iniciada = True
        try:
            with zipfile.ZipFile(caminho_zip, 'r') as zip_ref:
                zip_ref.extractall(pasta_extracao)

            # Apaga o zip baixado após extrair com sucesso
            os.remove(caminho_zip)

        except Exception as e:
            _limpar_artefatos(apagar_pasta=True)
            return {
                "status": "erro_extracao",
                "pasta_extracao": pasta_extracao_exibicao,
                "erro": str(e),
            }

        # --- MIGRAÇÃO DO ARQUIVO DE CONFIGURAÇÕES ---
        try:
            caminho_config_atual = obter_caminho_io_windows(os.path.join(pasta_atual_programa, "config.dat"))
            caminho_config_novo = os.path.join(pasta_extracao, "config.dat")

            if os.path.exists(caminho_config_atual):
                shutil.copy2(caminho_config_atual, caminho_config_novo)
                _notificar("   ↳ Configurações do usuário migradas com sucesso.", processar_eventos=False)
        except Exception as e:
            _notificar(
                f"   ↳ Aviso: Não foi possível migrar as preferências (config.dat). Detalhe: {e}",
                processar_eventos=False,
            )

        # 3. Conclusão
        _notificar("\n✅ 3/3 - ATUALIZAÇÃO CONCLUÍDA COM SUCESSO!", processar_eventos=True)

        return {
            "status": "sucesso",
            "pasta_extracao": pasta_extracao_exibicao,
            "erro": None,
        }

    except Exception as e:
        # ==========================================
        # TRATAMENTO DE FALHAS (FAZENDO A LIMPEZA)
        # ==========================================
        _limpar_artefatos(apagar_pasta=extracao_iniciada)

        return {
            "status": "erro_geral",
            "pasta_extracao": pasta_extracao_exibicao,
            "erro": str(e),
        }
