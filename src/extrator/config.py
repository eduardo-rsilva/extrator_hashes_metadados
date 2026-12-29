# -*- coding: utf-8 -*-
import datetime
import json
import traceback
from pathlib import Path
from cryptography.fernet import Fernet

from .caminhos import BASE_DIR, obter_caminho_io_windows
from .constantes import EMAIL_CONTATO, NOME_APP, VERSAO_APP

CONFIG_FILE = BASE_DIR / "config.dat"
KEY = b'cN8vZ8jK8vJk9sLk2jHfGdSdFgJkLmQnRtYwXzPqLmN='
cipher = Fernet(KEY)


def salvar_config(config):
    """Serializa e salva config criptografada."""
    try:
        dados_json = json.dumps(config).encode('utf-8')
        dados_cripto = cipher.encrypt(dados_json)
        with open(obter_caminho_io_windows(str(CONFIG_FILE)), 'wb') as f:
            f.write(dados_cripto)
    except Exception as e:
        print(f"Erro ao salvar config: {e}")


def carregar_config():
    """Carrega e descriptografa a configuração, retorna dict vazio se falhar."""
    caminho_cfg = obter_caminho_io_windows(str(CONFIG_FILE))
    try:
        with open(caminho_cfg, 'rb') as f:
            dados_cripto = f.read()
        dados_json = cipher.decrypt(dados_cripto)
        return json.loads(dados_json.decode('utf-8'))
    except Exception:
        return {}


def gravar_crash_log(exc_type, exc_value, exc_traceback) -> Path:
    """Formata e grava o crash_log_*.txt no diretório base sem depender de PySide6."""
    # 1. Formata as datas (uma para o texto interno, outra segura para o nome do arquivo)
    agora = datetime.datetime.now()
    str_data_hora = agora.strftime("%d/%m/%Y %H:%M:%S")
    str_arquivo_data = agora.strftime("%Y%m%d_%H%M%S")

    # 2. Define o nome dinâmico do arquivo de log
    nome_arquivo = f"crash_log_{str_arquivo_data}.txt"
    caminho_log = BASE_DIR / nome_arquivo

    caminho_log_seguro = obter_caminho_io_windows(str(caminho_log))

    # 3. Extrai a trilha completa do erro
    log_msg = "".join(traceback.format_exception(exc_type, exc_value, exc_traceback))

    # 4. Monta o texto amigável e instrutivo do log
    texto_log = (
        f"=== RELATÓRIO DE ERRO CRÍTICO ({NOME_APP}) ===\n"
        f"Data e Hora: {str_data_hora}\n"
        f"Versão do Programa: {VERSAO_APP}\n"
        f"--------------------------------------------------\n"
        f"ATENÇÃO:\n"
        f"O programa encontrou um erro inesperado e precisou ser encerrado.\n\n"
        f"Por favor, ajude a corrigir este problema enviando ESTE ARQUIVO\n"
        f"({nome_arquivo}) como anexo para o desenvolvedor no e-mail:\n\n"
        f"-> {EMAIL_CONTATO} <-\n\n"
        f"Faça um breve relato do que ocorreu.\n"
        f"--------------------------------------------------\n\n"
        f"DETALHES TÉCNICOS DO ERRO (Traceback):\n"
        f"{log_msg}\n"
    )

    # 5. Salva o arquivo fisicamente (usamos 'w' para criar um arquivo novo e limpo por crash)
    try:
        with open(caminho_log_seguro, "w", encoding="utf-8") as f:
            f.write(texto_log)
    except Exception:
        pass  # Se o próprio sistema de log falhar por falta de permissão, ignoramos para não criar um loop de erros

    return caminho_log
