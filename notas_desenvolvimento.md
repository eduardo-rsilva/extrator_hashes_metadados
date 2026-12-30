# Nova Versão Recomendada: Atualize para a v.7.4.0

Olá a todos!

Acabei de lançar a versão **7.4.0** do Extrator de Hashes e Metadados, trazendo a maior rodada de **estabilização, compatibilidade e segurança forense** do projeto até hoje.

Entre os principais motivos para atualizar agora:
- **Compatibilidade com Windows 11 24H2+:** Corrigida a listagem de discos físicos após a remoção do utilitário wmic pela Microsoft, restaurando o reconhecimento de unidades conectadas mesmo sem letra montada.
- **Aquisição Forense (.dd e .E01) mais segura:** Interrupção imediata em caso de desconexão acidental de cabo USB durante aquisição .dd (evitando imagens zeradas), correção do .E01 em perfis do Windows com espaços no nome e alertas de *Disco Vivo* e espaço livre já sob usuário comum.
- **Mais precisão forense:** Redução de falsos positivos na análise de *Magic Bytes* (como .doc, .rar, .gz, .rtf, .flac, .opus, .m4a, .wmv e fotos RAW) e bloqueio explícito contra seguir links simbólicos e junções NTFS.
- **Mais confiabilidade no dia a dia:** Reestruturação modular do código, mais de 160 testes automatizados, atualização em segundo plano sem travar a interface e relatórios 100% fiéis na tela.

Recomendo que todos atualizem para a versão **7.4.0** pela barra amarela de atualização automática ou pelo botão **"Verificar Atualizações"** no menu **Sobre** (a nova versão é extraída em uma pasta separada, preservando a anterior intacta).

Eduardo
30/12/2026
