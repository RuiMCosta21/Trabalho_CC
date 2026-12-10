def parse_at(valor):
    """Converte '20 unsubscribe=north/station7/humidity' num evento.

    Também aceita extras, por exemplo '10 subscribe=north/* qos=2'.
    """
    partes = valor.split()
    if len(partes) < 2:
        raise ValueError(f"Linha 'at' inválida: '{valor}'")

    evento = {'time': float(partes[0])}

    acao, sep, topico = partes[1].partition('=')
    if not sep or not topico:
        raise ValueError(f"Ação inválida em 'at': '{partes[1]}'")
    evento['action'] = acao
    evento['topic'] = topico

    # Parâmetros extra (ex.: qos=2)
    for extra in partes[2:]:
        chave, _, val = extra.partition('=')
        evento[chave] = val
    if 'qos' in evento:
        evento['qos'] = int(evento['qos'])

    return evento


def ler_configuracao(caminho_ficheiro):
    config = {} # Cria um dicionário vazio
    
    with open(caminho_ficheiro, 'r') as f:
        for linha in f:
            linha = linha.strip() # Remover espacos e paragrafos invisiveis do inicio e fim
            
            # Remover comentários inline (# até ao fim da linha) e espaços
            linha = linha.split('#', 1)[0].strip()
            if not linha:
                continue
                
            if '=' in linha:
                # cortar a linha no primeiro sinal de igual que encontrar
                chave, valor = linha.split('=', 1)
                chave = chave.strip()
                valor = valor.strip()

                # Eventos agendados: sempre uma lista de dicionários
                if chave == 'at':
                    config.setdefault('at', []).append(parse_at(valor))
                    continue
                
                # Se a chave ja existir, guardar como uma lista
                if chave in config:
                    if isinstance(config[chave], list):
                        config[chave].append(valor)
                    else:
                        config[chave] = [config[chave], valor]
                else:
                    config[chave] = valor
                    
    return config