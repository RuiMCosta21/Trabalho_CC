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
                
                # Se a chave ja existir, guardar como uma lista
                if chave in config:
                    if isinstance(config[chave], list):
                        config[chave].append(valor)
                    else:
                        config[chave] = [config[chave], valor]
                else:
                    config[chave] = valor
                    
    return config