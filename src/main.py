import sys
import argparse
from config_parser import ler_configuracao

# Tem de importar as funções dos outros ficheiros!
from broker import run_broker
from publisher import run_publisher
from subscriber import run_subscriber

def main():
    role = sys.argv[1] 
    
    parser = argparse.ArgumentParser()
    parser.add_argument('--id', required=True)
    parser.add_argument('--config', required=True)
    args = parser.parse_args(sys.argv[2:])
    
    config_dict = ler_configuracao(args.config)
    
    if role == 'broker':
        print(f"A arrancar Broker {args.id} com config {args.config}")
        run_broker(args.id, config_dict) 
    elif role == 'publisher':
        print(f"A arrancar Publisher {args.id} com config {args.config}")
        run_publisher(args.id, config_dict) 
    elif role == 'subscriber':
        print(f"A arrancar Subscriber {args.id} com config {args.config}")
        run_subscriber(args.id, config_dict) 
    else:
        print("Papel desconhecido")

if __name__ == "__main__":
    main()