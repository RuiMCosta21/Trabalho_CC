import socket
import time
import struct
from packet import Packet


class Subscriber:
    def __init__(self, sub_id, config):
        self.sub_id = sub_id
        self.config = config

        broker_control = config.get('broker_control')
        self.broker_ip, porta_str = broker_control.split(':')
        self.broker_port = int(porta_str)

        subscribe_command = config.get('subscribe')
        topic, qos = subscribe_command.split()
        self.initial_topic = topic
        self.qos = int(qos.split('=')[1])

        self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.seq_pedido = 0  # seq dos pedidos de controlo (SUBSCRIBE/UNSUBSCRIBE)

    def subscrever(self, topico, qos):
        """Envia um SUBSCRIBE pela ligação TCP e espera pelo SUBACK."""
        self.seq_pedido += 1
        sub = Packet()
        sub.setPacketType(Packet.TYPE_SUBSCRIBE)
        sub.setQoS(qos)
        sub.setSeqNum(self.seq_pedido)
        sub.setPayload(topico)
        self.tcp_socket.sendall(sub.toBytes())

        resp = Packet.readFromSocket(self.tcp_socket)
        if resp.getPacketType() == Packet.TYPE_SUBACK and resp.getSeqNum() == self.seq_pedido:
            print(f"[SUB {self.sub_id}] Subscrição do tópico {topico} (QoS {qos}) bem sucedida!")
        else:
            raise ConnectionError(f"SUBACK inválido para o tópico {topico}")

    def start(self):
        udp_socket = None
        try:
            print(f"[SUB {self.sub_id}] A ligar ao Broker em {self.broker_ip}:{self.broker_port}...")
            self.tcp_socket.connect((self.broker_ip, self.broker_port))

            # --- CONNECT ---
            reg = Packet()
            reg.setPacketType(Packet.TYPE_CONNECT)
            reg.setRole(Packet.ROLE_SUBSCRIBER)
            self.tcp_socket.sendall(reg.toBytes())

            # --- CONNACK: porta UDP do Broker + token de sessão ---
            resposta = Packet.readFromSocket(self.tcp_socket)
            if resposta.getPacketType() != Packet.TYPE_CONNACK:
                raise ConnectionError("Resposta inesperada ao CONNECT")
            porta_udp_broker, token = struct.unpack('!HI', resposta.getPayload()[:6])
            print(f"[SUB {self.sub_id}] Registado! Porta UDP do Broker: {porta_udp_broker}")

            # --- HELLO por UDP: o Broker aprende o nosso endereço pelo datagrama ---
            udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            hello = Packet()
            hello.setPacketType(Packet.TYPE_HELLO)
            hello.setPayload(struct.pack('!I', token))

            udp_socket.settimeout(2.0)
            confirmado = False
            for _ in range(5):                      # retransmite se o UDP se perder
                udp_socket.sendto(hello.toBytes(), (self.broker_ip, porta_udp_broker))
                try:
                    dados, _addr = udp_socket.recvfrom(65535)
                    if Packet.fromBytes(dados).getPacketType() == Packet.TYPE_HELLOACK:
                        confirmado = True
                        break
                except (socket.timeout, ValueError):
                    continue
            if not confirmado:
                raise ConnectionError("Broker não respondeu ao HELLO")
            udp_socket.settimeout(None)             # o ciclo de receção bloqueia normalmente
            print(f"[SUB {self.sub_id}] HELLO confirmado pelo Broker.")


            # --- SUBSCRIBE inicial (podes chamar subscrever() mais vezes) ---
            self.subscrever(self.initial_topic, self.qos)

            # A ligação TCP fica aberta, para permitir novas subscrições

            # --- Ciclo de receção UDP ---
            ficheiro_log = self.config.get('log', f'sub{self.sub_id}.log')
            seqs_vistos = set()  # para não registar retransmissões do Broker duas vezes

            while True:
                dados, addr = udp_socket.recvfrom(65535)
                try:
                    pkt = Packet.fromBytes(dados)
                    if pkt.getPacketType() != Packet.TYPE_PUBLISH:
                        continue
                    seq_num = pkt.getSeqNum()
                    topico, msg_id = pkt.getPayload().decode('utf-8').split()
                except ValueError:
                    continue  # pacote inválido (inclui UnicodeDecodeError)

                # ACK 
                ack = Packet()
                ack.setPacketType(Packet.TYPE_PUBACK)
                ack.setSeqNum(seq_num)
                udp_socket.sendto(ack.toBytes(), addr)

                if seq_num in seqs_vistos:
                    continue  # duplicado: já processado
                seqs_vistos.add(seq_num)

                print(f"[SUB {self.sub_id}] Recebi Dados seq={seq_num}: Tópico={topico} ID={msg_id}")

                timestamp_ms = int(time.time() * 1000)
                with open(ficheiro_log, 'a') as f:
                    f.write(f"{timestamp_ms} {self.sub_id} {topico} {msg_id}\n")

        except Exception as e:
            print(f"[ERRO] {e}")
        finally:
            self.tcp_socket.close()
            if udp_socket:
                udp_socket.close()


def run_subscriber(sub_id, config):
    Subscriber(sub_id, config).start()