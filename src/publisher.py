import socket
import struct
import time
from packet import Packet

# Tipos de pacote
TYPE_CONNECT = 1   # Registo (TCP) / Dados (UDP)
TYPE_CONNACK = 2
TYPE_PUBLISH = 3   
TYPE_PUBACK = 4        # Publish acknowledgment (QoS 1)
TYPE_PUBREC = 5        # Publish received (QoS 2 delivery part 1)
TYPE_PUBREL = 6        # Publish release (QoS 2 delivery part 2)
TYPE_PUBCOMP = 7       # Publish complete (QoS 2 delivery part 3)
TYPE_SUBSCRIBE = 8     # Subscribe request
TYPE_SUBACK = 9        # Subscribe acknowledgment
TYPE_UNSUBSCRIBE = 10  # Unsubscribe request
TYPE_UNSUBACK = 11     # Unsubscribe acknowledgment
TYPE_PORTSEND = 12     # Client to Server UDP Port send
TYPE_PORTACK = 13      # Server to Client UDP Port ack


class Publisher:
    def __init__(self, pub_id, config):
        self.pub_id = pub_id
        self.config = config

        broker_control = config.get('broker_control')
        self.broker_ip, porta_str = broker_control.split(':')
        self.broker_port = int(porta_str)

        self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)


    def _register(self):
        """Regista o Publisher no Broker (TCP) e devolve a porta UDP."""
        print(f"[PUB {self.pub_id}] A ligar ao Broker em {self.broker_ip}:{self.broker_port}...")
        self.tcp_socket.connect((self.broker_ip, self.broker_port))

        # Pacote de registo, sem payload
        reg = Packet()
        reg.setPacketType(Packet.TYPE_CONNECT)
        reg.setRole(Packet.ROLE_SUBSCRIBER)      # ou ROLE_PUBLISHER
        self.tcp_socket.sendall(reg.toBytes())

        # Resposta: cabeçalho (6 bytes) + porta UDP (2 bytes) no payload
        pkt = Packet.readFromSocket(self.tcp_socket)
        type = pkt.getPacketType()
        if (type == TYPE_CONNACK):
            porta_udp_broker, = struct.unpack('!H', pkt.getPayload()[:2])

        self.tcp_socket.close()
        return porta_udp_broker

    def _build_data_packet(self, seq_num, topico, message_id):
        """Payload = seq (2 bytes) + "topico message_id" em UTF-8."""
        pkt = Packet()
        pkt.setPacketType(TYPE_PUBLISH)
        pkt.setSeqNum(seq_num)
        pkt.setPayload(struct.pack( f"{topico} {message_id}".encode('utf-8')))
        return pkt

    def start(self):
        try:
            porta_udp_broker = self._register()
            udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

            tempo_espera = int(self.config.get('start_after', 0))
            if tempo_espera > 0:
                print(f"[PUB {self.pub_id}] A esperar {tempo_espera}s antes de começar a publicar...")
                time.sleep(tempo_espera)

            topico = self.config.get('publish').split()[0]
            message_id = "MSG-1"
            seq_num = 1

            pacote_dados = self._build_data_packet(seq_num, topico, message_id).toBytes()

            # Log de envio
            with open(self.config.get('log', f'pub{self.pub_id}.log'), 'a') as f:
                timestamp_ms = int(time.time() * 1000)
                f.write(f"{timestamp_ms} {self.pub_id} {topico} {message_id}\n")

            udp_socket.settimeout(2.0)
            while True:
                print(f"[PUB {self.pub_id}] A enviar pacote seq={seq_num}...")
                udp_socket.sendto(pacote_dados, (self.broker_ip, porta_udp_broker))
                try:
                    dados_ack, _ = udp_socket.recvfrom(1024)
                    ack = Packet.fromBytes(dados_ack)
                    seq_ack = struct.unpack('!H', ack.getSeqNum())

                    if ack.getPacketType() == TYPE_PUBACK and seq_ack == seq_num:
                        print(f"[PUB {self.pub_id}] SUCESSO! Recebi ACK do Broker para seq={seq_num}.")
                        break
                except socket.timeout:
                    print(f"[PUB {self.pub_id}] Pacote perdido. A retransmitir seq={seq_num}...")
                except ValueError:
                    # Pacote inválido: ignora e volta a tentar
                    continue

            udp_socket.close()
        except Exception as e:
            print(f"[ERRO] {e}")


def run_publisher(pub_id, config):
    Publisher(pub_id, config).start()