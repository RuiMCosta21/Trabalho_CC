import socket
import struct
import time
from packet import Packet


class Publisher:
    def __init__(self, pub_id, config):
        self.pub_id = pub_id
        self.config = config

        broker_control = config.get('broker_control')

        initial_publish = config.get('publish')
        parts = initial_publish.split()
        self.topic = parts[0]

        self.options = {
            key: int(value)
            for parameter in parts[1:]
            for key, value in [parameter.split("=", 1)]
        }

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
        reg.setRole(Packet.ROLE_PUBLISHER)      
        self.tcp_socket.sendall(reg.toBytes())

        # Resposta: cabeçalho (6 bytes) + porta UDP (2 bytes) no payload
        pkt = Packet.readFromSocket(self.tcp_socket)
        type = pkt.getPacketType()
        if (type == Packet.TYPE_CONNACK):
            porta_udp_broker, = struct.unpack('!H', pkt.getPayload()[:2])
            print("CONNACK recebido")

        self.tcp_socket.close()
        return porta_udp_broker

    def _build_data_packet(self, seq_num, topico, qos, message_id):
        """Payload = seq (2 bytes) + "topico message_id" em UTF-8."""
        pkt = Packet()
        pkt.setPacketType(Packet.TYPE_PUBLISH)
        pkt.setQoS(qos)
        pkt.setSeqNum(seq_num)
        pkt.setPayload(f"{topico} {message_id}".encode('utf-8'))
        return pkt

    def start(self):
        try:
            porta_udp_broker = self._register()
            udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

            tempo_espera = int(self.config.get('start_after', 0))
            if tempo_espera > 0:
                print(f"[PUB {self.pub_id}] A esperar {tempo_espera}s antes de começar a publicar...")
                time.sleep(tempo_espera)

            topico = self.topic
            message_id = "MSG-1"
            seq_num = 1

            pacote_dados = self._build_data_packet(seq_num, topico, self.options.get("qos"), message_id).toBytes()

            # Log de envio
            with open(self.config.get('log', f'pub{self.pub_id}.log'), 'a') as f:
                timestamp_ms = int(time.time() * 1000)
                f.write(f"{timestamp_ms} {self.pub_id} {topico} {message_id}\n")

            udp_socket.settimeout(2.0)
            while True:
                print(f"[PUB {self.pub_id}] A enviar pacote seq={seq_num}...")
                udp_socket.sendto(pacote_dados, (self.broker_ip, porta_udp_broker))

                try:
                    dados_ack, origem = udp_socket.recvfrom(65535)
                except socket.timeout:
                    print(f"[PUB {self.pub_id}] Timeout. A retransmitir seq={seq_num}...")
                    continue

                print(f"[PUB {self.pub_id}] Recebi {len(dados_ack)} bytes de {origem}: {dados_ack.hex()}")
                try:
                    ack = Packet.fromBytes(dados_ack)
                except ValueError as e:
                    print(f"[PUB {self.pub_id}] Pacote inválido: {e}")
                    continue

                print(f"[PUB {self.pub_id}] {ack}")
                if ack.getPacketType() == Packet.TYPE_PUBACK and ack.getSeqNum() == seq_num:
                    print(f"[PUB {self.pub_id}] SUCESSO! ACK para seq={seq_num}.")
                    break

            udp_socket.close()
        except Exception as e:
            print(f"[ERRO] {e}")


def run_publisher(pub_id, config):
    Publisher(pub_id, config).start()