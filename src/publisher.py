import socket
import struct
import threading
import time
from packet import Packet

RETRANSMIT_INTERVAL = 2.0   # segundos sem ACK antes de reenviar
TICK = 0.1                  # período de verificação do retransmissor


class Publisher:
    def __init__(self, pub_id, config):
        self.pub_id = pub_id
        self.config = config

        broker_control = config.get('broker_control')
        self.broker_ip, porta_str = broker_control.split(':')
        self.broker_port = int(porta_str)

        raw_publishes = config.get('publish', [])
        if isinstance(raw_publishes, str):
            raw_publishes = [raw_publishes]

        self.streams = []
        for line in raw_publishes:
            parts = line.split()
            topic = parts[0]
            options = {
                key: int(value)
                for parameter in parts[1:]
                for key, value in [parameter.split("=", 1)]
            }
            if options['qos'] not in (1, 2):
                raise ValueError("QoS tem de ser 1 ou 2")
            self.streams.append({
                'topic': topic,
                'qos': options['qos'],
                'count': options['count'],
                'rate': options['rate'],
            })

        self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.lock = threading.Lock()          # protege pendentes e seq_atual
        self.log_lock = threading.Lock()      # protege o ficheiro de log
        self.pendentes = {}                   # seq -> [pacote_bytes, proximo_envio]
        self.seq_atual = 0

    def _proximo_seq(self):
        with self.lock:
            # Salta seqs ainda por confirmar (evita colisões após o wrap-around)
            while True:
                self.seq_atual = (self.seq_atual % Packet.MAX_UINT16) + 1
                if self.seq_atual not in self.pendentes:
                    return self.seq_atual

    def _register(self):
        """Regista o Publisher no Broker (TCP) e devolve a porta UDP."""
        print(f"[PUB {self.pub_id}] A ligar ao Broker em {self.broker_ip}:{self.broker_port}...")
        self.tcp_socket.connect((self.broker_ip, self.broker_port))

        reg = Packet()
        reg.setPacketType(Packet.TYPE_CONNECT)
        reg.setRole(Packet.ROLE_PUBLISHER)
        self.tcp_socket.sendall(reg.toBytes())

        pkt = Packet.readFromSocket(self.tcp_socket)
        if pkt.getPacketType() != Packet.TYPE_CONNACK:
            raise ConnectionError("Resposta inesperada ao CONNECT")
        porta_udp_broker, = struct.unpack('!H', pkt.getPayload()[:2])
        print(f"[PUB {self.pub_id}] CONNACK recebido (porta UDP: {porta_udp_broker})")

        self.tcp_socket.close()
        return porta_udp_broker

    def _build_data_packet(self, seq_num, topico, qos, message_id):
        pkt = Packet()
        pkt.setPacketType(Packet.TYPE_PUBLISH)
        pkt.setQoS(qos)
        pkt.setSeqNum(seq_num)
        pkt.setPayload(f"{topico} {message_id}")
        return pkt

    # ------------------------------------------------------------ threads auxiliares
    def _escutar_acks(self, udp_socket, stop_event):
        """Remove da tabela de pendentes cada seq confirmado pelo Broker."""
        udp_socket.settimeout(0.5)
        while not stop_event.is_set():
            try:
                dados, _origem = udp_socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                ack = Packet.fromBytes(dados)
            except ValueError:
                continue

            if ack.getPacketType() == Packet.TYPE_PUBACK:
                with self.lock:
                    self.pendentes.pop(ack.getSeqNum(), None)

    def _retransmitir(self, udp_socket, broker_addr, stop_event):
        """Única thread de retransmissão: reenvia tudo o que está sem ACK há demasiado tempo."""
        while not stop_event.is_set():
            agora = time.monotonic()
            with self.lock:
                vencidos = []
                for seq, entrada in self.pendentes.items():
                    if entrada[1] <= agora:
                        entrada[1] = agora + RETRANSMIT_INTERVAL
                        vencidos.append((seq, entrada[0]))

            for seq, pacote in vencidos:
                print(f"[PUB {self.pub_id}] Timeout. A retransmitir seq={seq}...")
                try:
                    udp_socket.sendto(pacote, broker_addr)
                except OSError:
                    return
            stop_event.wait(TICK)

    def _publicar_fluxo(self, stream_idx, stream, udp_socket, broker_addr, ficheiro_log):
        topico = stream['topic']
        qos = stream['qos']
        count = stream['count']
        rate = stream['rate']
        intervalo = 1.0 / rate if rate > 0 else 0.0
        inicio_fluxo = time.monotonic()

        for i in range(1, count + 1):
            espera = inicio_fluxo + (i - 1) * intervalo - time.monotonic()
            if espera > 0:
                time.sleep(espera)

            seq_num = self._proximo_seq()
            message_id = f"{self.pub_id}-{stream_idx}-{i}"
            pacote = self._build_data_packet(seq_num, topico, qos, message_id).toBytes()

            # Regista como pendente antes de enviar, para o ACK nunca chegar "cedo demais"
            with self.lock:
                self.pendentes[seq_num] = [pacote, time.monotonic() + RETRANSMIT_INTERVAL]

            with self.log_lock:
                with open(ficheiro_log, 'a') as f:
                    f.write(f"{int(time.time() * 1000)} {self.pub_id} {topico} {message_id}\n")

            try:
                udp_socket.sendto(pacote, broker_addr)   # primeiro envio
            except OSError:
                return

    # ------------------------------------------------------------ principal
    def start(self):
        udp_socket = None
        stop_event = threading.Event()
        try:
            porta_udp_broker = self._register()
            udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            broker_addr = (self.broker_ip, porta_udp_broker)

            tempo_espera = float(self.config.get('start_after', 0))
            if tempo_espera > 0:
                print(f"[PUB {self.pub_id}] A esperar {tempo_espera}s antes de começar a publicar...")
                time.sleep(tempo_espera)

            threading.Thread(target=self._escutar_acks,
                             args=(udp_socket, stop_event), daemon=True).start()
            threading.Thread(target=self._retransmitir,
                             args=(udp_socket, broker_addr, stop_event), daemon=True).start()

            ficheiro_log = self.config.get('log', f'pub{self.pub_id}.log')
            threads_fluxo = []
            for idx, stream in enumerate(self.streams, start=1):
                tf = threading.Thread(
                    target=self._publicar_fluxo,
                    args=(idx, stream, udp_socket, broker_addr, ficheiro_log),
                    daemon=True,
                )
                tf.start()
                threads_fluxo.append(tf)

            for tf in threads_fluxo:
                tf.join()

            # Drain: espera até `drain` segundos que todos os ACKs cheguem
            prazo_drain = time.monotonic() + float(self.config.get('drain', 0))
            while time.monotonic() < prazo_drain:
                with self.lock:
                    if not self.pendentes:
                        break
                time.sleep(0.05)

            with self.lock:
                nao_confirmados = len(self.pendentes)
            print(f"[PUB {self.pub_id}] Terminado ({nao_confirmados} sem ACK).")
        except Exception as e:
            print(f"[ERRO] {e}")
        finally:
            stop_event.set()
            if udp_socket:
                udp_socket.close()


def run_publisher(pub_id, config):
    Publisher(pub_id, config).start()