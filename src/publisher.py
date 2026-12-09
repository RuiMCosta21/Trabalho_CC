import socket
import struct
import threading
import time
from packet import Packet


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
            self.streams.append({
                'topic': topic,
                'qos': options['qos'],
                'count': options['count'],
                'rate': options['rate'],
            })

        self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.lock = threading.Lock()
        self.acks_pendentes = {}  # seq_num -> threading.Event
        self.seq_atual = 0

    def _proximo_seq(self):
        with self.lock:
            self.seq_atual = (self.seq_atual % Packet.MAX_UINT16) + 1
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
        pkt.setPayload(f"{topico} {message_id}".encode('utf-8'))
        return pkt

    def _escutar_acks(self, udp_socket, stop_event):
        udp_socket.settimeout(0.5)
        while not stop_event.is_set():
            try:
                dados_ack, _origem = udp_socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                ack = Packet.fromBytes(dados_ack)
            except ValueError:
                continue

            if ack.getPacketType() == Packet.TYPE_PUBACK:
                seq = ack.getSeqNum()
                with self.lock:
                    ev = self.acks_pendentes.get(seq)
                if ev:
                    ev.set()

    def _enviar_e_retransmitir(self, udp_socket, broker_addr, pacote_bytes, seq_num, stop_retrans_event):
        with self.lock:
            ev = self.acks_pendentes.get(seq_num)
        if ev is None:
            return

        while not stop_retrans_event.is_set():
            try:
                udp_socket.sendto(pacote_bytes, broker_addr)
            except OSError:
                break
            if ev.wait(2.0):
                break
            if not stop_retrans_event.is_set():
                print(f"[PUB {self.pub_id}] Timeout. A retransmitir seq={seq_num}...")

        with self.lock:
            self.acks_pendentes.pop(seq_num, None)

    def _publicar_fluxo(self, stream_idx, stream, udp_socket, broker_addr, ficheiro_log, threads_retrans, stop_retrans_event):
        topico = stream['topic']
        qos = stream['qos']
        count = stream['count']
        rate = stream['rate']
        intervalo = 1.0 / rate if rate > 0 else 0.0
        inicio_fluxo = time.monotonic()

        for i in range(1, count + 1):
            alvo = inicio_fluxo + (i - 1) * intervalo
            espera = alvo - time.monotonic()
            if espera > 0:
                time.sleep(espera)

            seq_num = self._proximo_seq()
            message_id = f"{self.pub_id}-{stream_idx}-{i}"
            pacote_dados = self._build_data_packet(seq_num, topico, qos, message_id).toBytes()

            ev = threading.Event()
            with self.lock:
                self.acks_pendentes[seq_num] = ev

            # Log de envio (flush imediato)
            with open(ficheiro_log, 'a') as f:
                timestamp_ms = int(time.time() * 1000)
                f.write(f"{timestamp_ms} {self.pub_id} {topico} {message_id}\n")
                f.flush()

            t = threading.Thread(
                target=self._enviar_e_retransmitir,
                args=(udp_socket, broker_addr, pacote_dados, seq_num, stop_retrans_event),
                daemon=True,
            )
            t.start()
            threads_retrans.append(t)

    def start(self):
        udp_socket = None
        stop_event = threading.Event()
        stop_retrans_event = threading.Event()
        try:
            porta_udp_broker = self._register()
            udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            broker_addr = (self.broker_ip, porta_udp_broker)

            tempo_espera = float(self.config.get('start_after', 0))
            if tempo_espera > 0:
                print(f"[PUB {self.pub_id}] A esperar {tempo_espera}s antes de começar a publicar...")
                time.sleep(tempo_espera)

            t_acks = threading.Thread(target=self._escutar_acks, args=(udp_socket, stop_event), daemon=True)
            t_acks.start()

            ficheiro_log = self.config.get('log', f'pub{self.pub_id}.log')
            threads_retrans = []
            threads_fluxo = []

            for idx, stream in enumerate(self.streams, start=1):
                tf = threading.Thread(
                    target=self._publicar_fluxo,
                    args=(idx, stream, udp_socket, broker_addr, ficheiro_log, threads_retrans, stop_retrans_event),
                    daemon=True,
                )
                tf.start()
                threads_fluxo.append(tf)

            for tf in threads_fluxo:
                tf.join()

            # Drain: esperar no máximo `drain` segundos após a última publicação
            drain = float(self.config.get('drain', 0))
            prazo_drain = time.monotonic() + drain
            for t in threads_retrans:
                restante = prazo_drain - time.monotonic()
                if restante <= 0:
                    break
                t.join(timeout=restante)

            stop_retrans_event.set()
            stop_event.set()
            print(f"[PUB {self.pub_id}] Terminado.")
        except Exception as e:
            print(f"[ERRO] {e}")
        finally:
            stop_retrans_event.set()
            stop_event.set()
            if udp_socket:
                udp_socket.close()


def run_publisher(pub_id, config):
    Publisher(pub_id, config).start()