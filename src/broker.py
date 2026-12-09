import socket
import threading
import struct
import time
import secrets
from packet import Packet


class Broker:
    def __init__(self, broker_id, config):
        self.broker_id = broker_id
        self.host = config.get('bind')
        self.control_port = int(config.get('control_port'))
        self.data_port = int(config.get('data_port'))
        self.evict_after = int(config.get('evict_after'))

        self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        print(self.host)
        print(self.data_port)
        self.udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_socket.bind((self.host, self.data_port))

        # token da sessão -> (ip, porta_udp) ou None enquanto não chega o HELLO
        self.sessoes = {}
        # (ip, porta_udp) -> {topico: qos}
        self.subscricoes = {}
        # (ip, porta_udp) -> {seq: Event}
        self.acks_pendentes = {}
        self.lock = threading.Lock()

        self.mensagens_vistas = set()
        self.seq_saida = 0

    def _proximo_seq(self):
        with self.lock:
            self.seq_saida = (self.seq_saida % Packet.MAX_UINT16) + 1
            return self.seq_saida

    def _novo_token(self):
        with self.lock:
            while True:
                token = secrets.randbits(32)
                if token not in self.sessoes:
                    self.sessoes[token] = None
                    return token

    # ------------------------------------------------------------------ UDP
    def retransmitir_para_subscritor(self, pacote, seq_num, addr_sub):
        evento_ack = threading.Event()

        with self.lock:
            self.acks_pendentes.setdefault(addr_sub, {})[seq_num] = evento_ack

        inicio = time.time()
        entregue = False

        while (time.time() - inicio) < self.evict_after:
            print(f"[BROKER] A reencaminhar seq={seq_num} para Subscritor {addr_sub}...")
            self.udp_socket.sendto(pacote, addr_sub)

            if evento_ack.wait(2.0):
                print(f"[BROKER] ACK de {addr_sub} recebido!")
                entregue = True
                break
            print(f"[BROKER] Timeout ao comunicar com {addr_sub}. A retransmitir...")

        with self.lock:
            self.acks_pendentes.get(addr_sub, {}).pop(seq_num, None)

        if not entregue:
            print(f"[BROKER] Subscritor {addr_sub} não respondeu em {self.evict_after}s. A expulsar.")
            with self.lock:
                self.subscricoes.pop(addr_sub, None)
                self.acks_pendentes.pop(addr_sub, None)

    def escutar_udp(self):
        print(f"[BROKER] À escuta de UDP na porta {self.data_port}...")
        while True:
            dados, endereco_origem = self.udp_socket.recvfrom(1024)

            try:
                pkt = Packet.fromBytes(dados)
            except ValueError:
                continue

            tipo = pkt.getPacketType()
            seq_num = pkt.getSeqNum()

            if tipo == Packet.TYPE_HELLO:
                # O endereço UDP do cliente é o endereço de origem deste datagrama
                try:
                    token, = struct.unpack('!I', pkt.getPayload()[:4])
                except struct.error:
                    continue
                with self.lock:
                    if token not in self.sessoes:
                        continue  # token desconhecido: ignora
                    self.sessoes[token] = endereco_origem
                    self.subscricoes.setdefault(endereco_origem, {})
                print(f"[BROKER] HELLO: sessão {token} -> UDP {endereco_origem}")

                # Responde sempre (o HELLOACK anterior pode ter-se perdido)
                resp = Packet()
                resp.setPacketType(Packet.TYPE_HELLOACK)
                self.udp_socket.sendto(resp.toBytes(), endereco_origem)

            elif tipo == Packet.TYPE_PUBLISH:
                try:
                    topico, msg_id = pkt.getPayload().decode('utf-8').split()
                except ValueError:
                    continue
                qos_pub = pkt.getQoS()

                print(f"[BROKER] Recebi pacote seq={seq_num} do Publicador. A enviar ACK...")

                resp = Packet()
                resp.setPacketType(Packet.TYPE_PUBACK)
                resp.setSeqNum(seq_num)
                self.udp_socket.sendto(resp.toBytes(), endereco_origem)

                identificador_msg = (endereco_origem, seq_num)
                with self.lock:
                    if identificador_msg in self.mensagens_vistas:
                        continue
                    self.mensagens_vistas.add(identificador_msg)
                    destinos = [(addr, topicos[topico])
                                for addr, topicos in self.subscricoes.items()
                                if topico in topicos]

                for addr_sub, qos_sub in destinos:
                    seq_sub = self._proximo_seq()
                    fwd = Packet()
                    fwd.setPacketType(Packet.TYPE_PUBLISH)
                    fwd.setQoS(min(qos_pub, qos_sub))
                    fwd.setSeqNum(seq_sub)
                    fwd.setPayload(f"{topico} {msg_id}")

                    if fwd.getQoS() == 0:
                        self.udp_socket.sendto(fwd.toBytes(), addr_sub)
                    else:
                        t = threading.Thread(target=self.retransmitir_para_subscritor,
                                             args=(fwd.toBytes(), seq_sub, addr_sub))
                        t.daemon = True
                        t.start()

            elif tipo == Packet.TYPE_PUBACK:
                with self.lock:
                    evento = self.acks_pendentes.get(endereco_origem, {}).get(seq_num)
                if evento:
                    evento.set()

    # ------------------------------------------------------------------ TCP
    def tratar_cliente(self, client_socket, client_addr):
        token = None
        endereco_udp = None
        try:
            # --- CONNECT ---
            pkt = Packet.readFromSocket(client_socket)
            if pkt.getPacketType() != Packet.TYPE_CONNECT:
                raise ConnectionError("Tentativa inválida de CONNECT")
            eh_subscritor = pkt.getRole() == Packet.ROLE_SUBSCRIBER

            # --- CONNACK: porta UDP do Broker (+ token de sessão para subscritores) ---
            connack = Packet()
            connack.setPacketType(Packet.TYPE_CONNACK)
            if eh_subscritor:
                token = self._novo_token()
                connack.setPayload(struct.pack('!HI', self.data_port, token))
            else:
                connack.setPayload(struct.pack('!H', self.data_port))
            client_socket.sendall(connack.toBytes())

            if not eh_subscritor:
                return

            # --- Ciclo de SUBSCRIBE / UNSUBSCRIBE ---
            while True:
                try:
                    pkt = Packet.readFromSocket(client_socket)
                except ConnectionError:
                    print(f"[BROKER] Cliente {client_addr} fechou a ligação de controlo.")
                    break

                # O HELLO já deve ter chegado por UDP (o cliente espera pelo HELLOACK)
                with self.lock:
                    endereco_udp = self.sessoes.get(token)
                if endereco_udp is None:
                    raise ConnectionError("Pedido recebido antes do HELLO UDP")

                tipo = pkt.getPacketType()
                topico = pkt.getPayload().decode('utf-8')

                if tipo == Packet.TYPE_SUBSCRIBE:
                    qos = pkt.getQoS()
                    with self.lock:
                        self.subscricoes.setdefault(endereco_udp, {})[topico] = qos
                    print(f"[BROKER] {endereco_udp} subscreveu '{topico}' (QoS {qos})")

                    resp = Packet()
                    resp.setPacketType(Packet.TYPE_SUBACK)
                    resp.setSeqNum(pkt.getSeqNum())
                    client_socket.sendall(resp.toBytes())

                elif tipo == Packet.TYPE_UNSUBSCRIBE:
                    with self.lock:
                        topicos = self.subscricoes.get(endereco_udp)
                        if topicos is not None:
                            topicos.pop(topico, None)
                            if not topicos:
                                del self.subscricoes[endereco_udp]
                    print(f"[BROKER] {endereco_udp} cancelou '{topico}'")

                    resp = Packet()
                    resp.setPacketType(Packet.TYPE_UNSUBACK)
                    resp.setSeqNum(pkt.getSeqNum())
                    client_socket.sendall(resp.toBytes())

                else:
                    raise ConnectionError(f"Pacote inesperado (tipo {tipo})")

        except (ConnectionError, ValueError, struct.error, UnicodeDecodeError) as e:
            print(f"[BROKER] Erro com o cliente {client_addr}: {e}")
        finally:
            if token is not None:
                with self.lock:
                    self.sessoes.pop(token, None)   # o token deixa de ser válido
                    if endereco_udp is not None and not self.subscricoes.get(endereco_udp):
                        self.subscricoes.pop(endereco_udp, None)
            client_socket.close()

    def start(self):
        self.tcp_socket.bind((self.host, self.control_port))
        self.tcp_socket.listen(5)

        thread_udp = threading.Thread(target=self.escutar_udp)
        thread_udp.daemon = True
        thread_udp.start()

        try:
            while True:
                client_socket, client_addr = self.tcp_socket.accept()
                t = threading.Thread(target=self.tratar_cliente, args=(client_socket, client_addr))
                t.daemon = True
                t.start()
        except KeyboardInterrupt:
            self.tcp_socket.close()


def run_broker(broker_id, config):
    Broker(broker_id, config).start()