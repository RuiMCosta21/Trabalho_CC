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
        self.evict_after = float(config.get('evict_after'))
        self.duration = float(config.get('duration', 0))

        self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        self.udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_socket.bind((self.host, self.data_port))

        # token da sessão -> (ip, porta_udp) ou None enquanto não chega o HELLO
        self.sessoes = {}
        # (ip, porta_udp) -> {filtro: qos}
        self.subscricoes = {}
        # (ip, porta_udp) -> {seq: Event}
        self.acks_pendentes = {}
        # (ip, porta_udp) -> socket TCP do subscritor
        self.client_sockets = {}
        # (ip, porta_udp) -> Event sinalizado quando o subscritor é expulso ou desconecta
        self.eventos_fim_sub = {}
        # (ip, porta_udp) -> último seq_num enviado
        self.seq_por_sub = {}
        self.lock = threading.Lock()

        self.mensagens_vistas = set()
        self.stop_event = threading.Event()

    def _proximo_seq(self, addr_sub):
        with self.lock:
            seq = (self.seq_por_sub.get(addr_sub, 0) % Packet.MAX_UINT16) + 1
            self.seq_por_sub[addr_sub] = seq
            return seq

    @staticmethod
    def _corresponde_filtro(filtro, topico):
        if filtro.endswith('/*'):
            return topico.startswith(filtro[:-1])
        return topico == filtro

    def _expulsar_subscritor(self, addr_sub):
        with self.lock:
            self.subscricoes.pop(addr_sub, None)
            self.acks_pendentes.pop(addr_sub, None)
            self.seq_por_sub.pop(addr_sub, None)
            ev_fim = self.eventos_fim_sub.pop(addr_sub, None)
            sock = self.client_sockets.pop(addr_sub, None)
            tokens_a_remover = [t for t, addr in self.sessoes.items() if addr == addr_sub]
            for t in tokens_a_remover:
                self.sessoes.pop(t, None)
        if ev_fim:
            ev_fim.set()
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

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
            if addr_sub not in self.subscricoes:
                return
            self.acks_pendentes.setdefault(addr_sub, {})[seq_num] = evento_ack
            ev_fim = self.eventos_fim_sub.get(addr_sub)

        inicio = time.monotonic()
        entregue = False

        while not self.stop_event.is_set() and (time.monotonic() - inicio) < self.evict_after:
            if ev_fim and ev_fim.is_set():
                return
            try:
                self.udp_socket.sendto(pacote, addr_sub)
            except OSError:
                break

            restante = self.evict_after - (time.monotonic() - inicio)
            if restante <= 0:
                break
            if evento_ack.wait(min(2.0, restante)):
                entregue = True
                break
            if ev_fim and ev_fim.is_set():
                return
            print(f"[BROKER] Timeout ao comunicar com {addr_sub} (seq={seq_num}). A retransmitir...")

        with self.lock:
            self.acks_pendentes.get(addr_sub, {}).pop(seq_num, None)

        if not entregue and not self.stop_event.is_set():
            if ev_fim and ev_fim.is_set():
                return
            print(f"[BROKER] Subscritor {addr_sub} não respondeu em {self.evict_after}s. A expulsar.")
            self._expulsar_subscritor(addr_sub)

    def escutar_udp(self):
        print(f"[BROKER] À escuta de UDP na porta {self.data_port}...")
        self.udp_socket.settimeout(0.5)
        while not self.stop_event.is_set():
            try:
                dados, endereco_origem = self.udp_socket.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break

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
                    self.eventos_fim_sub.setdefault(endereco_origem, threading.Event())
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

                resp = Packet()
                resp.setPacketType(Packet.TYPE_PUBACK)
                resp.setSeqNum(seq_num)
                self.udp_socket.sendto(resp.toBytes(), endereco_origem)

                identificador_msg = (endereco_origem, topico, msg_id)
                with self.lock:
                    if identificador_msg in self.mensagens_vistas:
                        continue
                    self.mensagens_vistas.add(identificador_msg)

                    destinos = []
                    for addr, filtros in self.subscricoes.items():
                        qoses = [q for f, q in filtros.items() if self._corresponde_filtro(f, topico)]
                        if qoses:
                            # Filtros sobrepostos entregam uma só cópia com o QoS mais forte,
                            # nunca acima do QoS do fluxo publicado
                            qos_entrega = min(qos_pub, max(qoses))
                            destinos.append((addr, qos_entrega))

                for addr_sub, qos_entrega in destinos:
                    seq_sub = self._proximo_seq(addr_sub)
                    fwd = Packet()
                    fwd.setPacketType(Packet.TYPE_PUBLISH)
                    fwd.setQoS(qos_entrega)
                    fwd.setSeqNum(seq_sub)
                    fwd.setPayload(f"{topico} {msg_id}")

                    t = threading.Thread(
                        target=self.retransmitir_para_subscritor,
                        args=(fwd.toBytes(), seq_sub, addr_sub),
                        daemon=True,
                    )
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
            while not self.stop_event.is_set():
                try:
                    pkt = Packet.readFromSocket(client_socket)
                except (ConnectionError, OSError):
                    print(f"[BROKER] Cliente {client_addr} fechou a ligação de controlo.")
                    break

                # O HELLO já deve ter chegado por UDP (o cliente espera pelo HELLOACK)
                with self.lock:
                    endereco_udp = self.sessoes.get(token)
                    if endereco_udp is not None:
                        self.client_sockets[endereco_udp] = client_socket
                if endereco_udp is None:
                    raise ConnectionError("Pedido recebido antes do HELLO UDP")

                tipo = pkt.getPacketType()
                topico = pkt.getPayload().decode('utf-8')

                if tipo == Packet.TYPE_SUBSCRIBE:
                    qos = pkt.getQoS()
                    with self.lock:
                        if endereco_udp not in self.subscricoes:
                            break  # já foi expulso
                        self.subscricoes[endereco_udp][topico] = qos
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
                    print(f"[BROKER] {endereco_udp} cancelou '{topico}'")

                    resp = Packet()
                    resp.setPacketType(Packet.TYPE_UNSUBACK)
                    resp.setSeqNum(pkt.getSeqNum())
                    client_socket.sendall(resp.toBytes())

                else:
                    raise ConnectionError(f"Pacote inesperado (tipo {tipo})")

        except (ConnectionError, ValueError, struct.error, UnicodeDecodeError, OSError) as e:
            if not self.stop_event.is_set():
                print(f"[BROKER] Erro com o cliente {client_addr}: {e}")
        finally:
            if token is not None:
                with self.lock:
                    if endereco_udp is None:
                        endereco_udp = self.sessoes.get(token)
                    self.sessoes.pop(token, None)
                if endereco_udp is not None:
                    self._expulsar_subscritor(endereco_udp)
            try:
                client_socket.close()
            except OSError:
                pass

    def start(self):
        self.tcp_socket.bind((self.host, self.control_port))
        self.tcp_socket.listen(16)
        self.tcp_socket.settimeout(0.5)

        thread_udp = threading.Thread(target=self.escutar_udp, daemon=True)
        thread_udp.start()

        prazo_fim = (time.monotonic() + self.duration) if self.duration > 0 else None

        try:
            while not self.stop_event.is_set():
                if prazo_fim is not None and time.monotonic() >= prazo_fim:
                    print(f"[BROKER {self.broker_id}] Duração ({self.duration}s) atingida. A terminar...")
                    break
                try:
                    client_socket, client_addr = self.tcp_socket.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                t = threading.Thread(target=self.tratar_cliente, args=(client_socket, client_addr), daemon=True)
                t.start()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop_event.set()
            try:
                self.tcp_socket.close()
            except OSError:
                pass
            try:
                self.udp_socket.close()
            except OSError:
                pass


def run_broker(broker_id, config):
    Broker(broker_id, config).start()