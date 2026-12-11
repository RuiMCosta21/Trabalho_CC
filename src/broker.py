import socket
import threading
import struct
import time
import secrets
from packet import Packet

RETRANSMIT_INTERVAL = 2.0   # segundos sem ACK antes de reenviar
TICK = 0.1                  # período de verificação do retransmissor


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
        # token -> Event sinalizado quando chega o HELLO UDP desse token
        self.hello_eventos = {}
        # peer_udp_addr -> Event sinalizado quando chega HELLOACK desse peer
        self.hello_acks = {}
        # (ip, porta_udp) -> {filtro: qos}   (usado na expulsão e na limpeza)
        self.subscricoes = {}
        # filtro -> {(ip, porta_udp): qos}   (índice usado na correspondência)
        self.indice = {}
        # (ip, porta_udp, seq) -> [pacote_bytes, proximo_envio]
        self.pendentes = {}
        # (ip, porta_udp) -> instante em que ficou com algo por confirmar
        self.sem_ack_desde = {}
        # (ip, porta_udp) -> socket TCP do subscritor
        self.client_sockets = {}
        # (ip, porta_udp) -> último seq_num enviado
        self.seq_por_sub = {}
        # peers: peer_udp_addr -> socket TCP, lock de escrita, e filtros já anunciados
        self.peers = {}
        self.peer_locks = {}
        self.anunciado_para_peer = {}
        self.peer_seq = {}
        self.lock = threading.Lock()

        # Peers configurados: lista de (ip, control_port)
        raw_peers = config.get('peer', [])
        if isinstance(raw_peers, str):
            raw_peers = [raw_peers]
        self.peer_configs = []
        for p in raw_peers:
            p_ip, p_port = p.split(':')
            self.peer_configs.append((p_ip.strip(), int(p_port)))

        # Só usado para publicações QoS 2 (entrega única)
        self.mensagens_vistas = set()
        self.stop_event = threading.Event()

    # ------------------------------------------------------------ validação
    @staticmethod
    def _topico_valido(topico):
        p = topico.split('/')
        return len(p) == 3 and all(x and '*' not in x for x in p)

    @staticmethod
    def _filtro_valido(filtro):
        p = filtro.split('/')
        if filtro.endswith('/*'):
            p = p[:-1]
            return 1 <= len(p) <= 2 and all(x and '*' not in x for x in p)
        return len(p) == 3 and all(x and '*' not in x for x in p)

    # ------------------------------------------------------------ índice
    def _adicionar_filtro(self, addr, filtro, qos):
        """Chamar com self.lock."""
        self.subscricoes.setdefault(addr, {})[filtro] = qos
        self.indice.setdefault(filtro, {})[addr] = qos

    def _remover_filtro(self, addr, filtro):
        """Chamar com self.lock."""
        filtros = self.subscricoes.get(addr)
        if filtros is not None:
            filtros.pop(filtro, None)
        clientes = self.indice.get(filtro)
        if clientes is not None:
            clientes.pop(addr, None)
            if not clientes:
                del self.indice[filtro]

    def _destinos(self, topico):
        """Chamar com self.lock. Devolve {addr: qos mais forte}, uma cópia por cliente."""
        regiao, estacao, _metrica = topico.split('/')
        chaves = (topico, f"{regiao}/{estacao}/*", f"{regiao}/*")
        destinos = {}
        for chave in chaves:
            for addr, qos in self.indice.get(chave, {}).items():
                if qos > destinos.get(addr, 0):
                    destinos[addr] = qos
        return destinos

    def _qos_para_peer(self, filtro, peer_excluir):
        """Chamar com self.lock. Devolve o QoS máximo pedido por outros que não peer_excluir."""
        clientes = self.indice.get(filtro, {})
        qoses = [q for addr, q in clientes.items() if addr != peer_excluir]
        return max(qoses) if qoses else None

    def _propagar_filtro(self, filtro, origem):
        """Propaga alterações de um filtro a todos os peers (exceto origem)."""
        envios = []
        with self.lock:
            for peer_addr, sock in list(self.peers.items()):
                if peer_addr == origem:
                    continue
                novo_qos = self._qos_para_peer(filtro, peer_addr)
                anunciados = self.anunciado_para_peer.setdefault(peer_addr, {})
                atual = anunciados.get(filtro)
                if novo_qos == atual:
                    continue
                if novo_qos is None:
                    anunciados.pop(filtro, None)
                    envios.append((peer_addr, sock, Packet.TYPE_UNSUBSCRIBE, filtro, None))
                else:
                    anunciados[filtro] = novo_qos
                    envios.append((peer_addr, sock, Packet.TYPE_SUBSCRIBE, filtro, novo_qos))

        for peer_addr, sock, tipo, f, qos in envios:
            self._enviar_controlo_peer(peer_addr, sock, tipo, f, qos)

    def _enviar_controlo_peer(self, peer_addr, sock, tipo, filtro, qos=None):
        with self.lock:
            p_lock = self.peer_locks.get(peer_addr)
            seq = (self.peer_seq.get(peer_addr, 0) % Packet.MAX_UINT16) + 1
            self.peer_seq[peer_addr] = seq
        if p_lock is None:
            return

        pkt = Packet()
        pkt.setPacketType(tipo)
        if qos is not None:
            pkt.setQoS(qos)
        pkt.setSeqNum(seq)
        pkt.setPayload(filtro)

        with p_lock:
            try:
                sock.sendall(pkt.toBytes())
            except OSError:
                pass

    def _registar_peer(self, peer_addr, sock):
        """Regista um peer e envia-lhe todas as subscrições já existentes."""
        envios_iniciais = []
        with self.lock:
            self.peers[peer_addr] = sock
            self.peer_locks[peer_addr] = threading.Lock()
            self.anunciado_para_peer[peer_addr] = {}
            self.subscricoes.setdefault(peer_addr, {})
            for filtro in list(self.indice.keys()):
                qos = self._qos_para_peer(filtro, peer_addr)
                if qos is not None:
                    self.anunciado_para_peer[peer_addr][filtro] = qos
                    envios_iniciais.append((filtro, qos))

        for filtro, qos in envios_iniciais:
            self._enviar_controlo_peer(peer_addr, sock, Packet.TYPE_SUBSCRIBE, filtro, qos)

    def _remover_peer(self, peer_addr):
        filtros_afetados = []
        with self.lock:
            self.peers.pop(peer_addr, None)
            self.peer_locks.pop(peer_addr, None)
            self.anunciado_para_peer.pop(peer_addr, None)
            self.peer_seq.pop(peer_addr, None)
            filtros_afetados = list(self.subscricoes.get(peer_addr, {}))
            for f in filtros_afetados:
                self._remover_filtro(peer_addr, f)
            self.subscricoes.pop(peer_addr, None)
            self.sem_ack_desde.pop(peer_addr, None)
            self.seq_por_sub.pop(peer_addr, None)
            for chave in [k for k in self.pendentes if k[0] == peer_addr]:
                self.pendentes.pop(chave, None)
        for f in filtros_afetados:
            self._propagar_filtro(f, peer_addr)

    # ------------------------------------------------------------ utilitários
    def _proximo_seq(self, addr_sub):
        with self.lock:
            seq = (self.seq_por_sub.get(addr_sub, 0) % Packet.MAX_UINT16) + 1
            self.seq_por_sub[addr_sub] = seq
            return seq

    def _expulsar_subscritor(self, addr_sub):
        filtros_afetados = []
        with self.lock:
            if addr_sub in self.peers:
                return
            filtros_afetados = list(self.subscricoes.get(addr_sub, {}))
            for filtro in filtros_afetados:
                self._remover_filtro(addr_sub, filtro)
            self.subscricoes.pop(addr_sub, None)
            self.sem_ack_desde.pop(addr_sub, None)
            self.seq_por_sub.pop(addr_sub, None)
            for chave in [k for k in self.pendentes if k[0] == addr_sub]:
                self.pendentes.pop(chave, None)
            sock = self.client_sockets.pop(addr_sub, None)
            for t in [t for t, a in self.sessoes.items() if a == addr_sub]:
                self.sessoes.pop(t, None)
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        for f in filtros_afetados:
            self._propagar_filtro(f, addr_sub)

    def _novo_token(self):
        with self.lock:
            while True:
                token = secrets.randbits(32)
                if token not in self.sessoes:
                    self.sessoes[token] = None
                    self.hello_eventos[token] = threading.Event()
                    return token

    # ------------------------------------------------------------------ UDP
    def _retransmitir(self):
        """Única thread de retransmissão: expulsa inativos e reenvia pendentes vencidos."""
        while not self.stop_event.is_set():
            agora = time.monotonic()
            expulsar = []
            vencidos = []

            with self.lock:
                for addr_sub, inicio in list(self.sem_ack_desde.items()):
                    if agora - inicio >= self.evict_after:
                        expulsar.append(addr_sub)

                expulsar_set = set(expulsar)
                for (addr_sub, seq_sub), entrada in self.pendentes.items():
                    if addr_sub in expulsar_set:
                        continue
                    if entrada[1] <= agora:
                        entrada[1] = agora + RETRANSMIT_INTERVAL
                        vencidos.append((addr_sub, seq_sub, entrada[0]))

            for addr_sub in expulsar:
                print(f"[BROKER] Subscritor {addr_sub} não respondeu em {self.evict_after}s. A expulsar.")
                self._expulsar_subscritor(addr_sub)

            for addr_sub, seq_sub, pacote in vencidos:
                print(f"[BROKER] Timeout ao comunicar com {addr_sub} (seq={seq_sub}). A retransmitir...")
                try:
                    self.udp_socket.sendto(pacote, addr_sub)
                except OSError:
                    return

            self.stop_event.wait(TICK)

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

            # Um datagrama malformado nunca pode matar a thread de receção
            try:
                self._tratar_datagrama(dados, endereco_origem)
            except Exception as e:
                print(f"[BROKER] Datagrama ignorado: {e}")

    def _tratar_datagrama(self, dados, endereco_origem):
        try:
            pkt = Packet.fromBytes(dados)
        except ValueError:
            return

        tipo = pkt.getPacketType()
        seq_num = pkt.getSeqNum()

        if tipo == Packet.TYPE_HELLO:
            try:
                token, = struct.unpack('!I', pkt.getPayload()[:4])
            except struct.error:
                return
            with self.lock:
                if token not in self.sessoes:
                    return
                self.sessoes[token] = endereco_origem
                self.subscricoes.setdefault(endereco_origem, {})
                ev_hello = self.hello_eventos.get(token)
            if ev_hello:
                ev_hello.set()
            print(f"[BROKER] HELLO: sessão {token} -> UDP {endereco_origem}")

            resp = Packet()
            resp.setPacketType(Packet.TYPE_HELLOACK)
            self.udp_socket.sendto(resp.toBytes(), endereco_origem)

        elif tipo == Packet.TYPE_HELLOACK:
            with self.lock:
                ev_ack = self.hello_acks.get(endereco_origem)
            if ev_ack:
                ev_ack.set()

        elif tipo == Packet.TYPE_PUBLISH:
            try:
                topico, msg_id = pkt.getPayload().decode('utf-8').split()
            except ValueError:
                return
            qos_pub = pkt.getQoS()
            if qos_pub not in (1, 2) or not self._topico_valido(topico):
                return   # fora do enunciado: ignora

            # PUBACK sempre (um duplicado significa que o ACK anterior se perdeu)
            resp = Packet()
            resp.setPacketType(Packet.TYPE_PUBACK)
            resp.setSeqNum(seq_num)
            self.udp_socket.sendto(resp.toBytes(), endereco_origem)

            with self.lock:
                # QoS 2: uma só entrega. QoS 1: cada chegada é reencaminhada.
                if qos_pub == 2:
                    identificador = (topico, msg_id)
                    if identificador in self.mensagens_vistas:
                        return
                    self.mensagens_vistas.add(identificador)
                destinos = self._destinos(topico)
                destinos.pop(endereco_origem, None)  # split horizon

            for addr_sub, qos_sub in destinos.items():
                qos_entrega = min(qos_pub, qos_sub)
                seq_sub = self._proximo_seq(addr_sub)
                fwd = Packet()
                fwd.setPacketType(Packet.TYPE_PUBLISH)
                fwd.setQoS(qos_entrega)
                fwd.setSeqNum(seq_sub)
                fwd.setPayload(f"{topico} {msg_id}")
                pacote = fwd.toBytes()

                agora = time.monotonic()
                with self.lock:
                    if addr_sub not in self.subscricoes:
                        continue
                    self.pendentes[(addr_sub, seq_sub)] = [pacote, agora + RETRANSMIT_INTERVAL]
                    if addr_sub not in self.peers:
                        self.sem_ack_desde.setdefault(addr_sub, agora)

                try:
                    self.udp_socket.sendto(pacote, addr_sub)
                except OSError:
                    pass

        elif tipo == Packet.TYPE_PUBACK:
            with self.lock:
                if self.pendentes.pop((endereco_origem, seq_num), None) is not None:
                    if any(k[0] == endereco_origem for k in self.pendentes):
                        self.sem_ack_desde[endereco_origem] = time.monotonic()
                    else:
                        self.sem_ack_desde.pop(endereco_origem, None)

    # ------------------------------------------------------------------ TCP
    def _ciclo_controlo(self, sock, addr_udp, eh_peer=False):
        while not self.stop_event.is_set():
            try:
                pkt = Packet.readFromSocket(sock)
            except (ConnectionError, OSError):
                print(f"[BROKER] {addr_udp} fechou a ligação de controlo.")
                break

            tipo = pkt.getPacketType()
            if tipo in (Packet.TYPE_SUBACK, Packet.TYPE_UNSUBACK):
                continue

            filtro = pkt.getPayload().decode('utf-8')

            if tipo == Packet.TYPE_SUBSCRIBE:
                qos = pkt.getQoS()
                if qos not in (1, 2) or not self._filtro_valido(filtro):
                    raise ConnectionError(f"SUBSCRIBE inválido: '{filtro}' qos={qos}")
                with self.lock:
                    if addr_udp not in self.subscricoes:
                        break  # já foi expulso
                    self._adicionar_filtro(addr_udp, filtro, qos)
                print(f"[BROKER] {addr_udp} subscreveu '{filtro}' (QoS {qos})")

                resp = Packet()
                resp.setPacketType(Packet.TYPE_SUBACK)
                resp.setSeqNum(pkt.getSeqNum())
                self._enviar_tcp_seguro(sock, resp.toBytes(), addr_udp if eh_peer else None)
                self._propagar_filtro(filtro, addr_udp)

            elif tipo == Packet.TYPE_UNSUBSCRIBE:
                with self.lock:
                    self._remover_filtro(addr_udp, filtro)
                print(f"[BROKER] {addr_udp} cancelou '{filtro}'")

                resp = Packet()
                resp.setPacketType(Packet.TYPE_UNSUBACK)
                resp.setSeqNum(pkt.getSeqNum())
                self._enviar_tcp_seguro(sock, resp.toBytes(), addr_udp if eh_peer else None)
                self._propagar_filtro(filtro, addr_udp)

            else:
                raise ConnectionError(f"Pacote inesperado (tipo {tipo})")

    def _enviar_tcp_seguro(self, sock, dados, peer_addr=None):
        if peer_addr is not None:
            with self.lock:
                p_lock = self.peer_locks.get(peer_addr)
            if p_lock:
                with p_lock:
                    sock.sendall(dados)
                return
        sock.sendall(dados)

    def _conectar_peer(self, peer_ip, peer_port):
        """Inicia ligação SubControl/EventCast para um broker vizinho."""
        while not self.stop_event.is_set():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            peer_udp = None
            try:
                sock.connect((peer_ip, peer_port))
                reg = Packet()
                reg.setPacketType(Packet.TYPE_CONNECT)
                reg.setRole(Packet.ROLE_BROKER)
                sock.sendall(reg.toBytes())

                resp = Packet.readFromSocket(sock)
                if resp.getPacketType() != Packet.TYPE_CONNACK:
                    raise ConnectionError("CONNACK inválido de peer")
                peer_data_port, token = struct.unpack('!HI', resp.getPayload()[:6])
                peer_udp = (peer_ip, peer_data_port)

                ev_ack = threading.Event()
                with self.lock:
                    self.hello_acks[peer_udp] = ev_ack

                hello = Packet()
                hello.setPacketType(Packet.TYPE_HELLO)
                hello.setPayload(struct.pack('!I', token))
                hello_bytes = hello.toBytes()

                confirmado = False
                for _ in range(10):
                    if self.stop_event.is_set():
                        return
                    self.udp_socket.sendto(hello_bytes, peer_udp)
                    if ev_ack.wait(0.5):
                        confirmado = True
                        break

                with self.lock:
                    self.hello_acks.pop(peer_udp, None)

                if not confirmado:
                    raise ConnectionError(f"Peer {peer_udp} não respondeu ao HELLO")

                print(f"[BROKER {self.broker_id}] Ligado ao peer {peer_udp}")
                self._registar_peer(peer_udp, sock)
                self._ciclo_controlo(sock, peer_udp, eh_peer=True)
            except (ConnectionError, OSError, ValueError, struct.error) as e:
                if not self.stop_event.is_set():
                    time.sleep(0.5)
            finally:
                if peer_udp is not None:
                    self._remover_peer(peer_udp)
                try:
                    sock.close()
                except OSError:
                    pass

    def tratar_cliente(self, client_socket, client_addr):
        token = None
        endereco_udp = None
        eh_peer = False
        try:
            pkt = Packet.readFromSocket(client_socket)
            if pkt.getPacketType() != Packet.TYPE_CONNECT:
                raise ConnectionError("Tentativa inválida de CONNECT")
            role = pkt.getRole()
            if role == Packet.ROLE_PUBLISHER:
                connack = Packet()
                connack.setPacketType(Packet.TYPE_CONNACK)
                connack.setPayload(struct.pack('!H', self.data_port))
                client_socket.sendall(connack.toBytes())
                return

            eh_peer = role == Packet.ROLE_BROKER
            token = self._novo_token()
            connack = Packet()
            connack.setPacketType(Packet.TYPE_CONNACK)
            connack.setPayload(struct.pack('!HI', self.data_port, token))
            client_socket.sendall(connack.toBytes())

            with self.lock:
                ev_hello = self.hello_eventos.get(token)
            if ev_hello is None or not ev_hello.wait(10.0):
                raise ConnectionError("Timeout à espera do HELLO UDP")

            with self.lock:
                endereco_udp = self.sessoes.get(token)
                if endereco_udp is not None and not eh_peer:
                    self.client_sockets[endereco_udp] = client_socket
            if endereco_udp is None:
                raise ConnectionError("Sessão sem endereço UDP")

            if eh_peer:
                print(f"[BROKER {self.broker_id}] Peer {endereco_udp} ligado")
                self._registar_peer(endereco_udp, client_socket)

            self._ciclo_controlo(client_socket, endereco_udp, eh_peer=eh_peer)

        except (ConnectionError, ValueError, struct.error, UnicodeDecodeError, OSError) as e:
            if not self.stop_event.is_set():
                print(f"[BROKER] Erro com o cliente {client_addr}: {e}")
        finally:
            if token is not None:
                with self.lock:
                    if endereco_udp is None:
                        endereco_udp = self.sessoes.get(token)
                    self.sessoes.pop(token, None)
                    self.hello_eventos.pop(token, None)
                if endereco_udp is not None:
                    if eh_peer:
                        self._remover_peer(endereco_udp)
                    else:
                        self._expulsar_subscritor(endereco_udp)
            try:
                client_socket.close()
            except OSError:
                pass

    def start(self):
        self.tcp_socket.bind((self.host, self.control_port))
        self.tcp_socket.listen(16)
        self.tcp_socket.settimeout(0.5)

        threading.Thread(target=self.escutar_udp, daemon=True).start()
        threading.Thread(target=self._retransmitir, daemon=True).start()

        for peer_ip, peer_port in self.peer_configs:
            if (self.host, self.control_port) < (peer_ip, peer_port):
                threading.Thread(target=self._conectar_peer,
                                 args=(peer_ip, peer_port), daemon=True).start()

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
                threading.Thread(target=self.tratar_cliente,
                                 args=(client_socket, client_addr), daemon=True).start()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop_event.set()
            for s in (self.tcp_socket, self.udp_socket):
                try:
                    s.close()
                except OSError:
                    pass


def run_broker(broker_id, config):
    Broker(broker_id, config).start()