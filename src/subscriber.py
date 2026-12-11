import socket
import time
import struct
import threading
from packet import Packet


class Subscriber:
    def __init__(self, sub_id, config):
        self.sub_id = sub_id
        self.config = config

        broker_control = config.get("broker_control")
        self.broker_ip, porta_str = broker_control.split(':')
        self.broker_port = int(porta_str)
        self.duration = float(config.get("duration", 0))   # 0 = sem limite

        raw_subs = config.get('subscribe', [])
        if isinstance(raw_subs, str):
            raw_subs = [raw_subs]

        self.initial_subscriptions = []
        for line in raw_subs:
            topic, qos = self._parse_subscribe(line)
            self.initial_subscriptions.append((topic, qos))

        # Eventos agendados ('at = 20 unsubscribe=...'), por ordem de tempo
        self.eventos = sorted(config.get('at', []), key=lambda e: e['time'])

        self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_lock = threading.Lock()   # um pedido de cada vez no TCP
        self.seq_pedido = 0


    @staticmethod
    def _parse_subscribe(texto):
        """'north/* qos=2' -> ('north/*', 2). Sem qos, assume 1."""
        partes = texto.split()
        topico = partes[0]
        qos = 1
        for extra in partes[1:]:
            chave, _, valor = extra.partition('=')
            if chave == 'qos':
                qos = int(valor)
        if qos not in (1, 2):
            raise ValueError("QoS tem de ser 1 ou 2")
        return topico, qos


    def _pedido(self, pkt_tipo, topico, ack_tipo, qos=None):
        """Envia SUBSCRIBE/UNSUBSCRIBE e espera pelo ACK com o mesmo seq."""
        with self.tcp_lock:
            self.seq_pedido += 1
            pkt = Packet()
            pkt.setPacketType(pkt_tipo)
            if pkt_tipo == Packet.TYPE_SUBSCRIBE:
                if not qos:
                    raise ValueError("QoS tem de ser 1 ou 2")
                pkt.setQoS(qos)
            pkt.setSeqNum(self.seq_pedido)
            pkt.setPayload(topico)
            self.tcp_socket.sendall(pkt.toBytes())

            resp = Packet.readFromSocket(self.tcp_socket)
            if resp.getPacketType() != ack_tipo or resp.getSeqNum() != self.seq_pedido:
                raise ConnectionError(f"Resposta inválida ao pedido sobre '{topico}'")


    def subscrever(self, topico, qos):
        self._pedido(Packet.TYPE_SUBSCRIBE, topico, Packet.TYPE_SUBACK, qos)
        print(f"[SUB {self.sub_id}] Subscrição do tópico {topico} (QoS {qos}) bem sucedida!")

    def cancelar(self, topico):
        self._pedido(Packet.TYPE_UNSUBSCRIBE, topico, Packet.TYPE_UNSUBACK)
        print(f"[SUB {self.sub_id}] Subscrição do tópico {topico} cancelada!")


    def _executar_eventos(self, t0):
        for ev in self.eventos:
            espera = t0 + ev['time'] - time.monotonic()
            if espera > 0:
                time.sleep(espera)
            try:
                if ev['action'] == 'subscribe':
                    self.subscrever(ev['topic'], ev.get('qos', 1))
                elif ev['action'] == 'unsubscribe':
                    self.cancelar(ev['topic'])
                else:
                    print(f"[SUB {self.sub_id}] Ação desconhecida: {ev['action']}")
            except Exception as e:
                print(f"[SUB {self.sub_id}] Erro no evento {ev}: {e}")
                return
            

    def start(self):
        udp_socket = None
        inicio = time.monotonic()
        prazo_fim = (inicio + self.duration) if self.duration > 0 else None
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
            print(f"[SUB {self.sub_id}] HELLO confirmado pelo Broker.")

            # --- Subscrições iniciais ---
            for topico, qos in self.initial_subscriptions:
                self.subscrever(topico, qos)

            # --- Eventos agendados ---
            if self.eventos:
                t = threading.Thread(target=self._executar_eventos, args=(inicio,))
                t.daemon = True
                t.start()

            # A ligação TCP fica aberta, para permitir futuras subscrições

            # --- Ciclo de receção UDP ---
            ficheiro_log = self.config.get('log', f'sub{self.sub_id}.log')
            mensagens_vistas_g2 = set()  # apenas usado em QoS 2 (exactly-once)
            udp_socket.settimeout(0.5)

            while True:
                if prazo_fim is not None and time.monotonic() >= prazo_fim:
                    print(f"[SUB {self.sub_id}] Duração ({self.duration}s) atingida. A terminar...")
                    break

                try:
                    dados, addr = udp_socket.recvfrom(65535)
                except socket.timeout:
                    continue

                try:
                    pkt = Packet.fromBytes(dados)
                    if pkt.getPacketType() != Packet.TYPE_PUBLISH:
                        continue
                    seq_num = pkt.getSeqNum()
                    qos = pkt.getQoS()
                    topico, msg_id = pkt.getPayload().decode('utf-8').split()
                except ValueError:
                    continue  # pacote inválido (inclui UnicodeDecodeError)

                # ACK sempre enviado para parar retransmissões do Broker
                ack = Packet()
                ack.setPacketType(Packet.TYPE_PUBACK)
                ack.setSeqNum(seq_num)
                udp_socket.sendto(ack.toBytes(), addr)

                if qos == 2:
                    chave = (topico, msg_id)
                    if chave in mensagens_vistas_g2:
                        continue
                    mensagens_vistas_g2.add(chave)

                print(f"[SUB {self.sub_id}] Recebi Dados seq={seq_num} QoS={qos}: Tópico={topico} ID={msg_id}")

                timestamp_ms = int(time.time() * 1000)
                with open(ficheiro_log, 'a') as f:
                    f.write(f"{timestamp_ms} {self.sub_id} {topico} {msg_id}\n")
                    f.flush()

        except Exception as e:
            print(f"[ERRO] {e}")
        finally:
            self.tcp_socket.close()
            if udp_socket:
                udp_socket.close()


def run_subscriber(sub_id, config):
    Subscriber(sub_id, config).start()