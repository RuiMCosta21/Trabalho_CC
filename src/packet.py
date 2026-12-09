import struct

#  byte 0          byte 1         bytes 2-3       bytes 4-5
# +------+-------+--------------+---------------+----------------+
# | type | flags | extra flags  | sequence no.  | payload length |
# | 4bit | 4bit  | 8 bit        | uint16        | uint16         |
# +------+-------+--------------+---------------+----------------+
# 
# flags (low nibble of byte 0):
#   bits 0-1 -> QoS (0, 1, 2)          only PUBLISH / SUBSCRIBE
#   bit  2   -> role (0 pub, 1 sub)    only CONNECT
#   bit  3   -> reserved

class Packet:
    HEADER_FORMAT = '!BBHH'   # tipo+flags, extra flags, seq, tamanho do payload
    HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 6 bytes
    MAX_UINT16 = 0xFFFF

    # Tipos de pacote (partilhados por Publisher, Subscriber e Broker)
    TYPE_CONNECT = 1
    TYPE_CONNACK = 2
    TYPE_PUBLISH = 3
    TYPE_PUBACK = 4
    TYPE_PUBREC = 5
    TYPE_PUBREL = 6
    TYPE_PUBCOMP = 7
    TYPE_SUBSCRIBE = 8
    TYPE_SUBACK = 9
    TYPE_UNSUBSCRIBE = 10
    TYPE_UNSUBACK = 11
    TYPE_HELLO = 12
    TYPE_HELLOACK = 13

    # Papel do cliente no CONNECT
    ROLE_PUBLISHER = 0
    ROLE_SUBSCRIBER = 1

    # Máscaras dos flags (nibble baixo do byte 0)
    _QOS_MASK = 0b0011
    _ROLE_MASK = 0b0100

    def __init__(self):
        self.__type_flags = 0       # tipo (4 bits) | flags (4 bits)
        self.__extra_flags = 0      # 8 flags livres
        self.__seq_num = 0
        self.__payload = b''

    # ------------------------------------------------------------ tipo / flags
    def setPacketType(self, packet_type):
        if not 0 <= packet_type <= 0x0F:
            raise ValueError("Packet Type must fit in 4 bits")
        self.__type_flags = (self.__type_flags & 0x0F) | (packet_type << 4)

    def getPacketType(self):
        return self.__type_flags >> 4

    def setFlags(self, flags):
        """Define o nibble de flags inteiro (sobrepõe QoS e papel)."""
        if not 0 <= flags <= 0x0F:
            raise ValueError("Flags Value must fit in 4 bits")
        self.__type_flags = (self.__type_flags & 0xF0) | flags

    def getFlags(self):
        return self.__type_flags & 0x0F

    def setFlag(self, bit, enabled):
        """Flags livres (segundo byte do cabeçalho)."""
        if not 0 <= bit <= 7:
            raise ValueError("Bit must be between 0 and 7")
        mask = 1 << bit
        if enabled:
            self.__extra_flags |= mask
        else:
            self.__extra_flags &= ~mask & 0xFF

    def getFlag(self, bit):
        if not 0 <= bit <= 7:
            raise ValueError("Bit must be between 0 and 7")
        return bool(self.__extra_flags & (1 << bit))

    # ------------------------------------------------------------ QoS (PUBLISH / SUBSCRIBE)
    def setQoS(self, qos):
        # Definir primeiro o tipo do pacote
        if self.getPacketType() not in (self.TYPE_PUBLISH, self.TYPE_SUBSCRIBE):
            raise ValueError("QoS only exists in PUBLISH and SUBSCRIBE packets")
        if qos not in (1, 2):
            raise ValueError("QoS must be 1 or 2")
        self.__type_flags = (self.__type_flags & ~self._QOS_MASK & 0xFF) | qos

    def getQoS(self):
        return self.__type_flags & self._QOS_MASK

    # ------------------------------------------------------------ papel (CONNECT)
    def setRole(self, role):
        # Definir primeiro o tipo do pacote
        if self.getPacketType() != self.TYPE_CONNECT:
            raise ValueError("Role only exists in CONNECT packets")
        if role not in (self.ROLE_PUBLISHER, self.ROLE_SUBSCRIBER):
            raise ValueError("Role must be ROLE_PUBLISHER or ROLE_SUBSCRIBER")
        if role == self.ROLE_SUBSCRIBER:
            self.__type_flags |= self._ROLE_MASK
        else:
            self.__type_flags &= ~self._ROLE_MASK & 0xFF

    def getRole(self):
        return self.ROLE_SUBSCRIBER if self.__type_flags & self._ROLE_MASK else self.ROLE_PUBLISHER

    # ------------------------------------------------------------ número de sequência
    def setSeqNum(self, seq_num):
        if not 0 <= seq_num <= self.MAX_UINT16:
            raise ValueError("Sequence number must fit in 16 bits")
        self.__seq_num = seq_num

    def getSeqNum(self):
        return self.__seq_num

    # ------------------------------------------------------------ payload
    def setPayload(self, payload):
        if isinstance(payload, int):
            data = struct.pack('!I', payload)
        elif isinstance(payload, str):
            data = payload.encode('utf-8')
        else:
            data = bytes(payload)
        if len(data) > self.MAX_UINT16:
            raise ValueError("Payload too large (max 65535 bytes)")
        self.__payload = data

    def getPayload(self):
        return self.__payload

    def getLength(self):
        return len(self.__payload)

    # ------------------------------------------------------------ (de)serialização
    def toBytes(self):
        header = struct.pack(self.HEADER_FORMAT,
                             self.__type_flags,
                             self.__extra_flags,
                             self.__seq_num,
                             len(self.__payload))
        return header + self.__payload

    @classmethod
    def fromBytes(cls, data):
        """Para UDP: um datagrama = um pacote completo."""
        if len(data) < cls.HEADER_SIZE:
            raise ValueError("Invalid packet: too short")
        type_flags, extra_flags, seq_num, length = struct.unpack(
            cls.HEADER_FORMAT, data[:cls.HEADER_SIZE])
        payload = data[cls.HEADER_SIZE:]
        if len(payload) != length:
            raise ValueError(
                f"Invalid packet: header says {length} payload bytes, got {len(payload)}")

        pkt = cls()
        pkt.__type_flags = type_flags
        pkt.__extra_flags = extra_flags
        pkt.__seq_num = seq_num
        pkt.__payload = bytes(payload)
        return pkt

    @classmethod
    def readFromSocket(cls, sock):
        """Para TCP: lê exatamente um pacote (cabeçalho + payload) do socket."""
        header = cls._recv_exact(sock, cls.HEADER_SIZE)
        length = struct.unpack(cls.HEADER_FORMAT, header)[3]
        payload = cls._recv_exact(sock, length) if length else b''
        return cls.fromBytes(header + payload)

    @staticmethod
    def _recv_exact(sock, n):
        buf = b''
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Ligação fechada")
            buf += chunk
        return buf

    def __repr__(self):
        return (f"Packet(type={self.getPacketType()}, flags={self.getFlags():04b}, "
                f"seq={self.__seq_num}, len={len(self.__payload)})")