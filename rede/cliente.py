import socket, struct, json, threading, time, hashlib, psutil, platform
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DISCOVERY_PORT = 9999
DISCOVERY_MESSAGE = b"DISCOVER_REQ"
DISCOVERY_RESPONSE = b"DISCOVER_RESP"
BUFFER_SIZE = 65536

def derive_key(password: str) -> bytes:
    import hashlib
    return hashlib.sha256(password.encode()).digest()

def send_enc(conn: socket.socket, key: bytes, obj):
    aes = AESGCM(key)
    nonce = AESGCM.generate_nonce()
    pt = json.dumps(obj).encode('utf-8')
    ct = aes.encrypt(nonce, pt, None)
    payload = nonce + ct
    conn.sendall(struct.pack("!I", len(payload)) + payload)

def recv_enc(conn: socket.socket, key: bytes):
    hdr = conn.recv(4)
    if not hdr or len(hdr) < 4:
        return None
    (ln,) = struct.unpack("!I", hdr)
    data = b""
    while len(data) < ln:
        packet = conn.recv(min(ln - len(data), BUFFER_SIZE))
        if not packet:
            break
        data += packet
    if len(data) != ln:
        return None
    nonce = data[:12]
    ct = data[12:]
    aes = AESGCM(key)
    pt = aes.decrypt(nonce, ct, None)
    return json.loads(pt.decode('utf-8'))

class SysReporter:
    def __init__(self):
        pass

    def collect(self):
        
        cpu_count = psutil.cpu_count(logical=True) or 0
        vm = psutil.virtual_memory()
        free_ram_mb = int(vm.available / 1024 / 1024)
        du = psutil.disk_usage('/')
        free_disk_gb = round(du.free / (1024**3), 2)
        #
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        interfaces = {}
        disabled = []
        ip_list = []
        for name, addrl in addrs.items():
            interfaces[name] = [a.address for a in addrl if a.family == socket.AF_INET]
            if not stats.get(name, psutil._common.snicstats(isup=False)).isup:
                disabled.append(name)
            else:
                ip_list.extend([a for a in interfaces[name]])
        
        conns = psutil.net_connections(kind='inet')
        tcp_ports = sorted({c.laddr.port for c in conns if c.type == socket.SOCK_STREAM and c.status == psutil.CONN_LISTEN})
        udp_ports = sorted({c.laddr.port for c in conns if c.type == socket.SOCK_DGRAM})
        data = {
            "hostname": platform.node(),
            "cpu_count": cpu_count,
            "free_ram_mb": free_ram_mb,
            "free_disk_gb": free_disk_gb,
            "interfaces": interfaces,
            "disabled_interfaces": disabled,
            "ip_addresses": ip_list,
            "open_tcp_ports": tcp_ports,
            "open_udp_ports": udp_ports,
            "timestamp": time.time()
        }
        return data

class Client:
    def __init__(self, password: str, tcp_port=0):
        self.key = derive_key(password)
        self.tcp_port = tcp_port  
        self.running = True

    def start(self):
        
        t = threading.Thread(target=self._udp_listener, daemon=True)
        t.start()
        
        self._start_tcp_server()

    def _udp_listener(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('', DISCOVERY_PORT))
        while self.running:
            try:
                data, addr = sock.recvfrom(1024)
            except Exception:
                continue
            if data == DISCOVERY_MESSAGE:
                
                resp = DISCOVERY_RESPONSE + b'|' + str(self.tcp_port).encode()
                try:
                    sock.sendto(resp, addr)
                except Exception:
                    pass
        sock.close()

    def _start_tcp_server(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('', self.tcp_port))
        srv.listen(5)
        self.tcp_port = srv.getsockname()[1]
        print(f"Cliente TCP escutando na porta {self.tcp_port}")
        while self.running:
            try:
                conn, addr = srv.accept()
            except Exception:
                continue
            threading.Thread(target=self._handle_conn, args=(conn, addr), daemon=True).start()

    def _handle_conn(self, conn: socket.socket, addr):
        try:
            req = recv_enc(conn, self.key)
            if not req:
                conn.close()
                return
            if req.get("cmd") == "SEND_DATA":
                rep = SysReporter().collect()
                send_enc(conn, self.key, rep)
        except Exception:
            pass
        finally:
            conn.close()

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--password", required=True, help="senha compartilhada com o servidor")
    p.add_argument("--port", type=int, default=0, help="porta TCP do cliente (0 = aleatória)")
    args = p.parse_args()
    cl = Client(args.password, tcp_port=args.port)
    try:
        cl.start()
    except KeyboardInterrupt:
        print("Encerrando cliente.")
