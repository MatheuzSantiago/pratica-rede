import socket, json, struct, threading, time, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DISCOVERY_PORT = 9999
DISCOVERY_MESSAGE = b"DISCOVER_REQ"
DISCOVERY_RESPONSE = b"DISCOVER_RESP"
UDP_TIMEOUT = 3.0
TCP_TIMEOUT = 5.0
BUFFER_SIZE = 65536

def derive_key(password: str) -> bytes:
    return hashlib.sha256(password.encode()).digest()  

def send_enc(conn: socket.socket, key: bytes, obj):
    aes = AESGCM(key)
    nonce = AESGCM.generate_nonce()  
    plaintext = json.dumps(obj).encode('utf-8')
    ct = aes.encrypt(nonce, plaintext, None)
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

class RemoteClient:
    def __init__(self, addr, tcp_port, last_seen=None):
        self.addr = addr
        self.tcp_port = tcp_port
        self.last_seen = last_seen or time.time()
        self.data = None

    def id(self):
        return f"{self.addr}:{self.tcp_port}"

class Server:
    def __init__(self, password: str):
        self.key = derive_key(password)
        self.clients = {}  
        self.lock = threading.Lock()

    def discover(self, timeout=UDP_TIMEOUT):
        """Send broadcast DISCOVER and collect responses"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(timeout)
        try:
            sock.sendto(DISCOVERY_MESSAGE, ('<broadcast>', DISCOVERY_PORT))
        except Exception as e:
            print("Erro ao enviar broadcast:", e)
            sock.close()
            return
        start = time.time()
        while True:
            try:
                data, addr = sock.recvfrom(1024)
            except socket.timeout:
                break
            if data.startswith(DISCOVERY_RESPONSE):
               
                try:
                    parts = data.split(b'|')
                    tcp_port = int(parts[1])
                    cid = f"{addr[0]}:{tcp_port}"
                    with self.lock:
                        if cid not in self.clients:
                            self.clients[cid] = RemoteClient(addr[0], tcp_port, time.time())
                        else:
                            self.clients[cid].last_seen = time.time()
                except Exception:
                    continue
            if time.time() - start > timeout:
                break
        sock.close()

    def request_data(self, client: RemoteClient, timeout=TCP_TIMEOUT):
        """Open TCP to client and request data (encrypted)"""
        try:
            with socket.create_connection((client.addr, client.tcp_port), timeout=timeout) as s:
                
                send_enc(s, self.key, {"cmd": "SEND_DATA"})
                
                resp = recv_enc(s, self.key)
                if resp:
                    client.data = resp
                    client.last_seen = time.time()
                    return True
        except Exception as e:
            return False
        return False

    def poll_all(self):
        with self.lock:
            clients = list(self.clients.values())
        for c in clients:
            ok = self.request_data(c)
            if not ok:
                pass

    def consolidated_average(self):
        with self.lock:
            data_list = [c.data for c in self.clients.values() if c.data]
        if not data_list:
            return {}
        n = len(data_list)
        avg_cpu = sum([d.get('cpu_count', 0) for d in data_list]) / n
        avg_ram_mb = sum([d.get('free_ram_mb', 0) for d in data_list]) / n
        avg_disk_gb = sum([d.get('free_disk_gb', 0) for d in data_list]) / n
        return {
            "clients_reporting": n,
            "avg_cpu_count": avg_cpu,
            "avg_free_ram_mb": avg_ram_mb,
            "avg_free_disk_gb": avg_disk_gb
        }

    def interactive_console(self):
        print("Servidor interativo. Digite 'help' para comandos.")
        while True:
            cmd = input(">> ").strip().lower()
            if cmd in ("q", "quit", "exit"):
                print("Saindo.")
                break
            if cmd == "help":
                print("discover - procurar clientes na rede")
                print("poll - solicitar dados a todos os clientes conhecidos")
                print("list - listar clientes encontrados")
                print("avg - mostrar média simples consolidada")
                print("detail <n> - mostrar dados do cliente número n (da lista)")
                print("refresh - discover + poll")
                print("quit - sair")
                continue
            if cmd == "discover":
                print("Enviando broadcast de descoberta...")
                self.discover()
                print("Descoberta finalizada.")
                continue
            if cmd == "poll":
                print("Solicitando dados aos clientes...")
                self.poll_all()
                print("Poll concluído.")
                continue
            if cmd == "refresh":
                self.discover()
                self.poll_all()
                print("Refresh concluído.")
                continue
            if cmd == "list":
                with self.lock:
                    clients = list(self.clients.values())
                if not clients:
                    print("Nenhum cliente conhecido.")
                    continue
                for i, c in enumerate(clients):
                    status = "OK" if c.data else "sem dados"
                    print(f"[{i}] {c.id()} last_seen={time.ctime(c.last_seen)} status={status}")
                continue
            if cmd.startswith("detail"):
                parts = cmd.split()
                if len(parts) != 2 or not parts[1].isdigit():
                    print("Uso: detail <n>")
                    continue
                idx = int(parts[1])
                with self.lock:
                    clients = list(self.clients.values())
                if idx < 0 or idx >= len(clients):
                    print("Índice inválido.")
                    continue
                c = clients[idx]
                if not c.data:
                    print("Sem dados, tentando solicitar agora...")
                    if not self.request_data(c):
                        print("Falha ao obter dados.")
                        continue
                print(json.dumps(c.data, indent=2))
                continue
            if cmd == "avg":
                av = self.consolidated_average()
                print(json.dumps(av, indent=2))
                continue
            print("Comando não reconhecido. 'help' para opções.")

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--password", required=True, help="senha compartilhada para criptografia")
    args = p.parse_args()
    srv = Server(args.password)
    print("Servidor inicializado.")
    srv.interactive_console()
