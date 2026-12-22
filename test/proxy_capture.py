import socket, threading, ssl, sys

CAP = []

def relay():
    up = socket.create_connection(('127.0.0.1', 8443), timeout=30)
    c, addr = srv.accept()
    t = threading.Thread(target=lambda: pipe(c, up, True))
    t2 = threading.Thread(target=lambda: pipe(up, c, False))
    t.start(); t2.start(); t.join(); t2.join()

def pipe(src, dst, record):
    while True:
        try:
            b = src.recv(65536)
        except Exception:
            break
        if not b:
            break
        if record:
            CAP.append(b)
        try:
            dst.sendall(b)
        except Exception:
            break

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.settimeout(30)
srv.bind(('127.0.0.1', 9443))
srv.listen(1)
threading.Thread(target=relay, daemon=True).start()

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(('127.0.0.1', 9443), timeout=30)
try:
    conn = ctx.wrap_socket(s, server_hostname='claude.ai')
    print('handshake через релей OK:', conn.cipher())
    conn.close()
except Exception as e:
    print('err:', e)
data = b''.join(CAP)
open('test/clienthello.bin', 'wb').write(data)
print('captured:', len(data), data[:8].hex())
