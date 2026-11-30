import pathlib
import socket
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import proxy_test as P


def answer(port, request):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s.sendall(request)
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    return data


def main():
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        up = P.Upstream(P.free_port())
        gw = P.Gateway(tmp, P.free_port(), up.port, P.free_port(), P.free_port(), P.free_port(), admin=True)
        try:
            admin_answer = answer(gw.admin, b"GET /healthz HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            admin_ok = admin_answer.startswith(b"HTTP/1.1 200")
            print("admin listener on 127.0.0.1 answers /healthz: " + ("ok" if admin_ok else "FAIL %r" % (admin_answer[:40],)))
            ok = ok and admin_ok

            plain_answer = answer(gw.port, b"GET /echo/ok HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            plain_ok = plain_answer.startswith(b"HTTP/1.1 ")
            print("plain listener on 127.0.0.1 still answers: " + ("ok" if plain_ok else "FAIL %r" % (plain_answer[:40],)))
            ok = ok and plain_ok
        finally:
            gw.stop()
            up.stop = True
    sys.exit(0 if ok else 1)


main()
