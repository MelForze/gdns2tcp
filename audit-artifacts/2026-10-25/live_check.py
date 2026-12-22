#!/usr/bin/env python3
"""Isolated real-process integration campaign. Uses only its own ports/files.

Run on a test host with --bin-dir containing gdserver, gdclient, gdagent.
No privileged network changes or external Python dependencies are required.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import random
import secrets
import socket
import socketserver
import struct
import subprocess
import threading
import time
import urllib.request


def exact(conn, count):
    out = bytearray()
    while len(out) < count:
        data = conn.recv(count - len(out))
        if not data:
            raise EOFError("short socket read")
        out.extend(data)
    return bytes(out)


def port():
    with socket.socket() as conn:
        conn.bind(("127.0.0.1", 0))
        return conn.getsockname()[1]


def query(name):
    wire = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack("!6H", random.randrange(65536), 0x100, 1, 0, 0, 0) + wire + b"\0\0\x10\0\1"


def uppercase(packet):
    data = bytearray(packet)
    pos = 12
    while data[pos]:
        count = data[pos]
        pos += 1
        data[pos:pos + count] = data[pos:pos + count].upper()
        pos += count
    return bytes(data)


class UDPProxy(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


class TCPProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, downstream = self.request
        if self.server.uppercase:
            packet = uppercase(packet)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
            conn.settimeout(3)
            try:
                conn.sendto(packet, self.server.target)
                reply, _ = conn.recvfrom(65535)
            except OSError:
                return
        if random.random() < self.server.loss:
            return
        if self.server.jitter:
            time.sleep(random.uniform(0, .03))
        downstream.sendto(reply, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        try:
            with socket.create_connection(self.server.target, timeout=30) as upstream:
                while True:
                    size = struct.unpack("!H", exact(self.request, 2))[0]
                    packet = exact(self.request, size)
                    if self.server.uppercase:
                        packet = uppercase(packet)
                    upstream.sendall(struct.pack("!H", len(packet)) + packet)
                    size = struct.unpack("!H", exact(upstream, 2))[0]
                    self.request.sendall(struct.pack("!H", size) + exact(upstream, size))
        except (EOFError, OSError):
            return


class Campaign:
    def __init__(self, args):
        self.args = args
        self.root = Path(args.work_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.data = self.root / "data"
        self.data.mkdir(exist_ok=True)
        self.secret = secrets.token_hex(16)
        self.dns = port()
        self.socks = port()
        self.metrics = port()
        self.domain = "audit.example.test"
        self.processes = []
        self.results = []
        self.proxies = []
        self.logs = []

    def record(self, name, started, **extra):
        item = dict(test=name, seconds=round(time.monotonic()-started, 3), **extra)
        self.results.append(item)
        print(json.dumps(item), flush=True)

    def start(self, binary, args, label):
        log = open(self.root / (label + ".log"), "wb")
        self.logs.append(log)
        proc = subprocess.Popen([str(Path(self.args.bin_dir).resolve()/binary), *args], stdout=log, stderr=log)
        self.processes.append(proc)
        return proc

    def client(self, flags, tcp=False, dns=None, retries=3, timeout=120):
        cmd = [str(Path(self.args.bin_dir).resolve()/"gdclient"), "-d", self.domain,
               "-p", self.secret, "-ds", "127.0.0.1", "-dp", str(dns or self.dns),
               "-retries", str(retries), *(["-tcp"] if tcp else []), *flags]
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError("client operation exceeded deadline") from None
        if p.returncode:
            raise RuntimeError("client failed: " + p.stderr.decode(errors="replace")[-1500:])
        return p.stdout

    def proxy(self, uppercase_names=False, loss=0, jitter=False):
        listen = port()
        for kind, handler in [(UDPProxy, UDPHandler), (TCPProxy, TCPHandler)]:
            srv = kind(("127.0.0.1", listen), handler)
            srv.target = ("127.0.0.1", self.dns)
            srv.uppercase = uppercase_names
            srv.loss = loss
            srv.jitter = jitter
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.proxies.append(srv)
        return listen

    def operator(self, target):
        deadline = time.monotonic()+15
        while True:
            try:
                conn = socket.create_connection(("127.0.0.1", self.socks), timeout=2)
                break
            except OSError:
                if time.monotonic()>deadline:
                    raise
                time.sleep(.05)
        conn.settimeout(30)
        conn.sendall(b"\x05\x01\x00")
        assert exact(conn, 2) == b"\x05\x00"
        host, number = target
        conn.sendall(b"\x05\x01\x00\x01"+socket.inet_aton(host)+struct.pack("!H", number))
        reply = exact(conn, 10)
        assert reply[1] == 0, reply
        return conn

    def tunnel(self, mode, size=65536, chunks=1):
        started = time.monotonic()
        payload = os.urandom(size)
        finished = threading.Event()
        target_result = []
        with socket.socket() as ln:
            ln.bind(("127.0.0.1", 0)); ln.listen()
            def target():
                try:
                    conn, _ = ln.accept()
                    with conn:
                        conn.settimeout(45)
                        if mode == "target-fin":
                            conn.sendall(b"ready");conn.shutdown(socket.SHUT_WR)
                            data = bytearray()
                            while True:
                                part = conn.recv(65536)
                                if not part: break
                                data.extend(part)
                            assert bytes(data) == payload, (len(data),len(payload))
                        elif mode == "operator-fin":
                            while conn.recv(65536): pass
                            for _ in range(chunks):
                                conn.sendall(payload)
                                if chunks > 1: time.sleep(1)
                        else:
                            while True:
                                data=conn.recv(65536)
                                if not data: break
                                conn.sendall(data)
                    target_result.append(True)
                except Exception as exc:
                    target_result.append(str(exc))
                finally: finished.set()
            threading.Thread(target=target, daemon=True).start()
            with self.operator(ln.getsockname()) as op:
                if mode=="target-fin":
                    assert exact(op,5)==b"ready"
                    assert op.recv(1)==b""
                    op.sendall(payload);op.shutdown(socket.SHUT_WR)
                elif mode=="operator-fin":
                    op.sendall(b"request");op.shutdown(socket.SHUT_WR)
                    assert exact(op,size*chunks)==payload*chunks
                    assert op.recv(1)==b""
                else:
                    sender=threading.Thread(target=op.sendall,args=(payload,));sender.start()
                    assert exact(op,size)==payload
                    sender.join(30);assert not sender.is_alive()
                    op.shutdown(socket.SHUT_WR)
                    assert op.recv(1)==b""
            assert finished.wait(45), "target did not close"
            assert target_result==[True],target_result
        self.record(mode,started,bytes=size*chunks)

    def agent(self, tcp, dns, label):
        return self.start("gdagent",["-d",self.domain,"-p",self.secret,"-ds","127.0.0.1",
            "-dp",str(dns),"-poll-min","10ms","-poll-max","100ms","-retries","5",
            *(["-tcp"] if tcp else [])],label)

    def transfer(self, label, size, tcp=False, dns=None, retries=3):
        started=time.monotonic()
        source=self.root/(label+".bin");source.write_bytes(os.urandom(size))
        self.client(["-upload",str(source)],tcp,dns,retries)
        out=self.root/(label+".out")
        self.client(["-no-resume","-download",source.name,"-out",str(out)],tcp,dns,retries)
        digest=hashlib.sha256(source.read_bytes()).hexdigest()
        assert hashlib.sha256(out.read_bytes()).hexdigest()==digest
        self.record(label,started,bytes=size,sha256=digest)

    def metrics_stress(self):
        started=time.monotonic()
        def flood(offset):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as conn:
                conn.settimeout(5)
                for number in range(offset,offset+1000):
                    conn.sendto(query("unknown%d.%s"%(number,self.domain)),("127.0.0.1",self.dns))
                    conn.recvfrom(4096)
        def scrape(_):
            for _ in range(50):
                with urllib.request.urlopen("http://127.0.0.1:%d/metrics"%self.metrics,timeout=5) as reply:
                    body=reply.read().decode()
                labels=[row for row in body.splitlines() if row.startswith("gdns2tcp_command_total{")]
                assert len(labels)<40, len(labels)
        with ThreadPoolExecutor(max_workers=12) as pool:
            futures=[pool.submit(flood,n*1000) for n in range(10)]
            futures += [pool.submit(scrape,n) for n in range(2)]
            for future in futures:future.result(timeout=60)
        self.client(["-list"])
        self.record("metrics+unknown-commands",started,queries=10000,scrapes=100)

    def run(self):
        self.start("gdserver",["-d",self.domain,"-p",self.secret,"-l","127.0.0.1",
            "-port",str(self.dns),"-data-dir",str(self.data),"-allow-proxy",
            "-socks-listen","127.0.0.1:%d"%self.socks,"-metrics-addr","127.0.0.1:%d"%self.metrics],"server")
        time.sleep(.4)
        self.client(["-list"])
        self.transfer("udp-10m",10<<20)
        self.transfer("tcp-10m",10<<20,True)
        changed=self.proxy(uppercase_names=True)
        self.transfer("uppercase-udp",1<<20,dns=changed)
        self.transfer("uppercase-tcp",1<<20,True,changed)
        lossy=self.proxy(loss=.05,jitter=True)
        self.transfer("loss5-jitter",1<<20,dns=lossy,retries=5)
        self.metrics_stress()
        for label,tcp,dns in [("agent-udp",False,self.dns),("agent-tcp",True,self.dns),("agent-uppercase",True,changed),("agent-loss",False,lossy)]:
            agent=self.agent(tcp,dns,label)
            time.sleep(.5)
            for mode in ["echo","target-fin","operator-fin"]:self.tunnel(mode)
            if label=="agent-tcp":
                with ThreadPoolExecutor(max_workers=3) as pool:
                    for future in [pool.submit(self.tunnel,"echo",256<<10) for _ in range(3)]:future.result()
                self.tunnel("operator-fin",320,34)
            agent.terminate();agent.wait(10)
        agent=self.agent(True,self.dns,"agent-soak")
        started=time.monotonic();iteration=0
        while time.monotonic()-started<self.args.soak_seconds:
            self.tunnel("echo",16384)
            self.client(["-list"],tcp=bool(iteration%2))
            iteration+=1
        self.record("soak",started,iterations=iteration)
        agent.terminate();agent.wait(10)

    def cleanup(self):
        for proc in reversed(self.processes):
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(10)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
        for srv in self.proxies:srv.shutdown();srv.server_close()
        for log in self.logs:log.close()
        (self.root/"results.json").write_text(json.dumps(self.results,indent=2)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--bin-dir",required=True)
    parser.add_argument("--work-dir",required=True)
    parser.add_argument("--soak-seconds",type=int,default=120)
    campaign=Campaign(parser.parse_args())
    try:campaign.run()
    finally:campaign.cleanup()
