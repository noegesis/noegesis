import datetime, json, os, pathlib, socket, subprocess, time, threading, urllib.request, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
root = pathlib.Path(sys.argv[1]).resolve()
os.umask(0o077)
run = root / ("run-" + str(time.time_ns()))
run.mkdir()
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
cluster = []
def container(index, flags):
    name = f"v11-{run.name}-{index}"
    return ["docker", "run", "--rm", "--name", name, "--network", "host",
            "--user", f"{os.getuid()}:{os.getgid()}", "--read-only",
            "--mount", f"type=bind,source={run},target={run}", "v11-probe", *flags]

def cmd(*flags):
    return subprocess.check_output([root/"node-status",*flags],cwd=run)
def write(name,data):
    f=run/name
    f.write_bytes(data)
    return str(f)
class Feed(BaseHTTPRequestHandler):
    def do_GET(self):
        published = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        entries = "".join(f"<entry><id>{self.path}-{i}</id><published>{published}</published><title>Sample {i}</title><summary>{self.path} {i} "+("a simulated local feed for an isolated process test " * 6)+"</summary></entry>" for i in range(16))
        data = ('<feed xmlns="http://www.w3.org/2005/Atom">'+entries+"</feed>").encode()
        self.send_response(200)
        self.send_header("Content-Type","application/atom+xml")
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self,fmt,*args):
        print("feed",self.path,flush=True)
feed=HTTPServer(("127.0.0.1",0),Feed)
threading.Thread(target=feed.serve_forever,daemon=True).start()
mode=["-network","testnet"]
common=mode+["-anchor","btc:880000:"+"a"*64+" | local rehearsal","-unix",str(int(time.time())-1)]
entries=[]
for i in range(4):
    key=write(f"key{i}",os.urandom(32).hex().encode())
    entry=cmd("gentx",*common,"-validator-key",key,"-power","20000000000")
    entries.extend(["-gentx",write(f"entry{i}",entry)])
gen=write("genesis.json",cmd("genesis",*common,*entries))
trusted=cmd("verify-genesis",*mode,"-genesis-file",gen).decode().strip().split("genesis_hash=")[1]
args=mode+["-genesis-file",gen,"-genesis-hash",trusted]
ports=[(port(),port()) for _ in range(5)]
def init(i):
    return args+["-data-dir",str(run/f"data{i}")]
def start(i):
    p,h=ports[i]
    flags=["run",*init(i),"-p2p-addr",f"127.0.0.1:{p}","-http-addr",f"127.0.0.1:{h}"]
    if i<4:
        flags.extend(["-validator-key",str(run/f"key{i}"),"-block-interval","200ms"])
        if "no-feed" not in sys.argv:
            for src in ("arxiv","github-commits"):
                flags.extend(["-feed",f"{src}=http://127.0.0.1:{feed.server_port}/{src}"])
        else:
            flags.extend(["-feed","unused=http://127.0.0.1:1"])
    for j in range(i):
        flags.extend(["-peer",f"127.0.0.1:{ports[j][0]}"])
    with (run/f"node{i}.log").open("ab") as log:
        return subprocess.Popen(container(i,flags),cwd=run,stdout=log,stderr=log)
def stop(i):
    proc=cluster[i]
    if proc.poll() is None:
        subprocess.run(["docker", "stop", "-t", "10", f"v11-{run.name}-{i}"],check=True,stdout=subprocess.DEVNULL)
    if proc.wait(12)!=0:
        raise RuntimeError(f"node {i} exit {proc.returncode}")
def status(i):
    with urllib.request.urlopen(f"http://127.0.0.1:{ports[i][1]}/api/status",timeout=2) as resp:
        s=json.load(resp)
    assert s["protocol_version"]==11 and s["genesis_hash"]==trusted
    assert s["tip_hash"]==s["block_hash"] and len(s["state_root"])==64
    assert len(s["validator_signing"])==s["validator_count"]==4
    return s
print(run, "genesis",trusted,flush=True)
try:
    for i in range(4):
        cmd("init-validator-state",*init(i))
    for i in range(4):
        cluster.append(start(i))
    last=None
    deadline=time.monotonic()+120
    restarted=False
    compared=False
    while time.monotonic()<deadline:
        if any(p.poll() is not None for p in cluster):
            raise RuntimeError("node exited")
        try:
            states=[status(i) for i in range(len(cluster))]
        except OSError:
            time.sleep(.25)
            continue
        heights=tuple(s["height"] for s in states)
        if heights!=last:
            print("heights",heights,"peers",[s["peers"] for s in states],flush=True)
            last=heights
        for a in states:
            for b in states:
                if a["height"]==b["height"]:
                    assert a["block_hash"]==b["block_hash"] and a["state_root"]==b["state_root"]
        if min(heights)>=2 and not compared:
            urls=[f"http://127.0.0.1:{ports[i][1]}" for i in range(4)]
            cmp=subprocess.run([root/"compare","compare-nodes","-observe","3s","-json",*urls],capture_output=True,timeout=20)
            print("compare",cmp.returncode,cmp.stdout.decode(),cmp.stderr.decode(),flush=True)
            assert cmp.returncode==0
            compared=True
        if min(heights)>=4 and not restarted:
            stop(0)
            cluster[0]=start(0)
            restarted=True
            print("restarted",flush=True)
        if min(heights)>=10 and len(cluster)==4:
            cluster.append(start(4))
            print("late join",flush=True)
        if len(cluster)==5 and min(heights)>=13 and max(heights)-min(heights)<=1:
            print("PASS: autonomous cluster, restart, late join",flush=True)
            break
        time.sleep(.25)
    else:
        raise RuntimeError("no progress to target")
finally:
    for i,proc in enumerate(cluster):
        if proc.poll() is None:
            subprocess.run(["docker", "stop", "-t", "10", f"v11-{run.name}-{i}"],check=False,stdout=subprocess.DEVNULL)
    for i,proc in enumerate(cluster):
        proc.wait(15)
        print("exit",i,proc.returncode,flush=True)
        if proc.returncode:
            print((run/f"node{i}.log").read_text()[-3000:],flush=True)
    assert all(p.returncode==0 for p in cluster)
    feed.shutdown()
