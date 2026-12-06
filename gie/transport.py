"""Small local Unix-socket RPC. No arbitrary dispatch, one bounded JSON request per connection."""
import json, socket, socketserver, os
from .kernel import canonical, Denied, need
from .demo import unique_pairs
MAX=1024*1024

def read_message(stream):
    line=stream.readline(MAX+1)
    need(0<len(line)<=MAX and line.endswith(b'\n'),'invalid request framing')
    obj=json.loads(line,object_pairs_hook=unique_pairs); canonical(obj); return obj

def call(path,request):
    data=canonical(request)+b'\n'; need(len(data)<=MAX,'message too large')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(10); s.connect(str(path)); s.sendall(data)
        with s.makefile('rb') as stream: response=read_message(stream)
    if response.get('ok') is not True: raise Denied(response.get('error','RPC denied'))
    return response['result']

def serve(path,handler):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            try: response={'ok':True,'result':handler(read_message(self.rfile))}
            except Exception as e: response={'ok':False,'error':str(e).encode('ascii','backslashreplace').decode()[:200]}
            try: self.wfile.write(canonical(response)+b'\n')
            except (OSError,Denied): pass
    with socketserver.UnixStreamServer(str(path),Handler) as server:
        os.chmod(path,0o666) # filesystem directory and signed message roles enforce authority
        server.serve_forever()
