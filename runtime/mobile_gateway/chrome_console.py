"""Open the existing native console in Chrome through a private CDP pipe.

The one-use OS-delivered bootstrap exists only on stdin and the anonymous pipe.
No debug TCP port, HTML credential, query parameter, shell interpolation of a
secret, browser extension or alternate frontend is involved. TLS stays enabled.
"""
import errno
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit


def validate(data):
    from .wire import origin
    if type(data) is not dict or set(data)!={'url','delivery'} or not re.fullmatch('[A-Za-z0-9_-]{43}',data.get('delivery','')):
        raise ValueError('LOCAL_OPERATOR_REQUIRED')
    parsed=urlsplit(data['url'])
    if parsed.path!='/devices' or parsed.query or parsed.fragment or origin('https://'+parsed.netloc)+'/devices'!=data['url']:
        raise ValueError('LOCAL_OPERATOR_REQUIRED')
    return parsed

def launch(data,runtime_dir):
    validate(data);directory=Path(runtime_dir);info=directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or directory.is_symlink() or info.st_uid!=os.getuid() or info.st_mode&0o077:
        raise ValueError('PRIVATE_RUNTIME_DIRECTORY_REQUIRED')
    child=subprocess.Popen([sys.executable,'-B','-m','runtime.mobile_gateway.chrome_console'],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,
        cwd=Path(__file__).resolve().parents[2])
    ready=False
    try:
        child.stdin.write(json.dumps(data).encode()+b'\n');child.stdin.close()
        if not select.select([child.stdout],[],[],120)[0]:raise ValueError('CONSOLE_OPEN_UNKNOWN_NO_RETRY')  # R12: launch wait must exceed the 45s startup handshake
        raw=child.stdout.readline(1025)
        if json.loads(raw).get('status')!='AIOA_CHROME_CONSOLE_OPENED':raise ValueError('CONSOLE_OPEN_UNKNOWN_NO_RETRY')
        ready=True
    finally:
        child.stdout.close()
        if not ready:cleanup_owned(child)

def cleanup_owned(process,*,group=False,timeout=5):
    """Only a Popen child created by this launch; never search/kill browsers."""
    if process.poll() is not None:return
    process.terminate()
    try:process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        if group and os.getpgid(process.pid)==process.pid:os.killpg(process.pid,signal.SIGKILL)
        else:process.kill()
        process.wait(timeout=timeout)


@contextmanager
def owned_chrome_profile(directory, *, prefix):
    """Dispose only this session’s new profile without masking the original failure."""
    profile = Path(tempfile.mkdtemp(prefix=prefix, dir=directory))
    original = profile.lstat()

    def remove():
        for delay in (0.02, 0.1, 0.3, None):
            try:
                current = profile.lstat()
                if (not stat.S_ISDIR(current.st_mode) or current.st_uid != os.getuid()
                        or (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino)):
                    raise OSError("CHROME_PROFILE_OWNERSHIP_CHANGED")
                if not shutil.rmtree.avoids_symlink_attacks:
                    raise OSError("CHROME_PROFILE_REMOVAL_UNAVAILABLE")
                shutil.rmtree(profile)
                return
            except FileNotFoundError:
                if not profile.exists() and not profile.is_symlink():
                    return
                raise
            except OSError as error:
                if error.errno != errno.ENOTEMPTY or delay is None:
                    raise
                time.sleep(delay)

    try:
        yield str(profile)
    except BaseException as error:
        try:
            remove()
        except OSError:
            error.add_note("CHROME_PROFILE_CLEANUP_FAILED")
        raise
    else:
        remove()


class Pipe:
    def __init__(self, write_fd, read_fd, *, on_event=None):
        if on_event is not None and not callable(on_event):
            raise ValueError('CHROME_EVENT_HANDLER')
        self.writer, self.reader, self.sequence, self.buffer = write_fd, read_fd, 0, b''
        self.on_event = on_event
    def call(self,method,params=None,session=None,*,timeout=15):
        self.sequence+=1;identity=self.sequence
        command={'id':identity,'method':method,'params':params or {}}
        if session is not None:command['sessionId']=session
        raw=json.dumps(command).encode()+b'\0';sent=0
        while sent<len(raw):sent+=os.write(self.writer,raw[sent:])
        deadline=time.monotonic()+timeout
        while True:
            # A ready pipe can be read just before the deadline, then this
            # process can be descheduled. Parse that reply before timing out;
            # never wait longer or send the command again.
            while b'\0' in self.buffer:
                raw,self.buffer=self.buffer.split(b'\0',1)
                value=json.loads(raw)
                if type(value) is not dict:
                    raise ValueError('CHROME_REPLY_SHAPE')
                if type(value.get('id')) is int and value['id']==identity:
                    if 'error' in value:raise ValueError('CHROME_COMMAND_FAILED')
                    return value.get('result',{})
                if ('id' not in value and type(value.get('method')) is str
                        and self.on_event is not None):
                    # Only trusted collectors receive observations. Their return
                    # values cannot acknowledge this command or grant authority.
                    self.on_event(value)
            remaining=deadline-time.monotonic()
            if remaining<=0:break
            if not select.select([self.reader],[],[],remaining)[0]:break
            chunk=os.read(self.reader,65536)
            if not chunk:raise ValueError('CHROME_PIPE_CLOSED')
            self.buffer+=chunk
            if len(self.buffer)>2*1024*1024:raise ValueError('CHROME_PIPE_LIMIT')
        raise ValueError('CHROME_COMMAND_UNKNOWN')

def wait_for_document(pipe,session,url):
    """A new target may initially report a complete, insecure about:blank page."""
    parsed=urlsplit(url)
    expected={'href':url,'origin':parsed.scheme+'://'+parsed.netloc,'state':'complete','secure':True}
    for _ in range(50):
        value=pipe.call('Runtime.evaluate',{'expression':'({href:location.href,origin:location.origin,state:document.readyState,secure:isSecureContext})','returnByValue':True},session)
        if value.get('result',{}).get('value')==expected:return
        time.sleep(.2)
    raise ValueError('CONSOLE_DOCUMENT_NOT_READY_NO_DELIVERY')

def open_document(pipe,url,*,startup_timeout=15):
    """Separate browser startup from private HTTPS navigation; never retry it."""
    if startup_timeout == 15:
        pipe.call('Browser.getVersion')
    else:
        pipe.call('Browser.getVersion',timeout=startup_timeout)
    target=pipe.call('Target.createTarget',{'url':'about:blank'})['targetId']
    session=pipe.call('Target.attachToTarget',{'targetId':target,'flatten':True})['sessionId']
    result=pipe.call('Page.navigate',{'url':url},session)
    if result.get('errorText') or result.get('isDownload'):
        raise ValueError('CONSOLE_NAVIGATION_FAILED_NO_DELIVERY')
    wait_for_document(pipe,session,url)
    return session

def deliver_once(pipe,session,url,delivery):
    """Check the current document in the same evaluation as the one-use POST."""
    parsed=urlsplit(url)
    expected_origin=parsed.scheme+'://'+parsed.netloc
    expression=('(()=>{if(location.href!=='+json.dumps(url)+'||location.origin!=='+
        json.dumps(expected_origin)+'||!isSecureContext)throw Error("CONSOLE_DOCUMENT_CHANGED");'
        'return fetch('+json.dumps(url)+',{method:"POST",credentials:"same-origin",mode:"cors",'
        'redirect:"error",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:'+
        json.dumps('delivery='+delivery)+'}).then(r=>r.status)})()')
    value=pipe.call('Runtime.evaluate',{'expression':expression,'awaitPromise':True,'returnByValue':True},session)
    if value.get('result',{}).get('value')!=200:
        raise ValueError('CONSOLE_DELIVERY_UNKNOWN_NO_RETRY')

def run(data):
    parsed=validate(data);os.umask(0o077)
    executable=Path('/usr/bin/google-chrome')
    info=executable.stat()
    if info.st_uid!=0 or not stat.S_ISREG(info.st_mode) or info.st_mode&0o022:raise ValueError('TRUSTED_CHROME_REQUIRED')
    state=Path.home()/'.local/state/aioa-native-console'
    state.mkdir(parents=True,mode=0o700,exist_ok=True);info=state.lstat()
    if not stat.S_ISDIR(info.st_mode) or state.is_symlink() or info.st_uid!=os.getuid() or info.st_mode&0o077:
        raise ValueError('PRIVATE_CHROME_PROFILE_REQUIRED')
    with owned_chrome_profile(state, prefix='chrome-') as profile:
        browser_read,parent_write=os.pipe();parent_read,browser_write=os.pipe()
        args=[str(executable),'--user-data-dir='+profile,'--remote-debugging-pipe','--no-first-run',
            '--no-default-browser-check','--disable-background-networking',
            '--host-resolver-rules=MAP '+parsed.hostname+' 127.0.0.1:4317','--new-window','about:blank']
        # Only descriptor numbers are shell code; all Chrome arguments use "$@".
        command=['/bin/bash','-c','exec 3<&'+str(browser_read)+' 4>&'+str(browser_write)+'; exec "$@"','aioa-chrome',*args]
        process=subprocess.Popen(command,pass_fds=(browser_read,browser_write),stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        os.close(browser_read);os.close(browser_write)
        pipe=Pipe(parent_write,parent_read)
        try:
            session=open_document(pipe,data['url'])
            # Nothing is inserted into DOM, location, storage or console logs.
            deliver_once(pipe,session,data['url'],data['delivery'])
            data.clear()
            pipe.call('Page.reload',{},session)
            print(json.dumps({'status':'AIOA_CHROME_CONSOLE_OPENED'}),flush=True)
            # Hold the anonymous pipe while the owner's Chrome window is open.
            # No background model call or mutation is performed by this helper.
            while process.poll() is None:
                if select.select([parent_read],[],[],1)[0] and not os.read(parent_read,65536):
                    break
        finally:
            os.close(parent_write);os.close(parent_read)
            cleanup_owned(process,group=True,timeout=2)

if __name__=='__main__':
    def stop_owned(signum,frame):raise SystemExit(0)
    signal.signal(signal.SIGTERM,stop_owned)
    from runtime.failure_boundary import RepairBoundaryError, failure_boundary

    def invoke():
        raw=sys.stdin.buffer.readline(2049)
        if len(raw)>2048:raise ValueError()
        run(json.loads(raw))

    try:
        with failure_boundary('CHROME_CONSOLE_BOUNDARY'):
            invoke()
    except (ValueError, RepairBoundaryError):
        print(json.dumps({'status':'CONSOLE_OPEN_UNKNOWN_NO_RETRY'}),flush=True)
