"""Private adapters for an already provisioned GDBus agent and an independent supervisor.
No connection, service registration, display creation, secret collection or key access at import.
"""
import os
import time
from hashlib import sha256

from native_flow import (AGENT, AGENT_PATH, AUTHORITY, OBJECT, SERVICE, NativeRound,
                         a, begin_fields, check_details, cookie_hash, digest, require, review_bytes)
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import fields
from runtime.browser_agent.sparkhat_browser._h2_linux import _live_channel


def _gi():
    import gi
    gi.require_version("Polkit","1.0")
    gi.require_version("PolkitAgent","1.0")
    from gi.repository import GLib, Gio, Polkit, PolkitAgent
    return GLib,Gio,Polkit,PolkitAgent


def process_subject(ex):
    GLib,*_=_gi()
    return ("unix-process",{"uid":GLib.Variant("i",ex.host.uid),"pid":GLib.Variant("u",ex.pid),
                            "start-time":GLib.Variant("t",ex.start_ticks)})


def check_args(ex,pending,ident):
    GLib,*_=_gi()
    subject=process_subject(ex)
    details=check_details(pending)
    return GLib.Variant("((sa{sv})sa{ss}us)",(subject,a._ACTION,details,1,ident))


def authority(connection, pins):
    """The pre-enrolled system connection and daemon pidfd are rechecked by the outer guard."""
    GLib,Gio,*_=_gi()
    require(isinstance(connection,Gio.DBusConnection) and not connection.is_closed()
            and connection.get_unique_name(),"NATIVE_BUS_LOST")
    bus="org.freedesktop.DBus"
    def query(method,arg,result):
        return connection.call_sync(bus,"/org/freedesktop/DBus",bus,method,GLib.Variant("(s)",(arg,)),
                GLib.VariantType.new(result),Gio.DBusCallFlags.NO_AUTO_START,500,None).unpack()[0]
    require(query("GetNameOwner",SERVICE,"(s)")==pins.daemon
            and query("GetConnectionUnixProcessID",pins.daemon,"(u)")==pins.authority_pid
            and query("GetConnectionUnixUser",pins.daemon,"(u)")==pins.authority_uid,
            "NATIVE_DAEMON_REPLACED")


class Check:
    """Supervisor. The cancellation handle applies to one outstanding call on this system connection."""
    def __init__(self,connection,flow,agent):
        self.h1=type(flow) is not NativeRound
        if self.h1:
            from live44_prompt import H1Window
            require(type(flow) is H1Window,"NATIVE_FOREIGN_WINDOW")
        require(type(agent) is ControlLink
                and agent.peer[:2]==(flow.pins.agent_pid,flow.pins.agent_uid)
                and os.getpid()==flow.pins.supervisor_pid and os.getresuid()==(0,0,0),
                "NATIVE_SUPERVISOR_LINK")
        self.bus,self.flow,self.agent=connection,flow,agent
        self.id="live44-"+digest(flow.pending)
        self.token=None
        self.used=False
        self.events={}

    def send(self):
        GLib,Gio,*_=_gi()
        try:
            require(not self.used,"NATIVE_ONE_CHECK")
            self.used=True
            authority(self.bus,self.flow.pins)
            self.flow.event("check",digest(self.flow.pending))
            limit=(self.flow.pending["deadline_ns"]-time.monotonic_ns())//1_000_000
            require(0<limit<=60000,"NATIVE_DEADLINE")
            self.token=Gio.Cancellable()
            if self.h1:
                from live44_prompt import check_args as adoption_args
                args=adoption_args(self.flow.ex,self.flow.pending["adoption"],self.id)
            else:
                args=check_args(self.flow.ex,self.flow.pending,self.id)
            self.bus.call(self.flow.pins.daemon,OBJECT,AUTHORITY,"CheckAuthorization",args,
                          GLib.VariantType.new("((bba{ss}))"),Gio.DBusCallFlags.NO_AUTO_START,
                          limit,self.token,self._done,None)
        except BaseException:
            self.abort()
            raise

    def agent_event(self):
        """One frame per readiness notification on the dedicated authenticated link."""
        try:
            deadline=a._live_deadline(self.flow.pending["deadline_ns"])
            _,body,_=self.agent.receive(deadline,kind="native-agent")
            fields(body,("event","data"))
            require(body["event"] in ("begin","paint","completed"),"NATIVE_ABORT")
            authority(self.bus,self.flow.pins)
            self.flow.event(body["event"],body["data"])
            self.events[body["event"]]=body["data"]
            self.agent.send("native-ack",{"digest":digest(body)},deadline)
        except BaseException:
            self.abort()
            raise

    def _done(self,bus,result,_data):
        try:
            require(self.token is not None and bus is self.bus and not self.token.is_cancelled(),
                    "NATIVE_UNEXPECTED_RETURN")
            value=bus.call_finish(result)
            require(value.get_type_string()=="((bba{ss}))","NATIVE_RESULT_TYPE")
            authority(bus,self.flow.pins)
            _live_channel(self.agent.sock)
            self.flow.event("result",value.unpack()[0])
            self.token=None
        except BaseException:
            self.abort()

    def abort(self):
        self.flow.cancel()
        token,self.token=self.token,None
        self.agent.close()
        if token is not None:
            token.cancel()
            GLib,Gio,*_=_gi()
            # Do not retry an uncertain cancellation or redirect to a new daemon.
            self.bus.call(self.flow.pins.daemon,OBJECT,AUTHORITY,"CancelCheckAuthorization",
                          GLib.Variant("(s)",(self.id,)),GLib.VariantType.new("()"),
                          Gio.DBusCallFlags.NO_AUTO_START,500,None,None,None)


def rendered(textview,expected):
    """Only accept a fully visible, already painted, plain ASCII decision page."""
    buf=textview.get_buffer()
    start,end=buf.get_bounds()
    actual=buf.get_text(start,end,False).encode("ascii")
    require(actual==expected and buf.get_text(start,end,True).encode("ascii")==actual
            and buf.get_char_count()==len(expected) and not textview.get_editable()
            and textview.get_mapped() and textview.is_visible() and textview.get_toplevel().is_active(),
            "NATIVE_PAGE_NOT_VISIBLE")
    screen=textview.get_visible_rect()
    require(screen.width>0 and screen.height>0 and 0<len(actual)<=16384,"NATIVE_PAGE_SIZE")
    for pos in range(len(actual)):
        if actual[pos]==10:
            continue
        rect=textview.get_iter_location(buf.get_iter_at_offset(pos))
        require(rect.width>0 and rect.height>0 and screen.x<=rect.x and screen.y<=rect.y
                and rect.x+rect.width<=screen.x+screen.width and rect.y+rect.height<=screen.y+screen.height,
                "NATIVE_PAGE_CLIPPED")
    return sha256(actual).hexdigest()


class Agent:
    """Keyless, confined seat listener. The separate PAM attestor owns its own UID.
    No credentials on any control link. Only the installed native conversation handles PAM input.
    """
    def __init__(self,bus,link,pending,pins,guard,view,confirm,conversation):
        host=pending["execution"]["host"]
        require(type(link) is ControlLink and link.peer[:2]==(pins.agent_pid,pins.agent_uid)
                and os.getpid()==pins.seat_pid and os.getpid()!=pending["execution"]["pid"]
                and os.getresuid()==(host["uid"],)*3 and os.getresgid()==(host["gid"],)*3
                and pins.agent_uid not in (0,host["uid"]),
                "NATIVE_AGENT_LINK")
        self.bus,self.link,self.pending,self.pins=bus,link,pending,pins
        self.guard,self.view,self.confirm,self.conversation=guard,view,confirm,conversation
        self.h1="adoption" in pending
        if self.h1:
            from live44_prompt import adoption_display
            self.expected=adoption_display(pending)
        else:
            self.expected=review_bytes(pending)
        self.state="idle"
        self.cookie=self.call=self.session=None
        self.handlers=[]
        self.confirm.set_sensitive(False)

    def _guard(self):
        require(self.guard()==self.pins and self.state!="closed"
                and time.monotonic_ns()<self.pending["deadline_ns"], "NATIVE_AGENT_REVOKED")
        self.link._check(a._live_deadline(self.pending["deadline_ns"]))
        _live_channel(self.link.sock)

    def _ack(self,kind,data):
        self._guard()
        msg=dict(event=kind,data=data)
        deadline=a._live_deadline(self.pending["deadline_ns"])
        self.link.send("native-agent",msg,deadline)
        _,result,_=self.link.receive(deadline,kind="native-ack")
        require(result=={"digest":digest(msg)},"NATIVE_ACK_CHANGED")
        self._guard()

    def method_call(self,connection,sender,path,iface,method,args,invocation,*unused):
        """Gio.DBusConnection.register_object callback. Never take the sender from method arguments."""
        try:
            GLib,Gio,Polkit,PolkitAgent=_gi()
            require(isinstance(invocation,Gio.DBusMethodInvocation)
                    and connection is self.bus is invocation.get_connection()
                    and sender==self.pins.daemon==invocation.get_sender()
                    and path==AGENT_PATH==invocation.get_object_path()
                    and iface==AGENT==invocation.get_interface_name()
                    and method==invocation.get_method_name()
                    and args.equal(invocation.get_parameters()),"NATIVE_CALLBACK_ORIGIN")
            authority(self.bus,self.pins)
            self._guard()
            if method=="CancelAuthentication":
                require(args.get_type_string()=="(s)" and cookie_hash(args.unpack()[0])==self.cookie,
                        "NATIVE_CANCEL_CHANGED")
                self.abort()
                invocation.return_value(GLib.Variant("()",()))
                return
            require(method=="BeginAuthentication" and self.state=="idle"
                    and args.get_type_string()=="(sssa{ss}sa(sa{sv}))","NATIVE_BEGIN_CHANGED")
            values=args.unpack()
            if self.h1:
                from live44_prompt import begin_fields as adoption_fields
                self.cookie=adoption_fields(self.pending["adoption"],self.pins.supervisor_pid,values)
            else:
                self.cookie=begin_fields(self.pending,self.pins.supervisor_pid,values)
            uid=self.pending["execution"]["host"]["uid"]
            self._ack("begin",dict(sender=sender,cookie=self.cookie,pending=digest(self.pending),uid=uid,
                      caller_pid=self.pins.supervisor_pid,subject_pid=self.pending["execution"]["pid"]))
            self.call=invocation
            self.session=PolkitAgent.Session.new(Polkit.UnixUser.new(uid),values[4])
            self._connect(self.session,"completed",self._completed)
            self._connect(self.confirm,"clicked",self._confirm)
            self._connect(self.view,"unmap",lambda *_: self.abort())
            self._connect(self.bus,"closed",lambda *_: self.abort())
            from gi.repository import Gtk
            require(isinstance(self.view,Gtk.TextView) and isinstance(self.confirm,Gtk.Button)
                    and self.view.get_toplevel() is self.confirm.get_toplevel(),"NATIVE_UI_CHANGED")
            self.view.set_editable(False)
            self.view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            self.view.get_buffer().set_text(self.expected.decode("ascii"),-1)
            self.state="paint"
            self._connect(self.view,"draw",self._draw,after=True)
            self.view.queue_draw()
        except BaseException:
            prior=self.call
            self.abort()
            if invocation is not prior:
                invocation.return_dbus_error(SERVICE+".Error.Cancelled","Denied")

    def _connect(self,obj,signal,fn,after=False):
        attach=obj.connect_after if after else obj.connect
        self.handlers.append((obj,attach(signal,fn)))

    def _draw(self,view,context):
        try:
            if self.state=="paint":
                self.state="frame"
                self._connect(view.get_frame_clock(),"after-paint",self._painted)
        except BaseException:
            self.abort()
        return False

    def _painted(self,clock):
        if self.state!="frame":
            return
        try:
            self._guard()
            seal=rendered(self.view,self.expected)
            self._ack("paint",dict(cookie=self.cookie,displayed_sha256=seal,shown=time.monotonic_ns()))
            self.state="visible"
            self.confirm.set_sensitive(True)
        except BaseException:
            self.abort()

    def _confirm(self,button):
        try:
            self._guard()
            require(self.state=="visible" and button is self.confirm and
                    rendered(self.view,self.expected)==self.pending["display_sha256"],"NATIVE_CONFIRM_DENIED")
            button.set_sensitive(False)
            self.state="pam"
            self.conversation.bind(self.session,self.abort)
            self._guard()
            self.session.initiate()
        except BaseException:
            self.abort()

    def _completed(self,session,gained):
        try:
            GLib,*_=_gi()
            require(session is self.session and self.state=="pam" and gained is True,"NATIVE_PAM_DENIED")
            self._guard()
            self._ack("completed",dict(cookie=self.cookie,gained=True,authenticated=time.monotonic_ns()))
            self._guard()
            self.state="returned"
            self.call.return_value(GLib.Variant("()",()))
            self.call=None
            self._disconnect()
        except BaseException:
            self.abort()

    def _disconnect(self):
        self.confirm.set_sensitive(False)
        while self.handlers:
            obj,key=self.handlers.pop()
            obj.disconnect(key)

    def abort(self):
        if self.state=="closed":
            return
        active=self.state=="pam"
        retired=self.state=="retiring"
        self.state="closed"
        if not retired:
            self.link.close()
        try:
            self._disconnect()
            if active and self.session is not None:
                self.session.cancel()
        finally:
            if self.call is not None:
                self.call.return_dbus_error(SERVICE+".Error.Cancelled","Cancelled")
                self.call=None


def agent_interface():
    """Only these two method signatures can reach Agent.method_call."""
    _,Gio,*_=_gi()
    xml=('<node><interface name="'+AGENT+'"><method name="BeginAuthentication">'+
         ''.join('<arg direction="in" type="'+kind+'"/>' for kind in
                 ("s","s","s","a{ss}","s","a(sa{sv})"))+
         '</method><method name="CancelAuthentication"><arg direction="in" type="s"/>'
         '</method></interface></node>')
    return Gio.DBusNodeInfo.new_for_xml(xml)


def _main_context():
    glib,*_=_gi()
    current=glib.MainContext.get_thread_default()
    require(current is None or current==glib.MainContext.default(),"NATIVE_WRONG_CONTEXT")
    return glib


def export_agent(stack,agent):
    """Export on a dedicated system bus, never on a session bus or the global login agent."""
    require(type(agent) is Agent and agent.state=="idle","NATIVE_AGENT_STATE")
    glib=_main_context()
    agent._guard()
    authority(agent.bus,agent.pins)
    node=agent_interface()
    handler=agent.bus.register_object(AGENT_PATH,node.lookup_interface(AGENT),agent.method_call,None,None)
    require(handler>0,"NATIVE_OBJECT_UNAVAILABLE")
    stack.callback(agent.bus.unregister_object,handler)
    stack.callback(agent.abort)

    def watch():
        if agent.state not in ("returned","closed"):
            try:
                agent._guard()
            except BaseException:
                agent.abort()
        return True

    source=glib.timeout_add(100,watch)
    require(source>0,"NATIVE_WATCH_UNAVAILABLE")
    stack.callback(glib.source_remove,source)


def dispatch_check(stack,check):
    """Run on the supervisor's pinned default main context. The caller owns the stack through STOP."""
    require(type(check) is Check and not check.used,"NATIVE_ONE_CHECK")
    glib=_main_context()
    link,flow=check.agent,check.flow
    events=glib.IOCondition
    bad=events.ERR|events.NVAL|events.HUP
    stack.callback(check.abort)

    def callback(fd,condition,*_):
        try:
            require(fd==link.sock.fileno() and not condition & bad and condition & events.IN
                    and not flow.stop.is_set(),"NATIVE_AGENT_LOST")
            check.agent_event()
            return True
        except BaseException:
            source[0]=None
            check.abort()
            return False

    def close_io():
        if source[0]:
            glib.source_remove(source.pop())

    def deadline():
        if flow.stop.is_set():
            return True
        try:
            if flow.step!="terminal":
                flow.live()
            _live_channel(link.sock)
        except BaseException:
            check.abort()
        return True

    source=[glib.unix_fd_add_full(glib.PRIORITY_HIGH,link.sock.fileno(),bad|events.IN,callback,None)]
    require(source[0]>0,"NATIVE_WATCH_UNAVAILABLE")
    stack.callback(close_io)
    timer=glib.timeout_add(100,deadline)
    require(timer>0,"NATIVE_WATCH_UNAVAILABLE")
    stack.callback(glib.source_remove,timer)
    check.send()


def system_bus(stack,pins):
    _,Gio,*_=_gi()
    flags=Gio.DBusConnectionFlags
    bus=Gio.DBusConnection.new_for_address_sync("unix:path=/run/dbus/system_bus_socket",
            flags.AUTHENTICATION_CLIENT|flags.MESSAGE_BUS_CONNECTION,None,None)
    bus.set_exit_on_close(False)
    stack.callback(bus.close_sync,None)
    authority(bus,pins)
    return bus


def register_seat(stack,agent,execution):
    """One registration bound to the subject process, retired on the same connection."""
    from dataclasses import asdict
    from runtime.host_authority_platform.wire import canonical_bytes
    glib,gio,*_=_gi()
    require(canonical_bytes(asdict(execution))==canonical_bytes(agent.pending["execution"])
            and agent.bus.get_unique_name() and agent.pins.seat_pid==os.getpid(),
            "NATIVE_REGISTRATION_SCOPE")
    subject=process_subject(execution)
    export_agent(stack,agent)
    def call(method,args):
        authority(agent.bus,agent.pins)
        result=agent.bus.call_sync(agent.pins.daemon,OBJECT,AUTHORITY,method,args,
                glib.VariantType.new("()"),gio.DBusCallFlags.NO_AUTO_START,1000,None)
        require(result.get_type_string()=="()","NATIVE_REGISTRATION_RESULT")
    call("RegisterAuthenticationAgentWithOptions",
         glib.Variant("((sa{sv})ssa{sv})",(subject,"C",AGENT_PATH,{})))
    stack.callback(call,"UnregisterAuthenticationAgent",glib.Variant("((sa{sv})s)",(subject,AGENT_PATH)))
    agent._guard()
    agent.link.send("seat-ready",{"pending":digest(agent.pending),"seat":agent.pins.seat_sha256},
                    a._live_deadline(agent.pending["deadline_ns"]))


def until(condition,guard):
    """A bounded GLib dispatch, with a timer even on a silent bus."""
    glib=_main_context()
    context=glib.MainContext.default()
    timer=glib.timeout_add(50,lambda: True)
    require(timer>0,"NATIVE_TIMER")
    try:
        while not condition():
            guard()
            context.iteration(True)
        guard()
    finally:
        glib.source_remove(timer)


def seat_once(pending,pins,link,guard,view,confirm,conversation):
    from contextlib import ExitStack
    from native_flow import h
    from pathlib import Path
    require(Path("/proc/self/attr/current").read_text().strip()=="aioa-h2-seat (enforce)"
            and guard()==pins, "NATIVE_PROTECTED_SEAT_REQUIRED")
    with ExitStack() as stack:
        bus=system_bus(stack,pins)
        agent=Agent(bus,link,pending,pins,guard,view,confirm,conversation)
        register_seat(stack,agent,a._decode(h._Execution,pending["execution"]))
        until(lambda: agent.state=="returned", agent._guard)
        # Keep the authenticated channel live through the daemon reply.
        until(lambda: bool(select_ready(link)),agent._guard)
        _,row,_=link.receive(a._live_deadline(pending["deadline_ns"]),kind="seat-retire")
        require(row=={"pending":digest(pending)},"NATIVE_SEAT_RETIRE_DRIFT")
        # Unregister and unexport first. A failed operation must never acknowledge retirement.
        agent.state="retiring"
    from native_dispatch import closed
    closed(link,row,pending["deadline_ns"],kind="seat-retired")


def select_ready(link):
    import select
    return select.select([link.sock],[],[],0)[0]
