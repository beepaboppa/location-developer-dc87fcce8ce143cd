import SwiftUI
import UIKit
import Foundation
import UniformTypeIdentifiers
import Darwin

typealias H = OpaquePointer
struct Failure: LocalizedError {
    let text: String
    var errorDescription: String? { text }
}
func checked(_ err: UnsafeMutablePointer<IdeviceFfiError>?, _ stage: String) throws {
    if let e = err {
        let code = e.pointee.code, sub = e.pointee.sub_code
        idevice_error_free(e)
        throw Failure(text: "\(stage): Rust error \(code)/\(sub)")
    }
}
func require(_ h: H?, _ stage: String) throws -> H {
    guard let h = h else { throw Failure(text: "\(stage): empty handle") }
    return h
}
func withAddress<T>(_ data: Data, _ body: (UnsafePointer<sockaddr>, socklen_t) throws -> T) throws -> T {
    guard data.count >= MemoryLayout<sockaddr>.size, data.count <= MemoryLayout<sockaddr_storage>.size else { throw Failure(text:"Invalid address") }
    var storage = sockaddr_storage()
    withUnsafeMutableBytes(of: &storage) { dst in _ = data.copyBytes(to: dst) }
    return try withUnsafePointer(to: &storage) { ptr in
        try ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { try body($0, socklen_t(data.count)) }
    }
}
func ownAddress(_ data: Data) -> Bool {
    (try? withAddress(data) { diag_is_local($0, $1) }) ?? false
}
func vpnAddress() -> Data {
    var a = sockaddr_in()
    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET)
    a.sin_port = UInt16(62078).bigEndian
    _ = "10.7.0.1".withCString { inet_pton(AF_INET, $0, &a.sin_addr) }
    return withUnsafeBytes(of: &a) { Data($0) }
}
func pinCallback(_ p: UnsafePointer<CChar>?, _ ctx: UnsafeMutableRawPointer?) {
    guard let p = p, let ctx = ctx else { return }
    let code = String(cString:p)
    let model = Unmanaged<Model>.fromOpaque(ctx).takeUnretainedValue()
    DispatchQueue.main.async {
        model.pin = code
        model.status = "Enter this PIN in Settings"
        model.log("PIN callback received (code omitted)")
    }
}
final class StopFlag {
    private let lock = NSLock()
    private var stopped = false
    private var connectedFD: Int32 = -1
    func isStopped() -> Bool { lock.lock(); defer { lock.unlock() }; return stopped }
    func stop() {
        lock.lock(); defer { lock.unlock() }
        stopped = true
        if connectedFD >= 0 { shutdown(connectedFD, SHUT_RDWR) }
    }
    func attach(_ fd: Int32) {
        lock.lock(); defer { lock.unlock() }
        connectedFD = fd
        if stopped { shutdown(fd, SHUT_RDWR) }
    }
    func release(_ fd: Int32) {
        lock.lock(); defer { lock.unlock() }
        connectedFD = -1; Darwin.close(fd)
    }
}
struct Endpoint: Identifiable {
    let id = UUID()
    let data: Data
    let kind: String
    let label: String
}
final class Session {
    var adapter: H?, rsd: H?, server: H?, location: H?, legacy: H?
    var mode = ""
    func close() {
        if let h = location { location_simulation_free(h) }; location = nil
        if let h = server { remote_server_free(h) }; server = nil
        if let h = rsd { rsd_handshake_free(h) }; rsd = nil
        if let h = adapter { adapter_free(h) }; adapter = nil
        if let h = legacy { lockdown_location_simulation_free(h) }; legacy = nil
        mode = ""
    }
    func dvt(_ log: (String)->Void) throws {
        let a = try require(adapter,"Adapter"), r = try require(rsd,"RSD")
        log("RSD handshake complete; opening DVT remote server")
        try checked(remote_server_connect_rsd(a,r,&server),"DVT server")
        log("DVT server connected; opening location channel")
        try checked(location_simulation_new(try require(server,"DVT server"),&location),"Location channel")
        _ = try require(location,"Location channel")
        log("Location channel ready")
    }
    func remote(_ e: Endpoint, record: URL, log: (String)->Void) throws {
        close()
        var rp: H?
        try checked(record.path.withCString { rp_pairing_file_read($0,&rp) },"Read remote pairing record")
        let r = try require(rp,"Remote record")
        defer { rp_pairing_file_free(r) }
        log("Attempting \(e.kind) authentication on this device")
        try withAddress(e.data) { addr,len in
            let error = "Pairing Test".withCString { name in
                if e.kind.hasPrefix("_remoted._tcp") {
                    return tunnel_create_remotexpc(addr,len,name,r,nil,nil,&adapter,&rsd)
                }
                return tunnel_create_rppairing(addr,len,name,r,nil,nil,&adapter,&rsd)
            }
            try checked(error,"Remote tunnel")
        }
        mode = "Remote pairing"
        try dvt(log)
    }
    func lockdown(_ file: URL, log: (String)->Void) throws {
        close()
        var pair: H?, provider: H?
        try checked(file.path.withCString { idevice_pairing_file_read($0,&pair) },"Read lockdown record")
        let p = try require(pair,"Lockdown record")
        // Provider consumes the record on success; valid fixed sockaddr and label.
        let err = try withAddress(vpnAddress()) { addr,_ in
            "Pairing Test".withCString { idevice_tcp_provider_new(addr,p,$0,&provider) }
        }
        if let err = err { idevice_pairing_file_free(p); try checked(err,"VPN TCP provider") }
        let prov = try require(provider,"VPN TCP provider")
        defer { idevice_provider_free(prov) }
        log("Attempting CoreDeviceProxy through SideStore VPN")
        do {
            try checked(tunnel_create_usb(prov,&adapter,&rsd),"CoreDeviceProxy tunnel")
            mode = "CoreDeviceProxy"
            try dvt(log)
        } catch {
            log("Modern VPN path failed: \(error.localizedDescription)")
            close()
            log("Trying legacy lockdown location service")
            try checked(lockdown_location_simulation_connect(prov,&legacy),"Legacy service")
            _ = try require(legacy,"Legacy service")
            mode = "Legacy lockdown"
        }
    }
    func setSydney() throws {
        if let h = location { try checked(location_simulation_set(h,-33.8688,151.2093),"Set Sydney") }
        else if let h = legacy {
            try checked("-33.8688".withCString { lat in "151.2093".withCString { lon in lockdown_location_simulation_set(h,lat,lon) } },"Legacy set Sydney")
        } else { throw Failure(text:"Location service not connected") }
    }
    func restore() throws {
        if let h = location { try checked(location_simulation_clear(h),"Restore location") }
        else if let h = legacy { try checked(lockdown_location_simulation_clear(h),"Legacy restore location") }
        else { throw Failure(text:"Location service not connected") }
    }
}
final class Model: NSObject, ObservableObject, NetServiceDelegate, NetServiceBrowserDelegate {
    @Published var status = "Idle"
    @Published var pin = ""
    @Published var logs = ""
    @Published var busy = false
    @Published var paired = false
    @Published var connected = false
    @Published var simulated = false
    @Published var endpoints: [Endpoint] = []
    @Published var legacyReady = false
    let root = FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("Pairing",isDirectory:true)
    private var record: URL { root.appendingPathComponent("current/record.plist") }
    private var lockdownFile: URL { root.appendingPathComponent("lockdown.plist") }
    private var rustPath: URL { root.appendingPathComponent("stages.log") }
    private var historyPath: URL { root.appendingPathComponent("diagnostic.log") }
    private var bg: UIBackgroundTaskIdentifier = .invalid
    private var observers: [NSObjectProtocol] = []
    private var timer: Timer?
    private var initiated = false
    private var seenStages = 0
    private var operation: StopFlag?
    private var cancel: H?
    private var advertisement: NetService?
    private var browsers: [NetServiceBrowser] = []
    private var services: [NetService] = []
    private var publicationFailed = false
    private var connectAfterDiscovery = false
    private let work = DispatchQueue(label:"developer.location.session",qos:.userInitiated)
    private let session = Session()
    private var startDate = Date()
    func log(_ text: String) {
        let line = "\(ISO8601DateFormatter().string(from:Date())) \(text)\n"
        logs += line
        if logs.count > 100000 { logs = String(logs.suffix(80000)) }
        try? Data(logs.utf8).write(to:historyPath,options:[.atomic,.completeFileProtectionUntilFirstUserAuthentication])
    }
    func collectStages() {
        guard let data = try? String(contentsOf:rustPath,encoding:.utf8) else { return }
        let lines = data.split(separator:"\n")
        if lines.count < seenStages { seenStages = 0 }
        for line in lines.dropFirst(seenStages) {
            if let stage = line.split(separator:" ").last, stage.hasPrefix("PAIR_STAGE_") || stage.hasPrefix("TUNNEL_STAGE_") {
                // Rust subscriber filters all other targets; accept only fixed identifier characters.
                if stage.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber || $0 == "_") }) { log("Rust: "+stage) }
            }
        }
        seenStages = lines.count
    }
    func configure() {
        guard !initiated else { return }; initiated = true
        do {
            try FileManager.default.createDirectory(at:root,withIntermediateDirectories:true)
            var r = root; var v = URLResourceValues(); v.isExcludedFromBackup = true; try r.setResourceValues(v)
        } catch { log("Storage initialisation failed: \(error.localizedDescription)") }
        logs = (try? String(contentsOf:historyPath,encoding:.utf8)) ?? ""
        log("Location Developer v4 launched; iOS \(UIDevice.current.systemVersion)")
        let code = rustPath.path.withCString { idevice_init_logger(0,4,UnsafeMutablePointer(mutating:$0)) }
        log("Safe Rust logger status \(code)")
        idevice_set_global_timeout(8)
        for (name,label) in [(UIApplication.willResignActiveNotification,"inactive"),(UIApplication.didEnterBackgroundNotification,"background"),(UIApplication.willEnterForegroundNotification,"foreground"),(UIApplication.didBecomeActiveNotification,"active")] {
            observers.append(NotificationCenter.default.addObserver(forName:name,object:nil,queue:.main) { [weak self] _ in
                guard let self = self else { return }
                self.log("Lifecycle: \(label)"); self.collectStages()
            })
        }
        timer = Timer.scheduledTimer(withTimeInterval:2,repeats:true) { [weak self] _ in self?.collectStages() }
        inspect()
        discover(autoConnect:false)
    }
    func inspect() {
        paired = FileManager.default.fileExists(atPath:record.path)
        legacyReady = FileManager.default.fileExists(atPath:lockdownFile.path)
        if paired {
            var h: H?
            do {
                try checked(record.path.withCString { rp_pairing_file_read($0,&h) },"Saved record")
                _ = try require(h,"Saved record")
                if let h = h { rp_pairing_file_free(h) }
                log("Saved remote record readable")
            } catch { paired = false; log(error.localizedDescription) }
        } else { log("No saved remote pairing record") }
        log("Lockdown record available: \(legacyReady)")
    }
    func begin(_ text:String) -> StopFlag {
        let flag = StopFlag()
        operation = flag; busy = true; startDate = Date(); status = text; log(text)
        bg = UIApplication.shared.beginBackgroundTask(withName:"Developer operation") { [weak self] in
            guard let self = self else { return }
            self.log("iOS background task expired"); self.stop(); self.endBackground()
        }
        log("Background task acquired: \(bg != .invalid)")
        return flag
    }
    func endBackground() {
        if bg != .invalid { UIApplication.shared.endBackgroundTask(bg); bg = .invalid }
    }
    func finish(_ text:String) {
        collectStages(); endBackground(); busy = false; operation = nil
        pin = ""; advertisement?.stop(); advertisement = nil
        status = text; log(text+" | elapsed \(Int(Date().timeIntervalSince(startDate)))s")
    }
    func stop() {
        operation?.stop()
        if let c = cancel { pairable_host_cancel_signal(c) }
        advertisement?.stop()
        status = "Cancellation requested"; log(status)
    }
    func savePair(_ h:H, irk:[UInt8]) throws {
        let fm = FileManager.default
        let stage = root.appendingPathComponent(UUID().uuidString,isDirectory:true)
        try fm.createDirectory(at:stage,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        defer { try? fm.removeItem(at:stage) }
        let tmp = stage.appendingPathComponent("record.plist")
        try checked(tmp.path.withCString { rp_pairing_file_write(h,$0) },"Save remote pairing")
        try fm.setAttributes([.protectionKey:FileProtectionType.completeUntilFirstUserAuthentication,.posixPermissions:0o600],ofItemAtPath:tmp.path)
        try Data(irk).write(to:stage.appendingPathComponent("host.irk"),options:[.atomic,.completeFileProtectionUntilFirstUserAuthentication])
        let dest = root.appendingPathComponent("current",isDirectory:true)
        if fm.fileExists(atPath:dest.path) { _ = try fm.replaceItemAt(dest,withItemAt:stage) } else { try fm.moveItem(at:stage,to:dest) }
    }
    func pair(native:Bool) {
        guard !busy && !connected else { return }
        let flag = begin(native ? "Starting native Bonjour pairing" : "Starting Rust-managed pairing")
        if native { nativePair(flag) } else { rustPair(flag) }
    }
    private func pairDone(_ result:String,_ success:Bool,_ fallback:Bool) {
        finish(result)
        if success { paired = true; discover(autoConnect:true) }
        else if fallback {
            log("Native path failed; switching to Rust-managed pairing with a new PIN")
            pair(native:false)
        }
    }
    func nativePair(_ flag:StopFlag) {
        var host:H?, name:UnsafeMutablePointer<CChar>?, txt:UnsafeMutablePointer<UInt8>?, len=0
        var irk=[UInt8](repeating:0,count:16)
        let e=irk.withUnsafeMutableBufferPointer { b in
            "Pairing Test".withCString { pairable_host_prepare($0,nil,false,&host,&name,&txt,&len,b.baseAddress) }
        }
        var port:UInt16=0
        do {
            try checked(e,"Prepare native host")
            let h=try require(host,"Prepared host")
            guard let n=name,let t=txt else { throw Failure(text:"Missing Bonjour metadata") }
            let serviceName=String(cString:n)
            let plist=try PropertyListSerialization.propertyList(from:Data(bytes:t,count:len),options:[],format:nil)
            guard let dict=plist as? [String:String] else { throw Failure(text:"Unexpected TXT plist") }
            let txtRecord=NetService.data(fromTXTRecord:dict.mapValues{ Data($0.utf8) })
            let fd=diag_listen(&port)
            guard fd>=0 else { throw Failure(text:"Native listener error \(-fd)") }
            idevice_string_free(n); name=nil; idevice_data_free(t,len); txt=nil
            let service=NetService(domain:"local.",type:"_remotepairing-pairable-host._tcp.",name:serviceName,port:Int32(port))
            service.delegate=self; service.setTXTRecord(txtRecord); advertisement=service; publicationFailed=false
            service.publish(options:.noAutoRename)
            log("Native listener ready; awaiting Bonjour publication")
            let ctx=Unmanaged.passRetained(self).toOpaque()
            let hostIRK=irk
            work.async {
                defer { pairable_host_free(h); Darwin.close(fd) }
                var ok=false; var result="Native pairing failed"; var rp:H?
                let until=Date().addingTimeInterval(100)
                do {
                    var accepted:Int32 = -1
                    while !flag.isStopped() && Date()<until {
                        let x=diag_accept(fd)
                        if x>=0 { accepted=x; break }
                        if x != -EAGAIN && x != -EINTR && x != -EACCES { throw Failure(text:"Listener accept error \(-x)") }
                    }
                    guard accepted>=0 else { throw Failure(text:flag.isStopped() ? "Native pairing cancelled":"Native pairing timed out waiting for device") }
                    flag.attach(accepted)
                    defer { flag.release(accepted) }
                    DispatchQueue.main.async { self.log("Native listener accepted local connection"); self.advertisement?.stop() }
                    try checked(pairable_host_accept_fd(h,accepted,pinCallback,ctx,nil,&rp),"Native FD handshake")
                    let r=try require(rp,"Native record")
                    defer { rp_pairing_file_free(r) }
                    try self.savePair(r,irk:hostIRK); ok=true; result="Native pairing succeeded; record saved"
                } catch { result=error.localizedDescription }
                DispatchQueue.main.async {
                    self.pairDone(result,ok,!ok && (!flag.isStopped() || self.publicationFailed))
                    Unmanaged<Model>.fromOpaque(ctx).release()
                }
            }
            return
        } catch {
            if let h=host { pairable_host_free(h) }
            if let n=name { idevice_string_free(n) }
            if let t=txt { idevice_data_free(t,len) }
            pairDone(error.localizedDescription,false,!flag.isStopped())
        }
    }
    func rustPair(_ flag:StopFlag) {
        guard let token=pairable_host_cancel_new() else { finish("Cannot allocate cancellation token"); return }
        cancel=token
        let ctx=Unmanaged.passRetained(self).toOpaque()
        work.async {
            var rp:H?, irk=[UInt8](repeating:0,count:16)
            var ok=false; var result="Rust pairing failed"
            do {
                let e=irk.withUnsafeMutableBufferPointer { b in "Pairing Test".withCString { pairable_host_accept($0,nil,0,pinCallback,ctx,token,b.baseAddress,nil,&rp) } }
                try checked(e,"Rust-managed handshake")
                let r=try require(rp,"Pairing record")
                defer { rp_pairing_file_free(r) }
                try self.savePair(r,irk:irk); ok=true; result="Rust pairing succeeded; record saved"
            } catch { result=error.localizedDescription }
            DispatchQueue.main.async {
                self.cancel=nil; pairable_host_cancel_free(token)
                self.pairDone(result,ok,false); Unmanaged<Model>.fromOpaque(ctx).release()
            }
        }
        DispatchQueue.main.asyncAfter(deadline:.now()+100) { [weak self] in
            if self?.operation === flag { self?.log("Pairing wait timed out"); self?.stop() }
        }
    }
    func netServiceDidPublish(_ sender:NetService) { if sender === advertisement { log("Native Bonjour published; select Pairing Test in Settings") } }
    func netService(_ sender:NetService,didNotPublish errorDict:[String:NSNumber]) {
        if sender === advertisement { log("Native Bonjour publication failed: \(errorDict.values.map{ $0.intValue })"); publicationFailed=true; operation?.stop() }
    }
    func discover(autoConnect:Bool) {
        for b in browsers { b.stop() }; browsers=[]
        for s in services { s.stop() }; services=[]; endpoints=[]
        connectAfterDiscovery=autoConnect
        for type in ["_remotepairing._tcp.","_remoted._tcp."] {
            let b=NetServiceBrowser(); b.delegate=self; browsers.append(b)
            b.searchForServices(ofType:type,inDomain:"local.")
        }
        log("Discovering local developer endpoints; remote devices ignored")
        if autoConnect {
            DispatchQueue.main.asyncAfter(deadline:.now()+7) { [weak self] in
                guard let self=self,self.connectAfterDiscovery else { return }
                self.connectAfterDiscovery=false
                if !self.busy && !self.connected { self.connect() }
            }
        }
    }
    func netServiceBrowser(_ browser:NetServiceBrowser,didFind service:NetService,moreComing:Bool) {
        guard browsers.contains(where:{$0 === browser}) else { return }
        services.append(service); service.delegate=self; service.resolve(withTimeout:5)
    }
    func netServiceBrowser(_ browser:NetServiceBrowser,didNotSearch errorDict:[String:NSNumber]) { log("Bonjour browse error \(errorDict.values.map{ $0.intValue })") }
    func netServiceDidResolveAddress(_ sender:NetService) {
        guard services.contains(where:{$0 === sender}) else { return }
        let local=(sender.addresses ?? []).filter{ ownAddress($0) }
        log("Resolved \(sender.type): \(local.count) local addresses; port \(sender.port)")
        for addr in local where !endpoints.contains(where:{$0.data==addr && $0.kind==sender.type}) {
            endpoints.append(Endpoint(data:addr,kind:sender.type,label:"\(sender.type) :\(sender.port)"))
        }
    }
    func netService(_ sender:NetService,didNotResolve errorDict:[String:NSNumber]) { log("Bonjour resolution failed: \(errorDict.values.map{ $0.intValue })") }
    func importLockdown(_ url:URL) {
        guard !busy && !connected else { return }
        let scope=url.startAccessingSecurityScopedResource(); defer { if scope { url.stopAccessingSecurityScopedResource() } }
        do {
            let data=try Data(contentsOf:url)
            guard data.count<=2_000_000 else { throw Failure(text:"Pairing record too large") }
            let tmp=root.appendingPathComponent("import-\(UUID().uuidString).plist")
            defer { try? FileManager.default.removeItem(at:tmp) }
            try data.write(to:tmp,options:[.atomic,.completeFileProtectionUntilFirstUserAuthentication])
            var h:H?
            try checked(tmp.path.withCString{idevice_pairing_file_read($0,&h)},"Validate lockdown record")
            let r=try require(h,"Lockdown record"); idevice_pairing_file_free(r)
            try data.write(to:lockdownFile,options:[.atomic,.completeFileProtectionUntilFirstUserAuthentication])
            legacyReady=true; log("User-selected lockdown record imported; credentials never logged")
        } catch { log("Import error: \(error.localizedDescription)") }
    }
    func connect() {
        guard !busy && !connected else { return }
        guard paired || legacyReady else { status="Pair first or import your own lockdown record"; log(status); return }
        let choices=endpoints.sorted{ $0.kind.contains("remotepairing") && !$1.kind.contains("remotepairing") }
        let r=record, l=lockdownFile, hasRP=paired, hasLegacy=legacyReady
        let flag=begin("Connecting developer services")
        let report:(String)->Void={ text in DispatchQueue.main.async { self.log(text) } }
        work.async {
            var ok=false
            if hasRP {
                if choices.isEmpty { report("No advertised local remote endpoints; refresh discovery with Wi-Fi and developer pairing enabled") }
                for e in choices.prefix(6) {
                    if flag.isStopped(){ break }
                    do { try self.session.remote(e,record:r,log:report); ok=true; break }
                    catch { report(error.localizedDescription); self.session.close() }
                }
            }
            if !ok && !flag.isStopped() && hasLegacy {
                do { try self.session.lockdown(l,log:report); ok=true }
                catch { report(error.localizedDescription); self.session.close() }
            }
            if flag.isStopped() { self.session.close(); ok=false }
            let mode=self.session.mode
            DispatchQueue.main.async {
                self.connected=ok; self.finish(ok ? "Connected: \(mode)" : "No usable developer connection; see logs")
            }
        }
    }
    func location(clear:Bool) {
        guard !busy && connected else { return }
        let flag=begin(clear ? "Restoring actual location" : "Setting Sydney")
        work.async {
            var result:String; var ok=false
            do {
                if flag.isStopped(){throw Failure(text:"Cancelled")}
                if clear { try self.session.restore() } else { try self.session.setSydney() }
                ok=true; result=clear ? "Restore command acknowledged" : "Sydney command acknowledged"
            } catch { result=error.localizedDescription; self.session.close() }
            DispatchQueue.main.async {
                if ok { self.simulated = !clear } else { self.connected=false }
                self.finish(result)
            }
        }
    }
    func disconnect() {
        guard !busy && connected else { return }
        let _=begin("Disconnecting")
        let wasSimulated=simulated
        work.async {
            var result="Disconnected"
            if wasSimulated {
                do { try self.session.restore() } catch { result="Disconnected; restore unconfirmed: \(error.localizedDescription)" }
            }
            self.session.close()
            DispatchQueue.main.async {
                self.connected=false
                if result=="Disconnected" { self.simulated=false }
                self.finish(result)
            }
        }
    }
}

@main struct PairingApp: App {
    @StateObject var model=Model()
    @State private var importing=false
    var body: some Scene {
        WindowGroup {
            NavigationStack {
                Form {
                    Section("Status") {
                        Text(model.status).font(.headline)
                        LabeledContent("Remote pairing",value:model.paired ? "Saved":"Not paired")
                        LabeledContent("Developer connection",value:model.connected ? "Connected":"Disconnected")
                        if !model.pin.isEmpty {
                            Text(model.pin).font(.largeTitle.monospacedDigit())
                            Button("Copy PIN") { UIPasteboard.general.string=model.pin }
                            Text("Enter the PIN in the iOS pairing prompt. Return here promptly.").font(.caption)
                        }
                        if model.busy { Button("Cancel operation",role:.destructive){model.stop()} }
                    }
                    Section("Pairing and connection") {
                        Button("Pair this iPhone (automatic fallback)") {model.pair(native:true)}.disabled(model.busy || model.connected)
                        Button("Pair using Rust responder") {model.pair(native:false)}.disabled(model.busy || model.connected)
                        Button("Refresh local Bonjour endpoints") {model.discover(autoConnect:false)}.disabled(model.busy)
                        Text("\(model.endpoints.count) local endpoints").font(.caption)
                        Button("Import my lockdown pairing file") {importing=true}.disabled(model.busy || model.connected)
                        Text(model.legacyReady ? "Lockdown file available":"Optional SideStore VPN fallback; use your own pairing record.").font(.caption)
                        Button("Connect developer services"){model.connect()}.disabled(model.busy || model.connected)
                        Button("Disconnect"){model.disconnect()}.disabled(model.busy || !model.connected)
                    }
                    Section("Location simulation") {
                        Button("Set Sydney · −33.8688, 151.2093"){model.location(clear:false)}.disabled(model.busy || !model.connected)
                        Button("Restore actual location"){model.location(clear:true)}.disabled(model.busy || !model.connected)
                        Text(model.simulated ? (model.connected ? "Sydney command acknowledged; keep connection alive." : "Restore not confirmed; reconnect and restore."):"No active simulation requested.").font(.caption)
                    }
                    Section("Diagnostics") {
                        Button("Copy logs"){model.collectStages(); UIPasteboard.general.string=model.logs}
                        ShareLink(item:model.logs)
                        Text(model.logs).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }.navigationTitle("Location Developer")
            }.onAppear{model.configure()}
            .fileImporter(isPresented:$importing,allowedContentTypes:[.data],allowsMultipleSelection:false){ result in
                switch result {case .success(let urls):if let url=urls.first{model.importLockdown(url)}
                case .failure(let e):model.log("Import cancelled or failed: \(e.localizedDescription)")}
            }
        }
    }
}
