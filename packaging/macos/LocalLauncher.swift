import AppKit
import Darwin

// Checkout-only launcher. The separate distribution kit stays a guide.
enum LaunchError: Error { case invalid }
let root = Bundle.main.bundleURL.deletingLastPathComponent()
let toolNames = ["tshark": "TShark", "zeek": "Zeek", "suricata": "Suricata",
                 "yara": "YARA", "aide": "AIDE", "clamav": "ClamAV", "lynis": "Lynis"]

func child(check: Bool) throws -> Process {
    // Never search for a checkout, use PATH to locate Python, or run as root.
    let script = check ? "tools/macos_companion_check.py" : "tools/macos_evaluation_open.py"
    var info = stat()
    guard getuid() != 0, geteuid() == getuid(), lstat(root.path, &info) == 0,
          Bundle.main.object(forInfoDictionaryKey: "MEGALODONCheckout") as? String == "\(UInt32(bitPattern: info.st_dev)):\(info.st_ino)"
    else { throw LaunchError.invalid }
    for item in ["", ".venv", ".venv/bin", "tools", script] {
        let path = item.isEmpty ? root.path : root.appendingPathComponent(item).path
        guard lstat(path, &info) == 0, info.st_uid == getuid(), info.st_mode & 0o022 == 0,
              info.st_mode & S_IFMT == (item == script ? S_IFREG : S_IFDIR)
        else { throw LaunchError.invalid }
    }
    let process = Process()
    process.currentDirectoryURL = root
    process.executableURL = root.appendingPathComponent(".venv/bin/python")
    process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                           "HOME": NSHomeDirectory(), "TMPDIR": NSTemporaryDirectory()]
    if !check { process.environment?["MEGALODON_APP_PARENT"] = String(getpid()) }
    process.arguments = ["-IB", script]
    process.standardError = FileHandle.nullDevice
    return process
}

struct Ready {
    let url: URL
    let password: String

    // Parse only the two announcements written by our own child after bind.
    // Rebuild the URL from a bounded port. Never log the terminal buffer.
    init?(_ bytes: Data) {
        guard bytes.count <= 16384, let text = String(data: bytes, encoding: .utf8) else { return nil }
        let lines = text.components(separatedBy: .newlines)
        let key = "MEGALODON local dashboard sign-in password: "
        let address = "MEGALODON dashboard listening on http://127.0.0.1:"
        let keys = lines.filter { $0.hasPrefix(key) }
        let urls = lines.filter { $0.hasPrefix(address) }
        guard keys.count == 1, urls.count == 1 else { return nil }
        let value = String(keys[0].dropFirst(key.count))
        let suffix = String(urls[0].dropFirst(address.count))
        guard value.range(of: "^[A-Za-z0-9_-]{12}$", options: .regularExpression) != nil,
              let port = (8797...8806).first(where: { suffix == "\($0)/" }),
              let local = URL(string: "http://127.0.0.1:\(port)/") else { return nil }
        url = local
        password = value
    }
}

func checkSummary(_ data: Data) -> String? {
    guard data.count <= 1024, let states = try? JSONDecoder().decode([String:String].self, from: data),
          Set(states.keys) == Set(toolNames.keys) else { return nil }
    let labels = [("responded", "Responded"), ("setup_needed", "Check default setup"),
                  ("missing", "Not found"), ("unverified", "Unverified")]
    guard states.values.allSatisfy({ value in labels.contains { $0.0 == value } }) else { return nil }
    return labels.compactMap { key, title in
        let names = states.filter { $0.value == key }.compactMap { toolNames[$0.key] }.sorted()
        return names.isEmpty ? nil : title + "  ·  " + names.joined(separator: ", ")
    }.joined(separator: "\n")
}

final class Session {
    let process: Process
    private var master: FileHandle?
    private var buffer = Data()
    private(set) var ready: Ready?
    private(set) var stopping = false

    init() throws { process = try child(check: false) }

    // Called only from the explicit Open synthetic evaluation button.
    func start(onReady: @escaping () -> Void, onExit: @escaping () -> Void) throws {
        var m: Int32 = -1, s: Int32 = -1
        guard openpty(&m, &s, nil, nil, nil) == 0 else { throw LaunchError.invalid }
        let terminal = FileHandle(fileDescriptor: m, closeOnDealloc: true)
        let slave = FileHandle(fileDescriptor: s, closeOnDealloc: true)
        defer { try? slave.close() }
        master = terminal
        process.standardInput = slave
        process.standardOutput = slave
        process.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.master?.readabilityHandler = nil
                try? self.master?.close()
                self.master = nil
                self.buffer.removeAll()
                self.ready = nil
                onExit()
            }
        }
        try process.run()
        terminal.readabilityHandler = { [weak self] file in
            var data = [UInt8](repeating: 0, count: 4096)
            let size = Darwin.read(file.fileDescriptor, &data, data.count)
            guard size > 0 else {
                file.readabilityHandler = nil
                return
            }
            let chunk = Data(data.prefix(size))
            DispatchQueue.main.async { [weak self] in
                guard let self, !self.stopping, self.process.isRunning, self.ready == nil else { return }
                self.buffer.append(chunk)
                if self.buffer.count > 16384 { self.stop(); return }
                if let value = Ready(self.buffer) {
                    self.buffer.removeAll()
                    self.ready = value
                    onReady()
                }
            }
        }
        // Translate the native button choice to the existing interactive protocol.
        do { try terminal.write(contentsOf: Data("OPEN SYNTHETIC EVALUATION\n".utf8)) }
        catch { stop() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 70) { [weak self] in
            if self?.ready == nil { self?.stop() }
        }
    }

    func stop() {
        guard process.isRunning, !stopping else { return }
        stopping = true
        ready = nil
        buffer.removeAll()
        process.interrupt()
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
            if let self, self.process.isRunning { self.process.terminate() }
        }
    }
}

final class Launcher: NSObject, NSApplicationDelegate {
    private var window: NSWindow!
    private var session: Session?
    private var checking = false
    private var quitting = false
    private let status = NSTextField(labelWithString: "Ready for a private sample")
    private let tools = NSTextField(wrappingLabelWithString: "Optional. Checks run once in the background. No capture, scans or services.")
    private lazy var start = button("Open synthetic evaluation", #selector(begin))
    private lazy var open = button("Open dashboard", #selector(showDashboard))
    private lazy var reveal = button("Show password", #selector(showPassword))
    private lazy var stop = button("Stop", #selector(end))
    private let automatic = NSButton(checkboxWithTitle: "Check tools when opening a sample this session", target: nil, action: nil)
    private lazy var check = button("Check supporting apps", #selector(checkTools))

    private func button(_ text: String, _ action: Selector) -> NSButton {
        NSButton(title: text, target: self, action: action)
    }
    private func update() {
        start.isEnabled = session == nil && !quitting
        stop.isEnabled = session != nil && session?.stopping == false
        open.isEnabled = session?.ready != nil
        reveal.isEnabled = open.isEnabled
        check.isEnabled = !checking && !quitting
        if quitting && session == nil && !checking { NSApp.reply(toApplicationShouldTerminate: true) }
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        let menu = NSMenu()
        let app = NSMenu()
        app.addItem(withTitle: "Quit MEGALODON", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let item = NSMenuItem()
        menu.addItem(item)
        item.submenu = app
        NSApp.mainMenu = menu
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 530, height: 510),
                          styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "MEGALODON  ·  Mac evaluation"
        window.isReleasedWhenClosed = false
        let heading = NSTextField(labelWithString: "MEGALODON")
        heading.font = .systemFont(ofSize: 24, weight: .bold)
        let icon = NSImageView(image: NSApp.applicationIconImage)
        icon.imageScaling = .scaleProportionallyUpOrDown
        icon.widthAnchor.constraint(equalToConstant: 48).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 48).isActive = true
        status.font = .systemFont(ofSize: 14, weight: .semibold)
        let hint = NSTextField(wrappingLabelWithString:
            "Open 13 sample events in your browser. Use Show password to sign in. Minimize this window to keep working. Quit or Stop ends the sample.")
        let detail = NSTextField(wrappingLabelWithString:
            "Version checks only. Lynis is never executed. For setup, open Setup → Apps in the dashboard.")
        detail.textColor = .secondaryLabelColor
        let stack = NSStackView(views: [NSStackView(views: [icon, heading]), status, hint, start,
            NSStackView(views: [open, reveal, stop]), NSBox(), automatic, check, tools, detail])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        window.contentView!.addSubview(stack)
        for view in stack.views {
            if let line = view as? NSBox { line.boxType = .separator }
            if view is NSTextField || view is NSBox { view.widthAnchor.constraint(equalToConstant: 474).isActive = true }
        }
        stack.leadingAnchor.constraint(equalTo: window.contentView!.leadingAnchor, constant: 28).isActive = true
        stack.topAnchor.constraint(equalTo: window.contentView!.topAnchor, constant: 22).isActive = true
        update()
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func begin() {
        guard session == nil, !quitting else { return }
        do {
            let current = try Session()
            session = current
            status.stringValue = "Preparing the sample…"
            update()
            try current.start(onReady: { [weak self] in
                guard let self, let ready = self.session?.ready else { return }
                self.status.stringValue = "Running  ·  " + ready.url.absoluteString
                self.update()
                self.showDashboard()
                if self.automatic.state == .on { self.checkTools() }
            }, onExit: { [weak self] in
                guard let self else { return }
                if let sheet = self.window.attachedSheet { self.window.endSheet(sheet) }
                self.status.stringValue = self.session?.stopping == true && self.session?.process.terminationStatus == 0
                    ? "Sample stopped" : "Session ended. Check the installation and local ports."
                self.session = nil
                self.update()
            })
        } catch {
            status.stringValue = "Launch failed. Keep the app in its original private folder."
            session = nil
            update()
        }
    }
    @objc private func showDashboard() {
        guard let session, session.process.isRunning, let ready = session.ready else { return }
        NSWorkspace.shared.open(ready.url)
    }
    @objc private func showPassword() {
        guard let session, session.process.isRunning, let ready = session.ready else { return }
        let alert = NSAlert()
        alert.messageText = "Temporary dashboard password"
        alert.informativeText = "Username   megalodon\nPassword   " + ready.password + "\n\nUse only at " + ready.url.absoluteString
        alert.beginSheetModal(for: window)
    }
    @objc private func end() {
        session?.stop()
        status.stringValue = "Stopping the sample…"
        update()
    }
    @objc private func checkTools() {
        guard !checking, !quitting else { return }
        checking = true
        tools.stringValue = "Checking local Homebrew tools…"
        update()
        DispatchQueue.global(qos: .utility).async {
            var summary: String?
            do {
                let task = try child(check: true)
                let pipe = Pipe()
                task.standardInput = FileHandle.nullDevice
                task.standardOutput = pipe
                try task.run()
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 12) {
                    if task.isRunning { task.terminate() }
                }
                let output = try pipe.fileHandleForReading.read(upToCount: 1025) ?? Data()
                task.waitUntilExit()
                if task.terminationStatus == 0 { summary = checkSummary(output) }
            } catch { summary = nil }
            let text = summary ?? "Check unavailable. Use Setup → Apps to review locations."
            DispatchQueue.main.async {
                self.tools.stringValue = text
                self.checking = false
                self.update()
            }
        }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if session == nil && !checking { return .terminateNow }
        quitting = true
        if session != nil { end() }
        return .terminateLater
    }
}

if CommandLine.arguments == [CommandLine.arguments[0], "--self-test"] {
    let fixture = "MEGALODON local dashboard sign-in password: TEST_ONLY_00\nMEGALODON dashboard listening on http://127.0.0.1:8798/\n"
    guard Ready(Data(fixture.utf8))?.url.port == 8798,
          Ready(Data((fixture + fixture).utf8)) == nil,
          Ready(Data(fixture.replacingOccurrences(of: "127.0.0.1", with: "localhost").utf8)) == nil,
          Ready(Data(fixture.replacingOccurrences(of: "TEST_ONLY_00", with: "bad").utf8)) == nil,
          Ready(Data(fixture.replacingOccurrences(of: "8798", with: "9999").utf8)) == nil,
          checkSummary(Data("{}".utf8)) == nil else { exit(2) }
    exit(0)
}
guard getuid() != 0 && geteuid() == getuid() else { exit(2) }
let application = NSApplication.shared
let delegate = Launcher()
application.setActivationPolicy(.regular)
application.delegate = delegate
application.run()
