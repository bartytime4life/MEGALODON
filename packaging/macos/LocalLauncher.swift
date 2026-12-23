import AppKit
import Darwin

// Checkout-only launcher. The separate distribution kit stays a guide.
enum LaunchError: Error { case invalid }
let root = Bundle.main.bundleURL.deletingLastPathComponent()
let toolNames = ["tshark": "TShark", "zeek": "Zeek", "suricata": "Suricata",
                 "yara": "YARA", "aide": "AIDE", "clamav": "ClamAV", "lynis": "Lynis"]

enum CheckMode: String {
    case versions = "--session", prepare = "--prepare-private", verify = "--verify-private"

    var timeout: TimeInterval {
        switch self {
        case .versions: return 12
        case .prepare: return 360
        case .verify: return 120
        }
    }
}

func child(check: Bool, mode: CheckMode = .versions, updateTools: Bool? = nil) throws -> Process {
    // Never search for a checkout, use PATH to locate Python, or run as root.
    let script = updateTools != nil ? "tools/macos_update.py"
        : (check ? "tools/macos_companion_check.py" : "tools/macos_evaluation_open.py")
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
    process.arguments = ["-IB", script] + (check ? [mode.rawValue] : [])
    if let updateTools {
        process.arguments = ["-IB", script, updateTools ? "--with-tools" : "--app-only"]
    }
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

let toolOrder = ["tshark", "zeek", "suricata", "yara", "clamav", "aide", "lynis"]

enum CheckState: String, Decodable {
    case responded, setup = "setup_needed", missing, unverified
    case privatePresent = "private_present", privateVerified = "private_verified"
    case verificationFailed = "verification_failed", baselineChanged = "baseline_changed"

    func allowed(for key: String) -> Bool {
        switch self {
        case .setup, .privatePresent, .privateVerified, .verificationFailed: return key == "clamav" || key == "aide"
        case .baselineChanged: return key == "aide"
        case .responded: return key != "lynis"
        case .missing, .unverified: return true
        }
    }
}

struct Reading: Decodable {
    let status: CheckState
    let elapsed_ms: Int?
    let cpu_ms: Int?
    let peak_bytes: Int?

    var valid: Bool {
        let times = [elapsed_ms, cpu_ms].compactMap { $0 }
        guard times.allSatisfy({ (0...600000).contains($0) }),
              (0...(1 << 50)).contains(peak_bytes ?? 0) else { return false }
        return status != .missing || (times.isEmpty && peak_bytes == nil)
    }

    func label(for key: String) -> String {
        switch status {
        case .responded: return "Responded"
        case .setup: return key == "clamav" ? "Check signatures" : "Check config & baseline"
        case .privatePresent: return "Verify offline"
        case .privateVerified: return key == "clamav" ? "Signatures verified" : "Baseline matches"
        case .verificationFailed: return "Verification failed"
        case .baselineChanged: return "Baseline changed"
        case .missing: return "Not found"
        case .unverified: return key == "lynis" ? "Script skipped" : "Unverified"
        }
    }

    var metrics: [String] {
        let times = [elapsed_ms, cpu_ms].map { $0.map { $0 == 0 ? "<1 ms" : "\($0) ms" } ?? "—" }
        return times + [peak_bytes.map { String(format: "%.1f MiB", Double($0) / 1048576) } ?? "—"]
    }
}

struct CheckReport: Decodable {
    let schema: Int
    let tools: [String: Reading]

    static func parse(_ data: Data) -> CheckReport? {
        guard data.count <= 4096, let value = try? JSONDecoder().decode(Self.self, from: data),
              value.schema == 1, Set(value.tools.keys) == Set(toolOrder) else { return nil }
        for (key, reading) in value.tools {
            guard reading.valid, reading.status.allowed(for: key) else { return nil }
        }
        return value
    }

    var summary: String {
        let states = tools.values.map { $0.status }
        if states.contains(.baselineChanged) { return "Review source changes now. Keep the original AIDE baseline." }
        if states.contains(.verificationFailed) { return "Private checks failed. Review the results below." }
        if states.contains(.privatePresent) { return "Private files found. Choose Verify offline to check them." }
        if states.contains(.setup) { return "Setup needed. Choose Prepare ClamAV & AIDE to review the steps." }
        let counts: [(CheckState, String)] = [(.responded, "responded"), (.privateVerified, "verified"),
                                             (.missing, "missing"), (.unverified, "unverified")]
        return counts.compactMap { state, title -> String? in
            let n = states.filter { $0 == state }.count
            return n > 0 ? "\(n) \(title)" : nil
        }.joined(separator: "  ·  ")
    }
}

// One app-owned, time-limited check. No service or process discovery.
final class VersionCheck {
    enum Result { case done(CheckReport), cancelled, unavailable }
    private let process: Process
    private let mode: CheckMode
    private(set) var stopping = false
    private var timedOut = false

    init(mode: CheckMode = .versions) throws {
        self.mode = mode
        process = try child(check: true, mode: mode)
    }

    private static func readReport(_ handle: FileHandle) throws -> Data {
        var data = Data()
        while data.count <= 4096, let part = try handle.read(upToCount: 4097 - data.count), !part.isEmpty {
            data.append(part)
        }
        return data
    }

    func start(completion: @escaping (Result) -> Void) throws {
        let pipe = Pipe()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        try process.run()
        DispatchQueue.global(qos: .utility).async { [self] in
            let data = try? Self.readReport(pipe.fileHandleForReading)
            try? pipe.fileHandleForReading.close()
            process.waitUntilExit()
            DispatchQueue.main.async { [self] in
                if stopping { completion(timedOut ? .unavailable : .cancelled) }
                else if process.terminationStatus == 0, let data, let report = CheckReport.parse(data) {
                    completion(.done(report))
                } else { completion(.unavailable) }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + mode.timeout) { [weak self] in
            guard let self, !self.stopping, self.process.isRunning else { return }
            self.timedOut = true
            self.cancel()
        }
    }

    func cancel() {
        guard !stopping else { return }
        stopping = true
        if process.isRunning { process.terminate() }
    }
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

// A native review can approve only the complete plan from this window's child.
struct UpdatePlan {
    static let supported = ["clamav", "aide", "yara", "lynis", "zeek", "suricata", "wireshark", "sqlite", "git"]
    let current: String
    let offered: String
    let formulae: [String]

    init?(_ line: String) {
        let parts = line.components(separatedBy: " ")
        guard parts.count >= 3, parts[0] == "review",
              parts[1...2].allSatisfy({ $0.count == 40 && $0.allSatisfy { "0123456789abcdef".contains($0) } })
        else { return nil }
        let names = Array(parts.dropFirst(3))
        guard names == Self.supported.filter({ names.contains($0) }),
              parts[1] != parts[2] || !names.isEmpty else { return nil }
        current = parts[1]
        offered = parts[2]
        formulae = names
    }

    func builtApp(_ line: String) -> URL? {
        let prefix = "built update-" + String(offered.prefix(12)) + "-"
        let suffix = line.dropFirst(prefix.count)
        guard current != offered, line.hasPrefix(prefix), suffix.count == 8,
              suffix.allSatisfy({ "abcdefghijklmnopqrstuvwxyz0123456789_".contains($0) })
        else { return nil }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("MEGALODON-Evaluations")
            .appendingPathComponent(String(line.dropFirst(6)))
            .appendingPathComponent("MEGALODON.app")
    }
}

// Keep the Main thread free while Git, Python, Swift and Homebrew work.
// Only fixed status words and a bounded review plan cross this pipe.
func readUpdates(_ process: Process, receive: @escaping (String, FileHandle) -> Void,
                 finish: @escaping (Bool) -> Void) throws {
    let input = Pipe(), output = Pipe()
    process.standardInput = input
    process.standardOutput = output
    try process.run()
    DispatchQueue.global(qos: .utility).async {
        let stream = output.fileHandleForReading
        var buffer = Data()
        var count = 0
        do {
            while let data = try stream.read(upToCount: 1), let byte = data.first {
                if byte == 10 {
                    count += 1
                    guard count <= 16, let line = String(data: buffer, encoding: .ascii) else { throw LaunchError.invalid }
                    DispatchQueue.main.async { receive(line, input.fileHandleForWriting) }
                    buffer.removeAll()
                } else {
                    guard buffer.count < 256, (32...126).contains(byte) else { throw LaunchError.invalid }
                    buffer.append(byte)
                }
            }
        } catch {
            try? input.fileHandleForWriting.close()
            count = -1
        }
        try? stream.close()
        process.waitUntilExit()
        let ok = count > 0 && buffer.isEmpty && process.terminationStatus == 0
        DispatchQueue.main.async { finish(ok) }
    }
}

final class Launcher: NSObject, NSApplicationDelegate {
    private var window: NSWindow!
    private var session: Session?
    private var currentCheck: VersionCheck?
    private var awaitingConsent = false
    private var resultCells: [String: [NSTextField]] = [:]
    private var quitting = false
    private var updating = false
    private var reviewURL: URL?
    private lazy var updater = button("Update MEGALODON…", #selector(startUpdate))
    private let progress = NSProgressIndicator()
    private let status = NSTextField(labelWithString: "Ready for a private sample")
    private let tools = NSTextField(wrappingLabelWithString: "The standard check looks for versions and files. Private setup is optional.")
    private lazy var start = button("Open synthetic evaluation", #selector(begin))
    private lazy var open = button("Open dashboard", #selector(showDashboard))
    private lazy var reveal = button("Show password", #selector(showPassword))
    private lazy var stop = button("Stop sample", #selector(end))
    private let automatic = NSButton(checkboxWithTitle: "Check tools when opening a sample this session", target: nil, action: nil)
    private lazy var check = button("Check supporting apps", #selector(checkTools))
    private lazy var prepare = button("Prepare ClamAV & AIDE", #selector(preparePrivate))
    private lazy var verify = button("Verify offline", #selector(verifyPrivate))
    private lazy var cancel = button("Cancel check", #selector(cancelCheck))
    private lazy var setup = button("Open app setup", #selector(showSetup))

    private func button(_ text: String, _ action: Selector) -> NSButton {
        NSButton(title: text, target: self, action: action)
    }
    private func update() {
        start.isEnabled = session == nil && !quitting && !updating
        updater.isEnabled = start.isEnabled && !awaitingConsent && currentCheck == nil
        updater.toolTip = session != nil ? "Stop the sample before updating." : "Review the app and installed Mac tools."
        window.standardWindowButton(.closeButton)?.isEnabled = !updating
        if updating { progress.startAnimation(nil) } else { progress.stopAnimation(nil) }
        stop.isEnabled = session != nil && session?.stopping == false
        open.isEnabled = session?.ready != nil
        reveal.isEnabled = open.isEnabled
        setup.isEnabled = open.isEnabled
        check.isEnabled = currentCheck == nil && !awaitingConsent && !quitting && !updating
        prepare.isEnabled = check.isEnabled
        verify.isEnabled = check.isEnabled
        cancel.isEnabled = currentCheck?.stopping == false && !quitting
        if quitting && session == nil && currentCheck == nil { NSApp.reply(toApplicationShouldTerminate: true) }
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        let menu = NSMenu()
        let app = NSMenu()
        app.addItem(withTitle: "Quit MEGALODON", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let item = NSMenuItem()
        menu.addItem(item)
        item.submenu = app
        NSApp.mainMenu = menu
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 668, height: 625),
                          styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "MEGALODON  ·  Mac evaluation"
        window.isReleasedWhenClosed = false
        let heading = NSTextField(labelWithString: "MEGALODON")
        heading.font = .systemFont(ofSize: 24, weight: .bold)
        let artwork = Bundle.main.url(forResource: "MEGALODON", withExtension: "icns").flatMap { NSImage(contentsOf: $0) }
        let icon = NSImageView(image: artwork ?? NSApp.applicationIconImage)
        icon.imageScaling = .scaleProportionallyUpOrDown
        icon.widthAnchor.constraint(equalToConstant: 48).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 48).isActive = true
        status.font = .systemFont(ofSize: 14, weight: .semibold)
        let hint = NSTextField(wrappingLabelWithString:
            "Open 13 sample events in your browser. Choose Show password to sign in. Minimize this window to keep the sample running.")
        let group = NSTextField(labelWithString: "Supporting apps")
        group.font = .systemFont(ofSize: 17, weight: .semibold)
        automatic.toolTip = "Only check versions and file presence. Never download or create a baseline automatically."
        prepare.toolTip = "Review the download and private AIDE baseline before starting."
        verify.toolTip = "Check existing private signatures and the AIDE baseline without a network connection or a new baseline."
        let detail = NSTextField(wrappingLabelWithString:
            "Time and memory cover version commands only. A dash means no measurement. Lynis scripts are skipped. Verify offline uses existing private files without downloading or creating a baseline.")
        detail.font = .systemFont(ofSize: 12)
        detail.textColor = .secondaryLabelColor
        tools.font = .systemFont(ofSize: 12)
        let divider = NSBox()
        divider.boxType = .separator
        progress.style = .spinning
        progress.controlSize = .small
        progress.isDisplayedWhenStopped = false
        let stack = NSStackView(views: [NSStackView(views: [icon, heading, updater, progress]), status, hint,
            NSStackView(views: [start, open, reveal, stop]), divider, NSStackView(views: [group, automatic]),
            NSStackView(views: [check, cancel, setup]), NSStackView(views: [prepare, verify]),
            tools, makeTable(), detail])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        window.contentView!.addSubview(stack)
        for view in stack.views where view is NSTextField || view is NSBox {
            view.widthAnchor.constraint(equalToConstant: 612).isActive = true
        }
        stack.leadingAnchor.constraint(equalTo: window.contentView!.leadingAnchor, constant: 28).isActive = true
        stack.topAnchor.constraint(equalTo: window.contentView!.topAnchor, constant: 22).isActive = true
        window.setContentSize(NSSize(width: 668, height: ceil(stack.fittingSize.height) + 46))
        display()
        update()
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func startUpdate() {
        guard session == nil, currentCheck == nil, !updating, !quitting, !awaitingConsent else { return }
        updating = true
        update()
        let alert = NSAlert()
        alert.messageText = "Check for Mac updates?"
        alert.informativeText = """
        MEGALODON checks GitHub for a tested revision. Check all also refreshes Homebrew and checks installed Mac tools. Homebrew can update itself during the check.

        You’ll review the list before any app upgrades.
        """
        alert.addButton(withTitle: "Check all")
        alert.addButton(withTitle: "App only")
        alert.addButton(withTitle: "Cancel").keyEquivalent = "\u{1b}"
        let choice = alert.runModal()
        guard choice == .alertFirstButtonReturn || choice == .alertSecondButtonReturn else {
            updating = false
            update()
            return
        }
        let includeTools = choice == .alertFirstButtonReturn
        var plan: UpdatePlan?
        var newApp: URL?
        var last = ""
        var approved = false
        status.stringValue = "Checking your private installation…"
        do {
            let process = try child(check: false, updateTools: includeTools)
            try readUpdates(process, receive: { [weak self] line, writer in
                guard let self else { return }
                last = line
                switch line {
                case "local": self.status.stringValue = "Checking your Mac installation…"
                case "github": self.status.stringValue = "1 of 4   ·   Checking GitHub tests and package build…"
                case "inventory": self.status.stringValue = "1 of 4   ·   Checking installed Mac tools with Homebrew…"
                case "recheck": self.status.stringValue = "2 of 4   ·   Confirming the approved revision…"
                case "download": self.status.stringValue = "2 of 4   ·   Downloading a separate copy…"
                case "build": self.status.stringValue = "3 of 4   ·   Preparing the private environment…"
                case "sign": self.status.stringValue = "3 of 4   ·   Building, signing and testing the Mac app…"
                case "packages":
                    self.status.stringValue = "4 of 4   ·   Upgrading and verifying the selected Mac tools…"
                    self.display()
                    self.tools.stringValue = "Check supporting apps again after maintenance."
                case "done", "current", "cancelled": break
                default:
                    if let offer = UpdatePlan(line), plan == nil, includeTools || offer.formulae.isEmpty {
                        plan = offer
                        self.status.stringValue = "Review the update before continuing"
                        if self.review(offer), process.isRunning {
                            do {
                                try writer.write(contentsOf: Data(("approve " + line + "\n").utf8))
                                approved = true
                            } catch { self.status.stringValue = "Approval expired. Check again." }
                        }
                        try? writer.close()
                    } else if approved, let app = plan?.builtApp(line) {
                        newApp = app
                    } else {
                        try? writer.close()
                    }
                }
            }, finish: { [weak self] ok in
                guard let self else { return }
                self.updating = false
                self.update()
                if ok && last == "current" {
                    self.status.stringValue = includeTools ? "App and eligible Mac tools are current" : "App matches tested main"
                } else if ok && last == "cancelled" {
                    self.status.stringValue = "Update cancelled or expired. No upgrades started."
                } else if let app = newApp {
                    self.showReplacement(app, complete: ok && last == "done")
                } else if ok && approved && last == "done" && plan?.current == plan?.offered {
                    self.status.stringValue = "Mac tools updated. MEGALODON was already current."
                } else {
                    switch last {
                    case "local": self.status.stringValue = "Open the app from its original Git checkout with Apple tools installed."
                    case "inventory": self.status.stringValue = "Homebrew unavailable. Check its setup or choose App only."
                    case "github", "recheck": self.status.stringValue = "Couldn’t verify the revision and tests. Try again later."
                    case "packages": self.status.stringValue = "Tools unverified. Some packages may have changed. Check again."
                    default: self.status.stringValue = "Update stopped. Keep this app and check Apple tools and disk space."
                    }
                }
            })
        } catch {
            updating = false
            status.stringValue = "Keep the app in its original checkout and try again."
            update()
        }
    }

    private func review(_ plan: UpdatePlan) -> Bool {
        let alert = NSAlert()
        alert.messageText = "Review your Mac update"
        let app = plan.current == plan.offered ? "MEGALODON already matches this revision."
            : "A new app will be built alongside your current copy. Build requirements may download from PyPI."
        let packages = plan.formulae.isEmpty ? "No supporting apps selected."
            : "Homebrew will upgrade " + plan.formulae.joined(separator: ", ") + ". Dependencies can also change."
        let versions = "Current  \(plan.current.prefix(12))   →   Offered  \(plan.offered.prefix(12))"
        alert.informativeText = [versions, app, packages, "Your current checkout and private baseline stay in place."].joined(separator: "\n\n")
        reviewURL = URL(string: "https://github.com/bartytime4life/MEGALODON/commit/" + plan.offered)
        defer { reviewURL = nil }
        alert.accessoryView = NSButton(title: "Review commit " + String(plan.offered.prefix(12)) + " ↗",
                                      target: self, action: #selector(showCommit))
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Install update")
        return alert.runModal() == .alertSecondButtonReturn
    }

    @objc private func showCommit() {
        if let url = reviewURL {
            NSWorkspace.shared.open(url)
        }
    }

    private func showReplacement(_ app: URL, complete: Bool) {
        status.stringValue = complete ? "New app ready. This window still runs the previous copy."
            : "New app ready. Supporting tools need review."
        let alert = NSAlert()
        alert.messageText = status.stringValue
        alert.informativeText = (complete ? "" : "Some packages may have changed. Check Homebrew again.\n\n")
            + "Keep the app in its new folder. After you verify it, replace the old Dock shortcut."
        alert.addButton(withTitle: "Open new app")
        alert.addButton(withTitle: "Show in Finder")
        guard alert.runModal() == .alertFirstButtonReturn else {
            NSWorkspace.shared.activateFileViewerSelecting([app])
            return
        }
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(at: app, configuration: configuration) { opened, error in
            DispatchQueue.main.async {
                if opened?.bundleURL?.standardizedFileURL == app.standardizedFileURL && error == nil {
                    NSApp.terminate(nil)
                } else {
                    NSWorkspace.shared.activateFileViewerSelecting([app])
                }
            }
        }
    }

    @objc private func begin() {
        guard session == nil, !quitting, !updating else { return }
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
    private func makeTable() -> NSGridView {
        let widths: [CGFloat] = [95, 184, 84, 84, 108]
        var rows = [[NSView]]()
        for key in [""] + toolOrder {
            let header = key.isEmpty
            let titles = header ? ["Application", "Last result", "Elapsed", "CPU time", "Peak RAM"]
                                : [toolNames[key]!, "Unchecked", "—", "—", "—"]
            let cells = titles.enumerated().map { i, title -> NSTextField in
                let cell = NSTextField(labelWithString: title)
                cell.widthAnchor.constraint(equalToConstant: widths[i]).isActive = true
                cell.font = header ? .systemFont(ofSize: 12, weight: .semibold)
                    : i < 2 ? .systemFont(ofSize: 13) : .monospacedDigitSystemFont(ofSize: 12, weight: .regular)
                cell.alignment = i < 2 ? .left : .right
                if header || i == 1 { cell.textColor = .secondaryLabelColor }
                return cell
            }
            if !header { resultCells[key] = cells }
            rows.append(cells)
        }
        let table = NSGridView(views: rows)
        table.columnSpacing = 12
        table.rowSpacing = 7
        return table
    }

    private func display(_ report: CheckReport? = nil, placeholder: String = "Unchecked") {
        for (key, cells) in resultCells {
            let reading = report?.tools[key]
            let color: NSColor
            switch reading?.status {
            case .responded, .privateVerified: color = .systemGreen
            case .setup, .missing, .privatePresent: color = .systemOrange
            case .verificationFailed, .baselineChanged: color = .systemRed
            default: color = .tertiaryLabelColor
            }
            let label = reading?.label(for: key) ?? placeholder
            let text = NSMutableAttributedString(string: "●  ", attributes: [.foregroundColor: color])
            text.append(NSAttributedString(string: label, attributes: [.foregroundColor: NSColor.labelColor]))
            cells[1].attributedStringValue = text
            cells[1].setAccessibilityLabel(label)
            let values = reading?.metrics ?? ["—", "—", "—"]
            for (cell, value) in zip(cells.dropFirst(2), values) { cell.stringValue = value }
        }
    }

    @objc private func showSetup() {
        guard let session, session.process.isRunning, let ready = session.ready,
              let setup = URL(string: "#macos-software-title", relativeTo: ready.url) else { return }
        NSWorkspace.shared.open(setup.absoluteURL)
    }

    @objc private func checkTools() { runCheck(.versions) }

    @objc private func verifyPrivate() { runCheck(.verify) }

    @objc private func preparePrivate() {
        guard currentCheck == nil, !awaitingConsent, !quitting, !updating else { return }
        awaitingConsent = true
        update()
        let alert = NSAlert()
        alert.messageText = "Prepare ClamAV & AIDE?"
        alert.informativeText = """
        MEGALODON will contact the official ClamAV mirror to download about 110 MB of signatures.

        AIDE will record the current state of selected MEGALODON source files in a private baseline. It creates a baseline only if none exists and never replaces one.

        MEGALODON will then run both private checks.
        """
        let dismiss = alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Prepare").keyEquivalent = ""
        dismiss.keyEquivalent = "\r"
        alert.window.defaultButtonCell = dismiss.cell as? NSButtonCell
        alert.beginSheetModal(for: window) { [weak self] response in
            guard let self else { return }
            self.awaitingConsent = false
            self.update()
            if response == .alertSecondButtonReturn { self.runCheck(.prepare) }
        }
    }

    private func runCheck(_ mode: CheckMode) {
        guard currentCheck == nil, !awaitingConsent, !quitting, !updating else { return }
        display(placeholder: "Checking…")
        switch mode {
        case .versions: tools.stringValue = "Checking installed tools in the background…"
        case .prepare: tools.stringValue = "Preparing private files and running checks. This can take several minutes…"
        case .verify: tools.stringValue = "Verifying private signatures and the AIDE baseline offline…"
        }
        do {
            let work = try VersionCheck(mode: mode)
            currentCheck = work
            try work.start { [weak self] result in
                guard let self else { return }
                self.currentCheck = nil
                switch result {
                case .done(let report):
                    self.display(report)
                    let time = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
                    self.tools.stringValue = time + "  ·  " + report.summary
                case .cancelled:
                    self.display()
                    self.tools.stringValue = mode == .prepare
                        ? "Setup cancelled. Completed files may remain. Choose Verify offline to check them."
                        : "Check cancelled. No results kept."
                case .unavailable:
                    self.display()
                    self.tools.stringValue = "Check unavailable. Use Setup → Apps to review locations."
                }
                self.update()
            }
        } catch {
            currentCheck = nil
            display()
            tools.stringValue = "Check unavailable. Keep the app in its original private folder."
        }
        update()
    }

    @objc private func cancelCheck() {
        guard let currentCheck else { return }
        currentCheck.cancel()
        tools.stringValue = "Stopping the check…"
        update()
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if updating { return .terminateCancel }
        if session == nil && currentCheck == nil { return .terminateNow }
        quitting = true
        cancelCheck()
        if session != nil { end() }
        return .terminateLater
    }
}

if CommandLine.arguments == [CommandLine.arguments[0], "--self-test"] {
    let one = String(repeating: "a", count: 40)
    let two = String(repeating: "b", count: 40)
    guard let approved = UpdatePlan("review \(one) \(two) clamav git"),
          approved.builtApp("built update-bbbbbbbbbbbb-12345678") != nil,
          approved.builtApp("built update-aaaaaaaaaaaa-12345678") == nil,
          approved.builtApp("built update-bbbbbbbbbbbb-../../x1") == nil,
          UpdatePlan("review \(one) \(two) unknown") == nil,
          UpdatePlan("review \(one) \(two) git git") == nil,
          UpdatePlan("review \(one) \(one)") == nil,
          UpdatePlan("review main \(two)") == nil else { exit(2) }
    let fixture = "MEGALODON local dashboard sign-in password: TEST_ONLY_00\nMEGALODON dashboard listening on http://127.0.0.1:8798/\n"
    guard Ready(Data(fixture.utf8))?.url.port == 8798,
          Ready(Data((fixture + fixture).utf8)) == nil,
          Ready(Data(fixture.replacingOccurrences(of: "127.0.0.1", with: "localhost").utf8)) == nil,
          Ready(Data(fixture.replacingOccurrences(of: "TEST_ONLY_00", with: "bad").utf8)) == nil,
          Ready(Data(fixture.replacingOccurrences(of: "8798", with: "9999").utf8)) == nil,
          CheckReport.parse(Data("{}".utf8)) == nil else { exit(2) }
    let rows = Dictionary(uniqueKeysWithValues: toolOrder.map { key in
        (key, ["status": key == "lynis" ? "unverified" : "responded"] as [String: Any])
    })
    func testReport(_ values: [String: [String: Any]]) -> CheckReport? {
        guard let data = try? JSONSerialization.data(withJSONObject: ["schema": 1, "tools": values]) else { return nil }
        return CheckReport.parse(data)
    }
    var valid = rows
    valid["aide"] = ["status": "setup_needed", "elapsed_ms": 4, "cpu_ms": 3, "peak_bytes": 1048576]
    guard let report = testReport(valid), report.tools["aide"]?.metrics == ["4 ms", "3 ms", "1.0 MiB"],
          report.tools["lynis"]?.metrics == ["—", "—", "—"] else { exit(2) }
    for state in ["private_present", "private_verified", "verification_failed", "baseline_changed"] {
        for key in toolOrder {
            var changed = rows
            changed[key] = ["status": state]
            let allowed = key == "aide" || (key == "clamav" && state != "baseline_changed")
            guard (testReport(changed) != nil) == allowed else { exit(2) }
        }
    }
    var checked = rows
    checked["aide"] = ["status": "private_verified"]
    checked["clamav"] = ["status": "private_verified"]
    guard let verified = testReport(checked),
          verified.tools["aide"]?.label(for: "aide") == "Baseline matches",
          verified.tools["clamav"]?.label(for: "clamav") == "Signatures verified" else { exit(2) }
    checked["aide"] = ["status": "private_present"]
    guard testReport(checked)?.summary.contains("Verify offline") == true else { exit(2) }
    checked["aide"] = ["status": "baseline_changed"]
    checked["clamav"] = ["status": "verification_failed"]
    guard testReport(checked)?.summary.contains("Keep the original") == true else { exit(2) }
    for invalid: [String: Any] in [["status": "responded", "cpu_ms": -1], ["status": "unknown"],
                                   ["status": "missing", "peak_bytes": 123]] {
        var changed = rows
        changed["aide"] = invalid
        guard testReport(changed) == nil else { exit(2) }
    }
    valid["yara"] = nil
    guard testReport(valid) == nil else { exit(2) }
    exit(0)
}
guard getuid() != 0 && geteuid() == getuid() else { exit(2) }
let application = NSApplication.shared
let delegate = Launcher()
application.setActivationPolicy(.regular)
application.delegate = delegate
application.run()
