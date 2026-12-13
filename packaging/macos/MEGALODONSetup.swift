import AppKit
import CryptoKit
import Foundation

// The native app is a setup/guide shell only. It never executes a wheel,
// downloads dependencies, starts the defensive runtime, or changes settings.
struct KitManifest: Decodable {
    let schema: String
    let sourceCommit: String
    let sourceTree: String
    let wheel: String
    let wheelSha256: String
    let wheelBytes: Int
    let releaseAuthorized: Bool
}

enum KitError: Error {
    case invalid
}

func matches(_ text: String, _ regex: String) -> Bool {
    guard let range = text.range(of: regex, options: .regularExpression) else { return false }
    return range == text.startIndex..<text.endIndex
}

func readFile(_ file: URL, maximum: Int) throws -> Data {
    let attributes = try file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
    guard attributes.isRegularFile == true, attributes.isSymbolicLink == false,
          let size = attributes.fileSize, size > 0, size <= maximum else { throw KitError.invalid }
    let bytes = try Data(contentsOf: file)
    guard bytes.count == size else { throw KitError.invalid }
    return bytes
}

struct Kit {
    let directory: URL
    let manifest: KitManifest

    var instructions: URL { directory.appendingPathComponent("START-HERE.txt") }
    var wheel: URL { directory.appendingPathComponent(manifest.wheel) }
    var receipt: URL { directory.appendingPathComponent("candidate.json") }

    static func load() throws -> Kit {
        guard let resources = Bundle.main.resourceURL else { throw KitError.invalid }
        let directory = resources.appendingPathComponent("CoreKit", isDirectory: true)
        let directoryValues = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard directoryValues.isDirectory == true, directoryValues.isSymbolicLink == false else { throw KitError.invalid }
        let raw = try readFile(directory.appendingPathComponent("candidate.json"), maximum: 2048)
        let keys = Set(["schema", "source_commit", "source_tree", "wheel", "wheel_sha256", "wheel_bytes", "release_authorized"])
        guard let object = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
              Set(object.keys) == keys else { throw KitError.invalid }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let manifest = try decoder.decode(KitManifest.self, from: raw)
        guard manifest.schema == "MEGALODON_CORE_EVALUATION_KIT_V1",
              !manifest.releaseAuthorized,
              matches(manifest.sourceCommit, "[0-9a-f]{40}"),
              matches(manifest.sourceTree, "[0-9a-f]{40}"),
              matches(manifest.wheel, "megalodon_defense-[0-9]+(?:\\.[0-9]+){1,3}-py3-none-any\\.whl"),
              matches(manifest.wheelSha256, "[0-9a-f]{64}"),
              0 < manifest.wheelBytes, manifest.wheelBytes <= 64 * 1024 * 1024 else { throw KitError.invalid }
        let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        guard Set(names) == Set([manifest.wheel, "START-HERE.txt", "candidate.json"]) else { throw KitError.invalid }
        let kit = Kit(directory: directory, manifest: manifest)
        let wheel = try readFile(kit.wheel, maximum: 64 * 1024 * 1024)
        let digest = SHA256.hash(data: wheel).map { String(format: "%02x", $0) }.joined()
        let guide = try readFile(kit.instructions, maximum: 16384)
        guard wheel.count == manifest.wheelBytes, digest == manifest.wheelSha256,
              String(data: guide, encoding: .utf8)?.hasPrefix("MEGALODON CORE EVALUATION KIT") == true else {
            throw KitError.invalid
        }
        return kit
    }
}

// Fixed publisher links kept in sync with dashboard_macos by the catalog test.
private let optionalGuides: [(String, [(String, String)])] = [
    ("Optional source and build tools", [
        ("Git", "https://git-scm.com/download/mac"),
        ("Homebrew", "https://docs.brew.sh/Installation"),
        ("Apple developer tools", "https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/"),
    ]),
    ("Separate network tools", [
        ("Wireshark", "https://www.wireshark.org/download.html"),
        ("TShark", "https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html"),
        ("Zeek", "https://zeek.org/get-zeek/"),
        ("Suricata", "https://suricata.io/download/"),
        ("Nmap", "https://nmap.org/download"),
    ]),
    ("Separate file and system tools", [
        ("ClamAV", "https://formulae.brew.sh/formula/clamav"),
        ("YARA", "https://formulae.brew.sh/formula/yara"),
        ("osquery", "https://github.com/osquery/osquery/releases/latest"),
        ("Lynis", "https://cisofy.com/lynis/"),
        ("AIDE", "https://aide.github.io/"),
    ]),
    ("Independent Mac protections", [
        ("KnockKnock", "https://objective-see.org/products/knockknock.html"),
        ("BlockBlock", "https://objective-see.org/products/blockblock.html"),
        ("LuLu", "https://objective-see.org/products/lulu.html"),
    ]),
    ("Separate local AI runtime", [
        ("Ollama", "https://ollama.com/download/mac"),
    ]),
    ("Local AI research", [
        ("Qwen3.8", "https://ollama.com/library/qwen3.8"),
        ("MLX-LM", "https://github.com/ml-explore/mlx-lm"),
        ("Qwen4 3-bit", "https://huggingface.co/mlx-community/Qwen4-35B-A3B-3bit/tree/1eb06ea4deb54f888e9b32d5680a4516db8401f4"),
    ]),
    ("Optional Python libraries", [
        ("MaxMind DB reader", "https://pypi.org/project/maxminddb/"),
        ("PyYAML", "https://pypi.org/project/PyYAML/"),
    ]),
    ("Independent file tools", [
        ("LIEF", "https://lief.re/doc/stable/installation.html"),
        ("Detect It Easy", "https://github.com/horsicq/DIE-engine/releases"),
    ]),
]

final class SetupDelegate: NSObject, NSApplicationDelegate {
    private let kit: Kit
    private var window: NSWindow?
    private var status: NSTextField?

    init(kit: Kit) { self.kit = kit }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 640, height: 560),
                              styleMask: [.titled, .closable, .miniaturizable],
                              backing: .buffered, defer: false)
        window.title = "MEGALODON • Mac Core Setup"
        window.isReleasedWhenClosed = false
        let content = NSView()
        let icon = NSImageView(image: NSApp.applicationIconImage)
        icon.imageScaling = .scaleProportionallyUpOrDown
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.widthAnchor.constraint(equalToConstant: 74).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 74).isActive = true
        let heading = label("MEGALODON", size: 29, weight: .bold)
        let subtitle = label("Mac core evaluation • setup assistant", size: 15, weight: .medium)
        subtitle.textColor = .secondaryLabelColor
        let titles = NSStackView(views: [heading, subtitle])
        titles.orientation = .vertical
        titles.alignment = .leading
        titles.spacing = 4
        let brand = NSStackView(views: [icon, titles])
        brand.alignment = .centerY
        brand.spacing = 16

        let warning = label("UNSIGNED CANDIDATE • NOT A NATIVE RELEASE", size: 12, weight: .semibold)
        warning.textColor = .systemOrange
        let explanation = label("Prepare a private Python core evaluation. This setup assistant only shows the reviewed instructions and files. It never installs or runs software on your behalf.", size: 15)
        let source = label("Source revision: " + String(kit.manifest.sourceCommit.prefix(12)) + "…", size: 12)
        source.textColor = .secondaryLabelColor
        let guide = NSButton(title: "Read setup instructions", target: self, action: #selector(openInstructions))
        guide.bezelStyle = .rounded
        guide.keyEquivalent = "\r"
        let reveal = NSButton(title: "Show evaluation files", target: self, action: #selector(revealFiles))
        reveal.bezelStyle = .rounded
        let python = NSButton(title: "Python downloads", target: self, action: #selector(openPython))
        python.bezelStyle = .rounded
        let actions = NSStackView(views: [guide, reveal, python])
        actions.spacing = 12
        actions.alignment = .centerY
        let guides = NSPopUpButton(frame: .zero, pullsDown: true)
        guides.addItem(withTitle: "Optional software guides")
        for (heading, links) in optionalGuides {
            let group = NSMenuItem(title: heading, action: nil, keyEquivalent: "")
            let menu = NSMenu(title: heading)
            for (title, address) in links {
                let item = NSMenuItem(title: title, action: #selector(openGuide(_:)), keyEquivalent: "")
                item.target = self
                item.representedObject = address
                menu.addItem(item)
            }
            group.submenu = menu
            guides.menu?.addItem(group)
        }
        guides.setAccessibilityLabel("Optional software guides")
        let hint = label("Opens a software guide in your browser. Only Python is required for the core. For location checks, choose Setup → Apps in the dashboard.", size: 13)
        hint.textColor = .secondaryLabelColor
        let foot = label("Keep Gatekeeper and privacy protections enabled. A matching local checksum is not publisher verification. Native desktop qualification is still required.", size: 13)
        foot.textColor = .secondaryLabelColor
        let status = label("Kit contents matched their local receipt; signing and release authority are not established.", size: 12)
        status.textColor = .secondaryLabelColor
        self.status = status

        let stack = NSStackView(views: [brand, warning, explanation, source, actions, guides, hint, foot, status])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 14
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 30),
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 30),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -30),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -24),
            explanation.widthAnchor.constraint(equalTo: stack.widthAnchor),
            hint.widthAnchor.constraint(equalTo: stack.widthAnchor),
            foot.widthAnchor.constraint(equalTo: stack.widthAnchor),
            status.widthAnchor.constraint(equalTo: stack.widthAnchor)
        ])
        window.contentView = content
        window.center()
        window.makeKeyAndOrderFront(nil)
        self.window = window
        NSApp.activate(ignoringOtherApps: true)
    }

    private func label(_ text: String, size: CGFloat, weight: NSFont.Weight = .regular) -> NSTextField {
        let view = NSTextField(wrappingLabelWithString: text)
        view.font = NSFont.systemFont(ofSize: size, weight: weight)
        return view
    }

    @objc private func openInstructions() {
        status?.stringValue = NSWorkspace.shared.open(kit.instructions)
            ? "Setup instructions opened." : "Could not open instructions. Use Show evaluation files."
    }

    @objc private func revealFiles() {
        NSWorkspace.shared.activateFileViewerSelecting([kit.wheel, kit.receipt, kit.instructions])
    }

    @objc private func openGuide(_ sender: NSMenuItem) {
        guard let address = sender.representedObject as? String,
              optionalGuides.contains(where: { group in group.1.contains(where: { $0.1 == address }) }),
              let url = URL(string: address), url.scheme == "https" else { return }
        status?.stringValue = NSWorkspace.shared.open(url)
            ? "Opened the guide for \(sender.title). No software was installed."
            : "Could not open the guide. Check your default browser."
    }

    @objc private func openPython() {
        guard let url = URL(string: "https://www.python.org/downloads/macos/") else { return }
        status?.stringValue = NSWorkspace.shared.open(url)
            ? "Publisher page opened." : "Could not open publisher page."
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

let kit: Kit
do {
    kit = try Kit.load()
} catch {
    // No exception contents, paths, or file data in the terminal receipt.
    fputs("MEGALODON_SETUP:KIT_REFUSED\n", stderr)
    exit(2)
}
if CommandLine.arguments.count == 2 && CommandLine.arguments[1] == "--self-test" {
    print("MEGALODON_SETUP:KIT_BYTES_MATCH_LOCAL_RECEIPT")
    exit(0)
}
guard CommandLine.arguments.count == 1 else { exit(2) }
let application = NSApplication.shared
let delegate = SetupDelegate(kit: kit)
application.setActivationPolicy(.regular)
application.delegate = delegate
application.run()
