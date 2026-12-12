import AppKit
import Foundation

// The Finder entry and the Terminal confirmation use the same signed binary.
let bundle = Bundle.main
let fm = FileManager.default
let folder = fm.homeDirectoryForCurrentUser.appendingPathComponent("MEGALODON-Mac")
let resources = bundle.bundleURL.appendingPathComponent("Contents/Resources")
let session = resources.appendingPathComponent("Start.command")
let interpreter = folder.appendingPathComponent(".venv/bin/python")

func installed() -> Bool {
    for dir in [folder, folder.appendingPathComponent(".venv"), folder.appendingPathComponent(".venv/bin")] {
        var info = stat()
        guard lstat(dir.path, &info) == 0, info.st_uid == getuid(),
              info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o022 == 0 else { return false }
    }
    return fm.isExecutableFile(atPath: interpreter.path)
        && fm.fileExists(atPath: folder.appendingPathComponent(".venv/pyvenv.cfg").path)
}

func dialog(_ title: String, _ text: String, _ buttons: [String]) -> NSApplication.ModalResponse {
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = text
    for caption in buttons { alert.addButton(withTitle: caption) }
    if buttons.count > 1 { alert.buttons.last?.keyEquivalent = "\u{1b}" }
    app.activate(ignoringOtherApps: true)
    return alert.runModal()
}

guard getuid() != 0, geteuid() == getuid() else { exit(2) }
switch Array(CommandLine.arguments.dropFirst()) {
case ["--self-test"]:
    guard fm.isExecutableFile(atPath: session.path),
          fm.fileExists(atPath: resources.appendingPathComponent("macos_evaluation_open.py").path),
          fm.fileExists(atPath: resources.appendingPathComponent("MEGALODON.icns").path)
    else { exit(2) }
    print("MEGALODON launcher resources OK")
case ["--check-installation"]:
    guard installed() else { exit(2) }
    print("MEGALODON-Mac environment located")
case ["--session"]:
    guard installed(), isatty(STDIN_FILENO) == 1, isatty(STDOUT_FILENO) == 1,
          NSHomeDirectory() == folder.deletingLastPathComponent().path else { exit(2) }
    unsetenv("BROWSER")
    unsetenv("PYTHONHOME")
    unsetenv("PYTHONPATH")
    setenv("HOME", NSHomeDirectory(), 1)
    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1)
    let script = resources.appendingPathComponent("macos_evaluation_open.py")
    var args = [interpreter.path, "-I", "-B", script.path, "--finder"].map { strdup($0) }
    args.append(nil)
    execv(interpreter.path, &args)
    print("Could not open the Mac environment. Check the installation in MEGALODON-Mac.")
    exit(2)
case ["--confirm"]:
    guard installed(), isatty(STDIN_FILENO) == 1, isatty(STDOUT_FILENO) == 1 else { exit(2) }
    let choice = dialog("Open MEGALODON",
        "Start a fresh, read-only sample. Your browser will open when it’s ready. Use the name megalodon and the temporary password in Terminal. Keep that window open.\n\nChoose Open Running only if your own MEGALODON window already shows 127.0.0.1:8797.",
        ["Start Sample", "Open Running", "Cancel"])
    if choice == .alertFirstButtonReturn { exit(0) }
    if choice == .alertSecondButtonReturn {
        guard NSWorkspace.shared.open(URL(string: "http://127.0.0.1:8797/")!) else { exit(2) }
        exit(11)
    }
    exit(10)
case []:
    guard installed() else {
        _ = dialog("MEGALODON needs its Mac installation",
            "This launcher uses the private MEGALODON-Mac folder in your home folder. Complete the guided core setup there first. Your files have not been changed.", ["Close"])
        exit(2)
    }
    let open = Process()
    open.executableURL = URL(fileURLWithPath: "/usr/bin/open")
    open.arguments = ["-a", "/System/Applications/Utilities/Terminal.app", session.path]
    do {
        try open.run()
        open.waitUntilExit()
        if open.terminationStatus == 0 { exit(0) }
    } catch {}
    _ = dialog("Terminal could not open", "Check that the launcher is intact and Terminal is available. Leave macOS security settings enabled.", ["Close"])
    exit(2)
default:
    exit(2)
}
