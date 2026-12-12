// Usage: swift shortcut-icon.swift reviewed-icon.png MEGALODON.command
import AppKit
guard CommandLine.arguments.count == 3,
      let image = NSImage(contentsOfFile: CommandLine.arguments[1]),
      URL(fileURLWithPath: CommandLine.arguments[2]).lastPathComponent == "MEGALODON.command",
      NSWorkspace.shared.setIcon(image, forFile: CommandLine.arguments[2], options: [])
else { exit(1) }
