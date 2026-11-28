import AppKit
import Foundation

let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let reference = root.appendingPathComponent("docs/reference/baota-style")
let actual = root.appendingPathComponent("docs/screenshots/reference-pages")
let output = root.appendingPathComponent("docs/screenshots/design-comparison")
try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)

let names = ["databases", "panel-access", "terminal", "monitor", "schedules", "runtimes", "security", "files", "sites"]
let targetSize = NSSize(width: 1672, height: 941)
let pairSize = NSSize(width: targetSize.width * 2, height: targetSize.height)

func png(_ image: NSImage, to url: URL) throws {
    guard let tiff = image.tiffRepresentation,
          let rep = NSBitmapImageRep(data: tiff),
          let data = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "comparison", code: 1, userInfo: [NSLocalizedDescriptionKey: "Cannot encode \(url.lastPathComponent)"])
    }
    try data.write(to: url, options: .atomic)
}

var pairs: [NSImage] = []
for name in names {
    let leftURL = reference.appendingPathComponent("\(name).png")
    let rightURL = actual.appendingPathComponent("\(name).png")
    guard let left = NSImage(contentsOf: leftURL), let right = NSImage(contentsOf: rightURL) else {
        throw NSError(domain: "comparison", code: 2, userInfo: [NSLocalizedDescriptionKey: "Missing reference or current screenshot: \(name)"])
    }
    let pair = NSImage(size: pairSize)
    pair.lockFocus()
    NSColor.white.setFill()
    NSRect(origin: .zero, size: pairSize).fill()
    left.draw(in: NSRect(x: 0, y: 0, width: targetSize.width, height: targetSize.height), from: .zero, operation: .copy, fraction: 1)
    right.draw(in: NSRect(x: targetSize.width, y: 0, width: targetSize.width, height: targetSize.height), from: .zero, operation: .copy, fraction: 1)
    pair.unlockFocus()
    try png(pair, to: output.appendingPathComponent("\(name).png"))
    pairs.append(pair)
}

let scale: CGFloat = 0.25
let overviewSize = NSSize(width: pairSize.width * scale, height: pairSize.height * scale * CGFloat(pairs.count))
let overview = NSImage(size: overviewSize)
overview.lockFocus()
NSColor.white.setFill()
NSRect(origin: .zero, size: overviewSize).fill()
for (index, pair) in pairs.enumerated() {
    let y = overviewSize.height - pairSize.height * scale * CGFloat(index + 1)
    pair.draw(in: NSRect(x: 0, y: y, width: pairSize.width * scale, height: pairSize.height * scale), from: .zero, operation: .copy, fraction: 1)
}
overview.unlockFocus()
try png(overview, to: output.appendingPathComponent("all-pages.png"))
print("Generated \(pairs.count) current reference comparisons")
