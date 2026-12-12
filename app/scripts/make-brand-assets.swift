// Derives the app's images from the source art in Resources/Brand (WebP, converted once from the generated PNGs with
// `cwebp -q 90 -alpha_q 100 -m 6`; macOS reads WebP natively). Run from app/:
//   swift scripts/make-brand-assets.swift
// Writes Resources/AppIcon.icns and Sources/Franger/Resources/*.png (trimmed and sized for the app).
import AppKit

let brand = "Resources/Brand/"
let out = "Sources/Franger/Resources/"
try! FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)

func load(_ name: String) -> CGImage {
    let src = CGImageSourceCreateWithURL(URL(fileURLWithPath: brand + name) as CFURL, nil)!
    return CGImageSourceCreateImageAtIndex(src, 0, nil)!
}

/// RGBA8 pixels of an image.
func pixels(_ img: CGImage) -> (data: [UInt8], w: Int, h: Int) {
    let w = img.width, h = img.height
    var data = [UInt8](repeating: 0, count: w * h * 4)
    let ctx = CGContext(data: &data, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                        space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.draw(img, in: CGRect(x: 0, y: 0, width: w, height: h))
    return (data, w, h)
}

/// Bounding box (top-left origin) of pixels passing `keep`.
func bounds(_ img: CGImage, _ keep: (UInt8, UInt8, UInt8, UInt8) -> Bool) -> CGRect {
    let (d, w, h) = pixels(img)
    var minX = w, minY = h, maxX = 0, maxY = 0
    for y in 0..<h { for x in 0..<w {
        let i = (y * w + x) * 4
        if keep(d[i], d[i + 1], d[i + 2], d[i + 3]) {
            minX = min(minX, x); maxX = max(maxX, x); minY = min(minY, y); maxY = max(maxY, y)
        }
    } }
    return CGRect(x: minX, y: minY, width: maxX - minX + 1, height: maxY - minY + 1)
}

func render(_ size: CGSize, _ draw: (CGContext) -> Void) -> CGImage {
    let ctx = CGContext(data: nil, width: Int(size.width), height: Int(size.height), bitsPerComponent: 8, bytesPerRow: 0,
                        space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.interpolationQuality = .high
    draw(ctx)
    return ctx.makeImage()!
}

/// PNG, or HEIC (lossy, with alpha) when the path ends in .heic: about a tenth of the size for the painterly illustrations.
func save(_ img: CGImage, _ path: String) {
    let heic = path.hasSuffix(".heic")
    let dest = CGImageDestinationCreateWithURL(URL(fileURLWithPath: path) as CFURL, (heic ? "public.heic" : "public.png") as CFString, 1, nil)!
    CGImageDestinationAddImage(dest, img, heic ? [kCGImageDestinationLossyCompressionQuality: 0.85] as CFDictionary : nil)
    CGImageDestinationFinalize(dest)
    print("wrote \(path) (\(img.width)x\(img.height))")
}

/// For art delivered on a solid dark background: turn the background colour into transparency ("colour to alpha").
/// Pixels close to the background become transparent, glows fade smoothly, and the subject stays opaque.
func removingBackground(_ img: CGImage, near: Double = 14, far: Double = 75) -> CGImage {
    var (d, w, h) = pixels(img)
    // Background: the average of the four corners.
    var bg = [0.0, 0.0, 0.0]
    for (x, y) in [(2, 2), (w - 3, 2), (2, h - 3), (w - 3, h - 3)] {
        let i = (y * w + x) * 4
        for c in 0..<3 { bg[c] += Double(d[i + c]) / 4 }
    }
    for i in stride(from: 0, to: d.count, by: 4) {
        let dist = sqrt((0..<3).reduce(0.0) { $0 + pow(Double(d[i + $1]) - bg[$1], 2) })
        let a = min(1, max(0, (dist - near) / (far - near)))
        for c in 0..<3 {
            // Remove the background's contribution, then premultiply by the new alpha.
            let v = a > 0 ? (Double(d[i + c]) - bg[c] * (1 - a)) / a : 0
            d[i + c] = UInt8(max(0, min(255, v * a)))
        }
        d[i + 3] = UInt8(a * 255)
    }
    let ctx = CGContext(data: &d, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                        space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    return ctx.makeImage()!
}

/// Crop to the visible part (alpha above a threshold), pad a little, and scale to fit `maxSide`.
func trimmed(_ name: String, maxSide: CGFloat, alpha: UInt8 = 40, pad: CGFloat = 0.02) -> CGImage {
    var img = load(name)
    let opaque = [.none, .noneSkipFirst, .noneSkipLast].contains(img.alphaInfo)
    if opaque { img = removingBackground(img) }
    var r = bounds(img) { _, _, _, a in a > alpha }
    r = r.insetBy(dx: -r.width * pad, dy: -r.height * pad).intersection(CGRect(x: 0, y: 0, width: img.width, height: img.height))
    let crop = img.cropping(to: r.integral)!
    let scale = min(1, maxSide / max(r.width, r.height))
    let size = CGSize(width: (r.width * scale).rounded(), height: (r.height * scale).rounded())
    return render(size) { $0.draw(crop, in: CGRect(origin: .zero, size: size)) }
}

// Mark and lockup: white on transparent, for the sidebar and menu bar.
save(trimmed("franger-mark-white.webp", maxSide: 256), out + "FrangerMark.png")
save(trimmed("franger-lockup-white.webp", maxSide: 480), out + "FrangerLockup.png")
// Illustrations for the overview.
save(trimmed("franger-hero-scanning.webp", maxSide: 600, alpha: 8, pad: 0), out + "HeroScanning.heic")
save(trimmed("franger-hero-protected.webp", maxSide: 600, alpha: 8, pad: 0), out + "HeroProtected.heic")

// One illustration per screen, if present: Resources/Brand/screen-<key>.webp (keys: projects, secrets, monitor, audit,
// history, components, authentication, settings).
for file in (try? FileManager.default.contentsOfDirectory(atPath: brand))?.sorted() ?? [] where file.hasPrefix("screen-") && file.hasSuffix(".webp") {
    let key = String(file.dropFirst("screen-".count).dropLast(".webp".count))
    save(trimmed(file, maxSide: 360, alpha: 8, pad: 0), out + "Screen-\(key).heic") // shown 150 pt tall: 2x is enough
}

// App icon: the artwork is a squircle on a dark background with no transparency. Find the squircle (anything
// clearly brighter than the background), mask it with a rounded rectangle, and place it on Apple's grid
// (an 824 px shape centred in a 1024 px canvas, with a soft shadow).
let art = load("franger-app-icon.webp")
var sq = bounds(art) { r, g, b, _ in max(r, max(g, b)) > 90 }
let side = max(sq.width, sq.height)
sq = CGRect(x: sq.midX - side / 2, y: sq.midY - side / 2, width: side, height: side).insetBy(dx: side * 0.03, dy: side * 0.03)
let square = art.cropping(to: sq.integral)!
let icon = render(CGSize(width: 1024, height: 1024)) { ctx in
    let shape = CGRect(x: 100, y: 100, width: 824, height: 824)
    let path = CGPath(roundedRect: shape, cornerWidth: 200, cornerHeight: 200, transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: CGColor(gray: 0, alpha: 0.35))
    ctx.addPath(path); ctx.setFillColor(CGColor(gray: 0, alpha: 1)); ctx.fillPath()
    ctx.restoreGState()
    ctx.addPath(path); ctx.clip()
    ctx.draw(square, in: shape)
}
// The app shows the icon at most 72 pt (144 px at 2x); the full size only goes into the .icns.
save(render(CGSize(width: 256, height: 256)) { $0.draw(icon, in: CGRect(x: 0, y: 0, width: 256, height: 256)) }, out + "AppIconArtwork.png")

let iconset = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("FrangerAppIcon.iconset")
try? FileManager.default.removeItem(at: iconset)
try! FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let px = base * scale
        let img = render(CGSize(width: px, height: px)) { $0.draw(icon, in: CGRect(x: 0, y: 0, width: px, height: px)) }
        save(img, iconset.appendingPathComponent(scale == 1 ? "icon_\(base)x\(base).png" : "icon_\(base)x\(base)@2x.png").path)
    }
}
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", iconset.path, "-o", "Resources/AppIcon.icns"]
try! p.run()
p.waitUntilExit()
print(p.terminationStatus == 0 ? "wrote Resources/AppIcon.icns" : "iconutil failed")
