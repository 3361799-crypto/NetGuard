// 用法：GenerateIcon <输出.icns>
// 直接写出 ICNS 二进制容器，不依赖 iconutil。
import AppKit

/// ICNS 块类型与对应的像素尺寸。同一像素尺寸会以 1x / 2x 两种身份出现。
let chunks: [(type: String, pixels: Int)] = [
    ("icp4", 16), ("icp5", 32), ("ic07", 128), ("ic08", 256), ("ic09", 512),
    ("ic11", 32), ("ic12", 64), ("ic13", 256), ("ic14", 512), ("ic10", 1024),
]

func renderPNG(pixels: Int) -> Data {
    guard let bitmap = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8, samplesPerPixel: 4,
        hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
    ), let context = NSGraphicsContext(bitmapImageRep: bitmap) else { fatalError("无法创建 \(pixels)px 画布") }

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = context
    context.imageInterpolation = .high
    context.cgContext.scaleBy(x: CGFloat(pixels) / 1024, y: CGFloat(pixels) / 1024)
    drawIcon()
    NSGraphicsContext.restoreGraphicsState()

    guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("无法编码 \(pixels)px PNG") }
    return png
}

/// 在 1024×1024 坐标系中绘制（原点在左下角）。
func drawIcon() {
    // macOS 图标网格：824pt 圆角方形，四周留白 100pt。
    let plate = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 186, yRadius: 186)
    NSGradient(
        starting: NSColor(srgbRed: 0.11, green: 0.20, blue: 0.36, alpha: 1),
        ending: NSColor(srgbRed: 0.05, green: 0.09, blue: 0.19, alpha: 1)
    )?.draw(in: plate, angle: -90)

    let shield = NSBezierPath()
    shield.move(to: NSPoint(x: 512, y: 800))
    shield.curve(to: NSPoint(x: 750, y: 712), controlPoint1: NSPoint(x: 590, y: 748), controlPoint2: NSPoint(x: 670, y: 718))
    shield.line(to: NSPoint(x: 750, y: 510))
    shield.curve(to: NSPoint(x: 512, y: 224), controlPoint1: NSPoint(x: 750, y: 372), controlPoint2: NSPoint(x: 640, y: 272))
    shield.curve(to: NSPoint(x: 274, y: 510), controlPoint1: NSPoint(x: 384, y: 272), controlPoint2: NSPoint(x: 274, y: 372))
    shield.line(to: NSPoint(x: 274, y: 712))
    shield.curve(to: NSPoint(x: 512, y: 800), controlPoint1: NSPoint(x: 354, y: 718), controlPoint2: NSPoint(x: 434, y: 748))
    shield.close()
    NSGradient(
        starting: NSColor(srgbRed: 0.36, green: 0.90, blue: 0.62, alpha: 1),
        ending: NSColor(srgbRed: 0.10, green: 0.66, blue: 0.52, alpha: 1)
    )?.draw(in: shield, angle: -90)

    // 盾牌内的信号弧线：代表被保护的网络。
    NSColor.white.setStroke()
    for radius in [92, 176] as [CGFloat] {
        let arc = NSBezierPath()
        arc.appendArc(withCenter: NSPoint(x: 512, y: 430), radius: radius, startAngle: 45, endAngle: 135)
        arc.lineWidth = 48
        arc.lineCapStyle = .round
        arc.stroke()
    }
    NSColor.white.setFill()
    NSBezierPath(ovalIn: NSRect(x: 474, y: 392, width: 76, height: 76)).fill()
}

func bigEndian(_ value: Int) -> Data {
    withUnsafeBytes(of: UInt32(value).bigEndian) { Data($0) }
}

guard CommandLine.arguments.count == 2 else {
    FileHandle.standardError.write(Data("用法：GenerateIcon <输出.icns>\n".utf8))
    exit(64)
}

// 容器：'icns' + 总长度，随后每块为 类型(4) + 长度(4，含 8 字节头) + PNG 数据；整数均为大端序。
var body = Data()
var cache: [Int: Data] = [:]
for chunk in chunks {
    let png = cache[chunk.pixels] ?? renderPNG(pixels: chunk.pixels)
    cache[chunk.pixels] = png
    body.append(Data(chunk.type.utf8))
    body.append(bigEndian(png.count + 8))
    body.append(png)
}
var file = Data("icns".utf8)
file.append(bigEndian(body.count + 8))
file.append(body)

do {
    try file.write(to: URL(fileURLWithPath: CommandLine.arguments[1]), options: .atomic)
} catch {
    FileHandle.standardError.write(Data("写入失败：\(error.localizedDescription)\n".utf8))
    exit(1)
}
