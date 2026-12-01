// Apple Vision person segmenter: raw RGBA frames on stdin -> 8-bit gray mattes on stdout, same size.
//
// Usage:   segment <width> <height> [accurate|balanced|fast]
// Build:   swiftc -O segment.swift -o segment          (macOS 12+, Apple Silicon or Intel)
//
// Feed it a 3:4 portrait frame (for example 756x1008). Vision returns its mask in a fixed shape
// (1512x2016 for portrait input) and center-crops any other input shape, so a 16:9 frame gives a
// mask that does not map back onto the frame. The first mask size is printed to stderr so the
// caller can confirm the aspect matches. One request object is reused across frames, which is
// how Vision is meant to run on video.
import Foundation
import Vision
import CoreVideo
import CoreImage

let args = CommandLine.arguments
guard args.count >= 3, let W = Int(args[1]), let H = Int(args[2]), W > 0, H > 0 else {
    FileHandle.standardError.write("usage: segment <width> <height> [accurate|balanced|fast]\n".data(using: .utf8)!)
    exit(2)
}
let qualityName = args.count > 3 ? args[3] : "accurate"
let quality: VNGeneratePersonSegmentationRequest.QualityLevel
switch qualityName {
case "accurate": quality = .accurate
case "balanced": quality = .balanced
case "fast": quality = .fast
default:
    FileHandle.standardError.write("unknown quality \(qualityName)\n".data(using: .utf8)!)
    exit(2)
}

let frameBytes = W * H * 4
let ctx = CIContext(options: [.useSoftwareRenderer: false])
let req = VNGeneratePersonSegmentationRequest()
req.qualityLevel = quality
req.outputPixelFormat = kCVPixelFormatType_OneComponent8
let input = FileHandle.standardInput, output = FileHandle.standardOutput
var buf = [UInt8](repeating: 0, count: frameBytes)
let gray = CGColorSpaceCreateDeviceGray()
var frames = 0

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write("segment: \(msg) (frame \(frames))\n".data(using: .utf8)!)
    exit(1)
}

while true {
    var got = 0
    while got < frameBytes {
        let d = input.readData(ofLength: frameBytes - got)
        if d.isEmpty { break }
        d.copyBytes(to: &buf[got], count: d.count); got += d.count
    }
    if got == 0 { break }
    if got < frameBytes { fail("partial frame on stdin: \(got) of \(frameBytes) bytes; width/height do not match the pipe") }

    var pbOpt: CVPixelBuffer?
    guard CVPixelBufferCreate(nil, W, H, kCVPixelFormatType_32BGRA, nil, &pbOpt) == kCVReturnSuccess, let pb = pbOpt else {
        fail("could not allocate pixel buffer")
    }
    CVPixelBufferLockBaseAddress(pb, [])
    let base = CVPixelBufferGetBaseAddress(pb)!.assumingMemoryBound(to: UInt8.self)
    let rb = CVPixelBufferGetBytesPerRow(pb)
    for y in 0..<H { for x in 0..<W {            // RGBA in -> BGRA buffer
        let s = (y * W + x) * 4, t = y * rb + x * 4
        base[t] = buf[s + 2]; base[t + 1] = buf[s + 1]; base[t + 2] = buf[s]; base[t + 3] = 255 } }
    CVPixelBufferUnlockBaseAddress(pb, [])

    do {
        try VNImageRequestHandler(cvPixelBuffer: pb, options: [:]).perform([req])
    } catch {
        fail("Vision request failed: \(error)")
    }
    guard let mask = req.results?.first?.pixelBuffer else { fail("Vision returned no mask") }
    if frames == 0 {
        let mw = CVPixelBufferGetWidth(mask), mh = CVPixelBufferGetHeight(mask)
        FileHandle.standardError.write("segment: input \(W)x\(H), mask \(mw)x\(mh)\n".data(using: .utf8)!)
        let inAspect = Double(W) / Double(H), maskAspect = Double(mw) / Double(mh)
        if abs(inAspect - maskAspect) / maskAspect > 0.01 {
            FileHandle.standardError.write("segment: WARNING input aspect \(inAspect) differs from mask aspect \(maskAspect); Vision center-cropped, the matte will not map 1:1\n".data(using: .utf8)!)
        }
    }
    var im = CIImage(cvPixelBuffer: mask)
    im = im.transformed(by: CGAffineTransform(scaleX: CGFloat(W) / im.extent.width, y: CGFloat(H) / im.extent.height))
    var out = [UInt8](repeating: 0, count: W * H)
    ctx.render(im, toBitmap: &out, rowBytes: W, bounds: CGRect(x: 0, y: 0, width: W, height: H), format: .L8, colorSpace: gray)
    output.write(Data(out))
    frames += 1
}
FileHandle.standardError.write("segment: \(frames) frames\n".data(using: .utf8)!)
