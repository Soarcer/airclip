import UIKit
import UniformTypeIdentifiers

/// Turns whatever iOS hands us into PNG or JPEG bytes within the wire limit
/// (PROTOCOL §8.3). The core only checks and sends; all re-encoding happens here.
enum ImagePayload {
    /// MAX_IMAGE_CLIP in PROTOCOL §3.
    static let maxBytes = 16 * 1024 * 1024

    struct Encoded: Sendable {
        let data: Data
        let type: FfiContentType
    }

    /// Prefer the original encoded bytes so a screenshot is not recompressed.
    static func fromPasteboard(_ pasteboard: UIPasteboard) -> Encoded? {
        if let png = pasteboard.data(forPasteboardType: UTType.png.identifier), isPNG(png) {
            return fit(png, .png)
        }
        if let jpeg = pasteboard.data(forPasteboardType: UTType.jpeg.identifier), isJPEG(jpeg) {
            return fit(jpeg, .jpeg)
        }
        guard let image = pasteboard.image else { return nil }
        return encode(image)
    }

    /// PhotosPicker bytes. Camera photos are HEIC, which Windows cannot paste: those, and
    /// anything else that is not PNG/JPEG, become JPEG.
    static func fromPhotoData(_ data: Data) -> Encoded? {
        if isPNG(data) { return fit(data, .png) }
        if isJPEG(data) { return fit(data, .jpeg) }
        guard let image = UIImage(data: data) else { return nil }
        return jpeg(image)
    }

    /// Small preview for the "received" row; keeps a 12 MP bitmap out of SwiftUI.
    static func thumbnail(_ data: Data, maxSide: CGFloat = 120) -> UIImage? {
        guard let image = UIImage(data: data) else { return nil }
        let scale = min(1, maxSide / max(image.size.width, image.size.height))
        return image.preparingThumbnail(of: CGSize(
            width: image.size.width * scale,
            height: image.size.height * scale
        ))
    }

    // MARK: - Private

    private static func isPNG(_ d: Data) -> Bool {
        d.starts(with: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
    }

    private static func isJPEG(_ d: Data) -> Bool {
        d.starts(with: [0xFF, 0xD8, 0xFF])
    }

    private static func fit(_ data: Data, _ type: FfiContentType) -> Encoded? {
        if data.count <= maxBytes { return Encoded(data: data, type: type) }
        guard let image = UIImage(data: data) else { return nil }
        return jpeg(image)
    }

    private static func encode(_ image: UIImage) -> Encoded? {
        // pngData() drops imageOrientation, so draw upright first.
        if let png = upright(image).pngData(), png.count <= maxBytes {
            return Encoded(data: png, type: .png)
        }
        return jpeg(image)
    }

    /// Quality first, then size. A 48 MP photo at 0.85 is usually well under the limit,
    /// so the downscale pass rarely runs.
    private static func jpeg(_ image: UIImage) -> Encoded? {
        var current = upright(image)
        for _ in 0..<4 {
            for quality in [0.85, 0.7, 0.5] as [CGFloat] {
                if let d = current.jpegData(compressionQuality: quality), d.count <= maxBytes {
                    return Encoded(data: d, type: .jpeg)
                }
            }
            current = redraw(current, size: CGSize(
                width: current.size.width * 0.7,
                height: current.size.height * 0.7
            ))
        }
        return nil
    }

    private static func upright(_ image: UIImage) -> UIImage {
        image.imageOrientation == .up ? image : redraw(image, size: image.size)
    }

    private static func redraw(_ image: UIImage, size: CGSize) -> UIImage {
        let format = UIGraphicsImageRendererFormat.default()
        format.scale = image.scale
        return UIGraphicsImageRenderer(size: size, format: format).image { _ in
            image.draw(in: CGRect(origin: .zero, size: size))
        }
    }
}
