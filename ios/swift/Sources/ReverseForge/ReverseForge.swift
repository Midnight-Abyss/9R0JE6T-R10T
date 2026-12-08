import Foundation
import ReverseForgeCore

/// A small, memory-safe Swift facade over Reverse Forge's stable C ABI.
///
/// The facade passes Data storage directly to the native functions; it does not
/// retain pointers beyond each call or copy the input into an intermediate buffer.
public enum ReverseForge {
    public static var backendIdentity: String {
        guard let identity = rf_native_backend_identity() else {
            return "UNKNOWN"
        }
        return String(cString: identity)
    }

    public static func entropy(of data: Data) -> Double {
        data.withUnsafeBytes { bytes in
            rf_rust_entropy(
                bytes.bindMemory(to: UInt8.self).baseAddress,
                bytes.count
            )
        }
    }

    public static func flirtCRC16(of data: Data) -> UInt16 {
        data.withUnsafeBytes { bytes in
            rf_rust_flirt_crc16(
                bytes.bindMemory(to: UInt8.self).baseAddress,
                bytes.count
            )
        }
    }

    public static func fnv1a64(of data: Data) -> UInt64 {
        data.withUnsafeBytes { bytes in
            rf_rust_fnv1a_64(
                bytes.bindMemory(to: UInt8.self).baseAddress,
                bytes.count
            )
        }
    }
}
