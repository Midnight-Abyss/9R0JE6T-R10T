import Foundation
import XCTest
@testable import ReverseForge

final class ReverseForgeTests: XCTestCase {
    func testNativeBackendIdentity() {
        XCTAssertEqual(ReverseForge.backendIdentity, "RUST_NATIVE")
    }

    func testEntropyForUniformAndBalancedInputs() {
        XCTAssertEqual(ReverseForge.entropy(of: Data()), 0.0, accuracy: 1e-12)
        XCTAssertEqual(ReverseForge.entropy(of: Data("AAAA".utf8)), 0.0, accuracy: 1e-12)
        XCTAssertEqual(ReverseForge.entropy(of: Data("AB".utf8)), 1.0, accuracy: 1e-12)
    }

    func testFlirtCRC16KnownVector() {
        XCTAssertEqual(ReverseForge.flirtCRC16(of: Data()), 0)
        XCTAssertEqual(ReverseForge.flirtCRC16(of: Data("123456789".utf8)), 0x906E)
    }

    func testFNV1a64KnownVector() {
        XCTAssertEqual(ReverseForge.fnv1a64(of: Data()), 0)
        XCTAssertEqual(ReverseForge.fnv1a64(of: Data("test".utf8)), 0xF9E6E6EF197C2B25)
    }
}
