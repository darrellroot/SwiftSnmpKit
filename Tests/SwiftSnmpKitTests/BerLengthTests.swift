//
//  BerLengthTests.swift
//
//  Offline tests: no SNMP agent required.
//

import XCTest
@testable import SwiftSnmpKit

final class BerLengthTests: XCTestCase {

    /// BER long-form lengths must encode every byte, not overflow for values over 255
    func testEncodeLengthLongForm() {
        XCTAssertEqual(AsnValue.encodeLength(127), Data([0x7f]))
        XCTAssertEqual(AsnValue.encodeLength(128), Data([0x81, 0x80]))
        XCTAssertEqual(AsnValue.encodeLength(255), Data([0x81, 0xff]))
        XCTAssertEqual(AsnValue.encodeLength(256), Data([0x82, 0x01, 0x00]))
        XCTAssertEqual(AsnValue.encodeLength(65535), Data([0x82, 0xff, 0xff]))
        XCTAssertEqual(AsnValue.encodeLength(65536), Data([0x83, 0x01, 0x00, 0x00]))
    }

    /// noSuchInstance must encode as 0x81 and decode back to the same case
    func testNoSuchInstanceRoundTrip() throws {
        XCTAssertEqual(AsnValue.noSuchInstance.asnData, Data([0x81, 0x00]))
        XCTAssertEqual(try AsnValue(data: Data([0x81, 0x00])), .noSuchInstance)
    }
}
