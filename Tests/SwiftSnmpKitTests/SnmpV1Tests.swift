//
//  SnmpV1Tests.swift
//
//  Offline tests: no SNMP agent required.
//

import XCTest
@testable import SwiftSnmpKit

final class SnmpV1Tests: XCTestCase {

    /// Builds a complete SNMP reply with the given version integer (0 = v1, 1 = v2c)
    private func reply(version: UInt8, requestId: Int32) -> Data {
        let pdu = SnmpPdu(type: .getResponse, requestId: requestId, variableBindings: [SnmpVariableBinding(oid: SnmpOid("1.3.6.1.2.1.1.1.0")!)])
        let body = Data([0x02, 0x01, version]) + AsnValue(octetString: "public").asnData + pdu.asnData
        return Data([0x30]) + AsnValue.encodeLength(body.count) + body
    }

    func testV1RequestEncodesVersionZero() {
        let message = SnmpV1Message(community: "public", command: .getRequest, oid: SnmpOid("1.3.6.1.2.1.1.1.0")!)
        let bytes = message.asnData
        XCTAssertEqual(bytes.first, 0x30)
        // SEQUENCE header, then INTEGER version 0
        XCTAssertEqual(Array(bytes.prefix(2)).first, 0x30)
        XCTAssertEqual(Array(bytes.dropFirst(2).prefix(3)), [0x02, 0x01, 0x00])
    }

    func testV1ReplyParses() {
        let parsed = SnmpV1Message(data: reply(version: 0, requestId: 77))
        XCTAssertNotNil(parsed)
        XCTAssertEqual(parsed?.requestId, 77)
        XCTAssertEqual(parsed?.variableBindings.count, 1)
    }

    func testV2cReplyIsNotParsedAsV1() {
        XCTAssertNil(SnmpV1Message(data: reply(version: 1, requestId: 77)))
    }
}
