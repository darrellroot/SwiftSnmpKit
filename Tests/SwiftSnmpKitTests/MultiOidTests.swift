//
//  MultiOidTests.swift
//
//  Offline tests: no SNMP agent required.
//

import XCTest
@testable import SwiftSnmpKit

final class MultiOidTests: XCTestCase {

    /// A PDU carrying several variable bindings must parse every binding
    func testPduParsesAllVariableBindings() throws {
        let oids = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"]
        let bindings = oids.map { SnmpVariableBinding(oid: SnmpOid($0)!) }
        let pdu = SnmpPdu(type: .getResponse, requestId: 42, variableBindings: bindings)
        let parsed = try SnmpPdu(data: pdu.asnData)
        XCTAssertEqual(parsed.variableBindings.count, oids.count)
        XCTAssertEqual(parsed.variableBindings.map { $0.oid.description }, oids)
    }

    /// A request with several OIDs must produce one variable binding per OID
    func testV2MessageWithMultipleOids() {
        let oids = [SnmpOid("1.3.6.1.2.1.1.1.0")!, SnmpOid("1.3.6.1.2.1.1.5.0")!]
        let message = SnmpV2Message(community: "public", command: .getRequest, oids: oids)
        XCTAssertEqual(message.variableBindings.count, 2)
        XCTAssertEqual(message.variableBindings.map { $0.oid }, oids)
    }
}
