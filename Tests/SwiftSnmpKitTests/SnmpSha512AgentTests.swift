//
//  SnmpSha512AgentTests.swift
//

import XCTest
import SwiftSnmpKit

/// Live SNMPv3 SHA-512 test. Skipped unless the agent has the SHA-512 user.
///
/// Set SWIFTSNMPKIT_TEST_SHA512=1 to run it. The agent must have this user:
///   createUser cisco512 SHA-512 "cisco512password"
///   rouser cisco512
/// Host comes from SWIFTSNMPKIT_TEST_AGENT (default 192.168.4.120).
/// Port comes from SnmpSender.snmpPort (default 161).
class SnmpSha512AgentTests: XCTestCase {
    private static let environment = ProcessInfo.processInfo.environment

    func testV3Sha512Get() async throws {
        try XCTSkipUnless(SnmpSha512AgentTests.environment["SWIFTSNMPKIT_TEST_SHA512"] == "1",
                          "Set SWIFTSNMPKIT_TEST_SHA512=1 when the agent has the cisco512 user")
        let agent = SnmpSha512AgentTests.environment["SWIFTSNMPKIT_TEST_AGENT"] ?? "192.168.4.120"
        let oid = "1.3.6.1.2.1.1.1.0"
        let result = await SnmpSender.shared!.send(host: agent, userName: "cisco512", pduType: .getRequest, oid: oid, authenticationType: .sha512, authPassword: "cisco512password")
        switch result {
        case .failure(let error):
            XCTFail("SHA-512 get failed: \(error.localizedDescription)")
        case .success(let variableBinding):
            XCTAssertEqual(variableBinding.oid, SnmpOid(oid)!)
        }
    }
}
