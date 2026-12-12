import Foundation
import Testing
@testable import OlivineApp

private let fundingExamples: [(String, String, Bool, String?, LocalAgentEnrollment.Funding?)] = [
    ("registered", "mainnet", true, nil, .checking),
    ("registered", "mainnet", true, "verified fixture address", .ready("verified fixture address")),
    ("registered", "chipnet", true, "wrong network", nil),
    ("registered", "mainnet", false, "previous enrollment", nil),
    ("register", "mainnet", true, "before registration", nil),
]

@Test(arguments: fundingExamples)
func localFundingPresentationRequiresTheRegisteredMainnetResult(
    stage: String, network: String, online: Bool, address: String?, expected: LocalAgentEnrollment.Funding?
) throws {
    var fields: [String: Any] = ["stage": stage, "network": network, "publicMainnet": online]
    fields["fundingAddress"] = address
    let bytes = try JSONSerialization.data(withJSONObject: fields)
    let enrollment = try JSONDecoder().decode(LocalAgentEnrollment.self, from: bytes)
    #expect(enrollment.funding == expected)
}
