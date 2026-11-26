import Foundation
import Security

struct AppleAccountSecret: Codable {
	var email: String
	var adsid: String
	var token: String
	var selectedTeamID: String?
}

enum AppleAccountKeychainError: Error, LocalizedError {
	case readFailed(OSStatus)
	case writeFailed(OSStatus)
	case invalidData

	var errorDescription: String? {
		switch self {
		case .readFailed(let status): "Unable to read Apple Account data from Keychain (status \(status))."
		case .writeFailed(let status): "Unable to save Apple Account data in Keychain (status \(status))."
		case .invalidData: "The saved Apple Account data is invalid."
		}
	}
}

enum AppleAccountKeychain {
	private static var service: String {
		"\(Bundle.main.bundleIdentifier ?? "feather").AppleAccount"
	}

	private static func query(account: String, service serviceName: String? = nil) -> [String: Any] {
		[
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: serviceName ?? service,
			kSecAttrAccount as String: account,
		]
	}

	private static func save(_ data: Data, account: String, service serviceName: String? = nil) throws {
		let base = query(account: account, service: serviceName)
		var attributes: [String: Any] = [
			kSecValueData as String: data,
			kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
		]
		let updateStatus = SecItemUpdate(base as CFDictionary, attributes as CFDictionary)
		if updateStatus == errSecItemNotFound {
			attributes.merge(base) { _, new in new }
			let addStatus = SecItemAdd(attributes as CFDictionary, nil)
			guard addStatus == errSecSuccess else {
				throw AppleAccountKeychainError.writeFailed(addStatus)
			}
		} else if updateStatus != errSecSuccess {
			throw AppleAccountKeychainError.writeFailed(updateStatus)
		}
	}

	private static func load(account: String, service serviceName: String? = nil) throws -> Data? {
		var query = query(account: account, service: serviceName)
		query[kSecReturnData as String] = true
		query[kSecMatchLimit as String] = kSecMatchLimitOne
		var item: CFTypeRef?
		let status = SecItemCopyMatching(query as CFDictionary, &item)
		if status == errSecItemNotFound {
			return nil
		}
		guard status == errSecSuccess else {
			throw AppleAccountKeychainError.readFailed(status)
		}
		guard let data = item as? Data else {
			throw AppleAccountKeychainError.invalidData
		}
		return data
	}

	static func saveAccount(_ account: AppleAccountSecret) throws {
		try save(JSONEncoder().encode(account), account: "session")
	}

	static func loadAccount() throws -> AppleAccountSecret? {
		guard let data = try load(account: "session") else {
			return nil
		}
		return try JSONDecoder().decode(AppleAccountSecret.self, from: data)
	}

	static func deleteAccount() throws {
		let status = SecItemDelete(query(account: "session") as CFDictionary)
		guard status == errSecSuccess || status == errSecItemNotFound else {
			throw AppleAccountKeychainError.writeFailed(status)
		}
	}

	static func saveCertificate(_ data: Data, teamID: String) throws {
		try save(data, account: teamID, service: "\(service).Certificate")
	}

	static func loadCertificate(teamID: String) throws -> Data? {
		try load(account: teamID, service: "\(service).Certificate")
	}

	/// Deletes the saved development certificates of every team.
	static func deleteCertificates() throws {
		let query: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: "\(service).Certificate",
		]
		let status = SecItemDelete(query as CFDictionary)
		guard status == errSecSuccess || status == errSecItemNotFound else {
			throw AppleAccountKeychainError.writeFailed(status)
		}
	}
}
