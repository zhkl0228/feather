import Foundation

struct PlumeLoginResponse: Decodable {
	let state: String
	let method: String?
	let trustedPhoneNumbers: [PlumePhoneNumber]
	/// Why the trusted phone numbers are missing while a code is already on its way.
	let trustedPhoneNumbersError: String?
	let session: PlumeSessionSecret?
}

struct PlumePhoneNumber: Decodable, Identifiable {
	let id: UInt32
	let number: String
	let lastTwoDigits: String
}

struct PlumeSessionSecret: Decodable {
	let adsid: String
	let token: String
}

struct PlumeTeam: Decodable, Identifiable, Hashable {
	let id: String
	let name: String
	let status: String
	let kind: String
}

/// What `PlumeBridge.register` did with Apple
enum PlumeRegistrationResponse: Decodable {
	/// The device, App IDs, capabilities and App Groups are registered, and the team's development
	/// certificate is ready (`created` when Apple issued a new one).
	case ready(PlumeRegistration)
	/// The team has as many development certificates as Apple allows: one has to be revoked first.
	case limitReached

	private enum CodingKeys: String, CodingKey {
		case state
	}

	init(from decoder: Decoder) throws {
		let container = try decoder.container(keyedBy: CodingKeys.self)
		switch try container.decode(String.self, forKey: .state) {
		case "ready":
			self = .ready(try PlumeRegistration(from: decoder))
		case "limitReached":
			self = .limitReached
		case let state:
			throw DecodingError.dataCorruptedError(
				forKey: .state,
				in: container,
				debugDescription: "Unknown registration state: \(state)"
			)
		}
	}
}

struct PlumeRegistration: Decodable {
	let p12: Data
	let created: Bool
	/// How many bundles and libraries the app has to sign.
	let targets: Int
	/// The App IDs `PlumeBridge.downloadProfiles` takes back.
	let appIds: [PlumeAppID]
}

struct PlumeAppID: Codable {
	let identifier: String
	let appIdId: String
}

struct PlumeProfilesResponse: Decodable {
	/// How many profiles were downloaded and embedded.
	let profiles: Int
}

struct PlumeSigningResponse: Decodable {
	let signedTargets: [String]
}

enum PlumeBridgeError: Error, LocalizedError {
	case invalidResponse
	case missingValue

	var errorDescription: String? {
		switch self {
		case .invalidResponse: "The signing core returned an invalid response."
		case .missingValue: "The signing core returned no result."
		}
	}
}

private struct PlumeEnvelope<Value: Decodable>: Decodable {
	let value: Value?
	let error: String?
}

enum PlumeBridge {
	private static func decode<Value: Decodable>(_ pointer: UnsafeMutablePointer<CChar>?, as type: Value.Type) throws -> Value {
		guard let pointer else {
			throw PlumeBridgeError.invalidResponse
		}
		defer { plume_string_free(pointer) }
		let data = Data(String(cString: pointer).utf8)
		let envelope = try JSONDecoder().decode(PlumeEnvelope<Value>.self, from: data)
		if let error = envelope.error {
			throw NSError(domain: "Feather.Plume", code: 1, userInfo: [NSLocalizedDescriptionKey: error])
		}
		guard let value = envelope.value else {
			throw PlumeBridgeError.missingValue
		}
		return value
	}

	/// The anisette state of this device (its provisioning with Apple). It belongs to this
	/// device only, so it is kept out of backups.
	private static func configurationPath() throws -> String {
		var url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
			.appendingPathComponent("Plume", isDirectory: true)
		try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
		var values = URLResourceValues()
		values.isExcludedFromBackup = true
		try url.setResourceValues(values)
		return url.path
	}

	/// Where the development key is written while a certificate is prepared: not backed up,
	/// and the signing core removes what a crash left there when it opens a session.
	private static var temporaryPath: String {
		FileManager.default.temporaryDirectory.path
	}

	static func createSession() throws -> UInt64 {
		try configurationPath().withCString { path in
			try temporaryPath.withCString { temporaryPath in
				try decode(plume_session_create(path, temporaryPath), as: UInt64.self)
			}
		}
	}

	static func restoreSession(adsid: String, token: String) throws -> UInt64 {
		try configurationPath().withCString { path in
			try temporaryPath.withCString { temporaryPath in
				try adsid.withCString { adsid in
					try token.withCString { token in
						try decode(plume_session_restore(path, temporaryPath, adsid, token), as: UInt64.self)
					}
				}
			}
		}
	}

	static func login(handle: UInt64, email: String, password: String) throws -> PlumeLoginResponse {
		try email.withCString { email in
			try password.withCString { password in
				try decode(plume_session_login(handle, email, password), as: PlumeLoginResponse.self)
			}
		}
	}

	static func sendDevice2FA(handle: UInt64) throws -> PlumeLoginResponse {
		try decode(plume_session_send_device_2fa(handle), as: PlumeLoginResponse.self)
	}

	static func sendSMS2FA(handle: UInt64, phoneID: UInt32) throws -> PlumeLoginResponse {
		try decode(plume_session_send_sms_2fa(handle, phoneID), as: PlumeLoginResponse.self)
	}

	static func verifyDevice2FA(handle: UInt64, code: String) throws -> PlumeLoginResponse {
		try code.withCString { code in
			try decode(plume_session_verify_device_2fa(handle, code), as: PlumeLoginResponse.self)
		}
	}

	static func verifySMS2FA(handle: UInt64, code: String) throws -> PlumeLoginResponse {
		try code.withCString { code in
			try decode(plume_session_verify_sms_2fa(handle, code), as: PlumeLoginResponse.self)
		}
	}

	static func finishLogin(handle: UInt64) throws -> PlumeLoginResponse {
		try decode(plume_session_finish_login(handle), as: PlumeLoginResponse.self)
	}

	static func listTeams(handle: UInt64) throws -> [PlumeTeam] {
		try decode(plume_session_list_teams(handle), as: [PlumeTeam].self)
	}

	static func register(
		handle: UInt64,
		appPath: String,
		teamID: String,
		deviceUDID: String,
		deviceName: String,
		cachedP12: Data?,
		allowCertificateReset: Bool
	) throws -> PlumeRegistrationResponse {
		try appPath.withCString { appPath in
			try teamID.withCString { teamID in
				try deviceUDID.withCString { deviceUDID in
					try deviceName.withCString { deviceName in
						guard let cachedP12 else {
							return try decode(
								plume_session_register(handle, appPath, teamID, deviceUDID, deviceName, nil, allowCertificateReset),
								as: PlumeRegistrationResponse.self
							)
						}
						return try cachedP12.base64EncodedString().withCString { cachedP12 in
							try decode(
								plume_session_register(handle, appPath, teamID, deviceUDID, deviceName, cachedP12, allowCertificateReset),
								as: PlumeRegistrationResponse.self
							)
						}
					}
				}
			}
		}
	}

	static func downloadProfiles(
		handle: UInt64,
		appPath: String,
		teamID: String,
		appIDs: [PlumeAppID]
	) throws -> PlumeProfilesResponse {
		let appIDsJSON = String(decoding: try JSONEncoder().encode(appIDs), as: UTF8.self)
		return try appPath.withCString { appPath in
			try teamID.withCString { teamID in
				try appIDsJSON.withCString { appIDsJSON in
					try decode(
						plume_session_download_profiles(handle, appPath, teamID, appIDsJSON),
						as: PlumeProfilesResponse.self
					)
				}
			}
		}
	}

	static func sign(appPath: String, p12: Data) throws -> PlumeSigningResponse {
		try appPath.withCString { appPath in
			try p12.base64EncodedString().withCString { p12 in
				try decode(plume_session_sign(appPath, p12), as: PlumeSigningResponse.self)
			}
		}
	}

	static func freeSession(_ handle: UInt64) {
		plume_session_free(handle)
	}
}
