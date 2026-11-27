import Foundation
import UIKit
import OSLog
import NimbleExtensions
import IDeviceSwift

@MainActor
final class AppleAccountViewModel: ObservableObject {
	static let shared = AppleAccountViewModel()

	@Published var email = ""
	@Published var password = ""
	@Published var verificationCode = ""
	@Published private(set) var isAuthenticated = false
	/// Whether a signed-in account is saved, whose session can be restored
	@Published private(set) var hasSavedAccount = false
	/// Why preparing for a signing ahead of it (`prewarmSigning`) failed
	@Published private(set) var preparationError: String?
	@Published private(set) var isBusy = false
	@Published private(set) var status = ""
	@Published private(set) var teams: [PlumeTeam] = []
	@Published private(set) var needs2FA = false
	@Published private(set) var twoFactorMethod = ""
	@Published private(set) var phoneNumbers: [PlumePhoneNumber] = []
	@Published var error: String?
	@Published private(set) var selectedTeamID: String? {
		didSet {
			do {
				guard var account = try AppleAccountKeychain.loadAccount() else { return }
				account.selectedTeamID = selectedTeamID
				try AppleAccountKeychain.saveAccount(account)
			} catch {
				self.error = error.localizedDescription
			}
		}
	}

	/// The selected team's name once the teams are loaded, its ID before that.
	var selectedTeamDisplayName: String? {
		teams.first { $0.id == selectedTeamID }?.name ?? selectedTeamID
	}

	private var handle: UInt64?
	/// When the teams were last loaded, which also showed that the session is good
	private var teamsLoadedAt: Date?
	private var restoring: Task<Void, Error>?
	/// `prepareSigning`'s work, started ahead of a signing by `prewarmSigning`
	private var preparation: (task: Task<String, Error>, startedAt: Date)?

	init() {
		// The saved account and team show before the session is restored, which needs the network
		// and happens only when it is needed: on the Apple Account page and when signing.
		do {
			if let account = try AppleAccountKeychain.loadAccount() {
				email = account.email
				selectedTeamID = account.selectedTeamID
				hasSavedAccount = true
			}
		} catch {
			self.error = error.localizedDescription
		}
	}

	private func run<Value>(_ operation: @escaping () throws -> Value) async throws -> Value {
		try await Task.detached(priority: .userInitiated, operation: operation).value
	}

	/// Restores the saved session for the Apple Account page, which shows how it went.
	func restore() async {
		do {
			try await restoreSession()
		} catch {
			self.error = error.localizedDescription
		}
	}

	/// Restores the saved session unless one is in memory; Apple checks it by listing its teams.
	/// A restore already under way (from the Apple Account page) is awaited, not started twice.
	private func restoreSession() async throws {
		if let restoring {
			return try await restoring.value
		}
		guard handle == nil, !isBusy, let account = try AppleAccountKeychain.loadAccount() else {
			return
		}
		let task = Task { try await restoreSession(account) }
		restoring = task
		defer { restoring = nil }
		try await task.value
	}

	private func restoreSession(_ account: AppleAccountSecret) async throws {
		isBusy = true
		status = .localized("Restoring the saved Apple Account session.")
		error = nil
		defer { isBusy = false }
		do {
			let handle = try await run {
				try PlumeBridge.restoreSession(adsid: account.adsid, token: account.token)
			}
			self.handle = handle
			isAuthenticated = true
			try await loadTeams()
			status = ""
		} catch {
			invalidateSession()
			status = ""
			throw error
		}
	}

	/// Drops the session in memory. The saved one stays in the Keychain, so the next signing
	/// restores it again: a failure that was only the network does not cost a new sign-in.
	private func invalidateSession() {
		if let handle {
			PlumeBridge.freeSession(handle)
		}
		handle = nil
		teamsLoadedAt = nil
		isAuthenticated = false
	}

	func login() async {
		guard !email.isEmpty, !password.isEmpty, !isBusy else { return }
		isBusy = true
		error = nil
		needs2FA = false
		status = .localized("Preparing secure device data.")
		defer {
			password = ""
			isBusy = false
		}
		do {
			if let handle {
				PlumeBridge.freeSession(handle)
				self.handle = nil
			}
			let handle = try await run { try PlumeBridge.createSession() }
			self.handle = handle
			status = .localized("Signing in directly with Apple.")
			let response = try await run { [email, password] in
				try PlumeBridge.login(handle: handle, email: email, password: password)
			}
			try await advance(response)
		} catch {
			self.error = error.localizedDescription
		}
	}

	func submitVerificationCode() async {
		guard let handle, !verificationCode.isEmpty, !isBusy else { return }
		isBusy = true
		error = nil
		status = .localized("Verifying the two-factor authentication code.")
		defer {
			verificationCode = ""
			isBusy = false
		}
		do {
			let code = verificationCode
			let method = twoFactorMethod
			let response = try await run {
				if method == "sms" {
					try PlumeBridge.verifySMS2FA(handle: handle, code: code)
				} else {
					try PlumeBridge.verifyDevice2FA(handle: handle, code: code)
				}
			}
			try await advance(response)
		} catch {
			self.error = error.localizedDescription
		}
	}

	func requestSMS(phoneID: UInt32) async {
		guard let handle, !isBusy else { return }
		isBusy = true
		error = nil
		status = .localized("Requesting an SMS code from Apple.")
		defer { isBusy = false }
		do {
			let response = try await run { try PlumeBridge.sendSMS2FA(handle: handle, phoneID: phoneID) }
			try await advance(response)
		} catch {
			self.error = error.localizedDescription
		}
	}

	func signOut() {
		guard !isBusy else { return }
		invalidateSession()
		needs2FA = false
		teams = []
		selectedTeamID = nil
		email = ""
		hasSavedAccount = false
		preparation = nil
		preparationError = nil
		status = ""
		error = nil
		do {
			try AppleAccountKeychain.deleteAccount()
			try AppleAccountKeychain.deleteCertificates()
		} catch {
			self.error = error.localizedDescription
		}
	}

	private func advance(_ initial: PlumeLoginResponse) async throws {
		var response = initial
		while true {
			phoneNumbers = response.trustedPhoneNumbers
			if let phoneError = response.trustedPhoneNumbersError {
				Logger.misc.warning("SMS verification unavailable: \(phoneError, privacy: .public)")
				error = .localized("The code can't be sent by SMS instead: %@", arguments: phoneError)
			}
			switch response.state {
			case "needsDevice2FA":
				guard let handle else { throw PlumeBridgeError.missingValue }
				status = .localized("Requesting a verification code on your trusted devices.")
				response = try await run { try PlumeBridge.sendDevice2FA(handle: handle) }
			case "needsSMS2FA":
				guard let handle else { throw PlumeBridgeError.missingValue }
				switch response.trustedPhoneNumbers.count {
				case 0:
					throw NSError(domain: "Feather.Plume", code: 3, userInfo: [NSLocalizedDescriptionKey: "Apple asked for a code by SMS but listed no trusted phone numbers."])
				case 1:
					status = .localized("Requesting an SMS verification code.")
					let phoneID = response.trustedPhoneNumbers[0].id
					response = try await run { try PlumeBridge.sendSMS2FA(handle: handle, phoneID: phoneID) }
				default:
					twoFactorMethod = "sms"
					needs2FA = true
					status = .localized("Choose the phone number to send the code to.")
					return
				}
			case "needs2FA":
				twoFactorMethod = response.method ?? "device"
				needs2FA = true
				status = twoFactorMethod == "sms"
					? .localized("Enter the code sent by SMS.")
					: .localized("Enter the code shown on a trusted device.")
				return
			case "needsLogin":
				guard let handle else { throw PlumeBridgeError.missingValue }
				status = .localized("Completing sign-in with Apple.")
				response = try await run { try PlumeBridge.finishLogin(handle: handle) }
			case "authenticated":
				guard let secret = response.session else { throw PlumeBridgeError.missingValue }
				let account = AppleAccountSecret(email: email, adsid: secret.adsid, token: secret.token, selectedTeamID: selectedTeamID)
				try AppleAccountKeychain.saveAccount(account)
				hasSavedAccount = true
				isAuthenticated = true
				needs2FA = false
				status = .localized("Loading developer teams.")
				try await loadTeams()
				status = .localized("Signed in.")
				return
			default:
				throw NSError(domain: "Feather.Plume", code: 2, userInfo: [NSLocalizedDescriptionKey: "Apple returned an unsupported login state: \(response.state)."])
			}
		}
	}

	private func loadTeams() async throws {
		guard let handle else { return }
		teams = try await run { try PlumeBridge.listTeams(handle: handle) }
		teamsLoadedAt = .now
		if selectedTeamID == nil || !teams.contains(where: { $0.id == selectedTeamID }) {
			selectedTeamID = teams.count == 1 ? teams[0].id : nil
		}
	}

	func selectTeam(_ teamID: String) {
		selectedTeamID = teamID
	}

	/// How long a session Apple answered is used without asking Apple again; a signing that
	/// fails asks again
	private static let sessionCheckValidity: TimeInterval = 30 * 60

	/// Starts what `prepareSigning` does ahead of a signing, at launch and while its options are
	/// chosen: restoring the session takes seconds, which then pass before the signing starts. A
	/// preparation still good is not started again.
	func prewarmSigning() {
		guard hasSavedAccount else { return }
		if let preparation, Date.now.timeIntervalSince(preparation.startedAt) < Self.sessionCheckValidity {
			return
		}
		preparationError = nil
		let task = Task { try await _prepareSigning() }
		preparation = (task, .now)
		Task {
			do {
				_ = try await task.value
			} catch {
				preparationError = error.localizedDescription
			}
		}
	}

	/// Restores the session, or checks the one in memory, and returns the team to sign for. A
	/// `prewarmSigning` still good is used instead, when it succeeded.
	func prepareSigning() async throws -> String {
		if let preparation {
			self.preparation = nil
			if Date.now.timeIntervalSince(preparation.startedAt) < Self.sessionCheckValidity, let teamID = try? await preparation.task.value {
				return teamID
			}
		}
		preparationError = nil
		return try await _prepareSigning()
	}

	/// Makes sure the Apple Account can sign, as Impactor does before every signing: the saved
	/// session is restored, or the one in memory checked by listing its teams again unless Apple
	/// answered it within `sessionCheckValidity` (a session Apple no longer accepts is dropped,
	/// and the error says so). Returns the team to sign for.
	private func _prepareSigning() async throws -> String {
		if handle == nil {
			do {
				try await restoreSession()
			} catch {
				throw AppleAccountSigningError.sessionRejected(error.localizedDescription)
			}
			guard handle != nil else {
				throw AppleAccountSigningError.signInRequired
			}
		} else if let teamsLoadedAt, Date.now.timeIntervalSince(teamsLoadedAt) < Self.sessionCheckValidity {
			// Apple answered this session a short while ago: signing again soon after does not
			// wait for it to answer once more
			guard isAuthenticated else { throw AppleAccountSigningError.signInRequired }
		} else {
			guard isAuthenticated else { throw AppleAccountSigningError.signInRequired }
			guard !isBusy else { throw AppleAccountSigningError.operationInProgress }
			isBusy = true
			defer { isBusy = false }
			do {
				try await loadTeams()
			} catch {
				invalidateSession()
				throw AppleAccountSigningError.sessionRejected(error.localizedDescription)
			}
		}
		guard let selectedTeamID else { throw AppleAccountSigningError.teamRequired }
		return selectedTeamID
	}

	/// Registers the app's targets with Apple, downloads their profiles and signs them, which
	/// `progress` shows step by step
	func sign(appAt appURL: URL, teamID: String, progress: SigningProgress) async throws {
		guard !isBusy else { throw AppleAccountSigningError.operationInProgress }
		isBusy = true
		defer { isBusy = false }
		guard let handle, isAuthenticated else {
			throw AppleAccountSigningError.signInRequired
		}
		let udid = try AppleDeviceIdentity.udid()
		let deviceName = UIDevice.current.name
		// A session that failed here may be what failed: the next signing asks Apple about it
		var succeeded = false
		defer {
			if !succeeded {
				teamsLoadedAt = nil
			}
		}
		
		progress.start(.register)
		let registration = try await register(
			handle: handle,
			appURL: appURL,
			teamID: teamID,
			udid: udid,
			deviceName: deviceName
		)
		progress.finish(.register, detail: .localized("%d App IDs", arguments: registration.appIds.count))
		
		progress.start(.profiles, detail: .localized("%d profiles", arguments: registration.appIds.count))
		_ = try await run {
			try PlumeBridge.downloadProfiles(
				handle: handle,
				appPath: appURL.path,
				teamID: teamID,
				appIDs: registration.appIds
			)
		}
		progress.finish(.profiles)
		
		progress.start(.sign, detail: .localized("%d targets", arguments: registration.targets))
		_ = try await run {
			try PlumeBridge.sign(appPath: appURL.path, p12: registration.p12)
		}
		progress.finish(.sign)
		succeeded = true
	}
}

extension AppleAccountViewModel {
	/// Checks the team's development certificate (the saved one while Apple still lists it, as it
	/// can be revoked or expire; otherwise a new one, saved) and registers the device and the
	/// app's App IDs. A team at Apple's certificate limit gets a new one only once the user
	/// agrees to revoke one.
	private func register(
		handle: UInt64,
		appURL: URL,
		teamID: String,
		udid: String,
		deviceName: String
	) async throws -> PlumeRegistration {
		let cached = try AppleAccountKeychain.loadCertificate(teamID: teamID)
		var response = try await run {
			try PlumeBridge.register(
				handle: handle,
				appPath: appURL.path,
				teamID: teamID,
				deviceUDID: udid,
				deviceName: deviceName,
				cachedP12: cached,
				allowCertificateReset: false
			)
		}
		if case .limitReached = response {
			guard await confirmCertificateReset() else {
				throw AppleAccountSigningError.certificateResetDeclined
			}
			response = try await run {
				try PlumeBridge.register(
					handle: handle,
					appPath: appURL.path,
					teamID: teamID,
					deviceUDID: udid,
					deviceName: deviceName,
					cachedP12: cached,
					allowCertificateReset: true
				)
			}
		}
		guard case let .ready(registration) = response else {
			throw PlumeBridgeError.invalidResponse
		}
		if registration.created {
			try AppleAccountKeychain.saveCertificate(registration.p12, teamID: teamID)
		}
		return registration
	}

	private func confirmCertificateReset() async -> Bool {
		await withCheckedContinuation { continuation in
			let cancel = UIAlertAction(title: .localized("Cancel"), style: .cancel) { _ in
				continuation.resume(returning: false)
			}
			let revoke = UIAlertAction(title: .localized("Revoke"), style: .destructive) { _ in
				continuation.resume(returning: true)
			}
			UIAlertController.showAlert(
				title: .localized("Development Certificate Limit"),
				message: .localized("This team already has as many development certificates as Apple allows. Feather can revoke one of them to create its own. Apps signed with the revoked certificate, possibly including Feather itself, may stop launching until they are signed again."),
				actions: [cancel, revoke]
			)
		}
	}
}

enum AppleAccountSigningError: Error, LocalizedError {
	case signInRequired
	case sessionRejected(String)
	case teamRequired
	case udidUnavailable(profileDeviceCount: Int)
	case pairingFileWithoutUDID(keys: [String])
	case removeProvisioningUnsupported
	case customEntitlementsUnsupported
	case certificateResetDeclined
	case operationInProgress

	var errorDescription: String? {
		switch self {
		case .signInRequired: "Sign in to your Apple Account in Settings before signing."
		case .sessionRejected(let reason): "The saved Apple Account session could not be used: \(reason) Unless this was a network problem, sign in again in Settings."
		case .teamRequired: "Select a developer team in Settings before signing."
		case .udidUnavailable(let count): "Feather could not determine this device's UDID: its embedded provisioning profile lists \(count) devices, which tells this device apart only when it lists exactly one, and no pairing file has been imported. Import the pairing file in Settings."
		case .pairingFileWithoutUDID(let keys): "The imported pairing file has no UDID entry (its keys: \(keys.joined(separator: ", "))), so Feather cannot tell which device to register. Import a pairing file that includes the UDID."
		case .removeProvisioningUnsupported: "Apple Account signing makes a development signature, which iOS installs only with its embedded provisioning profile. Turn off \"Remove Provisioning\" to sign with an Apple Account."
		case .customEntitlementsUnsupported: "Apple Account signing signs every app and extension with the entitlements of its own provisioning profile, as Impactor does, so a custom entitlements file is not used. Remove it to sign with an Apple Account."
		case .certificateResetDeclined: "The team already has as many development certificates as Apple allows, and none was revoked, so Feather has no certificate to sign with."
		case .operationInProgress: "Another Apple Account operation is still in progress."
		}
	}
}

enum AppleDeviceIdentity {
	/// This device's UDID. Feather's own embedded profile tells it only when the profile lists
	/// exactly one device (a team profile lists every device registered to the team, in no
	/// particular order); otherwise it comes from the imported pairing file.
	static func udid() throws -> String {
		let profileURL = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision")
		let profileDevices = CertificateReader(profileURL).decoded?.ProvisionedDevices ?? []
		if profileDevices.count == 1 {
			return profileDevices[0]
		}
		guard let pairing = NSDictionary(contentsOfFile: HeartbeatManager.pairingFile()) else {
			throw AppleAccountSigningError.udidUnavailable(profileDeviceCount: profileDevices.count)
		}
		guard let udid = pairing["UDID"] as? String else {
			throw AppleAccountSigningError.pairingFileWithoutUDID(keys: pairing.allKeys.map { "\($0)" }.sorted())
		}
		return udid
	}
}
