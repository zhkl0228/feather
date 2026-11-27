//
//  SigningProgress.swift
//  Feather
//

import Foundation
import Combine
import OSLog
import IDeviceSwift

/// What a signing, and the installation after it, has done, step by step: the signing view shows
/// it, and each step's time goes to the log.
@MainActor
final class SigningProgress: ObservableObject {
	enum Step: Hashable {
		case account
		case prepare
		case register
		case profiles
		case sign
		case save
		case upload
		case install

		var title: String {
			switch self {
			case .account: .localized("Apple Account")
			case .prepare: .localized("Prepare the App")
			case .register: .localized("Certificate, Device and App IDs")
			case .profiles: .localized("Provisioning Profiles")
			case .sign: .localized("Sign")
			case .save: .localized("Save")
			case .upload: .localized("Send to the Device")
			case .install: .localized("Install")
			}
		}

		/// The steps of a signing with `option`, and of installing the app with idevice after it:
		/// an app installed so is not saved to the library
		static func steps(for option: Options.SigningOption, install: Bool) -> [Step] {
			let signing: [Step] = switch option {
			case .appleAccount: [.account, .prepare, .register, .profiles, .sign]
			case .onlyModify: [.prepare]
			default: [.prepare, .sign]
			}
			return install ? signing + [.upload, .install] : signing + [.save]
		}
	}

	enum State: Equatable {
		case pending
		case running(since: Date)
		case done(seconds: TimeInterval)
		case failed
	}

	struct Item: Identifiable {
		let step: Step
		var state: State = .pending
		var detail: String?
		var id: Step { step }
	}

	@Published private(set) var items: [Item] = []
	@Published private(set) var startedAt: Date?
	/// The whole time, once everything has succeeded
	@Published private(set) var finishedIn: TimeInterval?
	/// Why it failed, once it has
	@Published private(set) var failure: String?
	/// The signed app, once it is: a failed installation is tried again with it, without signing
	/// again
	private(set) var signedAppURL: URL?
	/// Whether the signed app is in its temporary directory, not in the library: it is removed
	/// once installed, or once given up on
	private(set) var signedAppIsTemporary = false
	private var _label = ""
	private var _installer: AnyCancellable?

	var isRunning: Bool {
		startedAt != nil && finishedIn == nil && failure == nil
	}

	func begin(_ steps: [Step], label: String) {
		items = steps.map { Item(step: $0) }
		startedAt = .now
		finishedIn = nil
		failure = nil
		signedAppURL = nil
		signedAppIsTemporary = false
		_label = label
	}

	func signed(_ appURL: URL, temporary: Bool) {
		signedAppURL = appURL
		signedAppIsTemporary = temporary
	}

	/// Removes the signed app's temporary directory, when it is in one
	func discardTemporarySignedApp() {
		guard signedAppIsTemporary, let signedAppURL else { return }
		let directory = signedAppURL.deletingLastPathComponent()
		do {
			try FileManager.default.removeItem(at: directory)
		} catch {
			Logger.signing.error("Cannot remove \(directory.path, privacy: .public): \(error.localizedDescription, privacy: .public)")
		}
		self.signedAppURL = nil
		signedAppIsTemporary = false
	}

	/// Starts over at the installation, after it failed: the signing's steps stay done
	func beginInstallAgain() {
		for index in items.indices where [.upload, .install].contains(items[index].step) {
			items[index] = Item(step: items[index].step)
		}
		startedAt = .now
		finishedIn = nil
		failure = nil
	}

	func start(_ step: Step, detail: String? = nil) {
		_update(step) {
			$0.state = .running(since: .now)
			$0.detail = detail
		}
	}

	func finish(_ step: Step, detail: String? = nil) {
		let label = _label
		_update(step) {
			guard case let .running(since) = $0.state else {
				preconditionFailure("\(step) finished without having started")
			}
			let seconds = Date.now.timeIntervalSince(since)
			$0.state = .done(seconds: seconds)
			if let detail {
				$0.detail = detail
			}
			Logger.signing.info("[\(label, privacy: .public)] \(step.title, privacy: .public): \(seconds, format: .fixed(precision: 3), privacy: .public) s")
		}
	}

	/// Shows an idevice installation's progress, which `viewModel` reports, in the upload and
	/// install steps
	func follow(_ viewModel: InstallerStatusViewModel) {
		_installer = viewModel.$status
			.combineLatest(viewModel.$uploadProgress)
			.receive(on: DispatchQueue.main)
			.sink { [weak self] status, upload in
				guard let self else { return }
				switch status {
				case .sendingPayload:
					_update(.upload) { $0.detail = "\(Int(upload * 100))%" }
				case .installing:
					if case .running = items.first(where: { $0.step == .upload })?.state {
						finish(.upload, detail: "100%")
						start(.install)
					}
				default:
					break
				}
			}
	}

	func stopFollowing() {
		_installer = nil
	}

	/// Marks the installation done once idevice returned: the install step may not have started
	/// yet, as `follow` sees the status change a moment after it is made
	func installFinished() {
		if case .running = items.first(where: { $0.step == .upload })?.state {
			finish(.upload, detail: "100%")
			start(.install)
		}
		finish(.install)
	}

	/// Marks the step under way as failed
	func fail(_ error: Error) {
		let message = error.localizedDescription
		if let index = items.firstIndex(where: { if case .running = $0.state { true } else { false } }) {
			items[index].state = .failed
		}
		failure = message
		Logger.signing.error("[\(self._label, privacy: .public)] failed: \(message, privacy: .public)")
	}

	func complete() {
		guard let startedAt else {
			preconditionFailure("completed without having begun")
		}
		let seconds = Date.now.timeIntervalSince(startedAt)
		finishedIn = seconds
		Logger.signing.info("[\(self._label, privacy: .public)] done in \(seconds, format: .fixed(precision: 3), privacy: .public) s")
	}

	private func _update(_ step: Step, _ change: (inout Item) -> Void) {
		guard let index = items.firstIndex(where: { $0.step == step }) else {
			preconditionFailure("\(step) is not a step of this signing")
		}
		change(&items[index])
	}
}
