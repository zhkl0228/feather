//
//  FR.swift
//  Feather
//
//  Created by samara on 22.04.2025.
//

import Foundation.NSURL
import UIKit.UIImage
import ZsignC
import NimbleJSON
import AltSourceKit
import IDeviceSwift

enum FR {
	static func handlePackageFile(
		_ ipa: URL,
		download: Download? = nil,
		sourceProvenance: SourceAppProvenance? = nil,
		completion: @escaping (Error?) -> Void
	) {
		Task.detached {
			let handler = AppFileHandler(
				file: ipa,
				download: download,
				sourceProvenance: sourceProvenance
			)
			
			do {
				try await handler.copy()
				try await handler.extract()
				try await handler.move()
				try await handler.addToDatabase()
				try? await handler.clean()
				await MainActor.run {
					completion(nil)
				}
			} catch {
				try? await handler.clean()
				await MainActor.run {
					completion(error)
				}
			}
		}
	}
	
	/// Signs `app` and, when `install` is set, installs it with idevice, which `progress` shows
	/// step by step
	static func signPackageFile(
		_ app: AppInfoPresentable,
		using options: Options,
		icon: UIImage?,
		certificate: CertificatePair?,
		install: Bool,
		progress: SigningProgress,
		completion: @escaping (Error?) -> Void
	) {
		Task.detached {
			let handler = SigningHandler(app: app, options: options)
			handler.appCertificate = certificate
			handler.appIcon = icon
			handler.progress = progress
			// The route to the device is set up while the app is signed, when it is installed
			// after: it takes a moment
			let connecting: Task<DeviceInstaller.Connection, Error>? = install
				? Task { try await DeviceInstaller.connect() }
				: nil
			await progress.begin(
				SigningProgress.Step.steps(for: options.signingOption, install: install),
				label: app.name ?? app.identifier ?? "app"
			)
			
			do {
				if options.signingOption == .appleAccount {
					await progress.start(.account)
					try await handler.prepareAccount()
					await progress.finish(.account)
				}
				await progress.start(.prepare)
				try await handler.copy()
				try await handler.modify()
				await progress.finish(.prepare)
				try await handler.sign()
				if install {
					// Installed from where it was signed, and not kept in the library
					guard let workingAppURL = handler.workingAppURL else {
						throw SigningFileHandlerError.appNotFound
					}
					await progress.signed(workingAppURL, temporary: true)
					try await installSigned(progress: progress, connecting: connecting)
					await progress.discardTemporarySignedApp()
				} else {
					await progress.start(.save)
					try await handler.save()
					await progress.finish(.save)
					if let signedAppURL = handler.signedAppURL {
						await progress.signed(signedAppURL, temporary: false)
					}
					try? await handler.clean()
				}
				await progress.complete()
				await MainActor.run {
					completion(nil)
				}
			} catch {
				// A signed app whose installation failed stays, to be installed again, until the
				// signing view is closed
				if await !progress.signedAppIsTemporary {
					try? await handler.clean()
				}
				// A connection the installation did not get to use; one it used is closed already,
				// and closing it again does nothing. Failing to connect is not this error.
				if let connecting, let connection = try? await connecting.value {
					DeviceInstaller.disconnect(connection)
				}
				await progress.fail(error)
				await MainActor.run {
					completion(error)
				}
			}
		}
	}
	
	/// Installs the app `progress`'s signing saved with idevice, through the upload and install
	/// steps: after the signing, through the connection `connecting` makes meanwhile, or again
	/// after a failed installation
	static func installSigned(
		progress: SigningProgress,
		connecting: Task<DeviceInstaller.Connection, Error>? = nil
	) async throws {
		guard let appURL = await progress.signedAppURL else {
			throw SigningFileHandlerError.appNotFound
		}
		let viewModel = InstallerStatusViewModel(isIdevice: true)
		await progress.follow(viewModel)
		await progress.start(.upload)
		do {
			let connection = if let connecting { try await connecting.value } else { try await DeviceInstaller.connect() }
			try await DeviceInstaller.install(appAt: appURL, viewModel: viewModel, connection: connection)
		} catch {
			await progress.stopFollowing()
			throw error
		}
		await progress.stopFollowing()
		await progress.installFinished()
	}
	
	static func handleCertificateFiles(
		p12URL: URL,
		provisionURL: URL,
		p12Password: String,
		certificateName: String = "",
		isDefault: Bool = false,
		completion: @escaping (Error?) -> Void
	) {
		Task.detached {
			let handler = CertificateFileHandler(
				key: p12URL,
				provision: provisionURL,
				password: p12Password,
				nickname: certificateName.isEmpty ? nil : certificateName,
				isDefault: isDefault
			)
			
			do {
				try await handler.copy()
				try await handler.addToDatabase()
				await MainActor.run {
					completion(nil)
				}
			} catch {
				await MainActor.run {
					completion(error)
				}
			}
		}
	}
	
	static func checkPasswordForCertificate(
		for key: URL,
		with password: String,
		using provision: URL
	) -> Bool {
		defer {
			password_check_fix_free(provision.path)
		}
		
		password_check_fix(provision.path)
		
		if (!p12_password_check(key.path, password)) {
			return false
		}
		
		return true
	}
	
	/// Keeps an imported pairing file where its kind is read from: an RPPairing file (iOS 17.4
	/// and later) apart from a lockdown pairing record, which Impactor overwrites each time it
	/// installs Feather from a computer.
	static func movePairing(_ url: URL) throws {
		let fileManager = FileManager.default
		let dest = URL(fileURLWithPath: try HeartbeatManager.pairingFileKind(atPath: url.path).path)
		
		try fileManager.removeFileIfNeeded(at: dest)
		try fileManager.copyItem(at: url, to: dest)
		
		HeartbeatManager.shared.start(true)
	}
	
	static func downloadSSLCertificates(
		from urlString: String,
		completion: @escaping (Bool) -> Void
	) {
		let generator = UINotificationFeedbackGenerator()
		generator.prepare()
		
		NBFetchService().fetch(from: urlString) { (result: Result<ServerView.ServerPackModel, Error>) in
			switch result {
			case .success(let pack):
				do {
					try FileManager.forceWrite(content: pack.key, to: "server.pem")
					try FileManager.forceWrite(content: pack.cert, to: "server.crt")
					try FileManager.forceWrite(content: pack.info.domains.commonName, to: "commonName.txt")
					generator.notificationOccurred(.success)
					completion(true)
				} catch {
					completion(false)
				}
			case .failure(_):
				completion(false)
			}
		}
	}
	
	static func handleSource(
		_ urlString: String,
		competion: @escaping () -> Void
	) {
		guard let url = URL(string: urlString) else { return }
		
		NBFetchService().fetch<ASRepository>(from: url) { (result: Result<ASRepository, Error>) in
			switch result {
			case .success(let data):
				let id = data.id ?? url.absoluteString
				
				if !Storage.shared.sourceExists(id) {
					Storage.shared.addSource(url, repository: data, id: id) { _ in
						competion()
					}
				} else {
					DispatchQueue.main.async {
						UIAlertController.showAlertWithOk(title: .localized("Error"), message: .localized("Repository already added."))
					}
				}
			case .failure(let error):
				DispatchQueue.main.async {
					UIAlertController.showAlertWithOk(title: .localized("Error"), message: error.localizedDescription)
				}
			}
		}
	}
	
	static func exportCertificateAndOpenUrl(using template: String) {
		// Helper that performs the export for a given certificate
		func performExport(for certificate: CertificatePair) {
			guard
				let certificateKeyFile = Storage.shared.getFile(.certificate, from: certificate),
				let certificateKeyFileData = try? Data(contentsOf: certificateKeyFile)
			else {
				return
			}
			
			let base64encodedCert = certificateKeyFileData.base64EncodedString()
			
			var allowedQueryParamAndKey = NSCharacterSet.urlQueryAllowed
			allowedQueryParamAndKey.remove(charactersIn: ";/?:@&=+$, ")
			
			guard let encodedCert = base64encodedCert.addingPercentEncoding(withAllowedCharacters: allowedQueryParamAndKey) else {
				return
			}
			
			let urlStr = template
				.replacingOccurrences(of: "$(BASE64_CERT)", with: encodedCert)
				.replacingOccurrences(of: "$(PASSWORD)", with: certificate.password ?? "")
			
			guard let callbackUrl = URL(string: urlStr) else {
				return
			}
			
			UIApplication.shared.open(callbackUrl)
		}
		
		let certificates = Storage.shared.getAllCertificates()
		guard !certificates.isEmpty else { return }
		
		DispatchQueue.main.async {
			var selectionActions: [UIAlertAction] = []
			
			for cert in certificates {
				var title: String
				let decoded = Storage.shared.getProvisionFileDecoded(for: cert)
				
				title = cert.nickname ?? decoded?.Name ?? .localized("Unknown")
				
				if let getTaskAllow = decoded?.Entitlements?["get-task-allow"]?.value as? Bool, getTaskAllow == true {
					title = "🐞 \(title)"
				}
				
				let selectAction = UIAlertAction(title: title, style: .default) { _ in
					performExport(for: cert)
				}
				selectionActions.append(selectAction)
			}
			
			UIAlertController.showAlertWithCancel(
				title: .localized("Export Certificate"),
				message: .localized("Do you want to export your certificate to an external app? That app will be able to sign apps using your certificate."),
				style: .alert,
				actions: selectionActions
			)
		}
	}
}
