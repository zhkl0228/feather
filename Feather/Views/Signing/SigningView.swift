//
//  SigningView.swift
//  Feather
//
//  Created by samara on 14.04.2025.
//

import SwiftUI
import PhotosUI
import NimbleViews

// MARK: - View
struct SigningView: View {
	@Environment(\.dismiss) var dismiss
	@StateObject private var _optionsManager = OptionsManager.shared
	@StateObject private var _accountModel = AppleAccountViewModel.shared
	
	@State private var _temporaryOptions: Options = OptionsManager.shared.options
	@State private var _temporaryCertificate: Int
	@State private var _isAltPickerPresenting = false
	@State private var _isFilePickerPresenting = false
	@State private var _isImagePickerPresenting = false
	@StateObject private var _progress = SigningProgress()
	@AppStorage("Feather.installationMethod") private var _installationMethod: Int = 0
	@State private var _selectedPhoto: PhotosPickerItem? = nil
	@State var appIcon: UIImage?
	
	// MARK: Fetch
	@FetchRequest(
		entity: CertificatePair.entity(),
		sortDescriptors: [NSSortDescriptor(keyPath: \CertificatePair.date, ascending: false)],
		animation: .snappy
	) private var certificates: FetchedResults<CertificatePair>
	
	private func _selectedCert() -> CertificatePair? {
		guard certificates.indices.contains(_temporaryCertificate) else { return nil }
		return certificates[_temporaryCertificate]
	}
	
	var app: AppInfoPresentable
	
	init(app: AppInfoPresentable) {
		self.app = app
		let storedCert = UserDefaults.standard.integer(forKey: "feather.selectedCert")
		__temporaryCertificate = State(initialValue: storedCert)
	}
		
	// MARK: Body
	var body: some View {
		NBNavigationView("", displayMode: .inline) {
			Form {
				_customizationOptions(for: app)
				_cert()
				_customizationProperties(for: app)
			}
			// Its own room below the form, on any screen: an overlay at a fixed offset covered
			// the form's last rows on some
			.safeAreaInset(edge: .bottom) {
				_bottomBar()
			}

			.toolbar {
				NBToolbarButton(role: .dismiss)
				ToolbarItem(placement: .principal) {
					Image("Glyph")
						.resizable()
						.scaledToFit()
						.frame(height: 38)
				}
				NBToolbarButton(
					.localized("Reset"),
					style: .text,
					placement: .topBarTrailing
				) {
					_temporaryOptions = OptionsManager.shared.options
					appIcon = nil
				}
			}
			.sheet(isPresented: $_isAltPickerPresenting) { SigningAlternativeIconView(app: app, appIcon: $appIcon, isModifing: .constant(true)) }
			.sheet(isPresented: $_isFilePickerPresenting) {
				FileImporterRepresentableView(
					allowedContentTypes:  [.image],
					onDocumentsPicked: { urls in
						guard let selectedFileURL = urls.first else { return }
						self.appIcon = UIImage.fromFile(selectedFileURL)?.resizeToSquare()
					}
				)
				.ignoresSafeArea()
			}
			.photosPicker(isPresented: $_isImagePickerPresenting, selection: $_selectedPhoto)
			.onChange(of: _selectedPhoto) { newValue in
				guard let newValue else { return }
				
				Task {
					if let data = try? await newValue.loadTransferable(type: Data.self),
					   let image = UIImage(data: data)?.resizeToSquare() {
						appIcon = image
					}
				}
			}
			.disabled(_progress.isRunning)
			.animation(.smooth, value: _progress.isRunning)
			.animation(.smooth, value: _progress.failure)
		}
		.onChange(of: _temporaryOptions.signingOption) { option in
			if option == .appleAccount {
				_accountModel.prewarmSigning()
			}
		}
		.onDisappear {
			// A signed app whose installation failed, and was not tried again, is given up on
			_progress.discardTemporarySignedApp()
		}
		.onAppear {
			// The Apple Account session is restored while the options are chosen: it takes seconds
			if _temporaryOptions.signingOption == .appleAccount {
				_accountModel.prewarmSigning()
			}

			// ppq protection
			if
				_optionsManager.options.ppqProtection,
				let identifier = app.identifier,
				let cert = _selectedCert(),
				cert.ppQCheck
			{
				_temporaryOptions.appIdentifier = "\(identifier).\(_optionsManager.options.ppqString)"
			}
			
			if
				let currentBundleId = app.identifier,
				let newBundleId = _temporaryOptions.identifiers[currentBundleId]
			{
				_temporaryOptions.appIdentifier = newBundleId
			}
			
			if
				let currentName = app.name,
				let newName = _temporaryOptions.displayNames[currentName]
			{
				_temporaryOptions.appName = newName
			}
		}
	}
}

// MARK: - Extension: View
extension SigningView {
	@ViewBuilder
	private func _customizationOptions(for app: AppInfoPresentable) -> some View {
		NBSection(.localized("Customization")) {
			Menu {
				Button(.localized("Select Alternative Icon"), systemImage: "app.dashed") { _isAltPickerPresenting = true }
				Button(.localized("Choose from Files"), systemImage: "folder") { _isFilePickerPresenting = true }
				Button(.localized("Choose from Photos"), systemImage: "photo") { _isImagePickerPresenting = true }
			} label: {
				if let icon = appIcon {
					Image(uiImage: icon)
						.appIconStyle()
				} else {
					FRAppIconView(app: app, size: 56)
				}
			}
			
			_infoCell(.localized("Name"), desc: _temporaryOptions.appName ?? app.name) {
				SigningPropertiesView(
					title: .localized("Name"),
					initialValue: _temporaryOptions.appName ?? (app.name ?? ""),
					bindingValue: $_temporaryOptions.appName
				)
			}
			_infoCell(.localized("Identifier"), desc: _temporaryOptions.appIdentifier ?? app.identifier) {
				SigningPropertiesView(
					title: .localized("Identifier"),
					initialValue: _temporaryOptions.appIdentifier ?? (app.identifier ?? ""),
					bindingValue: $_temporaryOptions.appIdentifier
				)
			}
			_infoCell(.localized("Version"), desc: _temporaryOptions.appVersion ?? app.version) {
				SigningPropertiesView(
					title: .localized("Version"),
					initialValue: _temporaryOptions.appVersion ?? (app.version ?? ""),
					bindingValue: $_temporaryOptions.appVersion
				)
			}
		}
	}
	
	@ViewBuilder
	private func _cert() -> some View {
		NBSection(.localized("Signing")) {
			SigningOptionsView.picker(
				.localized("Signing Type"),
				systemImage: "signature",
				selection: $_temporaryOptions.signingOption,
				values: Options.SigningOption.allCases
			)
			if _temporaryOptions.signingOption == .appleAccount {
				NavigationLink(destination: AppleAccountView()) {
					LabeledContent {
						Text(_accountModel.hasSavedAccount ? _accountModel.email : .localized("Not Signed In"))
					} label: {
						Label(.localized("Apple Account"), systemImage: "person.crop.circle")
					}
				}
				LabeledContent(.localized("Team"), value: _accountModel.selectedTeamDisplayName ?? .localized("Select in Settings"))
				if let error = _accountModel.preparationError {
					Label(error, systemImage: "exclamationmark.triangle.fill")
						.font(.footnote)
						.foregroundStyle(.red)
				} else if _accountModel.hasSavedAccount && !_accountModel.isAuthenticated {
					HStack(spacing: 8) {
						ProgressView()
						Text(.localized("Restoring the Apple Account session…"))
							.font(.footnote)
							.foregroundStyle(.secondary)
					}
				}
			} else if let cert = _selectedCert() {
				NavigationLink {
					CertificatesView(selectedCert: $_temporaryCertificate)
				} label: {
					CertificatesCellView(
						cert: cert
					)
				}
			} else {
				Text(.localized("No Certificate"))
					.font(.footnote)
					.foregroundColor(.disabled())
			}
		}
	}
	
	@ViewBuilder
	private func _customizationProperties(for app: AppInfoPresentable) -> some View {
		NBSection(.localized("Advanced")) {
			DisclosureGroup(.localized("Modify")) {
				NavigationLink(.localized("Existing Dylibs")) {
					SigningDylibView(
						app: app,
						options: $_temporaryOptions.optional()
					)
				}
				
				NavigationLink(.localized("Frameworks & PlugIns")) {
					SigningFrameworksView(
						app: app,
						options: $_temporaryOptions.optional()
					)
				}
			
				NavigationLink(.localized("Entitlements") + " (BETA)") {
					SigningEntitlementsView(
						bindingValue: $_temporaryOptions.appEntitlementsFile
					)
				}
				
				NavigationLink(.localized("Tweaks")) {
					SigningTweaksView(
						options: $_temporaryOptions
					)
				}
			}
			
			NavigationLink(.localized("Properties")) {
				Form { SigningOptionsView(
					options: $_temporaryOptions,
					temporaryOptions: _optionsManager.options
				)}
				.navigationTitle(.localized("Properties"))
			}
		}
	}
	
	@ViewBuilder
	private func _infoCell<V: View>(_ title: String, desc: String?, @ViewBuilder destination: () -> V) -> some View {
		NavigationLink {
			destination()
		} label: {
			LabeledContent(title) {
				Text(desc ?? .localized("Unknown"))
			}
		}
	}
}

// MARK: - Extension: View (signing)
extension SigningView {
	/// Below the form: the start button, then the signing's progress, and what to do when it failed
	@ViewBuilder
	private func _bottomBar() -> some View {
		VStack(spacing: 12) {
			if _progress.startedAt != nil {
				SigningProgressView(progress: _progress)
					.padding(14)
					.frame(maxWidth: .infinity, alignment: .leading)
					.background(
						RoundedRectangle(cornerRadius: 16, style: .continuous)
							.fill(Color(UIColor.secondarySystemGroupedBackground))
					)
			}
			if let failure = _progress.failure {
				HStack(spacing: 12) {
					Button {
						UIPasteboard.general.string = failure
					} label: {
						NBSheetButton(title: .localized("Copy Error"))
					}
					Button {
						_retry()
					} label: {
						NBSheetButton(title: .localized("Retry"), style: .prominent)
					}
				}
			} else if _progress.startedAt == nil {
				Toggle(.localized("Install After Signing"), isOn: $_temporaryOptions.post_installAppAfterSigned)
					.font(.subheadline)
				if let blocker = _startBlocker {
					Text(blocker)
						.font(.footnote)
						.foregroundStyle(.secondary)
						.multilineTextAlignment(.center)
				}
				Button {
					_start()
				} label: {
					NBSheetButton(
						title: _temporaryOptions.post_installAppAfterSigned ? .localized("Sign and Install") : .localized("Start Signing"),
						style: .prominent
					)
				}
				.disabled(_startBlocker != nil)
			}
		}
		.buttonStyle(.plain)
		.padding(.horizontal)
		.padding(.vertical, 10)
		.background(.bar)
	}
	
	/// Why signing cannot start with these options, which shows above the start button
	private var _startBlocker: String? {
		switch _temporaryOptions.signingOption {
		case .default:
			_selectedCert() == nil ? .localized("Import a certificate in Settings to sign with it.") : nil
		case .appleAccount:
			if !_accountModel.hasSavedAccount {
				.localized("Sign in to an Apple Account to sign with it.")
			} else if _accountModel.selectedTeamID == nil {
				.localized("Select a team for the Apple Account.")
			} else {
				nil
			}
		case .onlyModify:
			nil
		}
	}
	
	/// Whether the app is installed here after signing, with idevice: an installation with the
	/// server method goes on in the library's install sheet
	private var _installsInPlace: Bool {
		_temporaryOptions.post_installAppAfterSigned && _installationMethod == 1
	}
	
	private func _start() {
		UIImpactFeedbackGenerator(style: .light).impactOccurred()
		let installsInPlace = _installsInPlace
		FR.signPackageFile(
			app,
			using: _temporaryOptions,
			icon: appIcon,
			certificate: _selectedCert(),
			install: installsInPlace,
			progress: _progress
		) { error in
			_finished(error, installedInPlace: installsInPlace)
		}
	}
	
	/// Tries again: only the installation, when the signing succeeded and the installation failed
	private func _retry() {
		guard _progress.signedAppURL != nil, _installsInPlace else {
			_start()
			return
		}
		let progress = _progress
		progress.beginInstallAgain()
		Task {
			do {
				try await FR.installSigned(progress: progress)
				progress.discardTemporarySignedApp()
				progress.complete()
				_finished(nil, installedInPlace: true)
			} catch {
				progress.fail(error)
				_finished(error, installedInPlace: true)
			}
		}
	}
	
	private func _finished(_ error: Error?, installedInPlace: Bool) {
		guard error == nil else {
			UINotificationFeedbackGenerator().notificationOccurred(.error)
			return
		}
		UINotificationFeedbackGenerator().notificationOccurred(.success)
		if
			_temporaryOptions.post_deleteAppAfterSigned,
			!app.isSigned
		{
			Storage.shared.deleteApp(for: app)
		}
		let installsInLibrary = _temporaryOptions.post_installAppAfterSigned && !installedInPlace
		// A moment to see that it is done, and how long it took
		DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
			dismiss()
			if installsInLibrary {
				DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
					NotificationCenter.default.post(name: Notification.Name("Feather.installApp"), object: nil)
				}
			}
		}
	}
}
