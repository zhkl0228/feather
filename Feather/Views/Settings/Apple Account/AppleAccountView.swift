import SwiftUI

struct AppleAccountView: View {
	@StateObject private var _model = AppleAccountViewModel.shared

	var body: some View {
		Form {
			if _model.isAuthenticated {
				Section {
					LabeledContent(.localized("Account"), value: _model.email)
					if !_model.teams.isEmpty {
						Menu {
							ForEach(_model.teams) { team in
								Button(team.name) {
									_model.selectTeam(team.id)
								}
							}
						} label: {
							LabeledContent(.localized("Team"), value: _model.selectedTeamDisplayName ?? .localized("Select a Team"))
						}
					}
					Button(.localized("Sign Out"), role: .destructive) {
						_model.signOut()
					}
					.disabled(_model.isBusy)
				} footer: {
					Text(.localized("The ADSID and Xcode token are stored in this device's Keychain. Your Apple password is never saved."))
				}
			} else {
				Section {
					TextField(.localized("Apple Account"), text: $_model.email)
						.textContentType(.username)
						.keyboardType(.emailAddress)
						.autocapitalization(.none)
						.autocorrectionDisabled()
					SecureField(.localized("Password"), text: $_model.password)
						.textContentType(.password)
					Button(.localized("Sign In")) {
						Task { await _model.login() }
					}
					.disabled(_model.email.isEmpty || _model.password.isEmpty || _model.isBusy)
				} footer: {
					Text(.localized("Credentials go directly to Apple. Only Impactor's remote-anisette-v3 service is used for device provisioning data; your password and tokens are not sent to a Feather server."))
				}

				if _model.needs2FA {
					Section {
						TextField(.localized("Two-Factor Code"), text: $_model.verificationCode)
							.keyboardType(.numberPad)
							.textContentType(.oneTimeCode)
						Button(.localized("Verify")) {
							Task { await _model.submitVerificationCode() }
						}
						.disabled(_model.verificationCode.isEmpty || _model.isBusy)
						Button(.localized("Cancel"), role: .cancel) {
							_model.signOut()
						}
						.disabled(_model.isBusy)
						ForEach(_model.phoneNumbers) { phone in
							Button(String.localized("Send SMS to %@", arguments: phone.number)) {
								Task { await _model.requestSMS(phoneID: phone.id) }
							}
							.disabled(_model.isBusy)
						}
					}
				}
			}

			if _model.isBusy {
				Section {
					HStack {
						ProgressView()
						Text(_model.status)
					}
				}
			} else if !_model.status.isEmpty {
				Section { Text(_model.status) }
			}

			if let error = _model.error {
				Section {
					Text(error)
						.foregroundStyle(.red)
						.textSelection(.enabled)
				}
			}
		}
		.navigationTitle(.localized("Apple Account"))
		.task { await _model.restore() }
	}
}
