//
//  SourcesCellView.swift
//  Feather
//
//  Created by samara on 1.05.2025.
//

import SwiftUI
import NimbleViews
import NukeUI
import AltSourceKit

// MARK: - View
struct SourcesCellView: View {
	@Environment(\.horizontalSizeClass) private var horizontalSizeClass
	
	var source: AltSource
	/// The source as last fetched, nil until it is
	var repository: ASRepository?
	
	// MARK: Body
	var body: some View {
		let isRegular = horizontalSizeClass != .compact
		
		FRIconCellView(
			title: source.name ?? .localized("Unknown"),
			subtitle: _subtitle,
			iconUrl: source.iconURL
		)
		.padding(isRegular ? 12 : 0)
		.background(
			isRegular
				? RoundedRectangle(cornerRadius: 18, style: .continuous)
				.fill(Color(.quaternarySystemFill))
				: nil
		)
		.swipeActions {
			_actions(for: source)
			_contextActions(for: source)
		}
		.contextMenu {
			_contextActions(for: source)
			Divider()
			_actions(for: source)
		}
	}
}

// MARK: - Extension: Subtitle
extension SourcesCellView {
	/// The newest version the source lists, so that a refresh shows what changed: its most
	/// recently updated app's version and how long ago (with the app's name when the source
	/// has more than one); the source's URL until it has been fetched.
	private var _subtitle: String {
		guard
			let repository,
			let app = repository.apps.max(by: {
				($0.currentDate?.date ?? .distantPast) < ($1.currentDate?.date ?? .distantPast)
			})
		else {
			return source.sourceURL?.absoluteString ?? ""
		}
		var parts: [String] = []
		if repository.apps.count > 1 {
			parts.append(app.currentName)
		}
		if let version = app.currentVersion {
			parts.append(version)
		}
		if let date = app.currentDate?.date {
			parts.append(date.formatted(.relative(presentation: .named)))
		}
		return parts.joined(separator: " · ")
	}
}

// MARK: - Extension: View
extension SourcesCellView {
	@ViewBuilder
	private func _actions(for source: AltSource) -> some View {
		Button(.localized("Delete"), systemImage: "trash", role: .destructive) {
			Storage.shared.deleteSource(for: source)
		}
	}
	
	@ViewBuilder
	private func _contextActions(for source: AltSource) -> some View {
		Button(.localized("Copy"), systemImage: "doc.on.clipboard") {
			UIPasteboard.general.string = source.sourceURL?.absoluteString
		}
	}
}
