//
//  SigningProgressView.swift
//  Feather
//

import SwiftUI

/// A signing's steps as they go: each one's state, detail and time
struct SigningProgressView: View {
	@ObservedObject var progress: SigningProgress

	var body: some View {
		VStack(alignment: .leading, spacing: 10) {
			_header()
			ForEach(progress.items) { item in
				HStack(spacing: 10) {
					_icon(for: item.state)
						.frame(width: 22)
					VStack(alignment: .leading, spacing: 1) {
						Text(item.step.title)
							.font(.subheadline)
							.foregroundStyle(item.state == .pending ? .secondary : .primary)
						if let detail = item.detail {
							Text(detail)
								.font(.caption)
								.foregroundStyle(.secondary)
						}
					}
					Spacer(minLength: 8)
					_time(for: item.state)
						.font(.caption.monospacedDigit())
						.foregroundStyle(.secondary)
				}
			}
			if let failure = progress.failure {
				Text(failure)
					.font(.footnote)
					.foregroundStyle(.red)
					.textSelection(.enabled)
					.fixedSize(horizontal: false, vertical: true)
			}
		}
		.animation(.smooth, value: progress.items.map(\.state))
	}

	@ViewBuilder
	private func _header() -> some View {
		if let finishedIn = progress.finishedIn {
			Label(String.localized("Done in %@", arguments: Self._seconds(finishedIn)), systemImage: "checkmark.seal.fill")
				.font(.headline)
				.foregroundStyle(.green)
		} else if progress.failure != nil {
			Label(.localized("Failed"), systemImage: "exclamationmark.triangle.fill")
				.font(.headline)
				.foregroundStyle(.red)
		} else if let startedAt = progress.startedAt {
			TimelineView(.periodic(from: startedAt, by: 0.1)) { context in
				Label(
					String.localized("Working… %@", arguments: Self._seconds(context.date.timeIntervalSince(startedAt))),
					systemImage: "signature"
				)
				.font(.headline.monospacedDigit())
			}
		}
	}

	@ViewBuilder
	private func _icon(for state: SigningProgress.State) -> some View {
		switch state {
		case .pending:
			Image(systemName: "circle")
				.foregroundStyle(.tertiary)
		case .running:
			ProgressView()
				.controlSize(.small)
		case .done:
			Image(systemName: "checkmark.circle.fill")
				.foregroundStyle(.green)
		case .failed:
			Image(systemName: "xmark.circle.fill")
				.foregroundStyle(.red)
		}
	}

	@ViewBuilder
	private func _time(for state: SigningProgress.State) -> some View {
		switch state {
		case .running(let since):
			TimelineView(.periodic(from: since, by: 0.1)) { context in
				Text(Self._seconds(context.date.timeIntervalSince(since)))
			}
		case .done(let seconds):
			Text(Self._seconds(seconds))
		case .pending, .failed:
			EmptyView()
		}
	}

	private static func _seconds(_ seconds: TimeInterval) -> String {
		String(format: "%.1f s", seconds)
	}
}
