//
//  DeviceInstaller.swift
//  Feather
//

import Foundation
import NetworkExtension
import IDeviceSwift

/// Installs an app with idevice: its signed bundle goes to the device as it is, installed as a
/// Developer app (as Xcode and Impactor install), which replaces the app even while it runs in
/// the background; no .ipa is packaged for it.
enum DeviceInstaller {
	/// The route to this device's services, and from iOS 17.4 its RemoteXPC tunnel: what an
	/// installation needs before it sends anything, which takes a moment to set up
	struct Connection {
		/// Feather's own loopback tunnel, to stop once done; nil when LocalDevVPN's was up
		fileprivate let tunnel: NETunnelProviderManager?
		fileprivate let rsdTunnelReady: Bool
	}

	static func connect() async throws -> Connection {
		// LocalDevVPN's tunnel when it is on, otherwise Feather's own for as long as the
		// installation takes
		let tunnel = try await LoopbackTunnel.start()
		do {
			if tunnel != nil {
				// Before iOS 17.4 the installer goes through the heartbeat's session, which could
				// not connect without a tunnel
				HeartbeatManager.shared.start(true)
			}
			let isRsd = HeartbeatManager.shared.isRsd
			if isRsd {
				try HeartbeatManager.shared.ensureRSDTunnel()
			}
			return Connection(tunnel: tunnel, rsdTunnelReady: isRsd)
		} catch {
			if let tunnel {
				LoopbackTunnel.stop(tunnel)
			}
			throw error
		}
	}

	static func disconnect(_ connection: Connection) {
		if let tunnel = connection.tunnel {
			LoopbackTunnel.stop(tunnel)
		}
	}

	/// Installs the app at `appURL` through `connection`, made ahead while something else was
	/// done, or through one it makes; either is closed once done.
	static func install(
		appAt appURL: URL,
		viewModel: InstallerStatusViewModel,
		connection: Connection? = nil
	) async throws {
		let connection = if let connection { connection } else { try await connect() }
		defer { disconnect(connection) }
		let isFeather = Bundle(url: appURL)?.bundleIdentifier == Bundle.main.bundleIdentifier
		let proxy = await InstallationProxy(viewModel: viewModel)
		try await proxy.install(at: appURL, suspend: isFeather, rsdTunnelReady: connection.rsdTunnelReady)
	}
}
