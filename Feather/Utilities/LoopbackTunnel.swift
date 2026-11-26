//
//  LoopbackTunnel.swift
//  Feather
//

import Foundation
import NetworkExtension

/// Feather's own loopback tunnel (the LoopbackTunnel extension): the route to this device's
/// services at 10.7.0.1 that the idevice installer needs, which LocalDevVPN gives otherwise.
/// As iSH does for its JIT, a tunnel already up (LocalDevVPN's) is used as it is, and the one
/// Feather starts is stopped once the installation is done: iOS keeps one VPN on at a time, so
/// it takes the place of any other (a proxy's) while it runs.
enum LoopbackTunnel {
	private static var providerBundleIdentifier: String {
		Bundle.main.bundleIdentifier! + ".LoopbackTunnel"
	}

	/// Starts Feather's tunnel unless one already reaches 10.7.0.1. Returns the tunnel it
	/// started, to `stop` once done, or nil when one was up already.
	static func start() async throws -> NETunnelProviderManager? {
		if try isUp() {
			return nil
		}
		let manager = try await configuration()
		try manager.connection.startVPNTunnel()
		for _ in 0..<150 {
			if manager.connection.status == .connected {
				return manager
			}
			try await Task.sleep(for: .milliseconds(100))
		}
		let status = manager.connection.status
		manager.connection.stopVPNTunnel()
		throw LoopbackTunnelError.notConnected(status: status)
	}

	static func stop(_ manager: NETunnelProviderManager) {
		manager.connection.stopVPNTunnel()
	}

	/// Whether 10.7.0.1 is routed through a loopback tunnel: a connection to RemoteXPC's port
	/// is answered there, accepted or refused, in well under a second; with no tunnel the
	/// address leads nowhere.
	private static func isUp() throws -> Bool {
		let fd = socket(AF_INET, SOCK_STREAM, 0)
		guard fd >= 0 else {
			throw LoopbackTunnelError.socket(errno: errno)
		}
		defer { close(fd) }
		_ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
		var peer = sockaddr_in()
		peer.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
		peer.sin_family = sa_family_t(AF_INET)
		peer.sin_port = in_port_t(49152).bigEndian
		inet_pton(AF_INET, "10.7.0.1", &peer.sin_addr)
		var error = withUnsafePointer(to: &peer) {
			$0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
				connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 ? 0 : errno
			}
		}
		if error == EINPROGRESS {
			var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
			if poll(&descriptor, 1, 1000) == 1 {
				var length = socklen_t(MemoryLayout<Int32>.size)
				getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
			}
		}
		return error == 0 || error == ECONNREFUSED
	}

	/// Feather's tunnel configuration, made the first time (iOS asks to allow it), enabled
	/// and loaded.
	private static func configuration() async throws -> NETunnelProviderManager {
		let managers = try await NETunnelProviderManager.loadAllFromPreferences()
		let manager = managers.first {
			($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleIdentifier
		} ?? {
			let manager = NETunnelProviderManager()
			let configuration = NETunnelProviderProtocol()
			configuration.providerBundleIdentifier = providerBundleIdentifier
			configuration.serverAddress = "10.7.0.1 (this device)"
			manager.protocolConfiguration = configuration
			manager.localizedDescription = "Feather loopback"
			return manager
		}()
		if !manager.isEnabled {
			manager.isEnabled = true
			try await manager.saveToPreferences()
			// A configuration saved is loaded again before it is started
			try await manager.loadFromPreferences()
		}
		return manager
	}
}

enum LoopbackTunnelError: Error, LocalizedError {
	case socket(errno: Int32)
	case notConnected(status: NEVPNStatus)

	var errorDescription: String? {
		switch self {
		case .socket(let errno):
			"Feather could not open a socket to look for a loopback tunnel: \(String(cString: strerror(errno)))."
		case .notConnected(let status):
			"Feather's loopback tunnel did not connect in 15 seconds (VPN status \(status.rawValue))."
		}
	}
}
