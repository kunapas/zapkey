// MacConnection.swift — one JSON line out, one JSON line back, over TCP on the local network.

import Foundation
import Network

/// Where the paired Mac lives: its Bonjour name (survives address changes) or a typed-in address.
enum MacEndpoint: Codable, Equatable {
    case service(name: String)
    case host(name: String, port: UInt16)

    var nwEndpoint: NWEndpoint {
        switch self {
        case .service(let name):
            return .service(name: name, type: Proto.serviceType, domain: "local.", interface: nil)
        case .host(let name, let port):
            return .hostPort(host: NWEndpoint.Host(name), port: NWEndpoint.Port(rawValue: port) ?? 47600)
        }
    }
}

enum MacError: Error {
    /// No answer from the Mac within the time allowed.
    case unreachable
    /// The Mac answered with something this app doesn't understand.
    case badReply
}

enum MacClient {
    private static let addressLock = NSLock()
    private static var address: String?

    /// The network address the Mac last answered from. The wake signal is sent there, because a
    /// sleeping Mac can't be looked up by name.
    static var lastAddress: String? {
        addressLock.lock(); defer { addressLock.unlock() }
        return address
    }

    fileprivate static func noteAddress(_ value: String) {
        addressLock.lock(); defer { addressLock.unlock() }
        address = value
    }

    static func send(_ request: [String: Any], to endpoint: MacEndpoint, timeout: TimeInterval) async throws -> [String: Any] {
        var line = try JSONSerialization.data(withJSONObject: request)
        line.append(0x0A)
        let reply = try await Exchange(endpoint: endpoint, request: line, timeout: timeout).run()
        guard let object = (try? JSONSerialization.jsonObject(with: reply)) as? [String: Any] else {
            throw MacError.badReply
        }
        return object
    }
}

/// A single request/reply on its own connection. Everything runs on `queue`.
private final class Exchange: @unchecked Sendable {
    private static let maxReplyBytes = 8 * 1024 * 1024

    private let connection: NWConnection
    private let request: Data
    private let timeout: TimeInterval
    private let queue = DispatchQueue(label: "com.zapkey.exchange")
    private var buffer = Data()
    private var continuation: CheckedContinuation<Data, Error>?

    init(endpoint: MacEndpoint, request: Data, timeout: TimeInterval) {
        let parameters = NWParameters.tcp
        // The Mac is on the local network; never try over mobile data.
        parameters.prohibitedInterfaceTypes = [.cellular]
        connection = NWConnection(to: endpoint.nwEndpoint, using: parameters)
        self.request = request
        self.timeout = timeout
    }

    func run() async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                self.continuation = continuation
                self.connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        if case .hostPort(let host, _)? = self.connection.currentPath?.remoteEndpoint {
                            MacClient.noteAddress("\(host)")
                        }
                        self.sendRequest()
                    case .failed, .cancelled: self.finish(.failure(MacError.unreachable))
                    default: break   // .waiting: keep trying until the timeout
                    }
                }
                self.connection.start(queue: self.queue)
                self.queue.asyncAfter(deadline: .now() + self.timeout) {
                    self.finish(.failure(MacError.unreachable))
                }
            }
        }
    }

    private func sendRequest() {
        connection.send(content: request, completion: .contentProcessed { error in
            if error != nil { self.finish(.failure(MacError.unreachable)) } else { self.receive() }
        })
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, isComplete, error in
            if let data { self.buffer.append(data) }
            if let newline = self.buffer.firstIndex(of: 0x0A) {
                self.finish(.success(Data(self.buffer[self.buffer.startIndex..<newline])))
            } else if error != nil || isComplete || self.buffer.count > Exchange.maxReplyBytes {
                self.finish(.failure(MacError.unreachable))
            } else {
                self.receive()
            }
        }
    }

    private func finish(_ result: Result<Data, Error>) {
        guard let continuation else { return }
        self.continuation = nil
        connection.stateUpdateHandler = nil
        connection.cancel()
        continuation.resume(with: result)
    }
}

/// Wakes a sleeping Mac with the standard "magic packet" (Wake-on-LAN): six 0xFF bytes followed by
/// the Mac's hardware address 16 times. It carries no secret and can only wake the Mac, never
/// unlock it. A Mac listens for it while asleep only if "Wake for network access" is on.
enum Waker {
    static func packet(for address: String) -> Data? {
        let parts = address.split(separator: ":", omittingEmptySubsequences: false)
        let bytes = parts.compactMap { UInt8($0, radix: 16) }
        guard parts.count == 6, bytes.count == 6 else { return nil }
        return Data(repeating: 0xFF, count: 6) + Data((0..<16).flatMap { _ in bytes })
    }

    /// Sends the signal straight to the Mac's last known address, and as a broadcast (which iOS
    /// only lets through for apps with Apple's multicast entitlement; the direct one needs nothing).
    static func send(addresses: [String], lastAddress: String?) async {
        let packets = addresses.compactMap { packet(for: $0) }
        guard !packets.isEmpty else { return }
        let hosts = [lastAddress, "255.255.255.255"].compactMap { $0 }
        let queue = DispatchQueue(label: "com.zapkey.wake")
        var connections: [NWConnection] = []
        for host in hosts {
            for port: UInt16 in [9, 7] {
                guard let port = NWEndpoint.Port(rawValue: port) else { continue }
                let parameters = NWParameters.udp
                parameters.prohibitedInterfaceTypes = [.cellular]
                let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: parameters)
                connection.start(queue: queue)
                connections.append(connection)
            }
        }
        for _ in 0..<3 {
            for connection in connections {
                for packet in packets { connection.send(content: packet, completion: .idempotent) }
            }
            try? await Task.sleep(nanoseconds: 300_000_000)
        }
        connections.forEach { $0.cancel() }
    }
}
