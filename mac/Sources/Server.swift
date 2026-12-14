// Server.swift — TCP listener (advertised over Bonjour as _zapkey._tcp) speaking line-delimited JSON.

import Foundation
import Network

final class Server {
    /// `peer` is the address of the client that sent the request.
    typealias Handler = (_ request: [String: Any], _ peer: String, _ reply: @escaping ([String: Any]) -> Void) -> Void

    static let serviceType = "_zapkey._tcp"
    private static let maxRequestBytes = 16 * 1024
    private static let maxConnections = 16

    private let listener: NWListener
    private let handler: Handler
    private var active = 0

    var port: UInt16 { listener.port?.rawValue ?? 0 }

    /// `port == 0` asks the system for any free port.
    init(port: UInt16, serviceName: String, handler: @escaping Handler) throws {
        let params = NWParameters.tcp
        // Only devices on the same local network may connect; nothing routed in from elsewhere.
        params.acceptLocalOnly = true
        params.allowLocalEndpointReuse = true
        let endpointPort: NWEndpoint.Port = port == 0 ? .any : (NWEndpoint.Port(rawValue: port) ?? .any)
        listener = try NWListener(using: params, on: endpointPort)
        listener.service = NWListener.Service(name: serviceName, type: Server.serviceType)
        self.handler = handler
    }

    func start(onReady: @escaping () -> Void, onFailure: @escaping (String) -> Void) {
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready: onReady()
            case .failed(let error): onFailure(error.localizedDescription)
            default: break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in self?.accept(connection) }
        listener.start(queue: .main)
    }

    func stop() {
        listener.stateUpdateHandler = nil
        listener.cancel()
    }

    private func accept(_ connection: NWConnection) {
        guard active < Server.maxConnections else { connection.cancel(); return }
        active += 1
        var closed = false
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .cancelled, .failed:
                if !closed { closed = true; self?.active -= 1 }
                if case .failed = state { connection.cancel() }
            default: break
            }
        }
        connection.start(queue: .main)
        // A client gets 10 seconds to send its one request line.
        let timeout = DispatchWorkItem { connection.cancel() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 10, execute: timeout)
        read(connection, buffer: Data(), timeout: timeout)
    }

    private func read(_ connection: NWConnection, buffer: Data, timeout: DispatchWorkItem) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            guard let self else { connection.cancel(); return }
            var buffer = buffer
            if let data { buffer.append(data) }
            if let newline = buffer.firstIndex(of: 0x0A) {
                timeout.cancel()
                let line = Data(buffer[buffer.startIndex..<newline])
                // The size limit applies to the finished line too, before anything parses it.
                guard line.count <= Server.maxRequestBytes else { connection.cancel(); return }
                guard let request = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else {
                    self.send(connection, ["ok": false, "error": "bad_request"]); return
                }
                var peer = ""
                if case .hostPort(let host, _) = connection.endpoint { peer = "\(host)" }
                self.handler(request, peer) { response in self.send(connection, response) }
                return
            }
            if error != nil || isComplete || buffer.count > Server.maxRequestBytes {
                timeout.cancel()
                connection.cancel()
                return
            }
            self.read(connection, buffer: buffer, timeout: timeout)
        }
    }

    private func send(_ connection: NWConnection, _ response: [String: Any]) {
        var data = (try? JSONSerialization.data(withJSONObject: response)) ?? Data("{\"ok\":false}".utf8)
        data.append(0x0A)
        connection.send(content: data, completion: .contentProcessed { _ in connection.cancel() })
    }
}
