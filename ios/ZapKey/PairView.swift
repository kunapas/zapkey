// PairView.swift — find the Mac on the network, type its code, compare fingerprints.

import Network
import SwiftUI

/// Lists Macs running ZapKey on this network (Bonjour).
@MainActor
final class MacBrowser: ObservableObject {
    @Published private(set) var names: [String] = []
    private var browser: NWBrowser?

    func start() {
        guard browser == nil else { return }
        let browser = NWBrowser(for: .bonjour(type: Proto.serviceType, domain: nil), using: .tcp)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let found = results.compactMap { result -> String? in
                if case .service(let name, _, _, _) = result.endpoint { return name }
                return nil
            }.sorted()
            Task { @MainActor in self?.names = found }
        }
        browser.start(queue: .main)
        self.browser = browser
    }

    func stop() {
        browser?.cancel()
        browser = nil
    }
}

struct PairView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @StateObject private var browser = MacBrowser()

    @State private var selected: String?
    @State private var host = ""
    @State private var port = String(Proto.defaultPort)
    @State private var code = ""
    @State private var status = ""
    @State private var working = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Macs on this Wi-Fi") {
                    if browser.names.isEmpty {
                        Text("Searching…").foregroundStyle(.secondary)
                    }
                    ForEach(browser.names, id: \.self) { name in
                        Button {
                            selected = name
                            host = ""
                        } label: {
                            HStack {
                                Text(name).foregroundStyle(.primary)
                                Spacer()
                                if selected == name && host.isEmpty {
                                    Image(systemName: "checkmark").foregroundStyle(.tint)
                                }
                            }
                        }
                    }
                }

                Section("Or enter the Mac's address") {
                    TextField("IP address (e.g. 192.168.1.20)", text: $host)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.numbersAndPunctuation)
                        #endif
                    TextField("Port", text: $port)
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                }

                Section("Code shown on the Mac") {
                    TextField("6-digit code", text: $code)
                        .font(.title2.monospacedDigit())
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                }

                Section {
                    Button(working ? "Pairing…" : "Pair") { Task { await pair() } }
                        .disabled(working)
                } footer: {
                    Text(status).font(.callout)
                }
            }
            .navigationTitle("Pair with your Mac")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .onAppear { browser.start() }
        .onDisappear { browser.stop() }
        .onChange(of: browser.names) { _, names in
            if selected == nil, names.count == 1 { selected = names[0] }
        }
    }

    private func pair() async {
        let digits = code.filter(\.isNumber)
        guard digits.count == 6 else { status = "Enter the 6-digit code shown on your Mac."; return }
        guard KeyStore.biometryAvailable || !KeyStore.useSecureEnclave else {
            status = "Set up Face ID or Touch ID on this device first, then pair."
            return
        }
        let typedHost = host.trimmingCharacters(in: .whitespaces)
        let endpoint: MacEndpoint
        if !typedHost.isEmpty {
            endpoint = .host(name: typedHost, port: UInt16(port) ?? Proto.defaultPort)
        } else if let selected {
            endpoint = .service(name: selected)
        } else {
            status = "Choose your Mac from the list, or type its address."
            return
        }

        working = true
        status = "Connecting…"
        let failure = await model.pair(endpoint: endpoint, code: digits) { fingerprint in
            Task { @MainActor in
                status = "Now look at your Mac and click Allow if it shows this fingerprint:\n\n\(fingerprint)"
            }
        }
        working = false
        if let failure { status = failure } else { dismiss() }
    }
}
