import Foundation

/// Avvia demo_service.py (dentro il bundle) e scambia JSON a righe.
final class DemoService {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private var buffer = Data()
    var onEvent: (([String: Any]) -> Void)?

    func start() throws {
        guard let script = Bundle.main.url(forResource: "demo_service", withExtension: "py") else {
            throw CocoaError(.fileNoSuchFile)
        }
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-I", "-B", script.path]
        process.environment = [:]
        process.standardInput = input
        process.standardOutput = output
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let chunk = handle.availableData
            if chunk.isEmpty { handle.readabilityHandler = nil; return }
            DispatchQueue.main.async { self?.receive(chunk) }
        }
        try process.run()
    }

    private func receive(_ chunk: Data) {
        buffer.append(chunk)
        while let end = buffer.firstIndex(of: 0x0A) {
            let line = buffer.subdata(in: buffer.startIndex..<end)
            buffer.removeSubrange(buffer.startIndex...end)
            if let event = try? JSONSerialization.jsonObject(with: line) as? [String: Any] { onEvent?(event) }
        }
    }

    func send(_ command: [String: Any]) throws {
        var data = try JSONSerialization.data(withJSONObject: command)
        data.append(0x0A)
        try input.fileHandleForWriting.write(contentsOf: data)
    }

    func stop() { if process.isRunning { process.terminate() } }
}
