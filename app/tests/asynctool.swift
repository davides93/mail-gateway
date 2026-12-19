// Solo per i test: verifica cancellazione rapida di `app_events` e single-flight asincrono
// contro il servizio di prova. Non entra nell'app: build-app.sh compila solo Sources/.
import CryptoKit
import Dispatch
import Foundation

private func key(_ path: String) throws -> P256.Signing.PrivateKey {
    try P256.Signing.PrivateKey(pemRepresentation: String(contentsOfFile: path, encoding: .utf8))
}

@main
enum AsyncTool {
    /// asynctool SOCKET UID CHIAVE_APPROVAZIONE CHIAVE_CANALE COMANDO
    static func main() async {
        var output: [String: Any]
        do { output = try await run(Array(CommandLine.arguments.dropFirst())) } catch {
            output = ["error": error.localizedDescription]
        }
        print(String(decoding: try! JSONSerialization.data(withJSONObject: output), as: UTF8.self))
    }

    private static func run(_ argv: [String]) async throws -> [String: Any] {
        let approval = try key(argv[2]), channel = try key(argv[3])
        let api = Api(
            server: Server(socket: argv[0], uid: uid_t(argv[1])!),
            channelSign: { try channel.signature(for: $0).derRepresentation },
            approvalSign: { message, _ in try approval.signature(for: message).derRepresentation })
        switch argv[4] {
        case "cancel-events":
            let status = try await api.channelAsync("app_status")
            guard let version = status["version"] as? Int else {
                throw ServiceError(code: "versione assente")
            }
            let poll = Task {
                _ = try await api.channelAsync("app_events", ["since": version], seconds: 45)
            }
            try await Task.sleep(for: .milliseconds(150))
            let start = DispatchTime.now().uptimeNanoseconds
            poll.cancel()
            let result = await poll.result
            let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000.0
            var cancelled = false
            var errorText = ""
            if case .failure(let error) = result {
                cancelled = error is CancellationError
                errorText = String(describing: error)
            }
            return ["cancelled": cancelled, "elapsed_ms": elapsedMs, "error": errorText]

        case "single-flight-accounts":
            let total = 5
            var tasks: [Task<(Int, Bool, Int, String), Never>] = []
            var previous: Task<(Int, Bool, Int, String), Never>?
            for generation in 1...total {
                previous?.cancel()
                let task = Task { () -> (Int, Bool, Int, String) in
                    do {
                        let reply = try await api.channelAsync("app_accounts")
                        if Task.isCancelled { return (generation, true, 0, "") }
                        let count = (reply["accounts"] as? [[String: Any]] ?? []).count
                        return (generation, false, count, "")
                    } catch is CancellationError {
                        return (generation, true, 0, "")
                    } catch {
                        return (generation, false, 0, error.localizedDescription)
                    }
                }
                tasks.append(task)
                previous = task
            }
            var cancelledCount = 0
            var latestGeneration = 0
            var latestAccounts = -1
            var latestError = ""
            for task in tasks {
                let (generation, cancelled, count, error) = await task.value
                if cancelled {
                    cancelledCount += 1
                } else if generation == total {
                    latestGeneration = generation
                    latestAccounts = count
                    latestError = error
                }
            }
            return [
                "ok": latestGeneration == total && latestError.isEmpty && latestAccounts >= 0,
                "latest_generation": latestGeneration,
                "cancelled_count": cancelledCount,
                "accounts_count": latestAccounts,
                "error": latestError,
            ]

        default:
            throw ServiceError(code: "comando sconosciuto")
        }
    }
}
