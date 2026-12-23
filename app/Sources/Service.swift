import Foundation

/// Le operazioni dell'app sul servizio (CONTRACT.md §10). Le chiavi arrivano come funzioni di firma,
/// così lo stesso codice si prova contro il servizio vero con chiavi software.
struct Api: Sendable {
    let server: Server
    let channelSign: @Sendable (Data) throws -> Data
    /// (messaggio, motivo mostrato nella finestra Touch ID)
    let approvalSign: @Sendable (Data, String) throws -> Data
    let channelSignAsync: @Sendable (Data) async throws -> Data
    let approvalSignAsync: @Sendable (Data, String) async throws -> Data

    init(
        server: Server,
        channelSign: @escaping @Sendable (Data) throws -> Data,
        approvalSign: @escaping @Sendable (Data, String) throws -> Data,
        channelSignAsync: (@Sendable (Data) async throws -> Data)? = nil,
        approvalSignAsync: (@Sendable (Data, String) async throws -> Data)? = nil
    ) {
        self.server = server
        self.channelSign = channelSign
        self.approvalSign = approvalSign
        self.channelSignAsync = channelSignAsync ?? { data in try channelSign(data) }
        self.approvalSignAsync = approvalSignAsync ?? { data, reason in try approvalSign(data, reason) }
    }

    private func encoded(_ args: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: args, options: [.sortedKeys])
    }

    private func send(_ op: String, _ params: [String: Any], seconds: Int = 15) throws -> [String: Any] {
        try call(server, ["op": op, "params": params], seconds: seconds)
    }

    private func sendAsync(_ op: String, _ params: [String: Any], seconds: Int = 15) async throws -> [String: Any] {
        try await callAsync(server, ["op": op, "params": params], seconds: seconds)
    }

    @discardableResult
    func channel(_ op: String, _ args: [String: Any] = [:], seconds: Int = 15) throws -> [String: Any] {
        let raw = try encoded(args), ts = Int(Date().timeIntervalSince1970), salt = randomSalt()
        let signature = try channelSign(channelMessage(op: op, args: raw, ts: ts, salt: salt))
        return try send(op, ["args": String(decoding: raw, as: UTF8.self), "ts": ts, "salt": salt,
                             "signature": signature.base64EncodedString()], seconds: seconds)
    }

    @discardableResult
    func channelAsync(_ op: String, _ args: [String: Any] = [:], seconds: Int = 15) async throws -> [String: Any] {
        let raw = try encoded(args), ts = Int(Date().timeIntervalSince1970), salt = randomSalt()
        let signature = try await channelSignAsync(channelMessage(op: op, args: raw, ts: ts, salt: salt))
        return try await sendAsync(op, ["args": String(decoding: raw, as: UTF8.self), "ts": ts, "salt": salt,
                                        "signature": signature.base64EncodedString()], seconds: seconds)
    }

    /// Cambi di modo e caselle: sfida monouso del servizio, poi Touch ID sugli esatti byte inviati.
    @discardableResult
    func admin(_ op: String, _ args: [String: Any], reason: String) throws -> [String: Any] {
        let raw = try encoded(args)
        guard let challenge = try channel("app_challenge")["challenge"] as? String,
              challenge.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else {
            throw ServiceError(code: "sfida non valida")
        }
        let signature = try approvalSign(adminMessage(op: op, args: raw, challenge: challenge), reason)
        // Aprire il login o salvare una PEC può parlare con la rete: attesa più lunga.
        return try send(op, ["args": String(decoding: raw, as: UTF8.self), "challenge": challenge,
                             "signature": signature.base64EncodedString()], seconds: 90)
    }

    @discardableResult
    func adminAsync(_ op: String, _ args: [String: Any], reason: String) async throws -> [String: Any] {
        let raw = try encoded(args)
        guard let challenge = try await channelAsync("app_challenge")["challenge"] as? String,
              challenge.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else {
            throw ServiceError(code: "sfida non valida")
        }
        let signature = try await approvalSignAsync(adminMessage(op: op, args: raw, challenge: challenge), reason)
        // Aprire il login o salvare una PEC può parlare con la rete: attesa più lunga.
        return try await sendAsync(op, ["args": String(decoding: raw, as: UTF8.self), "challenge": challenge,
                                        "signature": signature.base64EncodedString()], seconds: 90)
    }

    func approve(_ item: PendingItem) throws {
        guard let shown = item.screen else { throw ServiceError(code: "richiesta non leggibile: non si firma") }
        let message = approvalMessage(requester: item.requester, op: item.op, details: item.details,
                                      nonce: item.nonce, expires: item.expires)
        let signature = try approvalSign(message, shown.touchID)
        _ = try send("app_approve", ["nonce": item.nonce, "signature": signature.base64EncodedString()])
    }

    func approveAsync(_ item: PendingItem) async throws {
        guard let shown = item.screen else { throw ServiceError(code: "richiesta non leggibile: non si firma") }
        let message = approvalMessage(requester: item.requester, op: item.op, details: item.details,
                                      nonce: item.nonce, expires: item.expires)
        let signature = try await approvalSignAsync(message, shown.touchID)
        _ = try await sendAsync("app_approve", ["nonce": item.nonce, "signature": signature.base64EncodedString()])
    }
}

struct PendingItem: Identifiable, Sendable {
    let nonce: String, op: String, requester: String, details: String, expires: Int, extensionsLeft: Int
    let screen: Screen?
    let problem: String?
    var id: String { nonce }

    init?(_ item: [String: Any]) {
        guard let nonce = item["nonce"] as? String, let op = item["op"] as? String,
              let requester = item["requester"] as? String, let details = item["details"] as? String,
              let expires = item["expires"] as? Int else { return nil }
        self.nonce = nonce; self.op = op; self.requester = requester
        self.details = details; self.expires = expires
        self.extensionsLeft = item["extensions_left"] as? Int ?? 0
        do {
            screen = try mailScreen(op: op, requester: requester, details: details)
            problem = nil
        } catch {
            screen = nil
            problem = error.localizedDescription
        }
    }
}

/// Approvata e non ancora ripetuta dal bot, oppure scaduta.
struct Summary: Identifiable, Sendable {
    let nonce: String, op: String, requester: String, expires: Int, approved: Bool
    var id: String { nonce }

    init?(_ item: [String: Any]) {
        guard let nonce = item["nonce"] as? String, let op = item["op"] as? String,
              let requester = item["requester"] as? String, let expires = item["expires"] as? Int else { return nil }
        self.nonce = nonce; self.op = op; self.requester = requester; self.expires = expires
        approved = item["approved"] as? Bool ?? true
    }
}

/// Accesso OAuth in sospeso nel servizio (senza mai esporre `state` o verificatore PKCE).
struct OAuthFlowStatus: Identifiable, Sendable, Equatable {
    let flowID: String
    let provider: String
    let name: String
    let address: String
    let expiresEpoch: Int
    let extensionsRemaining: Int
    var id: String { flowID }

    init?(_ item: [String: Any]) {
        guard let flowID = item["flow_id"] as? String, !flowID.isEmpty,
              let provider = item["provider"] as? String,
              let name = item["name"] as? String,
              let address = item["address"] as? String,
              let expiresEpoch = item["expires_epoch"] as? Int else { return nil }
        self.flowID = flowID
        self.provider = visible(provider)
        self.name = visible(name)
        self.address = visible(address)
        self.expiresEpoch = expiresEpoch
        self.extensionsRemaining = item["extensions_remaining"] as? Int ?? 0
    }
}

struct ServiceState: Sendable {
    let version: Int
    let pending: [PendingItem]
    let approved: [Summary], expired: [Summary]
    let modes: [String: String]
    let locked: [String]
    let accountResult: [String]
    let oauthFlows: [OAuthFlowStatus]
    let expiredOAuthFlows: Set<String>

    init(_ reply: [String: Any]) throws {
        guard let version = reply["version"] as? Int, let pending = reply["pending"] as? [[String: Any]],
              let modes = reply["modes"] as? [String: String] else { throw ServiceError(code: "stato non valido") }
        self.version = version
        self.modes = modes
        self.pending = pending.compactMap(PendingItem.init)
        approved = (reply["approved"] as? [[String: Any]] ?? []).compactMap(Summary.init)
        expired = (reply["expired"] as? [[String: Any]] ?? []).compactMap(Summary.init)
        locked = reply["locked"] as? [String] ?? []
        accountResult = ((reply["last_account_result"] as? [String: Any])?["messages"] as? [String] ?? [])
            .map { visible($0) }
        oauthFlows = (reply["oauth_flows"] as? [[String: Any]] ?? []).compactMap(OAuthFlowStatus.init)
        expiredOAuthFlows = Set(reply["expired_oauth_flows"] as? [String] ?? [])
    }
}

enum PollResult: Sendable {
    case unchanged(version: Int)
    case state(ServiceState)

    init(_ reply: [String: Any], since: Int? = nil) throws {
        guard let version = reply["version"] as? Int else { throw ServiceError(code: "stato non valido") }
        if reply["unchanged"] as? Bool == true || version == since {
            self = .unchanged(version: version)
            return
        }
        self = .state(try ServiceState(reply))
    }
}

/// L'indirizzo di login arriva dal servizio: si apre solo se è di Google o Microsoft, in https.
func loginURL(_ text: String) -> URL? {
    guard let url = URL(string: text), url.scheme == "https", url.user(percentEncoded: false) == nil, url.port == nil,
          ["accounts.google.com", "login.microsoftonline.com"].contains(url.host(percentEncoded: false) ?? "") else { return nil }
    return url
}
