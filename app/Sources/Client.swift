import Darwin
import Dispatch
import Foundation

struct Server: Sendable {
    let socket: String
    let uid: uid_t
}

/// Traduzioni locali di riserva per tutti i codici di errore di CONTRACT.md §5.
let contractErrorMessages: [String: String] = [
    "INVALID_ARGUMENT": "argomento non valido",
    "UNKNOWN_ACCOUNT": "account non configurato",
    "NOT_FOUND": "messaggio o allegato non trovato",
    "CURSOR_EXPIRED": "cursore scaduto: ripetere la ricerca",
    "LIMIT_EXCEEDED": "dimensione o lunghezza oltre il limite",
    "RATE_LIMITED": "troppe richieste: riprovare più tardi",
    "AUTH_REQUIRED": "l'account va ricollegato dall'amministratore",
    "PROVIDER_UNAVAILABLE": "provider non raggiungibile o richiesta rifiutata",
    "ATTACHMENTS_DISABLED": "cartella allegati non fissata o non sicura",
    "FILE_EXISTS": "il file di destinazione esiste già",
    "DRAFT_STATE_UNKNOWN": "la bozza potrebbe essere stata creata: controllare le Bozze",
    "SERVICE_UNAVAILABLE": "servizio di posta non disponibile o accesso negato",
    "UNSUPPORTED_VERSION": "versione del protocollo non supportata",
    "TOOL_DISABLED": "strumento disattivato dall'amministratore",
    "APPROVAL_PENDING": "in attesa di approvazione: ripetere la stessa identica richiesta",
    "APPROVAL_EXPIRED": "richiesta di approvazione scaduta o annullata: ripeti l'operazione se ancora necessaria",
    "APPROVAL_DENIED": "richiesta rifiutata dall'utente",
    "APPROVAL_UNAVAILABLE": "approvazione non disponibile: app non registrata",
    "CONTENT_CHANGED": "il contenuto è cambiato dopo l'approvazione: nulla consegnato",
    "UNAUTHORIZED": "app non autenticata",
    "BAD_SIGNATURE": "firma non valida",
    "UNKNOWN_REQUEST": "richiesta di approvazione inesistente o scaduta",
    "ALREADY_DECIDED": "richiesta già decisa",
    "TOOL_LOCKED": "strumento bloccato dalla configurazione di sistema",
    "INTERNAL": "errore interno",
]

struct ServiceError: LocalizedError, Sendable {
    let code: String?
    let message: String

    var errorCode: String? { code }

    init(code: String? = nil, message: String? = nil) {
        self.code = code
        if let message, !message.isEmpty {
            self.message = visible(message)
        } else if let code, let known = contractErrorMessages[code] {
            self.message = known
        } else {
            self.message = "errore del servizio"
        }
    }

    var errorDescription: String? { message }
}

private let socketQueue = DispatchQueue(label: "mailgw.socket", qos: .userInitiated, attributes: .concurrent)

/// Custodisce il descrittore del socket aperto sotto lock così la cancellazione può chiamare
/// `shutdown` senza mai colpire un descrittore già chiuso e riutilizzato.
private final class SocketBox: @unchecked Sendable {
    private let lock = NSLock()
    private var fd: Int32 = -1
    private var cancelled = false

    func set(_ descriptor: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if cancelled { return false }
        fd = descriptor
        return true
    }

    func clear() -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        let descriptor = fd
        fd = -1
        return descriptor
    }

    func cancel() {
        lock.lock()
        cancelled = true
        let descriptor = fd
        if descriptor >= 0 {
            _ = Darwin.shutdown(descriptor, SHUT_RDWR)
        }
        lock.unlock()
    }

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }
}

private func encodeRequest(_ request: [String: Any]) throws -> Data {
    var message = request
    message["v"] = 1
    message["id"] = "app"
    let json = try JSONSerialization.data(withJSONObject: message)
    return withUnsafeBytes(of: UInt32(json.count).bigEndian) { Data($0) } + json
}

private func decodeReply(_ data: Data) throws -> [String: Any] {
    guard let reply = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw ServiceError(message: "risposta non valida")
    }
    guard reply["ok"] as? Bool == true else {
        let error = reply["error"] as? [String: Any]
        let code = error?["code"] as? String
        let message = error?["message"] as? String
        throw ServiceError(code: code, message: message)
    }
    return reply["result"] as? [String: Any] ?? [:]
}

private func exchange(_ server: Server, payload: Data, seconds: Int, box: SocketBox? = nil) throws -> Data {
    if box?.isCancelled == true { throw CancellationError() }
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw ServiceError(message: "socket non disponibile") }
    if let box {
        guard box.set(fd) else {
            Darwin.close(fd)
            throw CancellationError()
        }
    }
    defer {
        if let box {
            let registered = box.clear()
            if registered >= 0 { Darwin.close(registered) }
        } else {
            Darwin.close(fd)
        }
    }
    var timeout = timeval(tv_sec: seconds, tv_usec: 0), on: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))

    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    let path = Array(server.socket.utf8)
    guard path.count < MemoryLayout.size(ofValue: address.sun_path) else { throw ServiceError(message: "percorso socket troppo lungo") }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path) }
    let connected = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    guard connected == 0 else {
        if box?.isCancelled == true { throw CancellationError() }
        throw ServiceError(code: "SERVICE_UNAVAILABLE", message: "servizio non raggiungibile")
    }

    var uid = uid_t.max, gid = gid_t.max
    guard getpeereid(fd, &uid, &gid) == 0, uid == server.uid else {
        if box?.isCancelled == true { throw CancellationError() }
        throw ServiceError(message: "il processo sul socket non è il servizio: non invio nulla")
    }
    try payload.withUnsafeBytes { bytes in
        var sent = 0
        while sent < bytes.count {
            let n = write(fd, bytes.baseAddress! + sent, bytes.count - sent)
            guard n > 0 else {
                if box?.isCancelled == true { throw CancellationError() }
                throw ServiceError(message: "invio fallito")
            }
            sent += n
        }
    }
    func read(_ count: Int) throws -> Data {
        var data = Data(), chunk = [UInt8](repeating: 0, count: 65536)
        while data.count < count {
            let n = Darwin.read(fd, &chunk, min(chunk.count, count - data.count))
            guard n > 0 else {
                if box?.isCancelled == true { throw CancellationError() }
                throw ServiceError(message: "risposta interrotta")
            }
            data.append(contentsOf: chunk[0..<n])
        }
        return data
    }
    let size = try read(4).reduce(0) { $0 << 8 | Int($1) }
    guard size <= 16 << 20 else { throw ServiceError(message: "risposta troppo grande") }
    let body = try read(size)
    if box?.isCancelled == true { throw CancellationError() }
    return body
}

/// Una richiesta, una risposta. Non invia nulla se il peer non è l'utente del servizio.
func call(_ server: Server, _ request: [String: Any], seconds: Int = 15) throws -> [String: Any] {
    let payload = try encodeRequest(request)
    return try decodeReply(try exchange(server, payload: payload, seconds: seconds))
}

/// Versione asincrona e cancellabile su coda dedicata fuori dal pool cooperativo Swift.
func callAsync(_ server: Server, _ request: [String: Any], seconds: Int = 15) async throws -> [String: Any] {
    let payload = try encodeRequest(request)
    let box = SocketBox()
    let data = try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            socketQueue.async {
                do {
                    continuation.resume(returning: try exchange(server, payload: payload, seconds: seconds, box: box))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    } onCancel: {
        box.cancel()
    }
    return try decodeReply(data)
}
