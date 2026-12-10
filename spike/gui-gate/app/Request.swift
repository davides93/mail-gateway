import Foundation

/// Rende visibile tutto ciò che può ingannare l'occhio: a capo, separatori Unicode, bidi, larghezza
/// zero, controlli, spazi insoliti e i simboli usati qui come marcatori. Nel corpo (`multiline`)
/// l'a capo resta tale ma è preceduto da ⏎.
func visible(_ text: String, multiline: Bool = false) -> String {
    var out = ""
    for scalar in text.unicodeScalars {
        if multiline && scalar == "\n" { out += "⏎\n"; continue }
        var hidden: Bool
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned, .surrogate:
            hidden = true
        case .spaceSeparator:
            hidden = scalar != " "
        default:
            hidden = scalar.properties.isDefaultIgnorableCodePoint
        }
        if scalar == "‹" || scalar == "⏎" || scalar.value == 0x2800 { hidden = true }
        if hidden { out += "‹U+\(String(scalar.value, radix: 16, uppercase: true))›" } else { out.unicodeScalars.append(scalar) }
    }
    return out
}

func shortened(_ text: String, _ limit: Int) -> String {
    let shown = visible(text)
    // Taglio al centro: inizio e fine (dominio, estensione) restano sempre visibili.
    return shown.count <= limit ? shown : String(shown.prefix(limit / 2)) + "…" + String(shown.suffix(limit - limit / 2))
}

struct Field: Codable {
    let label: String
    let values: [String]
}

/// Tutto ciò che la finestra mostra, già neutralizzato.
struct Screen: Codable {
    let operation: String
    let requester: String
    let fields: [Field]
    let body: String?
    let touchID: String
}

struct Refused: LocalizedError {
    let reason: String
    var errorDescription: String? { "Richiesta rifiutata dall'app: \(reason)" }
}

private func object(_ value: Any?, required: Set<String>, optional: Set<String> = []) throws -> [String: Any] {
    guard let object = value as? [String: Any] else { throw Refused(reason: "non è un oggetto") }
    let keys = Set(object.keys)
    guard keys.isSuperset(of: required) else { throw Refused(reason: "mancano campi") }
    guard keys.isSubset(of: required.union(optional)) else { throw Refused(reason: "campi sconosciuti") }
    return object
}

private func string(_ object: [String: Any], _ key: String) throws -> String {
    guard let value = object[key] as? String else { throw Refused(reason: "\(key) non è testo") }
    return value
}

private func strings(_ object: [String: Any], _ key: String) throws -> [String] {
    guard let value = object[key] else { return [] }
    guard let list = value as? [String] else { throw Refused(reason: "\(key) non è un elenco di testi") }
    return list
}

/// Analisi stretta: operazioni e chiavi non previste = rifiuto (non si mostra e non si firma).
func screen(op: String, requester: String, details: String) throws -> Screen {
    guard requester.range(of: "^[a-z0-9_-]{1,32}$", options: .regularExpression) != nil else {
        throw Refused(reason: "richiedente non valido")
    }
    let root = try object(try JSONSerialization.jsonObject(with: Data(details.utf8)),
                          required: ["context", "params"])
    switch op {
    case "create_draft":
        let params = try object(root["params"], required: ["account_id", "to", "subject", "body_text"],
                                optional: ["cc", "reply_to_message_id"])
        let reply = params["reply_to_message_id"] != nil
        let context = try object(root["context"], required: reply
            ? ["account_address", "reply_from", "reply_subject"] : ["account_address"])
        let to = try strings(params, "to"), cc = try strings(params, "cc")
        guard let first = to.first else { throw Refused(reason: "nessun destinatario") }
        if reply { _ = try string(params, "reply_to_message_id") }
        let account = "\(visible(try string(params, "account_id"))) · \(visible(try string(context, "account_address")))"
        var fields = [Field(label: "Account", values: [account]),
                      Field(label: "A (\(to.count))", values: to.map { visible($0) }),
                      Field(label: "Cc (\(cc.count))", values: cc.map { visible($0) }),
                      Field(label: "Oggetto", values: [visible(try string(params, "subject"))])]
        if reply {
            fields.append(Field(label: "In risposta a", values: [
                visible(try string(context, "reply_from")), visible(try string(context, "reply_subject"))]))
        }
        let others = to.count + cc.count - 1
        return Screen(
            operation: "CREARE UNA BOZZA", requester: requester, fields: fields,
            body: visible(try string(params, "body_text"), multiline: true),
            touchID: "creare la bozza chiesta da \(requester) per \(shortened(first, 60))"
                + (others > 0 ? " e altri \(others)" : ""))
    case "fetch_attachment":
        let params = try object(root["params"], required: ["account_id", "message_id", "attachment_id"])
        let context = try object(root["context"], required: [
            "account_address", "filename", "mime_type", "size_bytes", "sha256"])
        _ = (try string(params, "message_id"), try string(params, "attachment_id"))
        guard let size = context["size_bytes"] as? NSNumber, CFGetTypeID(size) != CFBooleanGetTypeID() else {
            throw Refused(reason: "dimensione non valida")
        }
        let name = try string(context, "filename")
        let account = "\(visible(try string(params, "account_id"))) · \(visible(try string(context, "account_address")))"
        return Screen(
            operation: "SCARICARE UN ALLEGATO", requester: requester,
            fields: [Field(label: "Account", values: [account]),
                     Field(label: "Nome file", values: [visible(name)]),
                     Field(label: "Tipo", values: [visible(try string(context, "mime_type"))]),
                     Field(label: "Byte", values: ["\(size.intValue)"]),
                     Field(label: "SHA-256", values: [visible(try string(context, "sha256"))])],
            body: nil,
            touchID: "scaricare l'allegato «\(shortened(name, 40))» chiesto da \(requester)")
    default:
        throw Refused(reason: "operazione sconosciuta")
    }
}
