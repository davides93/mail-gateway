import Foundation

/// Rende visibile tutto ciò che può ingannare l'occhio: a capo, separatori Unicode, bidi, larghezza
/// zero, controlli, spazi insoliti e i simboli usati qui come marcatori. Nel corpo (`multiline`)
/// l'a capo resta tale ma è preceduto da ⏎.
func visible(_ text: String, multiline: Bool = false) -> String {
    var out = ""
    out.reserveCapacity(text.utf8.count)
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
        if hidden {
            out += "‹U+\(String(scalar.value, radix: 16, uppercase: true))›"
        } else {
            out.unicodeScalars.append(scalar)
        }
    }
    return out
}

func shortened(_ text: String, _ limit: Int) -> String {
    let shown = visible(text)
    // Taglio al centro: inizio e fine (dominio, estensione) restano sempre visibili.
    return shown.count <= limit
        ? shown : String(shown.prefix(limit / 2)) + "…" + String(shown.suffix(limit - limit / 2))
}

func formattedByteCount(_ bytes: Int) -> String {
    let formatter = ByteCountFormatter()
    formatter.countStyle = .file
    return formatter.string(fromByteCount: Int64(bytes))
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

private func integer(_ object: [String: Any], _ key: String) throws -> Int {
    guard let value = object[key] as? NSNumber, CFGetTypeID(value) != CFBooleanGetTypeID(),
        value.doubleValue == Double(value.intValue)
    else { throw Refused(reason: "\(key) non è un numero intero") }
    return value.intValue
}

private func boolean(_ object: [String: Any], _ key: String) throws -> Bool {
    guard let value = object[key] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() else {
        throw Refused(reason: "\(key) non è un booleano")
    }
    return value.boolValue
}

/// Come compare chi chiede: il nome è scelto dal chiamante, nessuno lo ha verificato.
func requesterLabel(_ requester: String) -> String { "\(requester) — nome dichiarato, non verificato" }

private func asked(_ requester: String) -> String { "chiesto da «\(requester)» (nome non verificato)" }

private func accountField(_ params: [String: Any], _ context: [String: Any]) throws -> Field {
    Field(
        label: "Account",
        values: [
            "\(visible(try string(params, "account_id"))) · \(visible(try string(context, "account_address")))"
        ])
}

/// Analisi stretta: operazioni e chiavi non previste = rifiuto (non si mostra e non si firma).
/// Ogni parametro firmato compare a video.
func mailScreen(op: String, requester: String, details: String) throws -> Screen {
    guard requester.range(of: "^[a-z0-9_-]{1,32}$", options: .regularExpression) != nil else {
        throw Refused(reason: "richiedente non valido")
    }
    let root = try object(
        try JSONSerialization.jsonObject(with: Data(details.utf8)),
        required: ["context", "params"])
    switch op {
    case "create_draft":
        let params = try object(
            root["params"], required: ["account_id", "subject", "body_text"],
            optional: ["to", "cc", "reply_to_message_id", "quote_original", "reply_all"])
        let reply = params["reply_to_message_id"] != nil
        let paramQuote = params["quote_original"] != nil ? try boolean(params, "quote_original") : false
        let paramReplyAll = params["reply_all"] != nil ? try boolean(params, "reply_all") : false
        if !reply && (paramQuote || paramReplyAll) {
            throw Refused(reason: "opzioni di risposta senza reply_to_message_id")
        }
        let context = try object(
            root["context"],
            required: reply
                ? [
                    "account_address", "quote_original", "reply_all", "resolved_to", "resolved_cc", "reply_from",
                    "reply_subject",
                ]
                : ["account_address", "quote_original", "reply_all", "resolved_to", "resolved_cc"])
        let quoteOriginal = try boolean(context, "quote_original")
        let replyAll = try boolean(context, "reply_all")
        guard quoteOriginal == paramQuote && replyAll == paramReplyAll else {
            throw Refused(reason: "opzioni di risposta incoerenti")
        }
        let paramTo = try strings(params, "to"), paramCc = try strings(params, "cc")
        let to = try strings(context, "resolved_to"), cc = try strings(context, "resolved_cc")
        if !replyAll && (to != paramTo || cc != paramCc) {
            throw Refused(reason: "destinatari incoerenti")
        }
        guard let first = to.first else { throw Refused(reason: "nessun destinatario") }
        var fields = [
            try accountField(params, context),
            Field(label: "A (\(to.count))", values: to.map { visible($0) }),
            Field(label: "Cc (\(cc.count))", values: cc.map { visible($0) }),
            Field(label: "Oggetto", values: [visible(try string(params, "subject"))]),
        ]
        if reply {
            fields.append(
                Field(
                    label: "In risposta a",
                    values: [
                        visible(try string(context, "reply_from")), visible(try string(context, "reply_subject")),
                        visible(try string(params, "reply_to_message_id")),
                    ]))
        }
        if reply || params["quote_original"] != nil || params["reply_all"] != nil {
            fields.append(Field(label: "Rispondi a tutti", values: [replyAll ? "Sì" : "No"]))
            fields.append(Field(label: "Cita originale", values: [quoteOriginal ? "Sì" : "No"]))
        }
        let others = to.count + cc.count - 1
        return Screen(
            operation: "CREARE UNA BOZZA", requester: requester, fields: fields,
            body: visible(try string(params, "body_text"), multiline: true),
            touchID: "creare la bozza per \(shortened(first, 60))"
                + (others > 0 ? " e altri \(others)" : "") + ", \(asked(requester))")
    case "read_attachment_text":
        let params = try object(
            root["params"], required: ["account_id", "message_id", "attachment_id"],
            optional: ["offset", "max_chars"])
        let context = try object(
            root["context"],
            required: [
                "account_address", "filename", "mime_type", "size_bytes", "sha256",
            ], optional: ["representation_sha256"])
        let name = try string(context, "filename")
        var fields = [
            try accountField(params, context),
            Field(label: "Nome file", values: [visible(name)]),
            Field(label: "Tipo", values: [visible(try string(context, "mime_type"))]),
            Field(label: "Byte", values: ["\(try integer(context, "size_bytes"))"]),
            Field(label: "SHA-256", values: [visible(try string(context, "sha256"))]),
            Field(label: "ID messaggio", values: [visible(try string(params, "message_id"))]),
            Field(label: "ID allegato", values: [visible(try string(params, "attachment_id"))]),
        ]
        for (key, label) in [("offset", "Dal carattere"), ("max_chars", "Caratteri")] where params[key] != nil {
            fields.append(Field(label: label, values: ["\(try integer(params, key))"]))
        }
        return Screen(
            operation: "LEGGERE UN ALLEGATO DI TESTO", requester: requester,
            fields: fields, body: nil,
            touchID: "far leggere l'allegato «\(shortened(name, 40))», \(asked(requester))")
    case "fetch_attachment":
        let params = try object(root["params"], required: ["account_id", "message_id", "attachment_id"])
        let context = try object(
            root["context"],
            required: [
                "account_address", "filename", "mime_type", "size_bytes", "sha256",
            ])
        let name = try string(context, "filename")
        return Screen(
            operation: "SCARICARE UN ALLEGATO", requester: requester,
            fields: [
                try accountField(params, context),
                Field(label: "Nome file", values: [visible(name)]),
                Field(label: "Tipo", values: [visible(try string(context, "mime_type"))]),
                Field(label: "Dimensione", values: [formattedByteCount(try integer(context, "size_bytes"))]),
                Field(label: "SHA-256", values: [visible(try string(context, "sha256"))]),
                Field(label: "ID messaggio", values: [visible(try string(params, "message_id"))]),
                Field(label: "ID allegato", values: [visible(try string(params, "attachment_id"))]),
            ],
            body: nil,
            touchID: "scaricare l'allegato «\(shortened(name, 40))», \(asked(requester))")
    case "list_accounts":
        _ = try object(root["params"], required: [])
        _ = try object(root["context"], required: [])
        return Screen(
            operation: "ELENCARE LE CASELLE", requester: requester,
            fields: [Field(label: "Cosa vede", values: ["nome, indirizzo e stato di ogni casella"])],
            body: nil, touchID: "mostrare l'elenco delle caselle, \(asked(requester))")
    case "list_folders":
        let params = try object(root["params"], required: ["account_id"])
        let context = try object(root["context"], required: ["account_address"])
        return Screen(
            operation: "ELENCARE LE CARTELLE", requester: requester,
            fields: [try accountField(params, context)],
            body: nil,
            touchID: "elencare le cartelle di \(shortened(try string(context, "account_address"), 60)), "
                + asked(requester))
    case "search_messages":
        let textFilters = [
            ("text", "Testo"), ("from", "Mittente"), ("to", "Destinatario"), ("subject", "Oggetto"),
            ("after", "Dopo il"), ("before", "Prima del"),
        ]
        let params = try object(
            root["params"], required: ["account_id"],
            optional: Set(
                ["folder", "order", "unread_only", "flagged_only", "has_attachments", "limit", "cursor"]
                    + textFilters.map(\.0)))
        let folder = params["folder"] != nil ? try string(params, "folder") : nil
        let isCustomFolder =
            folder.map { $0.range(of: "\\Af_[0-9a-f]{32}\\z", options: .regularExpression) != nil } ?? false
        if let folder, !isCustomFolder, !["inbox", "sent", "drafts", "all"].contains(folder) {
            throw Refused(reason: "folder non valida")
        }
        let context = try object(
            root["context"],
            required: isCustomFolder
                ? ["account_address", "folder_display_name"]
                : ["account_address"])
        var fields = [try accountField(params, context)]
        if let folder {
            if isCustomFolder {
                let shownName = visible(try string(context, "folder_display_name"))
                let shownHandle = visible(folder)
                let display = shownName.isEmpty ? shownHandle : "\(shownName) [\(shownHandle)]"
                fields.append(Field(label: "Cartella", values: [display]))
            } else {
                fields.append(Field(label: "Cartella", values: [visible(folder)]))
            }
        }
        for (key, label) in textFilters where params[key] != nil {
            fields.append(Field(label: label, values: [visible(try string(params, key))]))
        }
        if params["order"] != nil {
            let rawOrder = try string(params, "order")
            let orderLabel: String
            switch rawOrder {
            case "desc": orderLabel = "Più recenti prima"
            case "asc": orderLabel = "Meno recenti prima"
            default: throw Refused(reason: "order non valido")
            }
            fields.append(Field(label: "Ordine", values: [visible(orderLabel)]))
        }
        if params["unread_only"] != nil {
            fields.append(Field(label: "Solo non letti", values: [try boolean(params, "unread_only") ? "Sì" : "No"]))
        }
        if params["flagged_only"] != nil {
            fields.append(
                Field(
                    label: "Solo contrassegnati",
                    values: [try boolean(params, "flagged_only") ? "Sì" : "No"]))
        }
        if params["has_attachments"] != nil {
            fields.append(
                Field(
                    label: "Solo con allegati",
                    values: [try boolean(params, "has_attachments") ? "Sì" : "No"]))
        }
        if params["limit"] != nil {
            fields.append(Field(label: "Massimo", values: ["\(try integer(params, "limit")) messaggi"]))
        }
        if params["cursor"] != nil && !(params["cursor"] is NSNull) {
            fields.append(Field(label: "Pagina successiva", values: [visible(try string(params, "cursor"))]))
        }
        return Screen(
            operation: "CERCARE NELLA POSTA", requester: requester, fields: fields, body: nil,
            touchID: "cercare nella casella \(shortened(try string(context, "account_address"), 60)), "
                + asked(requester))
    case "read_message", "list_attachments":
        let reading = op == "read_message"
        let params = try object(
            root["params"], required: ["account_id", "message_id"],
            optional: reading ? ["offset", "max_chars"] : [])
        let context = try object(root["context"], required: ["account_address", "message_from", "message_subject"])
        let subject = try string(context, "message_subject")
        var fields = [
            try accountField(params, context),
            Field(label: "Mittente", values: [visible(try string(context, "message_from"))]),
            Field(label: "Oggetto", values: [visible(subject)]),
            Field(label: "ID messaggio", values: [visible(try string(params, "message_id"))]),
        ]
        for (key, label) in [("offset", "Dal carattere"), ("max_chars", "Caratteri")] where params[key] != nil {
            fields.append(Field(label: label, values: ["\(try integer(params, key))"]))
        }
        return Screen(
            operation: reading ? "LEGGERE UN MESSAGGIO" : "ELENCARE GLI ALLEGATI", requester: requester,
            fields: fields, body: nil,
            touchID: (reading ? "far leggere il messaggio" : "elencare gli allegati di")
                + " «\(shortened(subject, 40))», \(asked(requester))")
    case "read_messages":
        let params = try object(
            root["params"], required: ["account_id", "message_ids"],
            optional: ["max_chars", "max_total_chars"])
        let context = try object(root["context"], required: ["account_address", "messages"])
        let ids = try strings(params, "message_ids")
        guard (1...10).contains(ids.count), Set(ids).count == ids.count else {
            throw Refused(reason: "message_ids non valido")
        }
        guard let rawMessages = context["messages"] as? [[String: Any]], rawMessages.count == ids.count else {
            throw Refused(reason: "elenco messaggi non coerente")
        }
        var lines: [String] = []
        for (index, rawItem) in rawMessages.enumerated() {
            let item = try object(rawItem, required: ["message_id", "from", "subject"])
            let mid = try string(item, "message_id")
            guard mid == ids[index] else { throw Refused(reason: "ordine message_ids non coerente") }
            let sender = visible(try string(item, "from"))
            let subject = visible(try string(item, "subject"))
            let summary = sender.isEmpty ? subject : "\(sender) — \(subject)"
            lines.append("\(summary) [\(visible(mid))]")
        }
        var fields = [
            try accountField(params, context),
            Field(label: "Messaggi (\(ids.count))", values: lines),
        ]
        for (key, label) in [("max_chars", "Caratteri/msg"), ("max_total_chars", "Caratteri totali")]
        where params[key] != nil {
            fields.append(Field(label: label, values: ["\(try integer(params, key))"]))
        }
        return Screen(
            operation: "LEGGERE PIÙ MESSAGGI", requester: requester,
            fields: fields, body: nil,
            touchID: "far leggere \(ids.count) messaggi da \(shortened(try string(context, "account_address"), 60)), "
                + asked(requester))
    case "read_thread":
        let params = try object(
            root["params"], required: ["account_id", "thread_id"],
            optional: ["max_messages", "max_chars", "cursor", "include_trash_and_spam"])
        let context = try object(root["context"], required: ["account_address", "thread_subject"])
        let subject = try string(context, "thread_subject")
        var fields = [
            try accountField(params, context),
            Field(label: "Oggetto", values: [visible(subject)]),
            Field(label: "ID conversazione", values: [visible(try string(params, "thread_id"))]),
        ]
        for (key, label) in [("max_messages", "Massimo messaggi"), ("max_chars", "Caratteri")] where params[key] != nil
        {
            fields.append(Field(label: label, values: ["\(try integer(params, key))"]))
        }
        if let cursor = params["cursor"], !(cursor is NSNull) {
            fields.append(Field(label: "Pagina successiva", values: [visible(try string(params, "cursor"))]))
        }
        if params["include_trash_and_spam"] != nil, try boolean(params, "include_trash_and_spam") {
            fields.append(Field(label: "Cestino e Spam", values: ["INCLUSI"]))
        }
        return Screen(
            operation: "LEGGERE UNA CONVERSAZIONE", requester: requester,
            fields: fields, body: nil,
            touchID: "far leggere la conversazione «\(shortened(subject, 40))», \(asked(requester))")
    default:
        throw Refused(reason: "operazione sconosciuta")
    }
}
