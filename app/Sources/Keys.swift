import CryptoKit
import Dispatch
import Foundation
@preconcurrency import LocalAuthentication
import Security

private let keyQueue = DispatchQueue(label: "mailgw.keys", qos: .userInitiated, attributes: .concurrent)

private final class KeyCancelFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }
}

/// Due chiavi nel Secure Enclave: `approval` chiede il Touch ID a ogni firma; `channel` è silenziosa
/// e serve solo a elencare e rifiutare (il servizio non risponde a chi non la possiede).
enum KeyRole: String, Sendable { case approval, channel }

struct KeyFailure: LocalizedError {
    let text: String
    var errorDescription: String? { text }
}

func keychainErrorMessage(_ status: OSStatus) -> String {
    switch status {
    case errSecUserCanceled:
        return "Operazione annullata dall'utente."
    case errSecAuthFailed:
        return "Autenticazione non riuscita. Riprova con Touch ID."
    case errSecInteractionNotAllowed:
        return "Portachiavi bloccato: sblocca il Mac e riprova."
    case errSecMissingEntitlement:
        return "Permessi dell'app non validi per il portachiavi. Reinstalla o rinnova la firma dell'app."
    case errSecItemNotFound:
        return "Chiave non trovata nel portachiavi. Riavvia l'app per generarne una nuova."
    case errSecDuplicateItem:
        return "Esiste già una chiave con questo identificativo nel portachiavi."
    case errSecNotAvailable:
        return "Portachiavi o Secure Enclave non disponibile su questo Mac."
    case errSecParam:
        return "Configurazione della chiave non valida."
    case errSecDecode:
        return "Impossibile leggere la chiave dal portachiavi."
    default:
        return "Errore del portachiavi. Verifica che il Mac sia sbloccato e riprova."
    }
}

func keyErrorMessage(_ error: Error) -> String {
    if let failure = error as? KeyFailure { return failure.text }
    let nsError = error as NSError
    if nsError.domain == LAError.errorDomain {
        switch LAError.Code(rawValue: nsError.code) {
        case .authenticationFailed:
            return "Touch ID non riconosciuto. Riprova."
        case .userCancel:
            return "Richiesta Touch ID annullata."
        case .userFallback:
            return "È richiesto Touch ID: la password non è consentita per questa operazione."
        case .systemCancel:
            return "Richiesta Touch ID interrotta dal sistema. Riprova."
        case .passcodeNotSet:
            return "Imposta una password di accesso sul Mac per usare le chiavi di sicurezza."
        case .biometryNotAvailable:
            return "Touch ID non disponibile su questo Mac."
        case .biometryNotEnrolled:
            return "Touch ID non configurato: aggiungi un'impronta nelle Impostazioni di Sistema."
        case .biometryLockout:
            return "Touch ID bloccato dopo troppi tentativi: sblocca il Mac con la password e riprova."
        case .appCancel:
            return "Richiesta Touch ID annullata dall'app."
        case .invalidContext:
            return "Sessione di autenticazione non valida. Riprova."
        case .notInteractive:
            return "Impossibile mostrare la richiesta Touch ID in questo momento."
        default:
            return "Autenticazione Touch ID non riuscita. Riprova."
        }
    }
    if nsError.domain == NSOSStatusErrorDomain {
        return keychainErrorMessage(OSStatus(nsError.code))
    }
    if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError,
       underlying.domain == LAError.errorDomain || underlying.domain == NSOSStatusErrorDomain {
        return keyErrorMessage(underlying)
    }
    return "Operazione sulla chiave non riuscita. Verifica Touch ID e portachiavi e riprova."
}

func accessControl(_ role: KeyRole) throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    // .biometryCurrentSet: niente password; aggiungere o togliere un'impronta invalida la chiave.
    let flags: SecAccessControlCreateFlags = role == .approval
        ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
    guard let control = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
        if let err = error?.takeRetainedValue() {
            throw KeyFailure(text: keyErrorMessage(err as Error))
        }
        throw KeyFailure(text: "Configurazione di accesso della chiave non riuscita.")
    }
    return control
}

protocol KeyStore: Sendable {
    var kind: String { get }
    /// DER SubjectPublicKeyInfo; crea la chiave se non esiste.
    func publicDER(_ role: KeyRole) throws -> Data
    func sign(_ role: KeyRole, _ message: Data, context: LAContext) throws -> Data
    func deleteAll() throws
}

extension KeyStore {
    /// Esegue la firma (inclusa l'attesa Touch ID) su una coda dedicata fuori dal pool cooperativo.
    func signAsync(_ role: KeyRole, _ message: Data, context: LAContext) async throws -> Data {
        let flag = KeyCancelFlag()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
                keyQueue.async {
                    if flag.isCancelled {
                        continuation.resume(throwing: CancellationError())
                        return
                    }
                    do {
                        let signature = try self.sign(role, message, context: context)
                        if flag.isCancelled {
                            continuation.resume(throwing: CancellationError())
                        } else {
                            continuation.resume(returning: signature)
                        }
                    } catch {
                        if flag.isCancelled {
                            continuation.resume(throwing: CancellationError())
                        } else {
                            continuation.resume(throwing: error)
                        }
                    }
                }
            }
        } onCancel: {
            flag.cancel()
            context.invalidate()
        }
    }
}

/// Prodotto: chiavi permanenti nel portachiavi data-protection, in un access group che solo un'app
/// con quell'entitlement (e il suo provisioning profile) può leggere. Nessun file, nessun ripiego.
final class KeychainKeys: KeyStore {
    let kind = "chiavi permanenti nel portachiavi riservato all'app"

    private func group() throws -> String {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "MailGWAccessGroup") as? String else {
            throw KeyFailure(text: "App costruita senza provisioning profile: la chiave riservata non è disponibile.")
        }
        return group
    }

    private func query(_ role: KeyRole) throws -> [CFString: Any] {
        [kSecClass: kSecClassKey,
         kSecAttrKeyClass: kSecAttrKeyClassPrivate,
         kSecAttrApplicationTag: Data("\(Bundle.main.bundleIdentifier ?? "mailgw").\(role.rawValue)".utf8),
         kSecAttrAccessGroup: try group(),
         kSecUseDataProtectionKeychain: true]
    }

    private func find(_ role: KeyRole, context: LAContext?) throws -> SecKey? {
        var query = try query(role)
        query[kSecReturnRef] = true
        if let context { query[kSecUseAuthenticationContext] = context }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let result else {
            throw KeyFailure(text: keychainErrorMessage(status))
        }
        return (result as! SecKey)
    }

    private func create(_ role: KeyRole) throws -> SecKey {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain: true,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true,
                kSecAttrApplicationTag: Data("\(Bundle.main.bundleIdentifier ?? "mailgw").\(role.rawValue)".utf8),
                kSecAttrAccessGroup: try group(),
                kSecAttrAccessControl: try accessControl(role),
            ] as [CFString: Any],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            if let err = error?.takeRetainedValue() {
                throw KeyFailure(text: keyErrorMessage(err as Error))
            }
            throw KeyFailure(text: "Creazione della chiave nel Secure Enclave non riuscita.")
        }
        return key
    }

    func publicDER(_ role: KeyRole) throws -> Data {
        let key = try find(role, context: nil) ?? create(role)
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCopyPublicKey(key),
              let raw = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw KeyFailure(text: "chiave pubblica non leggibile")
        }
        return try P256.Signing.PublicKey(x963Representation: raw).derRepresentation
    }

    func sign(_ role: KeyRole, _ message: Data, context: LAContext) throws -> Data {
        guard let key = try find(role, context: context) else { throw KeyFailure(text: "chiave assente") }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error) else {
            if let err = error?.takeRetainedValue() {
                throw KeyFailure(text: keyErrorMessage(err as Error))
            }
            throw KeyFailure(text: "Firma con Touch ID non riuscita. Riprova.")
        }
        return signature as Data
    }

    func deleteAll() throws {
        for role in [KeyRole.approval, .channel] {
            let status = SecItemDelete(try query(role) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw KeyFailure(text: keychainErrorMessage(status))
            }
        }
    }
}
