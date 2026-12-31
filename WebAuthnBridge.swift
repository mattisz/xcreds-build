
// =====================================================================================
// XCreds WebAuthn bridge (FreeIPA build addition; appended to XCreds/WebViewController.swift)
//
// macOS will not run WebAuthn for a WKWebView inside the login window, so this replaces
// navigator.credentials.get() in the page with a native implementation that talks to a
// USB FIDO2 security key directly (CTAP2 over HID).
//
//   page shim (JS)  ->  XCredsWebAuthnBridge (this process)  ->  security key
//                                   |  if USB access is refused (login window, _securityagent)
//                                   +->  root helper over a Unix socket  ->  security key
//
// Limits of this version: sign-in only (no registration), USB only. The key's FIDO2 PIN is asked
// for when the site requires user verification, or prefers it and the key has a PIN set.
// =====================================================================================

import AppKit
import CommonCrypto
import CryptoKit
import Foundation
import IOKit.hid
import WebKit

var XCWAHelperSocketPath = "/var/run/xcreds-webauthn.sock"

func XCWALog(_ s: String) { NSLog("XCREDS WebAuthn: %@", s) }

enum XCWAError: Error, CustomStringConvertible {
    case noDevice
    case notPrivileged
    case io(String)
    case ctap(UInt8)
    case timeout
    case protocolError(String)
    case helper(String)
    case pinNotSet
    case cancelled

    var description: String {
        switch self {
        case .noDevice: return "No USB security key found"
        case .notPrivileged: return "Not allowed to open the security key from this process"
        case .io(let s): return "USB error: \(s)"
        case .ctap(let c):
            switch c {
            case 0x2e: return "This security key has no credential for this site"
            case 0x27, 0x2f: return "The request was cancelled or timed out on the security key"
            case 0x31: return "Wrong security key PIN"
            case 0x32: return "The security key PIN is blocked after too many wrong attempts; the key must be reset"
            case 0x34: return "Too many wrong PIN attempts; unplug the security key, plug it back in, and try again"
            case 0x33: return "The security key rejected the PIN authorisation"
            case 0x35: return "This security key has no PIN set"
            case 0x36: return "The security key requires its PIN for this sign-in"
            default: return "Security key returned CTAP error 0x\(String(c, radix: 16))"
            }
        case .timeout: return "Timed out waiting for the security key"
        case .protocolError(let s): return "Unexpected reply from security key: \(s)"
        case .helper(let s): return "WebAuthn helper: \(s)"
        case .pinNotSet: return "This site requires a security key PIN, but this key has no PIN set. Set one first (for example in a browser or with ykman)."
        case .cancelled: return "Cancelled"
        }
    }
}

// MARK: - base64url

extension Data {
    func xcwaBase64URL() -> String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    init?(xcwaBase64URL s: String) {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        self.init(base64Encoded: t)
    }
}

// MARK: - minimal CBOR (only what CTAP2 getAssertion needs)

indirect enum XCWACBOR {
    case uint(UInt64)
    case nint(Int64)
    case bytes(Data)
    case text(String)
    case array([XCWACBOR])
    case map([(XCWACBOR, XCWACBOR)])
    case bool(Bool)
    case null

    private static func head(_ major: UInt8, _ n: UInt64) -> Data {
        let m = major << 5
        switch n {
        case 0..<24: return Data([m | UInt8(n)])
        case 24..<0x100: return Data([m | 24, UInt8(n)])
        case 0x100..<0x10000: return Data([m | 25, UInt8(n >> 8), UInt8(n & 0xff)])
        case 0x10000..<0x1_0000_0000: return Data([m | 26] + (0..<4).reversed().map { UInt8((n >> (8 * UInt64($0))) & 0xff) })
        default: return Data([m | 27] + (0..<8).reversed().map { UInt8((n >> (8 * UInt64($0))) & 0xff) })
        }
    }

    func encode() -> Data {
        switch self {
        case .uint(let n): return Self.head(0, n)
        case .nint(let n): return Self.head(1, UInt64(-1 - n))
        case .bytes(let d): return Self.head(2, UInt64(d.count)) + d
        case .text(let s): let d = Data(s.utf8); return Self.head(3, UInt64(d.count)) + d
        case .array(let a): return a.reduce(Self.head(4, UInt64(a.count))) { $0 + $1.encode() }
        case .map(let m): return m.reduce(Self.head(5, UInt64(m.count))) { $0 + $1.0.encode() + $1.1.encode() }
        case .bool(let b): return Data([b ? 0xf5 : 0xf4])
        case .null: return Data([0xf6])
        }
    }

    static func decode(_ data: Data) throws -> XCWACBOR {
        var i = 0
        let bytes = [UInt8](data)
        return try decodeItem(bytes, &i, depth: 0)
    }

    private static func decodeItem(_ b: [UInt8], _ i: inout Int, depth: Int) throws -> XCWACBOR {
        guard depth < 16, i < b.count else { throw XCWAError.protocolError("truncated CBOR") }
        let initial = b[i]; i += 1
        let major = initial >> 5, info = initial & 0x1f
        var n: UInt64 = 0
        switch info {
        case 0..<24: n = UInt64(info)
        case 24, 25, 26, 27:
            let len = 1 << Int(info - 24)
            guard i + len <= b.count else { throw XCWAError.protocolError("truncated CBOR") }
            for k in 0..<len { n = n << 8 | UInt64(b[i + k]) }
            i += len
        default: throw XCWAError.protocolError("unsupported CBOR length")
        }
        switch major {
        case 0: return .uint(n)
        case 1: return .nint(-1 - Int64(clamping: n))
        case 2, 3:
            guard n <= UInt64(b.count - i) else { throw XCWAError.protocolError("truncated CBOR") }
            let slice = Data(b[i..<(i + Int(n))]); i += Int(n)
            return major == 2 ? .bytes(slice) : .text(String(decoding: slice, as: UTF8.self))
        case 4:
            guard n <= 1024 else { throw XCWAError.protocolError("CBOR array too large") }
            return .array(try (0..<Int(n)).map { _ in try decodeItem(b, &i, depth: depth + 1) })
        case 5:
            guard n <= 1024 else { throw XCWAError.protocolError("CBOR map too large") }
            return .map(try (0..<Int(n)).map { _ in (try decodeItem(b, &i, depth: depth + 1), try decodeItem(b, &i, depth: depth + 1)) })
        case 7:
            switch info {
            case 20: return .bool(false)
            case 21: return .bool(true)
            default: return .null
            }
        default: throw XCWAError.protocolError("unsupported CBOR type")
        }
    }

    subscript(key: UInt64) -> XCWACBOR? {
        guard case .map(let m) = self else { return nil }
        for (k, v) in m { if case .uint(let n) = k, n == key { return v } }
        return nil
    }
    subscript(key: String) -> XCWACBOR? {
        guard case .map(let m) = self else { return nil }
        for (k, v) in m { if case .text(let s) = k, s == key { return v } }
        return nil
    }
    subscript(neg key: Int64) -> XCWACBOR? {
        guard case .map(let m) = self else { return nil }
        for (k, v) in m { if case .nint(let n) = k, n == key { return v } }
        return nil
    }
    var bytesValue: Data? { if case .bytes(let d) = self { return d }; return nil }
    var uintValue: UInt64? { if case .uint(let n) = self { return n }; return nil }
    var boolValue: Bool? { if case .bool(let b) = self { return b }; return nil }
}

// MARK: - CTAP2 PIN/UV auth protocols 1 and 2 (platform side)

struct XCWAKeyInfo {
    var clientPinSet: Bool
    var pinProtocol: UInt64
    var supportsPermissions: Bool
}

struct XCWAPinSession {
    let version: UInt64
    let platformKey: XCWACBOR
    private let aesKey: Data
    private let hmacKey: Data

    /// Runs ECDH against the authenticator's key-agreement key (COSE x/y) with a fresh platform key.
    init(version: UInt64, authenticatorX x: Data, y: Data) throws {
        self.version = version
        let priv = P256.KeyAgreement.PrivateKey()
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: Data([0x04]) + x + y)
        let z = try priv.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
        if version == 2 {
            let ikm = SymmetricKey(data: z), salt = Data(count: 32)
            hmacKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: Data("CTAP2 HMAC key".utf8), outputByteCount: 32).withUnsafeBytes { Data($0) }
            aesKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: Data("CTAP2 AES key".utf8), outputByteCount: 32).withUnsafeBytes { Data($0) }
        } else {
            let k = Data(SHA256.hash(data: z))
            hmacKey = k; aesKey = k
        }
        let pub = priv.publicKey.x963Representation
        platformKey = .map([(.uint(1), .uint(2)), (.uint(3), .nint(-25)), (.nint(-1), .uint(1)),
                            (.nint(-2), .bytes(Data(pub.dropFirst().prefix(32)))), (.nint(-3), .bytes(Data(pub.suffix(32))))])
    }

    func encrypt(_ plaintext: Data) throws -> Data {
        if version == 2 {
            let iv = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
            return iv + (try Self.aesCBC(CCOperation(kCCEncrypt), key: aesKey, iv: iv, data: plaintext))
        }
        return try Self.aesCBC(CCOperation(kCCEncrypt), key: aesKey, iv: Data(count: 16), data: plaintext)
    }

    func decrypt(_ ciphertext: Data) throws -> Data {
        if version == 2 {
            guard ciphertext.count > 16 else { throw XCWAError.protocolError("short ciphertext") }
            return try Self.aesCBC(CCOperation(kCCDecrypt), key: aesKey, iv: Data(ciphertext.prefix(16)), data: Data(ciphertext.dropFirst(16)))
        }
        return try Self.aesCBC(CCOperation(kCCDecrypt), key: aesKey, iv: Data(count: 16), data: ciphertext)
    }

    /// pinUvAuthParam for a message, keyed with the PIN token.
    static func authenticate(token: Data, message: Data, version: UInt64) -> Data {
        let mac = Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: token)))
        return version == 2 ? mac : Data(mac.prefix(16))
    }

    static func aesCBC(_ op: CCOperation, key: Data, iv: Data, data: Data) throws -> Data {
        guard !data.isEmpty, data.count % kCCBlockSizeAES128 == 0, key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else {
            throw XCWAError.protocolError("bad AES input")
        }
        var out = [UInt8](repeating: 0, count: data.count + kCCBlockSizeAES128)
        var moved = 0
        let status = key.withUnsafeBytes { k in iv.withUnsafeBytes { i in data.withUnsafeBytes { d in
            CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), 0, k.baseAddress, key.count, i.baseAddress, d.baseAddress, data.count, &out, out.count, &moved)
        } } }
        guard status == kCCSuccess else { throw XCWAError.protocolError("AES failed (\(status))") }
        return Data(out.prefix(moved))
    }
}

// MARK: - CTAPHID transport

struct XCWAAssertion {
    var credentialId: Data?
    var authenticatorData: Data
    var signature: Data
    var userHandle: Data?
}

/// One FIDO HID device. Must be used from a single thread; that thread's run loop is pumped while waiting.
final class XCWAHIDKey {
    private let manager: IOHIDManager
    private let device: IOHIDDevice
    private let reportSize = 64
    private let buffer: UnsafeMutablePointer<UInt8>
    private var inbox: [[UInt8]] = []
    private var cid: [UInt8] = [0xff, 0xff, 0xff, 0xff]

    static func openFirst() throws -> XCWAHIDKey {
        let manager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        IOHIDManagerSetDeviceMatching(manager, [kIOHIDDeviceUsagePageKey: 0xF1D0, kIOHIDDeviceUsageKey: 0x01] as CFDictionary)
        _ = IOHIDManagerOpen(manager, IOOptionBits(kIOHIDOptionsTypeNone))
        guard let device = (IOHIDManagerCopyDevices(manager) as? Set<IOHIDDevice>)?.first else { throw XCWAError.noDevice }
        let r = IOHIDDeviceOpen(device, IOOptionBits(kIOHIDOptionsTypeNone))
        if r == kIOReturnNotPrivileged || r == kIOReturnNotPermitted { throw XCWAError.notPrivileged }
        guard r == kIOReturnSuccess else { throw XCWAError.io("open failed 0x\(String(UInt32(bitPattern: r), radix: 16))") }
        return try XCWAHIDKey(manager: manager, device: device)
    }

    private init(manager: IOHIDManager, device: IOHIDDevice) throws {
        self.manager = manager
        self.device = device
        buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: reportSize)
        IOHIDDeviceRegisterInputReportCallback(device, buffer, reportSize, { context, _, _, _, _, report, length in
            guard let context else { return }
            Unmanaged<XCWAHIDKey>.fromOpaque(context).takeUnretainedValue().inbox.append(Array(UnsafeBufferPointer(start: report, count: length)))
        }, Unmanaged.passUnretained(self).toOpaque())
        IOHIDDeviceScheduleWithRunLoop(device, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)
        try negotiateChannel()
    }

    func close() {
        IOHIDDeviceUnscheduleFromRunLoop(device, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)
        IOHIDDeviceRegisterInputReportCallback(device, buffer, reportSize, nil, nil)
        IOHIDDeviceClose(device, IOOptionBits(kIOHIDOptionsTypeNone))
        buffer.deallocate()
    }

    private func write(_ bytes: [UInt8]) throws {
        var packet = bytes + [UInt8](repeating: 0, count: max(0, reportSize - bytes.count))
        let r = IOHIDDeviceSetReport(device, kIOHIDReportTypeOutput, 0, &packet, packet.count)
        guard r == kIOReturnSuccess else { throw XCWAError.io("write failed 0x\(String(UInt32(bitPattern: r), radix: 16))") }
    }

    private func read(until deadline: Date) throws -> [UInt8] {
        while inbox.isEmpty {
            guard Date() < deadline else { throw XCWAError.timeout }
            CFRunLoopRunInMode(.defaultMode, 0.05, true)
        }
        return inbox.removeFirst()
    }

    private func negotiateChannel() throws {
        let nonce = (0..<8).map { _ in UInt8.random(in: 0...255) }
        try write([0xff, 0xff, 0xff, 0xff, 0x86, 0x00, 0x08] + nonce)
        let deadline = Date().addingTimeInterval(3)
        while true {
            let r = try read(until: deadline)
            if r.count >= 19, r[4] == 0x86, Array(r[7..<15]) == nonce { cid = Array(r[15..<19]); return }
        }
    }

    func cancel() { try? write(cid + [0x91, 0x00, 0x00]) }

    /// Sends one CTAPHID message and returns the reply payload. `onWaiting(true)` fires when the key wants a touch.
    func transact(command: UInt8, payload: Data, timeout: TimeInterval, onWaiting: (Bool) -> Void) throws -> Data {
        let body = [UInt8](payload)
        var offset = min(body.count, reportSize - 7)
        try write(cid + [command, UInt8(body.count >> 8), UInt8(body.count & 0xff)] + body[0..<offset])
        var seq: UInt8 = 0
        while offset < body.count {
            let n = min(body.count - offset, reportSize - 5)
            try write(cid + [seq] + body[offset..<(offset + n)])
            offset += n; seq += 1
        }

        let deadline = Date().addingTimeInterval(timeout)
        var total = 0
        var out: [UInt8] = []
        var started = false
        var askedForTouch = false
        while true {
            let r: [UInt8]
            do { r = try read(until: deadline) } catch { cancel(); throw error }
            guard r.count >= 7, Array(r[0..<4]) == cid else { continue }
            if !started {
                switch r[4] {
                case 0xbb:                                  // keep-alive: 1 = processing, 2 = waiting for touch
                    if r[7] == 2, !askedForTouch { askedForTouch = true; onWaiting(true) }
                    continue
                case 0xbf: throw XCWAError.io("CTAPHID error 0x\(String(r[7], radix: 16))")
                case command:
                    total = Int(r[5]) << 8 | Int(r[6])
                    out = Array(r[7...].prefix(total))
                    started = true
                default: continue
                }
            } else {
                guard r[4] & 0x80 == 0 else { continue }
                out += r[5...].prefix(total - out.count)
            }
            if started && out.count >= total { return Data(out) }
        }
    }

    /// One CTAP2 command: returns the decoded CBOR reply, or throws `.ctap(status)`.
    func ctap(_ command: UInt8, _ params: XCWACBOR?, timeout: TimeInterval = 10, onWaiting: (Bool) -> Void = { _ in }) throws -> XCWACBOR {
        let reply = try transact(command: 0x90, payload: Data([command]) + (params?.encode() ?? Data()), timeout: timeout, onWaiting: onWaiting)
        guard let status = reply.first else { throw XCWAError.protocolError("empty reply") }
        guard status == 0 else { throw XCWAError.ctap(status) }
        return reply.count > 1 ? try XCWACBOR.decode(Data(reply.dropFirst())) : .map([])
    }

    func getInfo() throws -> XCWAKeyInfo {
        let info = try ctap(0x04, nil)
        var proto: UInt64 = 1
        if case .array(let list)? = info[6] { proto = list.compactMap { $0.uintValue }.first { $0 == 1 || $0 == 2 } ?? 1 }
        return XCWAKeyInfo(clientPinSet: info[4]?["clientPin"]?.boolValue ?? false, pinProtocol: proto,
                           supportsPermissions: info[4]?["pinUvAuthToken"]?.boolValue ?? false)
    }

    /// PIN attempts left before the key blocks its PIN. Does not use up an attempt.
    func pinRetries(pinProtocol: UInt64) throws -> Int {
        let r = try ctap(0x06, .map([(.uint(1), .uint(pinProtocol)), (.uint(2), .uint(1))]))
        guard let n = r[3]?.uintValue else { throw XCWAError.protocolError("no PIN retry count") }
        return Int(n)
    }

    /// Exchanges the PIN for a PIN token. Throws `.ctap(0x31)` for a wrong PIN.
    func pinToken(pin: String, rpId: String, info: XCWAKeyInfo) throws -> Data {
        let agreement = try ctap(0x06, .map([(.uint(1), .uint(info.pinProtocol)), (.uint(2), .uint(2))]))
        guard let cose = agreement[1], let x = cose[neg: -2]?.bytesValue, let y = cose[neg: -3]?.bytesValue, x.count == 32, y.count == 32 else {
            throw XCWAError.protocolError("bad key agreement key")
        }
        let session = try XCWAPinSession(version: info.pinProtocol, authenticatorX: x, y: y)
        let pinHashEnc = try session.encrypt(Data(Data(SHA256.hash(data: Data(pin.utf8))).prefix(16)))
        var params: [(XCWACBOR, XCWACBOR)] = [(.uint(1), .uint(info.pinProtocol)), (.uint(2), .uint(info.supportsPermissions ? 9 : 5)),
                                              (.uint(3), session.platformKey), (.uint(6), .bytes(pinHashEnc))]
        if info.supportsPermissions { params += [(.uint(9), .uint(0x02)), (.uint(10), .text(rpId))] }   // permission: getAssertion, this RP only
        let reply = try ctap(0x06, .map(params))
        guard let encrypted = reply[2]?.bytesValue else { throw XCWAError.protocolError("no PIN token") }
        return try session.decrypt(encrypted)
    }

    func getAssertion(rpId: String, clientDataHash: Data, allowList: [Data], pinAuth: (param: Data, pinProtocol: UInt64)? = nil,
                      timeout: TimeInterval, onWaiting: (Bool) -> Void) throws -> XCWAAssertion {
        var request: [(XCWACBOR, XCWACBOR)] = [(.uint(1), .text(rpId)), (.uint(2), .bytes(clientDataHash))]
        if !allowList.isEmpty {
            request.append((.uint(3), .array(allowList.map { .map([(.text("id"), .bytes($0)), (.text("type"), .text("public-key"))]) })))
        }
        if let pinAuth { request += [(.uint(6), .bytes(pinAuth.param)), (.uint(7), .uint(pinAuth.pinProtocol))] }
        let cbor = try ctap(0x02, .map(request), timeout: timeout, onWaiting: onWaiting)
        guard let authData = cbor[2]?.bytesValue, let signature = cbor[3]?.bytesValue else {
            throw XCWAError.protocolError("assertion is missing fields")
        }
        let credentialId = cbor[1]?["id"]?.bytesValue ?? (allowList.count == 1 ? allowList[0] : nil)
        return XCWAAssertion(credentialId: credentialId, authenticatorData: authData, signature: signature, userHandle: cbor[4]?["id"]?.bytesValue)
    }
}

// MARK: - request shared by the direct path and the helper

struct XCWARequest: Codable {
    var op: String? = nil           // nil / "assert", or "info" (is a PIN set, how many tries are left)
    var rpId: String
    var clientDataHash: String      // base64url
    var allowList: [String]         // base64url credential IDs
    var timeout: Double
    var pin: String? = nil          // security key PIN; never logged
}

struct XCWAReply: Codable {
    var ok: Bool
    var error: String? = nil
    var ctapError: Int? = nil
    var credentialId: String? = nil
    var authenticatorData: String? = nil
    var signature: String? = nil
    var userHandle: String? = nil
    var clientPinSet: Bool? = nil
    var pinRetries: Int? = nil
}

enum XCWAAuthenticator {
    /// Talks to the key from the calling thread. Throws `.notPrivileged` if this process may not open it.
    static func performDirect(_ req: XCWARequest, onWaiting: (Bool) -> Void) throws -> XCWAReply {
        let key = try XCWAHIDKey.openFirst()
        defer { key.close() }
        if req.op == "info" {
            let info = try key.getInfo()
            return XCWAReply(ok: true, clientPinSet: info.clientPinSet, pinRetries: info.clientPinSet ? try? key.pinRetries(pinProtocol: info.pinProtocol) : nil)
        }
        guard let hash = Data(xcwaBase64URL: req.clientDataHash), hash.count == 32 else { throw XCWAError.protocolError("bad clientDataHash") }
        let allow = req.allowList.compactMap { Data(xcwaBase64URL: $0) }
        var pinAuth: (param: Data, pinProtocol: UInt64)? = nil
        if let pin = req.pin {
            let info = try key.getInfo()
            guard info.clientPinSet else { throw XCWAError.pinNotSet }
            let token = try key.pinToken(pin: pin, rpId: req.rpId, info: info)
            pinAuth = (XCWAPinSession.authenticate(token: token, message: hash, version: info.pinProtocol), info.pinProtocol)
        }
        let a = try key.getAssertion(rpId: req.rpId, clientDataHash: hash, allowList: allow, pinAuth: pinAuth,
                                     timeout: min(max(req.timeout, 5), 120), onWaiting: onWaiting)
        guard let credentialId = a.credentialId else { throw XCWAError.protocolError("key did not say which credential it used") }
        return XCWAReply(ok: true, credentialId: credentialId.xcwaBase64URL(), authenticatorData: a.authenticatorData.xcwaBase64URL(),
                         signature: a.signature.xcwaBase64URL(), userHandle: a.userHandle?.xcwaBase64URL())
    }

    /// Direct first; falls back to the root helper when USB access is refused (login window).
    static func perform(_ req: XCWARequest, forceHelper: Bool = false) throws -> XCWAReply {
        if !forceHelper {
            do { return try performDirect(req, onWaiting: { _ in }) } catch XCWAError.notPrivileged {
                XCWALog("direct USB access refused; using helper")
            }
        }
        return try XCWAHelperClient.perform(req)
    }
}

// MARK: - root helper (Unix socket, one JSON line in, one JSON line out)

enum XCWAHelperClient {
    static func perform(_ req: XCWARequest) throws -> XCWAReply {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw XCWAError.helper("socket() failed") }
        defer { Darwin.close(fd) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { p in _ = XCWAHelperSocketPath.withCString { strlcpy(p.baseAddress!.assumingMemoryBound(to: CChar.self), $0, p.count) } }
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard rc == 0 else { throw XCWAError.helper("cannot reach the helper at \(XCWAHelperSocketPath) (errno \(errno)); is it installed and running?") }
        var tv = timeval(tv_sec: Int(req.timeout) + 15, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        try XCWASocketIO.writeLine(fd, try JSONEncoder().encode(req))
        guard let line = XCWASocketIO.readLine(fd) else { throw XCWAError.helper("no reply") }
        let reply = try JSONDecoder().decode(XCWAReply.self, from: line)
        guard reply.ok else {
            if let code = reply.ctapError { throw XCWAError.ctap(UInt8(truncatingIfNeeded: code)) }
            if reply.error == "pin-not-set" { throw XCWAError.pinNotSet }
            throw XCWAError.helper(reply.error ?? "failed")
        }
        return reply
    }
}

enum XCWASocketIO {
    static func writeLine(_ fd: Int32, _ data: Data) throws {
        var bytes = [UInt8](data) + [0x0a]
        var sent = 0
        while sent < bytes.count {
            let n = bytes[sent...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            guard n > 0 else { throw XCWAError.helper("write failed") }
            sent += n
        }
        bytes.removeAll()
    }
    static func readLine(_ fd: Int32, limit: Int = 65536) -> Data? {
        var out = Data()
        var byte: UInt8 = 0
        while out.count < limit {
            let n = Darwin.read(fd, &byte, 1)
            if n <= 0 { return out.isEmpty ? nil : out }
            if byte == 0x0a { return out }
            out.append(byte)
        }
        return nil
    }
}

enum XCWAHelperServer {
    /// Runs forever. Accepts requests only from the given user IDs (default: _securityagent, uid 92).
    static func run(allowedUIDs: Set<uid_t> = [92], socketPath: String = XCWAHelperSocketPath) -> Never {
        signal(SIGPIPE, SIG_IGN)
        unlink(socketPath)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { p in _ = socketPath.withCString { strlcpy(p.baseAddress!.assumingMemoryBound(to: CChar.self), $0, p.count) } }
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard fd >= 0, rc == 0, listen(fd, 4) == 0 else {
            XCWALog("helper: cannot listen on \(socketPath) (errno \(errno))")
            exit(1)
        }
        // Only the allowed account can even connect; the peer is checked again per connection.
        if allowedUIDs.count == 1, let only = allowedUIDs.first { chown(socketPath, only, 0); chmod(socketPath, 0o600) } else { chmod(socketPath, 0o666) }
        XCWALog("helper: listening on \(socketPath), allowed uids \(allowedUIDs.sorted())")

        while true {
            let client = accept(fd, nil, nil)
            guard client >= 0 else { continue }
            var uid: uid_t = 0, gid: gid_t = 0
            var reply = XCWAReply(ok: false, error: "refused")
            if getpeereid(client, &uid, &gid) == 0, allowedUIDs.contains(uid) {
                var tv = timeval(tv_sec: 5, tv_usec: 0)
                setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                if let line = XCWASocketIO.readLine(client), let req = try? JSONDecoder().decode(XCWARequest.self, from: line) {
                    XCWALog("helper: \(req.op ?? "assert") request from uid \(uid) for \(req.rpId), \(req.allowList.count) allowed credential(s), PIN \(req.pin == nil ? "not supplied" : "supplied")")
                    do { reply = try XCWAAuthenticator.performDirect(req, onWaiting: { _ in }) }
                    catch XCWAError.ctap(let code) { reply.error = "\(XCWAError.ctap(code))"; reply.ctapError = Int(code) }
                    catch XCWAError.pinNotSet { reply.error = "pin-not-set" }
                    catch { reply.error = "\(error)" }
                    XCWALog("helper: \(reply.ok ? "ok" : "failed: \(reply.error ?? "?")")")
                } else { reply.error = "malformed request" }
            } else {
                XCWALog("helper: refused connection from uid \(uid)")
            }
            if let data = try? JSONEncoder().encode(reply) { try? XCWASocketIO.writeLine(client, data) }
            Darwin.close(client)
        }
    }
}

// MARK: - WKWebView bridge

final class XCredsWebAuthnBridge: NSObject, WKScriptMessageHandlerWithReply {
    static let handlerName = "xcredsWebAuthn"
    private static var installed = NSHashTable<WKUserContentController>.weakObjects()
    /// Test hook: always go through the helper, even where direct USB access would work.
    static var forceHelper = false
    /// Test hook: ask for the PIN even when the site does not require user verification.
    static var forcePIN = false

    /// Adds the page shim and message handler to a web view. Safe to call repeatedly.
    static func install(on webView: WKWebView) {
        let controller = webView.configuration.userContentController
        guard !installed.contains(controller) else { return }
        installed.add(controller)
        controller.addUserScript(WKUserScript(source: shim, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        controller.addScriptMessageHandler(XCredsWebAuthnBridge(), contentWorld: .page, name: handlerName)
        XCWALog("bridge installed")
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage,
                               replyHandler: @escaping (Any?, String?) -> Void) {
        guard message.frameInfo.isMainFrame, let body = message.body as? [String: Any],
              let challengeText = body["challenge"] as? String, let challenge = Data(xcwaBase64URL: challengeText) else {
            replyHandler(nil, "Malformed WebAuthn request"); return
        }
        let origin = message.frameInfo.securityOrigin
        let host = origin.host.lowercased()
        guard origin.protocol == "https", !host.isEmpty else { replyHandler(nil, "WebAuthn needs an https page"); return }
        let rpId = ((body["rpId"] as? String) ?? host).lowercased()
        // The check a browser makes: the page may only ask for its own domain or a parent of it.
        guard host == rpId || host.hasSuffix("." + rpId), rpId.contains(".") || rpId == "localhost" else {
            XCWALog("refused: page \(host) asked for relying party \(rpId)")
            replyHandler(nil, "This page is not allowed to use credentials for \(rpId)"); return
        }
        // required: always ask for the PIN. preferred (the default): ask if the key has one, as browsers do.
        // discouraged: touch only.
        let uv = Self.forcePIN ? "required" : ((body["userVerification"] as? String) ?? "preferred")
        let port = origin.port
        let originString = "https://\(host)" + ((port == 0 || port == 443) ? "" : ":\(port)")
        // Field order and exact form follow the WebAuthn spec's serialization.
        let clientDataJSON = Data("{\"type\":\"webauthn.get\",\"challenge\":\"\(challenge.xcwaBase64URL())\",\"origin\":\"\(originString)\",\"crossOrigin\":false}".utf8)
        let allow = (body["allowCredentials"] as? [String]) ?? []
        let timeoutMs = (body["timeout"] as? Double) ?? 0
        let req = XCWARequest(rpId: rpId, clientDataHash: Data(SHA256.hash(data: clientDataJSON)).xcwaBase64URL(),
                              allowList: allow, timeout: timeoutMs > 0 ? min(timeoutMs / 1000, 60) : 30)
        XCWALog("request from \(originString) for \(rpId), \(allow.count) allowed credential(s)")

        let forceHelper = Self.forceHelper
        Thread.detachNewThread { [weak webView = message.webView] in
            let result: Result<XCWAReply, Error>
            do { result = .success(try Self.run(req, userVerification: uv, forceHelper: forceHelper, webView: webView)) } catch { result = .failure(error) }
            DispatchQueue.main.async {
                switch result {
                case .success(let r):
                    XCWALog("assertion obtained")
                    var out: [String: Any] = ["credentialId": r.credentialId ?? "", "clientDataJSON": clientDataJSON.xcwaBase64URL(),
                                              "authenticatorData": r.authenticatorData ?? "", "signature": r.signature ?? ""]
                    if let u = r.userHandle { out["userHandle"] = u }
                    replyHandler(out, nil)
                case .failure(let e):
                    XCWALog("failed: \(e)")
                    replyHandler(nil, "\(e)")
                }
            }
        }
    }

    /// Runs on a background thread. Asks for the PIN when the site requires user verification, prefers it and the
    /// key has a PIN, or the key demands it; the PIN is asked for natively (it never passes through the page) and wrong PINs can be retried.
    private static func run(_ request: XCWARequest, userVerification: String, forceHelper: Bool, webView: WKWebView?) throws -> XCWAReply {
        var req = request
        var needPIN = userVerification == "required"
        if userVerification == "preferred" {
            var infoReq = req; infoReq.op = "info"
            needPIN = (try? XCWAAuthenticator.perform(infoReq, forceHelper: forceHelper))?.clientPinSet == true
        }
        var notice: String? = nil
        while true {
            if needPIN {
                var infoReq = req; infoReq.op = "info"; infoReq.pin = nil
                let info = try XCWAAuthenticator.perform(infoReq, forceHelper: forceHelper)
                guard info.clientPinSet == true else { throw XCWAError.pinNotSet }
                if let left = info.pinRetries, left == 0 { throw XCWAError.ctap(0x32) }
                setStatus("Enter your security key PIN\u{2026}", on: webView)
                guard let pin = askPIN(retries: info.pinRetries, notice: notice, webView: webView) else { throw XCWAError.cancelled }
                req.pin = pin
                setStatus("Touch your security key\u{2026}", on: webView)
            }
            do { return try XCWAAuthenticator.perform(req, forceHelper: forceHelper) }
            catch XCWAError.ctap(0x31) { XCWALog("wrong PIN"); notice = "That PIN was not correct." }
            catch XCWAError.ctap(0x36) where !needPIN { XCWALog("key requires its PIN for this request"); needPIN = true }
        }
    }

    private static func setStatus(_ text: String, on webView: WKWebView?) {
        DispatchQueue.main.async {
            guard let data = try? JSONSerialization.data(withJSONObject: [text]), let json = String(data: data, encoding: .utf8) else { return }
            webView?.evaluateJavaScript("window.__xcredsWebAuthnStatus && window.__xcredsWebAuthnStatus(\(json)[0])", completionHandler: nil)
        }
    }

    /// Shows a native PIN prompt (a sheet on the web view's window) and waits for it. Returns nil if cancelled.
    private static func askPIN(retries: Int?, notice: String?, webView: WKWebView?) -> String? {
        let done = DispatchSemaphore(value: 0)
        var pin: String? = nil
        DispatchQueue.main.async {
            let alert = NSAlert()
            alert.messageText = "Security key PIN"
            var text = "Enter the PIN for your security key."
            if let notice { text = notice + " " + text }
            if let retries, retries <= 5 || notice != nil { text += " \(retries) attempt\(retries == 1 ? "" : "s") left before the key locks." }
            alert.informativeText = text
            let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
            alert.accessoryView = field
            alert.addButton(withTitle: "OK")
            alert.addButton(withTitle: "Cancel")
            alert.window.initialFirstResponder = field
            let finish: (NSApplication.ModalResponse) -> Void = { response in
                let value = field.stringValue
                if response == .alertFirstButtonReturn, value.unicodeScalars.count >= 4, value.utf8.count <= 63 { pin = value }
                done.signal()
            }
            if let window = webView?.window { alert.beginSheetModal(for: window, completionHandler: finish) } else { finish(alert.runModal()) }
        }
        done.wait()
        return pin
    }

    static let shim = #"""
    (function () {
      if (window.__xcredsWebAuthn) return;
      window.__xcredsWebAuthn = true;
      var b64u = function (v) {
        var b = v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
        var s = ''; for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
        return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      };
      var unb64u = function (s) {
        s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
        var bin = atob(s), out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out.buffer;
      };
      var banner = null;
      var show = function () {
        if (banner || !document.body) return;
        banner = document.createElement('div');
        banner.textContent = 'Touch your security key\u2026';
        // A centred pill well below the top edge: at the login window the page is full screen, and a bar
        // at the very top sits under the MacBook camera notch.
        banner.setAttribute('style', 'position:fixed;left:50%;top:88px;transform:translateX(-50%);z-index:2147483647;' +
          'padding:14px 28px;border-radius:12px;white-space:nowrap;text-align:center;' +
          'font:600 16px -apple-system,sans-serif;color:#fff;background:#1f6feb;box-shadow:0 4px 16px rgba(0,0,0,.45)');
        document.body.appendChild(banner);
      };
      var hide = function () { if (banner) { banner.remove(); banner = null; } };
      window.__xcredsWebAuthnStatus = function (text) { if (banner) banner.textContent = String(text); };

      var get = function (options) {
        if (!options || !options.publicKey)
          return Promise.reject(new DOMException('Only public-key credentials are supported here', 'NotSupportedError'));
        if (options.mediation === 'conditional')   // autofill-style request: never answer, just honour abort
          return new Promise(function (_, reject) {
            if (options.signal) options.signal.addEventListener('abort', function () { reject(new DOMException('Aborted', 'AbortError')); });
          });
        var pk = options.publicKey;
        show();
        return window.webkit.messageHandlers.xcredsWebAuthn.postMessage({
          rpId: pk.rpId || null,
          challenge: b64u(pk.challenge),
          allowCredentials: (pk.allowCredentials || []).map(function (c) { return b64u(c.id); }),
          userVerification: pk.userVerification || 'preferred',
          timeout: pk.timeout || 0
        }).then(function (r) {
          hide();
          var response = {
            clientDataJSON: unb64u(r.clientDataJSON),
            authenticatorData: unb64u(r.authenticatorData),
            signature: unb64u(r.signature),
            userHandle: r.userHandle ? unb64u(r.userHandle) : null
          };
          return {
            id: r.credentialId, rawId: unb64u(r.credentialId), type: 'public-key',
            authenticatorAttachment: 'cross-platform', response: response,
            getClientExtensionResults: function () { return {}; },
            toJSON: function () {
              return { id: r.credentialId, rawId: r.credentialId, type: 'public-key', authenticatorAttachment: 'cross-platform',
                clientExtensionResults: {},
                response: { clientDataJSON: r.clientDataJSON, authenticatorData: r.authenticatorData, signature: r.signature, userHandle: r.userHandle || null } };
            }
          };
        }, function (e) {
          hide();
          throw new DOMException(String((e && e.message) || e), 'NotAllowedError');
        });
      };
      var unsupported = function () { return Promise.reject(new DOMException('Not supported in this window', 'NotAllowedError')); };
      var creds = { get: get, create: unsupported, store: unsupported, preventSilentAccess: function () { return Promise.resolve(); } };
      try { Object.defineProperty(Navigator.prototype, 'credentials', { get: function () { return creds; }, configurable: true }); }
      catch (e) { try { Object.defineProperty(navigator, 'credentials', { value: creds, configurable: true }); } catch (e2) {} }
      if (!window.PublicKeyCredential) window.PublicKeyCredential = function PublicKeyCredential() {};
      try {
        window.PublicKeyCredential.isConditionalMediationAvailable = function () { return Promise.resolve(false); };
        window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = function () { return Promise.resolve(false); };
      } catch (e) {}
    })();
    """#
}
