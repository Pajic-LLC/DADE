// Native Apple Secure Enclave operations. The stored representation is an
// encrypted device-bound blob, not an exportable private key.
import Foundation
import CryptoKit
import Security
import LocalAuthentication

func output(_ object: [String:String], status: Int32 = 0) -> Never {
    if let data = try? JSONSerialization.data(withJSONObject: object) {
        FileHandle.standardOutput.write(data)
    }
    exit(status)
}
func fail(_ code: String) -> Never { output(["error":code], status:1) }
func hex(_ data: Data) -> String { data.map { String(format:"%02x",$0) }.joined() }
func unhex(_ value: Any?, limit: Int) -> Data? {
    guard let text = value as? String, !text.isEmpty, text.utf8.count <= limit*2, text.utf8.count % 2 == 0 else { return nil }
    let bytes = Array(text.utf8)
    var result=Data()
    for i in stride(from:0,to:bytes.count,by:2) {
        guard let v=UInt8(String(decoding:bytes[i..<i+2],as:UTF8.self),radix:16) else { return nil }
        result.append(v)
    }
    return result
}
guard SecureEnclave.isAvailable else { fail("hardware-unavailable") }
let data=FileHandle.standardInput.readDataToEndOfFile()
guard data.count <= 131072,
      let req=(try? JSONSerialization.jsonObject(with:data)) as? [String:Any],
      let op=req["operation"] as? String else { fail("invalid-request") }
if op=="enroll" {
    guard let acl=SecAccessControlCreateWithFlags(nil,kSecAttrAccessibleWhenUnlockedThisDeviceOnly,.privateKeyUsage,nil) else { fail("enrollment-failed") }
    do {
        let key=try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable:false,accessControl:acl,authenticationContext:nil)
        output(["public":hex(key.publicKey.x963Representation),"wrapped":hex(key.dataRepresentation)])
    } catch { fail("enrollment-failed") }
}
guard let wrapped=unhex(req["wrapped"],limit:1900) else { fail("invalid-request") }
let key: SecureEnclave.P256.Signing.PrivateKey
do { key=try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation:wrapped) } catch { fail("restore-failed") }
if op=="public" { output(["public":hex(key.publicKey.x963Representation)]) }
guard op=="sign", let message=unhex(req["message"],limit:65536) else { fail("invalid-request") }
do { let signature=try key.signature(for:message);output(["public":hex(key.publicKey.x963Representation),"signature":hex(signature.rawRepresentation)]) }
catch { fail("signing-failed") }
